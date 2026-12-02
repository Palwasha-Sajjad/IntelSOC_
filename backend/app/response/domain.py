"""Pure response action validation and state transitions.

Callers must enforce transitions and audit writes in a database transaction.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from pathlib import PurePosixPath, PureWindowsPath
import re
from typing import Annotated, Mapping, TypeVar
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from app.response.agent_wire import contains_agent_secret


class ActionType(StrEnum):
    BLOCK_IP = "block_ip"
    KILL_PROCESS = "kill_process"
    LOCK_USER = "lock_user"
    ISOLATE_HOST = "isolate_host"
    SINKHOLE_DOMAIN = "sinkhole_domain"
    SCAN_ENDPOINT = "scan_endpoint"
    UNBLOCK_IP = "unblock_ip"
    UNLOCK_USER = "unlock_user"
    UNISOLATE_HOST = "unisolate_host"
    UNSINKHOLE_DOMAIN = "unsinkhole_domain"


class AuthorizationMode(StrEnum):
    MANUAL = "manual"
    APPROVAL_BASED = "approval_based"
    AUTOMATIC = "automatic"


class ExecutionState(StrEnum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED = "APPROVED"
    QUEUED = "QUEUED"
    DISPATCHED = "DISPATCHED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    NO_OP = "NO_OP"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    UNKNOWN = "UNKNOWN"


class MitigationState(StrEnum):
    INACTIVE = "INACTIVE"
    ACTIVE = "ACTIVE"
    ROLLBACK_PENDING = "ROLLBACK_PENDING"
    ROLLED_BACK = "ROLLED_BACK"
    ROLLBACK_FAILED = "ROLLBACK_FAILED"


class EvidenceDisposition(StrEnum):
    RECORDED = "recorded"
    INSUFFICIENT = "insufficient"
    CONFLICTING = "conflicting"


class Actor(StrEnum):
    ANALYST = "analyst"
    ADMINISTRATOR = "administrator"
    SERVICE = "service"
    AGENT_GATEWAY = "agent_gateway"
    RECONCILER = "reconciler"


class InvalidTransition(ValueError):
    """The caller must leave the current state unchanged."""


TransitionEnum = TypeVar("TransitionEnum", bound=StrEnum)


def _transition_enum(kind: type[TransitionEnum], value: TransitionEnum | str) -> TransitionEnum:
    if isinstance(value, kind):
        return value
    if type(value) is str:
        try:
            return kind(value)
        except ValueError:
            pass
    raise InvalidTransition(f"invalid {kind.__name__}")


def _require_boolean(value: bool, name: str) -> None:
    if type(value) is not bool:
        raise InvalidTransition(f"{name} must be a Boolean")


IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network
Profile = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
PRIVATE_NETWORKS = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv6Network("fc00::/7"),
)
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)


def canonical_ip(value: str) -> IPAddress:
    if "%" in value:
        raise ValueError("scoped IP addresses are unsupported")
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def canonical_domain(value: str) -> str:
    if not value.isascii():
        raise ValueError("use an ASCII domain name or its punycode form")
    domain = value.lower().removesuffix(".")
    labels = domain.split(".")
    if (
        len(domain) > 253
        or len(labels) < 2
        or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        raise ValueError("expected a fully qualified domain name")
    return domain


def canonical_account(value: str) -> str:
    if re.fullmatch(r"uid:[0-9]{1,10}", value, re.IGNORECASE):
        uid = int(value[4:])
        if uid < 2**32 - 1:
            return f"uid:{uid}"

    if re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", value, re.IGNORECASE):
        authority, *parts = map(int, value[4:].split("-"))
        if authority < 2**48 and all(part < 2**32 for part in parts):
            return "S-1-" + "-".join(map(str, (authority, *parts)))

    raise ValueError("expected a Linux uid: identifier or Windows SID")


class ActionParameters(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @field_validator("*", mode="before")
    @classmethod
    def reject_agent_secrets(cls, value):
        if isinstance(value, str) and contains_agent_secret(value):
            raise ValueError("action parameters must not contain response agent secrets")
        return value


class IPParameters(ActionParameters):
    ip: str = Field(max_length=45)

    @field_validator("ip")
    @classmethod
    def normalize_ip(cls, value: str) -> str:
        return str(canonical_ip(value))


def normalize_device_id(value: UUID | str) -> UUID:
    """Accept UUID objects and exact hyphenated or compact hex strings."""
    if isinstance(value, UUID):
        return value
    if type(value) is str and re.fullmatch(
        r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})",
        value,
    ):
        return UUID(value)
    raise ValueError("expected a device UUID")


def executable_identity(value: str) -> tuple[str, str]:
    """Compare local Windows drive paths or Linux absolute paths lexically.

    The endpoint must match the path style to its platform and verify the live
    image identity. This check cannot resolve aliases created by the filesystem.
    """
    if any(ord(char) < 32 for char in value):
        raise ValueError("executable path contains a control character")
    if re.match(r"^[A-Za-z]:[\\/]", value):
        path = PureWindowsPath(value)
        segments = path.parts[1:]
        if not segments or any(
            part == ".." or part.endswith((" ", "."))
            or re.search(r'[<>:"|?*~]', part)
            for part in segments
        ):
            raise ValueError("unsupported or ambiguous Windows executable path")
        return "windows", str(path).casefold()
    if value.startswith("/") and not value.startswith("//") and "\\" not in value:
        path = PurePosixPath(value)
        if len(path.parts) > 1 and ".." not in path.parts:
            return "linux", str(path)
    raise ValueError("expected an unambiguous local absolute executable path")


class ProcessParameters(ActionParameters):
    pid: int = Field(gt=0, le=2**32 - 1)
    started_at: str = Field(max_length=40)
    executable: str = Field(min_length=1, max_length=1024)

    @field_validator("started_at")
    @classmethod
    def normalize_start(cls, value: str) -> str:
        try:
            if not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-][0-2]\d:[0-5]\d)",
                value,
            ):
                raise ValueError
            timestamp = datetime.fromisoformat(value)
            return timestamp.astimezone(timezone.utc).isoformat()
        except (ValueError, OverflowError) as error:
            raise ValueError("expected a timezone-aware ISO process start time") from error

    @field_validator("executable")
    @classmethod
    def validate_executable(cls, value: str) -> str:
        executable_identity(value)
        return value


class AccountParameters(ActionParameters):
    account_id: str = Field(max_length=200)
    restriction: Profile

    @field_validator("account_id")
    @classmethod
    def normalize_account(cls, value: str) -> str:
        return canonical_account(value)


class IsolationParameters(ActionParameters):
    profile: Profile


class DomainParameters(ActionParameters):
    domain: str = Field(max_length=254)
    profile: Profile

    @field_validator("domain")
    @classmethod
    def normalize_domain(cls, value: str) -> str:
        return canonical_domain(value)


class ScanParameters(ActionParameters):
    profile: Profile


ROLLBACK_TYPES = {
    ActionType.BLOCK_IP: ActionType.UNBLOCK_IP,
    ActionType.LOCK_USER: ActionType.UNLOCK_USER,
    ActionType.ISOLATE_HOST: ActionType.UNISOLATE_HOST,
    ActionType.SINKHOLE_DOMAIN: ActionType.UNSINKHOLE_DOMAIN,
}
PRIMARY_ACTIONS = frozenset(ActionType) - frozenset(ROLLBACK_TYPES.values())
PARAMETER_MODELS = {
    ActionType.BLOCK_IP: IPParameters,
    ActionType.UNBLOCK_IP: IPParameters,
    ActionType.KILL_PROCESS: ProcessParameters,
    ActionType.LOCK_USER: AccountParameters,
    ActionType.UNLOCK_USER: AccountParameters,
    ActionType.ISOLATE_HOST: IsolationParameters,
    ActionType.UNISOLATE_HOST: IsolationParameters,
    ActionType.SINKHOLE_DOMAIN: DomainParameters,
    ActionType.UNSINKHOLE_DOMAIN: DomainParameters,
    ActionType.SCAN_ENDPOINT: ScanParameters,
}


@dataclass(frozen=True)
class ProtectedTargets:
    networks: tuple[IPNetwork, ...] = ()
    domains: frozenset[str] = frozenset()
    accounts: frozenset[str] = frozenset()
    process_ids: frozenset[int] = frozenset()
    executables: frozenset[str] = frozenset()
    devices: frozenset[UUID | str] = frozenset()

    def __post_init__(self) -> None:
        object.__setattr__(self, "devices", frozenset(normalize_device_id(device) for device in self.devices))


@dataclass(frozen=True)
class ActionSpec:
    device_id: UUID
    action_type: ActionType
    mode: AuthorizationMode
    parameters: ActionParameters
    target_key: str
    duration_seconds: int | None


def _validate_ip(address: IPAddress, mode: AuthorizationMode) -> None:
    if (
        address.is_loopback or address.is_link_local or address.is_multicast
        or address.is_unspecified or address.is_reserved
    ):
        raise ValueError("special-use IP addresses are unsupported")
    is_site_local = isinstance(address, IPv6Address) and address.is_site_local
    if address.is_global and not is_site_local:
        return
    if mode is not AuthorizationMode.AUTOMATIC and any(address in net for net in PRIVATE_NETWORKS):
        return
    raise ValueError("IP must be public, or private with human authorization")


def _target_key(parameters: ActionParameters) -> str:
    if isinstance(parameters, IPParameters):
        return f"ip:{parameters.ip}"
    if isinstance(parameters, ProcessParameters):
        return f"process:{parameters.pid}:{parameters.started_at}"
    if isinstance(parameters, AccountParameters):
        return f"account:{parameters.account_id}"
    if isinstance(parameters, DomainParameters):
        return f"domain:{parameters.domain}"
    if isinstance(parameters, ScanParameters):
        return f"scan:{parameters.profile}"
    return "host"


def _check_protected(parameters: ActionParameters, policy: ProtectedTargets) -> None:
    if isinstance(parameters, IPParameters):
        address = canonical_ip(parameters.ip)
        protected = any(address in network for network in policy.networks)
        # An IPv6 policy can also explicitly cover the IPv4-mapped representation.
        if isinstance(address, IPv4Address):
            mapped = IPv6Address(f"::ffff:{address}")
            protected |= any(mapped in network for network in policy.networks)
    elif isinstance(parameters, DomainParameters):
        protected = any(
            parameters.domain == domain or parameters.domain.endswith("." + domain)
            for domain in map(canonical_domain, policy.domains)
        )
    elif isinstance(parameters, AccountParameters):
        protected = parameters.account_id in set(map(canonical_account, policy.accounts))
    elif isinstance(parameters, ProcessParameters):
        executable = executable_identity(parameters.executable)
        protected = parameters.pid in policy.process_ids or executable in {
            executable_identity(path) for path in policy.executables
        }
    else:
        protected = False
    if protected:
        raise ValueError("action targets a protected resource")


def validate_action(
    device_id: UUID | str,
    action_type: ActionType | str,
    mode: AuthorizationMode | str,
    parameters: Mapping[str, object],
    *,
    duration_seconds: int | None = None,
    protected: ProtectedTargets = ProtectedTargets(),
) -> ActionSpec:
    """Validate a primary action, or parse rollback parameters for linkage checks."""
    device_id = normalize_device_id(device_id)
    action_type = ActionType(action_type)
    mode = AuthorizationMode(mode)
    if mode is AuthorizationMode.AUTOMATIC and action_type is not ActionType.BLOCK_IP:
        raise ValueError("only temporary IP blocking is eligible for automation")
    if action_type in ROLLBACK_TYPES:
        if type(duration_seconds) is not int or not 0 < duration_seconds <= 2**31 - 1:
            raise ValueError("a positive mitigation duration is required")
    elif duration_seconds is not None:
        raise ValueError("this action does not accept a mitigation duration")

    parsed = PARAMETER_MODELS[action_type].model_validate(dict(parameters))
    # Rollback removes a previously owned change. A new protection rule must
    # never prevent that recovery; validate the original action linkage instead.
    if action_type not in ROLLBACK_TYPES.values():
        if device_id in protected.devices:
            raise ValueError("action targets a protected device")
        if isinstance(parsed, IPParameters):
            _validate_ip(canonical_ip(parsed.ip), mode)
        _check_protected(parsed, protected)
    return ActionSpec(device_id, action_type, mode, parsed, _target_key(parsed), duration_seconds)


def validate_rollback(original: ActionSpec, reversal: ActionSpec) -> None:
    expected_type = ROLLBACK_TYPES.get(original.action_type)
    if expected_type is None:
        raise ValueError("original action does not support rollback")
    if reversal.action_type is not expected_type:
        raise ValueError("rollback type does not match the original action")
    if original.device_id != reversal.device_id or original.parameters != reversal.parameters:
        raise ValueError("rollback must match the original device and parameters")


def initial_execution_state(
    mode: AuthorizationMode | str,
    actor: Actor | str,
    *,
    action_type: ActionType | str,
    directly_authorized: bool = False,
) -> ExecutionState:
    mode = _transition_enum(AuthorizationMode, mode)
    actor = _transition_enum(Actor, actor)
    action_type = _transition_enum(ActionType, action_type)
    _require_boolean(directly_authorized, "directly_authorized")
    if mode is AuthorizationMode.AUTOMATIC:
        raise InvalidTransition("automatic authorization is disabled")
    if action_type in ROLLBACK_TYPES.values() and actor is not Actor.ADMINISTRATOR:
        raise InvalidTransition("operator rollback initiation requires an administrator")
    if directly_authorized:
        if mode is AuthorizationMode.MANUAL and actor is Actor.ADMINISTRATOR:
            return ExecutionState.APPROVED
        raise InvalidTransition("direct manual authorization requires an administrator")
    if actor in {Actor.ANALYST, Actor.ADMINISTRATOR} or (
        actor is Actor.SERVICE and mode is AuthorizationMode.APPROVAL_BASED
    ):
        return ExecutionState.PENDING_APPROVAL
    raise InvalidTransition("actor cannot create a response request")


TERMINAL_EXECUTION_STATES = frozenset({
    ExecutionState.SUCCEEDED, ExecutionState.FAILED, ExecutionState.NO_OP,
    ExecutionState.REJECTED, ExecutionState.CANCELLED, ExecutionState.EXPIRED,
})

E = ExecutionState
A = Actor
EXECUTION_TRANSITIONS = {
    E.PENDING_APPROVAL: {
        E.APPROVED: {A.ADMINISTRATOR}, E.REJECTED: {A.ADMINISTRATOR},
        E.CANCELLED: {A.ANALYST, A.ADMINISTRATOR}, E.EXPIRED: {A.RECONCILER},
    },
    E.APPROVED: {E.QUEUED: {A.SERVICE}, E.CANCELLED: {A.ADMINISTRATOR}, E.EXPIRED: {A.RECONCILER}},
    E.QUEUED: {E.DISPATCHED: {A.AGENT_GATEWAY}, E.EXECUTING: {A.SERVICE},
               E.CANCELLED: {A.ADMINISTRATOR}, E.EXPIRED: {A.RECONCILER}},
    E.DISPATCHED: {E.EXECUTING: {A.AGENT_GATEWAY}, E.UNKNOWN: {A.AGENT_GATEWAY, A.RECONCILER}},
    E.EXECUTING: {
        E.SUCCEEDED: {A.AGENT_GATEWAY, A.SERVICE}, E.NO_OP: {A.AGENT_GATEWAY, A.SERVICE},
        E.FAILED: {A.AGENT_GATEWAY, A.SERVICE},
        E.UNKNOWN: {A.AGENT_GATEWAY, A.RECONCILER},
    },
    E.UNKNOWN: {E.SUCCEEDED: {A.RECONCILER}, E.NO_OP: {A.RECONCILER}, E.FAILED: {A.RECONCILER}},
}
VERIFIED_RESULTS = frozenset({E.SUCCEEDED, E.NO_OP, E.FAILED})


def transition_execution(
    current: ExecutionState | str,
    target: ExecutionState | str,
    actor: Actor | str,
    *,
    own_request: bool = False,
    verified: bool = False,
) -> ExecutionState:
    current = _transition_enum(ExecutionState, current)
    target = _transition_enum(ExecutionState, target)
    actor = _transition_enum(Actor, actor)
    _require_boolean(own_request, "own_request")
    _require_boolean(verified, "verified")
    if actor not in EXECUTION_TRANSITIONS.get(current, {}).get(target, ()):
        raise InvalidTransition(f"{actor} cannot transition execution from {current} to {target}")
    if actor is Actor.ANALYST and not own_request:
        raise InvalidTransition("analysts may cancel only their own pending requests")
    if target in VERIFIED_RESULTS and not verified:
        raise InvalidTransition("a definitive outcome requires verification")
    return target


M = MitigationState
MITIGATION_TRANSITIONS = {
    M.INACTIVE: {M.ACTIVE: {A.AGENT_GATEWAY, A.RECONCILER}},
    M.ACTIVE: {M.ROLLBACK_PENDING: {A.ADMINISTRATOR, A.RECONCILER}},
    M.ROLLBACK_PENDING: {
        M.ROLLED_BACK: {A.AGENT_GATEWAY, A.RECONCILER},
        M.ROLLBACK_FAILED: {A.AGENT_GATEWAY, A.RECONCILER},
    },
    M.ROLLBACK_FAILED: {M.ROLLBACK_PENDING: {A.ADMINISTRATOR, A.RECONCILER}},
}


def transition_mitigation(
    action_type: ActionType | str,
    current: MitigationState | str,
    target: MitigationState | str,
    actor: Actor | str,
    *,
    execution_state: ExecutionState | str,
    verified: bool = False,
) -> MitigationState:
    action_type = _transition_enum(ActionType, action_type)
    current = _transition_enum(MitigationState, current)
    target = _transition_enum(MitigationState, target)
    actor = _transition_enum(Actor, actor)
    execution_state = _transition_enum(ExecutionState, execution_state)
    _require_boolean(verified, "verified")
    if action_type not in ROLLBACK_TYPES or execution_state is not E.SUCCEEDED:
        raise InvalidTransition("mitigation requires a successful reversible primary action")
    if actor not in MITIGATION_TRANSITIONS.get(current, {}).get(target, ()):
        raise InvalidTransition(f"{actor} cannot transition mitigation from {current} to {target}")
    if target in {M.ACTIVE, M.ROLLED_BACK, M.ROLLBACK_FAILED} and not verified:
        raise InvalidTransition("mitigation outcome requires verification")
    return target
