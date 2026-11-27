"""Server-owned response policy and delegated review rules."""

from dataclasses import dataclass
from ipaddress import ip_network
import json
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.response.agent_secrets import contains_agent_secret
from app.response.domain import (
    ActionSpec, ActionType, AuthorizationMode, ExecutionState, Profile,
    ProtectedTargets, ROLLBACK_TYPES, canonical_account, canonical_domain,
    executable_identity, validate_action,
)

PRIMARY_ACTIONS = frozenset(ActionType) - frozenset(ROLLBACK_TYPES.values())
DELEGATABLE_ACTIONS = {ActionType.BLOCK_IP.value, ActionType.SCAN_ENDPOINT.value}
Criticality = Literal["low", "medium", "high"]
Duration = Annotated[int, Field(ge=1, le=2**31 - 1)]


class PolicyModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class ProtectedEndpoints(PolicyModel):
    networks: tuple[str, ...]
    domains: tuple[str, ...]


class FutureResponseSettings(PolicyModel):
    risk_threshold: Annotated[int, Field(ge=0, le=100)]
    block_duration_seconds: Duration
    max_actions_per_minute: Duration | None
    deduplication_seconds: Duration | None


class PolicySettings(PolicyModel):
    automatic_response_enabled: bool
    delegated_analyst_approval: bool
    analyst_allowed_actions: tuple[str, ...]
    analyst_max_block_seconds: Duration
    analyst_non_destructive_scan_profiles: tuple[Profile, ...]
    analyst_device_criticalities: tuple[Literal["low", "medium"], ...]
    analyst_unblock_ip_enabled: bool
    allowed_actions: tuple[str, ...]
    allowed_device_criticalities: tuple[Criticality, ...]
    max_temporary_mitigation_seconds: Duration
    protected_networks: tuple[str, ...]
    protected_management_endpoints: ProtectedEndpoints
    protected_recovery_endpoints: ProtectedEndpoints
    protected_device_ids: tuple[UUID, ...]
    protected_executables: tuple[str, ...]
    protected_accounts: tuple[str, ...]
    protected_domains: tuple[str, ...]
    future_automatic_response: FutureResponseSettings

    @model_validator(mode="after")
    def validate_safety(self) -> "PolicySettings":
        if self.automatic_response_enabled:
            raise ValueError("automatic response is disabled")
        if not set(self.analyst_allowed_actions) <= DELEGATABLE_ACTIONS:
            raise ValueError("unsupported delegated response action")
        if not set(self.allowed_actions) <= {action.value for action in ActionType}:
            raise ValueError("unsupported response action")
        self.protected_targets()
        return self

    def protected_targets(self, base: ProtectedTargets = ProtectedTargets()) -> ProtectedTargets:
        management = self.protected_management_endpoints
        recovery = self.protected_recovery_endpoints
        for executable in self.protected_executables:
            executable_identity(executable)
        return ProtectedTargets(
            networks=base.networks + tuple(
                ip_network(network) for network in self.protected_networks + management.networks + recovery.networks
            ),
            domains=base.domains | frozenset(map(canonical_domain, self.protected_domains + management.domains + recovery.domains)),
            accounts=base.accounts | frozenset(map(canonical_account, self.protected_accounts)),
            process_ids=base.process_ids,
            executables=base.executables | frozenset(self.protected_executables),
            devices=base.devices | frozenset(self.protected_device_ids),
        )

    @classmethod
    def from_document(cls, data: object) -> "PolicySettings":
        encoded = json.dumps(data, allow_nan=False, ensure_ascii=True)
        if len(encoded) > 16384 or "\x00" in encoded or "\\u0000" in encoded or contains_agent_secret(encoded):
            raise ValueError("invalid policy document")
        return cls.model_validate_json(encoded)

    def rollback_roles(self, action_type: ActionType) -> frozenset[str]:
        """Describe future eligibility. RE-008 has no rollback authorization path."""
        if action_type not in ROLLBACK_TYPES.values() or action_type.value not in self.allowed_actions:
            return frozenset()
        if action_type is ActionType.UNBLOCK_IP and self.analyst_unblock_ip_enabled:
            # Delegation will also require verified IntelSOC ownership, matching
            # device and target, permitted criticality, and an owned-rule reversal.
            return frozenset({"administrator", "analyst"})
        return frozenset({"administrator"})


@dataclass(frozen=True)
class ResponsePolicy:
    revision: int
    settings: PolicySettings

    def snapshot(self) -> dict:
        return {"revision": self.revision, "settings": self.settings.model_dump(mode="json")}

    def validate_primary(
        self, spec: ActionSpec, criticality: str, deployment_targets: ProtectedTargets,
    ) -> ActionSpec:
        if (
            spec.action_type not in PRIMARY_ACTIONS
            or spec.mode is AuthorizationMode.AUTOMATIC
            or spec.action_type.value not in self.settings.allowed_actions
            or criticality not in self.settings.allowed_device_criticalities
            or (
                spec.duration_seconds is not None
                and spec.duration_seconds > self.settings.max_temporary_mitigation_seconds
            )
        ):
            raise ValueError("response action is outside the current safety policy")
        return validate_action(
            spec.device_id, spec.action_type, spec.mode, spec.parameters.model_dump(),
            duration_seconds=spec.duration_seconds, protected=self.settings.protected_targets(deployment_targets),
        )

    def permits_analyst_review(
        self, spec: ActionSpec, criticality: str, current: ExecutionState, target: ExecutionState,
        operator_id: UUID, requester_id: UUID | None, *, incident_id: UUID | None, alert_id: UUID | None,
        trusted_non_destructive_scan_profiles: frozenset[str],
    ) -> bool:
        settings = self.settings
        if (
            current is not ExecutionState.PENDING_APPROVAL
            or target not in {ExecutionState.APPROVED, ExecutionState.REJECTED}
            or requester_id is None
            or requester_id == operator_id
            or not settings.delegated_analyst_approval
            or criticality not in settings.analyst_device_criticalities
            or spec.action_type.value not in settings.analyst_allowed_actions
        ):
            return False
        if spec.action_type is ActionType.BLOCK_IP:
            return (
                spec.duration_seconds is not None
                and spec.duration_seconds <= settings.analyst_max_block_seconds
                and incident_id is not None and alert_id is not None
            )
        return (
            spec.action_type is ActionType.SCAN_ENDPOINT
            and spec.parameters.profile in settings.analyst_non_destructive_scan_profiles
            and spec.parameters.profile in trusted_non_destructive_scan_profiles
        )
