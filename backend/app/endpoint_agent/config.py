"""Explicit endpoint configuration and ephemeral credential handling."""

from collections.abc import Mapping
from dataclasses import InitVar, dataclass, field
from ipaddress import ip_address
import json
import os
from pathlib import PurePath, PurePosixPath, PureWindowsPath
import platform
import re
import stat
from typing import NamedTuple, Protocol
from urllib.parse import urlsplit
from uuid import UUID

from app.response.action_protocol import TrustedActionKeys, _decode_base64url, _unique_object
from app.response.agent_wire import CREDENTIAL_PREFIX, agent_uuid, credential_identifier
from app.response.domain import (
    AccountParameters, ActionSpec, ProcessParameters, ProtectedTargets, executable_identity,
)


class AgentError(RuntimeError):
    """Sanitized failure at the endpoint boundary."""


class ConfigurationError(AgentError):
    pass


def _https_origin(value: str) -> str:
    if (type(value) is not str or not 1 <= len(value) <= 512 or not value.isascii()
            or any(char in "%?#\\" or ord(char) <= 32 or ord(char) == 127 for char in value)):
        raise ValueError
    url = urlsplit(value)
    host = url.hostname
    port = url.port
    if url.scheme != "https" or not host or url.path not in ("", "/") or port == 0:
        raise ValueError
    try:
        address = ip_address(host)
    except ValueError:
        labels = host.removesuffix(".").split(".")
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", item)
                                      for item in labels):
            raise ValueError from None
        authority = host
    else:
        authority = f"[{host}]" if address.version == 6 else host
        host = f"[{address.compressed}]" if address.version == 6 else str(address)
    if port is not None:
        authority += f":{port}"
    if url.netloc.lower() != authority:
        raise ValueError
    return f"https://{host}" + (f":{port}" if port not in {None, 443} else "")


_WINDOWS_DEVICE_NAME = re.compile(r"CON(?:IN\$|OUT\$)?|PRN|AUX|NUL|COM[1-9\u00B9\u00B2\u00B3]|LPT[1-9\u00B9\u00B2\u00B3]", re.I)


def _local_ca_path(value: str | PurePath, *, windows: bool = os.name == "nt") -> PurePath:
    raw = os.fspath(value)
    if type(raw) is not str or "\x00" in raw:
        raise ValueError
    if windows:
        path = PureWindowsPath(raw)
        if not re.fullmatch(r"[A-Za-z]:", path.drive):
            raise ValueError  # UNC, device namespaces, or an absent drive letter.
        for name in path.parts[1:]:
            if (name.endswith((".", " ")) or any(char in name for char in ':*?"<>|')
                    or _WINDOWS_DEVICE_NAME.fullmatch(name.split(".", 1)[0].rstrip(" "))):
                raise ValueError
    else:
        path = PurePosixPath(raw)
        if raw.startswith("//"):
            raise ValueError
    if not path.is_absolute() or not path.name or ".." in path.parts:
        raise ValueError
    return path


def _windows_drive_type(root: str) -> int:
    from ctypes import WinDLL, c_uint, c_wchar_p, create_unicode_buffer

    kernel = WinDLL("kernel32", use_last_error=True)
    query_device = kernel.QueryDosDeviceW
    query_device.argtypes = (c_wchar_p, c_wchar_p, c_uint)
    query_device.restype = c_uint
    target = create_unicode_buffer(4096)
    if not query_device(root[:2], target, len(target)) or not target.value.startswith("\\Device\\"):
        return 0  # Unrecognized mapping, including SUBST aliases.

    get_drive_type = kernel.GetDriveTypeW
    get_drive_type.argtypes = (c_wchar_p,)
    get_drive_type.restype = c_uint
    return get_drive_type(root)


def _check_local_ca_file(path: PurePath) -> None:
    if isinstance(path, PureWindowsPath) and _windows_drive_type(path.anchor) not in {2, 3, 5, 6}:
        raise ValueError
    for parent in reversed(path.parents):
        if not stat.S_ISDIR(_ca_path_info(parent).st_mode):
            raise ValueError
    if not stat.S_ISREG(_ca_path_info(path).st_mode):
        raise ValueError


def _ca_path_info(path: PurePath):
    info = os.lstat(path)
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError
    return info


class ConnectionProfile(NamedTuple):
    origin: str
    ca_file: str
    connect_timeout: float
    request_timeout: float


def detect_platform() -> str:
    host = platform.system()
    if host in {"Linux", "Windows"}:
        return host.lower()
    raise ConfigurationError("unsupported endpoint operating system")


def validate_action_platform(action: ActionSpec, platform_name: str) -> None:
    params = action.parameters
    if (isinstance(params, ProcessParameters) and executable_identity(params.executable)[0] != platform_name
            or isinstance(params, AccountParameters) and (params.account_id.startswith("uid:") != (platform_name == "linux"))):
        raise ValueError("invalid signed action platform")


def secret_identifier(value: str, prefix: str) -> UUID:
    identifier = credential_identifier(value, prefix)
    if identifier is None or not identifier.int:
        raise ValueError
    _decode_base64url(value.rsplit(".", 1)[1], 32)
    return identifier


@dataclass(frozen=True)
class AgentCredential:
    value: str = field(repr=False)
    identifier: UUID = field(init=False)

    def __post_init__(self):
        try:
            identifier = secret_identifier(self.value, CREDENTIAL_PREFIX)
        except (TypeError, ValueError):
            raise ConfigurationError("invalid response agent credential") from None
        object.__setattr__(self, "identifier", identifier)


class SecureCredentialStore(Protocol):
    """Trusted secure storage supplied by the deployment, with atomic initial writes."""

    def load(self, device_id: UUID) -> AgentCredential | None: ...
    def store_initial(self, device_id: UUID, credential: AgentCredential) -> bool: ...


@dataclass(frozen=True)
class AgentConfig:
    server_url: str
    device_id: UUID | str
    ca_file: str | PurePath
    public_keys: InitVar[Mapping[str, str]]
    agent_version: str = "0.1.0"
    protocol_version: int = 1
    poll_interval: float = 5
    heartbeat_interval: float = 30
    connect_timeout: float = 5
    request_timeout: float = 10
    max_backoff: float = 120
    protected_targets: ProtectedTargets = ProtectedTargets()
    timing_health: bool = False
    trusted_keys: TrustedActionKeys = field(init=False, repr=False)

    def __post_init__(self, public_keys):
        try:
            origin = _https_origin(self.server_url)
            device_id = agent_uuid(str(self.device_id)) if type(self.device_id) in {UUID, str} else None
            ca_file = _local_ca_path(self.ca_file)
            if device_id is None:
                raise ValueError
            if type(self.agent_version) is not str or not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){2}", self.agent_version):
                raise ValueError
            if type(self.protocol_version) is not int or self.protocol_version != 1:
                raise ValueError
            for value, minimum, maximum in (
                (self.poll_interval, 5, 60), (self.heartbeat_interval, 30, 90),
                (self.connect_timeout, 0.1, 30), (self.request_timeout, 0.1, 30),
                (self.max_backoff, 30, 300),
            ):
                if type(value) not in {int, float} or not minimum <= value <= maximum:
                    raise ValueError
            if self.connect_timeout > self.request_timeout or self.max_backoff < max(self.poll_interval, self.heartbeat_interval):
                raise ValueError
            if not isinstance(public_keys, Mapping) or not 1 <= len(public_keys) <= 32:
                raise ValueError
            if type(self.protected_targets) is not ProtectedTargets or type(self.timing_health) is not bool:
                raise ValueError
            trusted = TrustedActionKeys(public_keys)
        except (OSError, TypeError, ValueError):
            raise ConfigurationError("invalid response agent configuration") from None
        object.__setattr__(self, "server_url", origin)
        object.__setattr__(self, "device_id", device_id)
        object.__setattr__(self, "ca_file", ca_file)
        object.__setattr__(self, "trusted_keys", trusted)

    @property
    def connection_profile(self) -> ConnectionProfile:
        return ConnectionProfile(self.server_url, os.fspath(self.ca_file), self.connect_timeout, self.request_timeout)

    @classmethod
    def from_environment(cls, values: Mapping[str, str], *, public_keys: Mapping[str, str] | None = None) -> "AgentConfig":
        prefix = "INTELSOC_RESPONSE_"
        try:
            timing_health = values.get(prefix + "TIMING_HEALTH", "0")
            if timing_health not in ("0", "1"):
                raise ValueError
            if public_keys is None:
                raw_keys = values[prefix + "TRUSTED_KEYS"]
                if len(raw_keys) > 4096:
                    raise ValueError
                public_keys = json.loads(raw_keys, object_pairs_hook=_unique_object)
            return cls(
                server_url=values[prefix + "URL"],
                device_id=values[prefix + "DEVICE_ID"],
                ca_file=values[prefix + "CA_FILE"],
                public_keys=public_keys,
                agent_version=values.get(prefix + "AGENT_VERSION", "0.1.0"),
                protocol_version=int(values.get(prefix + "PROTOCOL_VERSION", "1")),
                poll_interval=float(values.get(prefix + "POLL_INTERVAL", "5")),
                heartbeat_interval=float(values.get(prefix + "HEARTBEAT_INTERVAL", "30")),
                connect_timeout=float(values.get(prefix + "CONNECT_TIMEOUT", "5")),
                request_timeout=float(values.get(prefix + "REQUEST_TIMEOUT", "10")),
                max_backoff=float(values.get(prefix + "MAX_BACKOFF", "120")),
                timing_health=timing_health == "1",
            )
        except (KeyError, ValueError, TypeError, RecursionError):
            raise ConfigurationError("invalid response agent configuration") from None
