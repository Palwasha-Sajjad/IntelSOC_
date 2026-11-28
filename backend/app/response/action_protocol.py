"""Canonical v1 authorization verification and explicitly provisioned Ed25519 trust."""

from base64 import b64decode, urlsafe_b64encode
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from types import MappingProxyType
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.response.domain import (
    PRIMARY_ACTIONS, ActionSpec, ActionType, AuthorizationMode, ProtectedTargets, validate_action,
)


# Upstream libsodium regression vector for CVE-2025-69277 (commit ad3004e).
# An older system libsodium can expose the same API yet accept this mixed-order point.
_SUBGROUP_TEST_POINT = b"\x95" + b"\x99" * 31


class SigningKeyError(ValueError):
    """Unavailable or invalid signing-key configuration."""


def _encode_base64url(value: bytes) -> str:
    return urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode_base64url(value: str, size: int) -> bytes:
    if type(value) is not str or len(value) != (size * 8 + 5) // 6 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid base64url encoding")
    raw = b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != size or _encode_base64url(raw) != value:
        raise ValueError("invalid base64url encoding")
    return raw


def _strict_point_validator() -> Callable[[bytes], bool]:
    # Resolve this only when verification trust is configured.
    try:
        from nacl.bindings import crypto_core_ed25519_is_valid_point

        if crypto_core_ed25519_is_valid_point(_SUBGROUP_TEST_POINT) is not False:
            raise RuntimeError
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError):
        raise SigningKeyError("strict Ed25519 point validation is unavailable") from None
    return crypto_core_ed25519_is_valid_point


class TrustedActionKeys:
    """Explicit verification key set. Omitted or retired keys convey no trust."""

    def __init__(self, configured_keys: Mapping[str, str]) -> None:
        is_valid_point = _strict_point_validator()
        try:
            keys = {}
            for key_id, encoded in configured_keys.items():
                raw = _decode_base64url(encoded, 32)
                if type(key_id) is not str or key_id != sha256(raw).hexdigest():
                    raise ValueError
                if is_valid_point(raw) is not True:
                    raise ValueError
                keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, UnsupportedAlgorithm):
            raise SigningKeyError("invalid trusted Ed25519 key configuration") from None
        self._keys = MappingProxyType(keys)

    def get(self, key_id: str) -> Ed25519PublicKey | None:
        return self._keys.get(key_id)


FORMAT_VERSION = 1
ALGORITHM = "Ed25519"
MAX_ENVELOPE_BYTES = 16384
MAX_LIFETIME = timedelta(seconds=60)
MAX_FUTURE_SKEW = timedelta(seconds=5)
_SIGNING_DOMAIN = b"IntelSOC:response-action:v1\x00"
_FINGERPRINT_DOMAIN = b"IntelSOC:response-action-fingerprint:v1\x00"
_ACTION_FIELDS = (
    "action_id", "device_id", "action_type", "authorization_mode", "target_key", "parameters",
    "mitigation_duration_seconds", "execution_deadline",
)
_PAYLOAD_FIELDS = frozenset((*_ACTION_FIELDS, "version", "algorithm", "key_id", "attempt_id", "credential_id",
                             "action_fingerprint", "issued_at", "expires_at"))
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z")
_HEX_DIGEST = re.compile(r"[a-f0-9]{64}")


class ActionAuthorizationError(ValueError):
    """Invalid, unauthenticated or incorrectly addressed action authorization."""


@dataclass(frozen=True)
class VerifiedActionAuthorization:
    action_id: UUID
    attempt_id: UUID
    credential_id: UUID
    key_id: str
    action_fingerprint: str
    action: ActionSpec
    issued_at: datetime
    expires_at: datetime
    execution_deadline: datetime


def _canonical_json(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _reject_number(_):
    raise ValueError


def _parse_wire(wire: bytes) -> dict:
    if type(wire) is not bytes or not 0 < len(wire) <= MAX_ENVELOPE_BYTES:
        raise ValueError
    envelope = json.loads(wire.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_float=_reject_number, parse_constant=_reject_number)
    if type(envelope) is not dict or envelope.keys() != {"payload", "signature"}:
        raise ValueError
    if wire != _canonical_json(envelope):
        raise ValueError
    return envelope


def _utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError
    return value.astimezone(timezone.utc)


def _wire_time(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_time(value: str) -> datetime:
    if type(value) is not str or not _TIMESTAMP.fullmatch(value):
        raise ValueError
    return datetime.fromisoformat(value)


def _wire_uuid(value: UUID) -> str:
    if type(value) is not UUID or value.int == 0:
        raise ValueError
    return str(value)


def _parse_uuid(value: str) -> UUID:
    if type(value) is not str or len(value) != 36:
        raise ValueError
    identifier = UUID(value)
    if value != _wire_uuid(identifier):
        raise ValueError
    return identifier


def _is_digest(value: str) -> bool:
    return type(value) is str and _HEX_DIGEST.fullmatch(value) is not None


def _fingerprint(payload: dict) -> str:
    immutable_action = {field: payload[field] for field in _ACTION_FIELDS}
    return sha256(_FINGERPRINT_DOMAIN + _canonical_json(immutable_action)).hexdigest()


def _validate_header(payload: dict) -> None:
    if type(payload) is not dict or payload.keys() != _PAYLOAD_FIELDS:
        raise ValueError
    if type(payload["version"]) is not int or payload["version"] != FORMAT_VERSION:
        raise ValueError
    if payload["algorithm"] != ALGORITHM or not _is_digest(payload["key_id"]):
        raise ValueError


def _validate_authorization(
    payload: dict, *, now: datetime, protected_targets: ProtectedTargets,
) -> VerifiedActionAuthorization:
    issued = _parse_time(payload["issued_at"])
    expires = _parse_time(payload["expires_at"])
    deadline = _parse_time(payload["execution_deadline"])
    if not timedelta(0) < expires - issued <= MAX_LIFETIME or expires > deadline:
        raise ValueError
    now = _utc(now)
    if now >= expires or issued - now > MAX_FUTURE_SKEW:
        raise ValueError

    action_id = _parse_uuid(payload["action_id"])
    attempt_id = _parse_uuid(payload["attempt_id"])
    device_id = _parse_uuid(payload["device_id"])
    credential_id = _parse_uuid(payload["credential_id"])
    action_type = ActionType(payload["action_type"])
    mode = AuthorizationMode(payload["authorization_mode"])
    if action_type not in PRIMARY_ACTIONS or mode not in {AuthorizationMode.MANUAL, AuthorizationMode.APPROVAL_BASED}:
        raise ValueError
    parameters = payload["parameters"]
    if type(parameters) is not dict or len(parameters) > 8:
        raise ValueError
    if any(type(value) not in {str, int} for value in parameters.values()):
        raise ValueError
    spec = validate_action(device_id, action_type, mode, parameters,
                           duration_seconds=payload["mitigation_duration_seconds"], protected=protected_targets)
    if spec.parameters.model_dump() != parameters or spec.target_key != payload["target_key"]:
        raise ValueError
    for value in parameters.values():
        if isinstance(value, str):
            value.encode("utf-8")  # Reject lone surrogates, including escaped JSON inputs.
    return VerifiedActionAuthorization(action_id, attempt_id, credential_id, payload["key_id"],
                                       _fingerprint(payload), spec, issued, expires, deadline)


def verify_action_envelope(
    wire: bytes, *, trusted_keys: TrustedActionKeys, expected_device_id: UUID, expected_credential_id: UUID,
    now: datetime, protected_targets: ProtectedTargets,
) -> VerifiedActionAuthorization:
    """Verify wire bytes and independent endpoint identity before returning typed parameters."""
    try:
        if type(trusted_keys) is not TrustedActionKeys:
            raise ValueError
        envelope = _parse_wire(wire)
        payload = envelope["payload"]
        _validate_header(payload)
        key = trusted_keys.get(payload["key_id"])
        if key is None or payload["device_id"] != _wire_uuid(expected_device_id):
            raise ValueError
        if payload["credential_id"] != _wire_uuid(expected_credential_id):
            raise ValueError
        signature = _decode_base64url(envelope["signature"], 64)
        key.verify(signature, _SIGNING_DOMAIN + _canonical_json(payload))
        authorized = _validate_authorization(payload, now=now, protected_targets=protected_targets)
        if payload["action_fingerprint"] != authorized.action_fingerprint:
            raise ValueError
        return authorized
    except (AttributeError, InvalidSignature, OverflowError, TypeError, ValueError, RecursionError, UnsupportedAlgorithm):
        raise ActionAuthorizationError("invalid signed action authorization") from None
