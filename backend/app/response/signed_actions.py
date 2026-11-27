"""Signed authorization primitives for Response Engine actions."""

from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from threading import Lock
from uuid import UUID

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm

from app.response.action_signing_keys import (
    ActionSigningKey, SigningKeyError, TrustedActionKeys, _decode_base64url, _encode_base64url,
)
from app.response.domain import ActionSpec, ActionType, AuthorizationMode, ExecutionState, ProtectedTargets, validate_action
from app.response.execution_persistence import AttemptState, ExecutionAttempt
from app.response.persistence import ResponseAction
from app.response.policy import PRIMARY_ACTIONS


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


@dataclass(frozen=True)
class _DispatchAuthorization:
    action: ResponseAction
    attempt: ExecutionAttempt
    issued_at: datetime
    expires_at: datetime
    _lock: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)
    _available: bool = field(default=True, init=False, repr=False, compare=False)

    @contextmanager
    def _consume(self):
        # Copied contexts share this grant and the lock that guards its lifetime.
        with self._lock:
            if not self._available:
                raise ValueError
            object.__setattr__(self, "_available", False)
            yield

    def _revoke(self) -> None:
        with self._lock:
            object.__setattr__(self, "_available", False)


# Only the dispatcher activates a grant, and only while the locked records are in scope.
_active_dispatch: ContextVar[_DispatchAuthorization | None] = ContextVar("active_dispatch", default=None)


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


def sign_approved_action(
    action: ResponseAction, *, attempt_id: UUID, credential_id: UUID, signing_key: ActionSigningKey,
    now: datetime, expires_at: datetime, protected_targets: ProtectedTargets,
) -> bytes:
    """Sign only a trusted, approved action record. The caller owns transactional authorization."""
    return _sign_action(
        action, attempt_id=attempt_id, credential_id=credential_id, signing_key=signing_key,
        now=now, expires_at=expires_at, protected_targets=protected_targets,
    )


def _sign_action(
    action: ResponseAction, *, attempt_id: UUID, credential_id: UUID, signing_key: ActionSigningKey,
    now: datetime, expires_at: datetime, protected_targets: ProtectedTargets,
    dispatch: _DispatchAuthorization | None = None,
) -> bytes:
    if type(signing_key) is not ActionSigningKey:
        raise SigningKeyError("Ed25519 signing key is required")
    try:
        if type(action) is not ResponseAction:
            raise ValueError
        if dispatch is None:
            if action.execution_state is not ExecutionState.APPROVED:
                raise ValueError
        else:
            if _active_dispatch.get() is not dispatch or dispatch.action is not action:
                raise ValueError
            attempt = dispatch.attempt
            identity = attempt.identity
            if (
                action.execution_state is not ExecutionState.QUEUED or attempt.state is not AttemptState.RESERVED
                or (action.action_id, attempt_id, action.device_id, credential_id)
                != (identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id)
                or (now, expires_at) != (dispatch.issued_at, dispatch.expires_at)
                or not attempt.updated_at <= now < expires_at <= attempt.lease_expires_at
            ):
                raise ValueError
        with nullcontext() if dispatch is None else dispatch._consume():
            payload = {
                "version": FORMAT_VERSION, "algorithm": ALGORITHM, "key_id": signing_key.key_id,
                "action_id": _wire_uuid(action.action_id), "attempt_id": _wire_uuid(attempt_id),
                "device_id": _wire_uuid(action.device_id), "credential_id": _wire_uuid(credential_id),
                "action_type": action.action_type.value, "authorization_mode": action.authorization_mode.value,
                "target_key": action.target_key, "parameters": dict(action.parameters),
                "mitigation_duration_seconds": action.mitigation_duration_seconds,
                "issued_at": _wire_time(now), "expires_at": _wire_time(expires_at),
                "execution_deadline": _wire_time(action.execution_deadline),
            }
            authorized = _validate_authorization(payload, now=now, protected_targets=protected_targets)
            payload["action_fingerprint"] = authorized.action_fingerprint
            _validate_header(payload)
            unsigned = _SIGNING_DOMAIN + _canonical_json(payload)
            signature = signing_key._private_key.sign(unsigned)
            wire = _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})
            if len(wire) > MAX_ENVELOPE_BYTES:
                raise ValueError
            return wire
    except (AttributeError, OverflowError, TypeError, ValueError, RecursionError, UnsupportedAlgorithm):
        raise ActionAuthorizationError("action cannot be signed") from None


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
