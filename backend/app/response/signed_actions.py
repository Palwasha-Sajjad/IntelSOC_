"""Signed authorization primitives for Response Engine actions."""

from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime
from threading import Lock
from uuid import UUID

from cryptography.exceptions import UnsupportedAlgorithm

from app.response.action_protocol import (
    ALGORITHM, FORMAT_VERSION, MAX_ENVELOPE_BYTES, MAX_FUTURE_SKEW as MAX_FUTURE_SKEW,
    MAX_LIFETIME as MAX_LIFETIME, ActionAuthorizationError as ActionAuthorizationError,
    VerifiedActionAuthorization as VerifiedActionAuthorization, _SIGNING_DOMAIN,
    _canonical_json, _encode_base64url, _validate_authorization, _validate_header, _wire_time,
    _wire_uuid, verify_action_envelope as verify_action_envelope,
)
from app.response.action_signing_keys import ActionSigningKey, SigningKeyError
from app.response.domain import ExecutionState, ProtectedTargets
from app.response.execution_persistence import AttemptState, ExecutionAttempt
from app.response.persistence import ResponseAction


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
