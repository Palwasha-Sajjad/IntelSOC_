"""Signed linkage between an approved reversal and one independently established effect."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    MAX_LIFETIME, TrustedActionKeys, VerifiedActionAuthorization, _canonical_json, _decode_base64url,
    _encode_base64url, _is_digest, _parse_time, _utc, _unique_object, _wire_time, _wire_uuid,
)
from .action_signing_keys import ActionSigningKey
from .domain import ActionSpec, AuthorizationMode, ROLLBACK_TYPES, validate_action, validate_rollback


_DOMAIN = b"IntelSOC:response-reversal:v1\x00"
_OBSERVATION_DOMAIN = b"IntelSOC:response-reversal-observation:v1\x00"
_MAX_BYTES = 4096
_UUID_FIELDS = ("original_action_id", "original_attempt_id", "reversal_action_id", "reversal_attempt_id",
                "credential_id", "journal_id", "approval_id")


@dataclass(frozen=True)
class ReversalBinding:
    original_action_id: UUID
    original_attempt_id: UUID
    reversal_action_id: UUID
    reversal_attempt_id: UUID
    credential_id: UUID
    journal_id: UUID
    approval_id: UUID
    original_authorization_digest: str
    owned_effect_digest: str
    action: ActionSpec
    acknowledged_at: datetime
    issued_at: datetime
    expires_at: datetime
    lease_expires_at: datetime
    execution_deadline: datetime

    def payload(self, key_id: str) -> dict:
        identifiers = {name: _wire_uuid(getattr(self, name)) for name in _UUID_FIELDS}
        if (self.original_action_id == self.reversal_action_id or self.original_attempt_id == self.reversal_attempt_id
                or not all(_is_digest(value) for value in (self.original_authorization_digest, self.owned_effect_digest, key_id))
                or type(self.action) is not ActionSpec or self.action.action_type not in ROLLBACK_TYPES.values()
                or self.action.mode is not AuthorizationMode.MANUAL):
            raise ValueError("invalid reversal linkage")
        acknowledged, issued, expires, lease, deadline = map(_utc, (self.acknowledged_at, self.issued_at,
            self.expires_at, self.lease_expires_at, self.execution_deadline))
        if not acknowledged <= issued or not timedelta(0) < expires - issued <= MAX_LIFETIME or expires > min(lease, deadline):
            raise ValueError("invalid reversal lifetime")
        params = self.action.parameters.model_dump()
        if self.action != validate_action(self.action.device_id, self.action.action_type, self.action.mode, params):
            raise ValueError("noncanonical reversal action")
        return identifiers | {
            "version": 1, "algorithm": "Ed25519", "key_id": key_id,
            "device_id": _wire_uuid(self.action.device_id), "action_type": self.action.action_type.value,
            "authorization_mode": self.action.mode.value, "target_key": self.action.target_key, "parameters": params,
            "original_authorization_digest": self.original_authorization_digest,
            "owned_effect_digest": self.owned_effect_digest, "acknowledged_at": _wire_time(acknowledged),
            "issued_at": _wire_time(issued),
            "expires_at": _wire_time(expires), "lease_expires_at": _wire_time(lease),
            "execution_deadline": _wire_time(deadline),
        }

    def match_original(self, original: VerifiedActionAuthorization, original_wire: bytes, effect_digest: str) -> None:
        if (type(original) is not VerifiedActionAuthorization or type(original_wire) is not bytes
                or (original.action_id, original.attempt_id, original.action.device_id)
                != (self.original_action_id, self.original_attempt_id, self.action.device_id)
                or sha256(original_wire).hexdigest() != self.original_authorization_digest
                or not _is_digest(effect_digest) or effect_digest != self.owned_effect_digest):
            raise ValueError("reversal does not match the established effect")
        validate_rollback(original.action, self.action)


def sign_reversal_binding(binding: ReversalBinding, signing_key: ActionSigningKey) -> bytes:
    """Encode a trusted caller's authorized binding. This primitive does not approve or dispatch work."""
    if type(signing_key) is not ActionSigningKey or type(binding) is not ReversalBinding:
        raise ValueError("invalid reversal signer or binding")
    payload = binding.payload(signing_key.key_id)
    signature = signing_key._private_key.sign(_DOMAIN + _canonical_json(payload))
    wire = _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})
    if len(wire) > _MAX_BYTES:
        raise ValueError("reversal authorization exceeds size limit")
    return wire


def verify_reversal_binding(wire: bytes, trusted: TrustedActionKeys, *, expected: ReversalBinding,
                            earliest_at: datetime, latest_at: datetime) -> str:
    """Require exact expected scope and the entire authenticated time interval within the signed window."""
    try:
        if (type(wire) is not bytes or not 0 < len(wire) <= _MAX_BYTES or type(trusted) is not TrustedActionKeys
                or type(expected) is not ReversalBinding):
            raise ValueError
        envelope = json.loads(wire, object_pairs_hook=_unique_object)
        if type(envelope) is not dict or envelope.keys() != {"payload", "signature"} or _canonical_json(envelope) != wire:
            raise ValueError
        payload = envelope["payload"]
        if type(payload) is not dict or not _is_digest(payload.get("key_id")):
            raise ValueError
        key = trusted.get(payload["key_id"])
        canonical = _canonical_json(payload)
        if key is None or _canonical_json(expected.payload(payload["key_id"])) != canonical:
            raise ValueError
        key.verify(_decode_base64url(envelope["signature"], 64), _DOMAIN + canonical)
        if not _utc(expected.issued_at) <= _utc(earliest_at) <= _utc(latest_at) < _utc(expected.expires_at):
            raise ValueError
        return payload["key_id"]
    except (AttributeError, InvalidSignature, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid, expired or mismatched reversal authorization") from None


@dataclass(frozen=True)
class ReversalObservation:
    outcome: str
    evidence_digest: str
    checked_at: datetime


def verify_reversal_observation(wire: bytes, authorization: bytes, binding: ReversalBinding, *,
                                authorization_trust: TrustedActionKeys, observer_trust: TrustedActionKeys,
                                observer_key_id: str, acknowledged_at: datetime, now: datetime) -> ReversalObservation:
    """Verify a separately pinned observer's terminal evidence for these exact grant bytes."""
    try:
        if (type(wire) is not bytes or not 0 < len(wire) <= _MAX_BYTES
                or type(observer_trust) is not TrustedActionKeys or not _is_digest(observer_key_id)):
            raise ValueError
        envelope = json.loads(wire, object_pairs_hook=_unique_object)
        if type(envelope) is not dict or envelope.keys() != {"payload", "signature"} or _canonical_json(envelope) != wire:
            raise ValueError
        payload = envelope["payload"]
        if type(payload) is not dict or payload.keys() != {
            "authorization_digest", "key_id", "outcome", "evidence_digest", "acknowledged_at", "checked_at",
        }:
            raise ValueError
        checked_at = _parse_time(payload["checked_at"])
        signer = verify_reversal_binding(authorization, authorization_trust, expected=binding,
                                         earliest_at=checked_at, latest_at=now)
        if (observer_key_id == signer or payload["key_id"] != observer_key_id
                or payload["authorization_digest"] != sha256(authorization).hexdigest()
                or payload["acknowledged_at"] != _wire_time(acknowledged_at)
                or _utc(acknowledged_at) != _utc(binding.acknowledged_at)
                or payload["outcome"] not in ("restored", "already_restored")
                or not _is_digest(payload["evidence_digest"]) or _utc(now) - checked_at > timedelta(seconds=30)):
            raise ValueError
        key = observer_trust.get(observer_key_id)
        if key is None:
            raise ValueError
        key.verify(_decode_base64url(envelope["signature"], 64), _OBSERVATION_DOMAIN + _canonical_json(payload))
        return ReversalObservation(payload["outcome"], payload["evidence_digest"], checked_at)
    except (AttributeError, InvalidSignature, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid, expired or mismatched reversal observation") from None
