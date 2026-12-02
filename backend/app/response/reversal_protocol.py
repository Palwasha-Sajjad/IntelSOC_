"""Signed linkage between an approved reversal and one independently established effect."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    MAX_LIFETIME, TrustedActionKeys, VerifiedActionAuthorization, _canonical_json, _decode_base64url,
    _encode_base64url, _is_digest, _parse_time, _parse_uuid, _utc, _unique_object, _wire_time, _wire_uuid,
)
from .action_signing_keys import ActionSigningKey
from .domain import ActionSpec, ActionType, AuthorizationMode, ROLLBACK_TYPES, validate_action, validate_rollback


_DOMAIN = b"IntelSOC:response-reversal:v1\x00"
_OFFER_DOMAIN = b"IntelSOC:response-reversal-offer:v1\x00"
_OWNERSHIP_DOMAIN = b"IntelSOC:response-reversal-ownership:v1\x00"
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
    return _sign(binding, signing_key, offer=False)


def sign_reversal_offer(binding: ReversalBinding, signing_key: ActionSigningKey) -> bytes:
    """Sign a delivery offer in a domain that cannot authorize a journal claim."""
    return _sign(binding, signing_key, offer=True)


def _sign(binding: ReversalBinding, signing_key: ActionSigningKey, *, offer: bool) -> bytes:
    if type(signing_key) is not ActionSigningKey or type(binding) is not ReversalBinding:
        raise ValueError("invalid reversal signer or binding")
    payload = binding.payload(signing_key.key_id)
    if offer:
        del payload["acknowledged_at"]
    signature = signing_key._private_key.sign((_OFFER_DOMAIN if offer else _DOMAIN) + _canonical_json(payload))
    wire = _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})
    if len(wire) > _MAX_BYTES:
        raise ValueError("reversal authorization exceeds size limit")
    return wire


def verify_reversal_binding(wire: bytes, trusted: TrustedActionKeys, *, expected: ReversalBinding,
                            earliest_at: datetime, latest_at: datetime) -> str:
    """Require exact expected scope and the entire authenticated time interval within the signed window."""
    try:
        if type(expected) is not ReversalBinding:
            raise ValueError
        payload = _read_signed(wire, trusted, _DOMAIN)
        if _canonical_json(expected.payload(payload["key_id"])) != _canonical_json(payload):
            raise ValueError
        if not _utc(expected.issued_at) <= _utc(earliest_at) <= _utc(latest_at) < _utc(expected.expires_at):
            raise ValueError
        return payload["key_id"]
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid, expired or mismatched reversal authorization") from None


def _read_signed(wire: bytes, trusted: TrustedActionKeys, domain: bytes) -> dict:
    if type(wire) is not bytes or not 0 < len(wire) <= _MAX_BYTES or type(trusted) is not TrustedActionKeys:
        raise ValueError
    envelope = json.loads(wire, object_pairs_hook=_unique_object)
    if type(envelope) is not dict or envelope.keys() != {"payload", "signature"} or _canonical_json(envelope) != wire:
        raise ValueError
    payload = envelope["payload"]
    if type(payload) is not dict or not _is_digest(payload.get("key_id")):
        raise ValueError
    key = trusted.get(payload["key_id"])
    if key is None:
        raise ValueError
    key.verify(_decode_base64url(envelope["signature"], 64), domain + _canonical_json(payload))
    return payload


def read_reversal_authorization(wire: bytes, trusted: TrustedActionKeys, *, offer: bool = False) -> ReversalBinding:
    """Authenticate and decode historical wire bytes. Callers check authorization freshness separately."""
    try:
        payload = _read_signed(wire, trusted, _OFFER_DOMAIN if offer else _DOMAIN)
        action = validate_action(_parse_uuid(payload["device_id"]), payload["action_type"],
                                 payload["authorization_mode"], payload["parameters"])
        issued = _parse_time(payload["issued_at"])
        binding = ReversalBinding(*(_parse_uuid(payload[name]) for name in _UUID_FIELDS),
            payload["original_authorization_digest"], payload["owned_effect_digest"], action,
            issued if offer else _parse_time(payload["acknowledged_at"]), issued,
            _parse_time(payload["expires_at"]), _parse_time(payload["lease_expires_at"]),
            _parse_time(payload["execution_deadline"]))
        expected = binding.payload(payload["key_id"])
        if offer:
            del expected["acknowledged_at"]
        if _canonical_json(payload) != _canonical_json(expected):
            raise ValueError
        return binding
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid signed reversal token") from None


def require_linked_reversal_grant(offer: ReversalBinding, grant: ReversalBinding) -> None:
    """Permit only the acknowledgement and a narrower lifetime to differ from the signed offer."""
    if (not offer.issued_at <= grant.acknowledged_at <= grant.issued_at < grant.expires_at <= offer.expires_at
            or replace(grant, acknowledged_at=offer.acknowledged_at, issued_at=offer.issued_at,
                       expires_at=offer.expires_at) != offer):
        raise ValueError("reversal grant does not match the offered scope")


def _ownership_payload(binding: ReversalBinding, checked_at: datetime, key_id: str) -> dict:
    return {"key_id": key_id, "binding_digest": sha256(_canonical_json(binding.payload(key_id))).hexdigest(),
            "checked_at": _wire_time(checked_at)}


def sign_reversal_ownership(binding: ReversalBinding, checked_at: datetime, observer_key: ActionSigningKey) -> bytes:
    """Serialize a trusted observer's independent read of the exact original effect."""
    payload = _ownership_payload(binding, checked_at, observer_key.key_id)
    signature = observer_key._private_key.sign(_OWNERSHIP_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


def domain_effect_digest(authorization: VerifiedActionAuthorization, authorization_digest: str) -> str:
    """Identify the exact action-owned mapping after verifying its native marker."""
    if (type(authorization) is not VerifiedActionAuthorization or not _is_digest(authorization_digest)
            or authorization.action.action_type is not ActionType.SINKHOLE_DOMAIN):
        raise ValueError("invalid domain ownership scope")
    return sha256(_canonical_json({"attempt_id": str(authorization.attempt_id), "authorization_digest": authorization_digest,
        "target": authorization.action.target_key, "local_identity": authorization.action.parameters.domain})).hexdigest()


def verify_reversal_ownership(wire: bytes, trusted: TrustedActionKeys, *, binding: ReversalBinding,
                              observer_key_id: str) -> datetime:
    try:
        payload = _read_signed(wire, trusted, _OWNERSHIP_DOMAIN)
        checked_at = _parse_time(payload["checked_at"])
        if payload != _ownership_payload(binding, checked_at, observer_key_id):
            raise ValueError
        return checked_at
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid independent reversal ownership observation") from None


@dataclass(frozen=True)
class ReversalObservation:
    outcome: str
    evidence_digest: str
    checked_at: datetime


def sign_reversal_observation(authorization: bytes, binding: ReversalBinding, observation: ReversalObservation, *,
                              authorization_trust: TrustedActionKeys, observer_key: ActionSigningKey) -> bytes:
    """Sign a postcondition already established inside the independently trusted observer."""
    if (type(authorization) is not bytes or type(observation) is not ReversalObservation
            or type(observer_key) is not ActionSigningKey or observation.outcome not in ("restored", "already_restored")
            or not _is_digest(observation.evidence_digest)):
        raise ValueError("invalid reversal observation")
    key = verify_reversal_binding(authorization, authorization_trust, expected=binding,
                                  earliest_at=observation.checked_at, latest_at=observation.checked_at)
    if key == observer_key.key_id or authorization_trust.get(observer_key.key_id) is not None:
        raise ValueError("the independent observer key must be separate")
    payload = {"authorization_digest": sha256(authorization).hexdigest(), "key_id": observer_key.key_id,
               "outcome": observation.outcome, "evidence_digest": observation.evidence_digest,
               "acknowledged_at": _wire_time(binding.acknowledged_at), "checked_at": _wire_time(observation.checked_at)}
    sig = observer_key._private_key.sign(_OBSERVATION_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(sig)})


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

_COMPLETION_DOMAIN = b"IntelSOC:response-reversal-completion:v1\x00"


def _completion_payload(binding, authorization_digest, receipt_digest, outcome, key_id):
    if (type(binding) is not ReversalBinding or outcome not in {"restored", "already_restored"}
            or not all(_is_digest(digest) for digest in (authorization_digest, receipt_digest, key_id))):
        raise ValueError("invalid reversal completion")
    return {
        "version": 1, "key_id": key_id, "device_id": _wire_uuid(binding.action.device_id),
        "journal_id": _wire_uuid(binding.journal_id), "attempt_id": _wire_uuid(binding.reversal_attempt_id),
        "authorization_digest": authorization_digest, "receipt_digest": receipt_digest, "outcome": outcome,
    }


def sign_reversal_completion(binding, authorization_digest, receipt_digest, outcome, signing_key: ActionSigningKey) -> bytes:
    """Confirm that the backend durably accepted the independently verified receipt."""
    payload = _completion_payload(binding, authorization_digest, receipt_digest, outcome, signing_key.key_id)
    signature = signing_key._private_key.sign(_COMPLETION_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


def verify_reversal_completion(wire, trusted, *, binding, authorization_digest, receipt_digest=None) -> None:
    try:
        payload = _read_signed(wire, trusted, _COMPLETION_DOMAIN)
        expected = _completion_payload(binding, authorization_digest,
                                       payload["receipt_digest"], payload["outcome"], payload["key_id"])
        if payload != expected or (receipt_digest is not None and receipt_digest != payload["receipt_digest"]):
            raise ValueError
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid signed reversal completion") from None
