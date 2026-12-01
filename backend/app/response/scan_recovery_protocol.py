"""Shared, domain-separated Linux pilot recovery signatures."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
import json
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _decode_base64url, _encode_base64url,
    _is_digest, _parse_time, _parse_uuid, _unique_object, _utc, _wire_time, _wire_uuid,
)
from .reversal_protocol import _read_signed


_DOMAIN = b"IntelSOC:lab-scan-successor:v1\x00"
QUIESCENCE_DOMAIN = b"IntelSOC:lab-scan-quiescence:v1\x00"
QUIESCENCE_MAX_AGE = timedelta(minutes=5)
_MAX_WIRE = 2048
_IDENTIFIERS = ("action_id", "attempt_id", "device_id", "credential_id", "journal_id", "successor_id", "review_id")
QUIESCENCE_IDENTIFIERS = _IDENTIFIERS[:-1] + ("evidence_reference",)


@dataclass(frozen=True)
class ScanReleaseScope:
    action_id: UUID
    attempt_id: UUID
    device_id: UUID
    credential_id: UUID
    journal_id: UUID
    successor_id: UUID
    review_id: UUID
    authorization_digest: str
    evidence_digest: str

    def __post_init__(self):
        for name in _IDENTIFIERS:
            _wire_uuid(getattr(self, name))
        if (self.action_id == self.successor_id or not _is_digest(self.authorization_digest)
                or not _is_digest(self.evidence_digest)):
            raise ValueError("invalid scan release scope")

    def document(self):
        return {name: str(getattr(self, name)) for name in _IDENTIFIERS} | {
            "authorization_digest": self.authorization_digest, "evidence_digest": self.evidence_digest,
        }


@dataclass(frozen=True)
class VerifiedQuiescence:
    """A trusted observation of current quiescence, without an outcome claim."""

    scope: ScanReleaseScope
    checked_at: datetime
    evidence_reference: UUID


def verify_quiescence(wire: bytes, trusted: TrustedActionKeys, key_id: str, scope: ScanReleaseScope) -> VerifiedQuiescence:
    """Verify the pinned observer, exact scope, and digest before trusting its observation."""
    try:
        if (type(wire) is not bytes or not 0 < len(wire) <= _MAX_WIRE or type(trusted) is not TrustedActionKeys
                or type(scope) is not ScanReleaseScope or sha256(wire).hexdigest() != scope.evidence_digest):
            raise ValueError
        doc = json.loads(wire, object_pairs_hook=_unique_object)
        if type(doc) is not dict or doc.keys() != {"quiescence", "signature"} or _canonical_json(doc) != wire:
            raise ValueError
        body = doc["quiescence"]
        if type(body) is not dict or body.keys() != {
            *QUIESCENCE_IDENTIFIERS, "authorization_digest", "checked_at",
        }:
            raise ValueError
        key = trusted.get(key_id)
        if key is None:
            raise ValueError
        key.verify(_decode_base64url(doc["signature"], 64), QUIESCENCE_DOMAIN + _canonical_json(body))
        if (any(_parse_uuid(body[name]) != getattr(scope, name) for name in _IDENTIFIERS[:-1])
                or body["authorization_digest"] != scope.authorization_digest):
            raise ValueError
        reference = _parse_uuid(body["evidence_reference"])
        if reference.version != 4:
            raise ValueError
        return VerifiedQuiescence(scope, _parse_time(body["checked_at"]), reference)
    except (InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid scan quiescence observation") from None


def read_scan_release(wire: bytes, trusted: TrustedActionKeys, *, key_id: str | None = None):
    """Authenticate archived linkage without making it eligible for dispatch."""
    try:
        if type(wire) is not bytes or not 0 < len(wire) <= _MAX_WIRE or type(trusted) is not TrustedActionKeys:
            raise ValueError
        doc = json.loads(wire, object_pairs_hook=_unique_object)
        if type(doc) is not dict or doc.keys() != {"release", "signature"} or _canonical_json(doc) != wire:
            raise ValueError
        body = doc["release"]
        if type(body) is not dict or body.keys() != {
            *_IDENTIFIERS, "authorization_digest", "evidence_digest", "key_id", "issued_at", "expires_at",
        }:
            raise ValueError
        if key_id is not None and body["key_id"] != key_id:
            raise ValueError
        key = trusted.get(body["key_id"])
        if key is None:
            raise ValueError
        key.verify(_decode_base64url(doc["signature"], 64), _DOMAIN + _canonical_json(body))
        issued, expiry = _parse_time(body["issued_at"]), _parse_time(body["expires_at"])
        if issued >= expiry:
            raise ValueError
        return _scope(body), issued, expiry
    except (InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid or expired scan release") from None


def _scope(body):
    return ScanReleaseScope(*(_parse_uuid(body[name]) for name in _IDENTIFIERS),
                            body["authorization_digest"], body["evidence_digest"])


def verify_scan_release(wire: bytes, trusted: TrustedActionKeys, *, now: datetime, key_id: str | None = None) -> ScanReleaseScope:
    scope, issued, expiry = read_scan_release(wire, trusted, key_id=key_id)
    try:
        if not issued <= _utc(now) < expiry:
            raise ValueError
    except (AttributeError, OverflowError, TypeError, ValueError):
        raise ValueError("invalid or expired scan release") from None
    return scope


_RECONCILIATION_DOMAIN = b"IntelSOC:lab-scan-chain-reconciliation:v1\x00"


@dataclass(frozen=True)
class ScanChainReconciliation:
    scope: ScanReleaseScope
    successor_attempt: UUID
    successor_digest: str
    next_action: UUID
    issued_at: datetime
    expires_at: datetime

    def payload(self, key_id):
        if (type(self.scope) is not ScanReleaseScope or not _is_digest(self.successor_digest)
                or self.next_action in {self.scope.action_id, self.scope.successor_id}
                or self.successor_attempt == self.scope.attempt_id
                or not timedelta(0) < _utc(self.expires_at) - _utc(self.issued_at) <= QUIESCENCE_MAX_AGE):
            raise ValueError("invalid scan reconciliation")
        return {"scope": self.scope.document(), "successor_attempt": _wire_uuid(self.successor_attempt),
                "successor_digest": self.successor_digest, "next_action": _wire_uuid(self.next_action),
                "issued_at": _wire_time(self.issued_at), "expires_at": _wire_time(self.expires_at), "key_id": key_id}


def sign_scan_reconciliation(binding, signing_key):
    payload = binding.payload(signing_key.key_id)
    signature = signing_key._private_key.sign(_RECONCILIATION_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


def verify_scan_reconciliation(wire, trusted, *, now, key_id=None):
    try:
        payload = _read_signed(wire, trusted, _RECONCILIATION_DOMAIN)
        result = ScanChainReconciliation(_scope(payload["scope"]), _parse_uuid(payload["successor_attempt"]),
            payload["successor_digest"], _parse_uuid(payload["next_action"]), _parse_time(payload["issued_at"]),
            _parse_time(payload["expires_at"]))
        if ((key_id is not None and key_id != payload["key_id"]) or result.payload(payload["key_id"]) != payload
                or not result.issued_at <= _utc(now) < result.expires_at):
            raise ValueError
        return result
    except (InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid scan reconciliation") from None
