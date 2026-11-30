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


def verify_scan_release(wire: bytes, trusted: TrustedActionKeys, *, now: datetime, key_id: str | None = None) -> ScanReleaseScope:
    """Decode an explicitly signed successor grant. Callers still match all scope fields."""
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
        if not _parse_time(body["issued_at"]) <= _utc(now) < _parse_time(body["expires_at"]):
            raise ValueError
        return ScanReleaseScope(*(_parse_uuid(body[name]) for name in _IDENTIFIERS),
                                body["authorization_digest"], body["evidence_digest"])
    except (InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid or expired scan release") from None
