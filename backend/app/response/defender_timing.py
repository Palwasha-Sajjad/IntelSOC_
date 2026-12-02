"""Domain-separated authenticated start proofs for native execution."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _decode_base64url, _encode_base64url, _is_digest, _parse_time, _parse_uuid,
    _unique_object, _wire_time,
)
from .agent_wire import valid_timing_nonce


TIMED_ACK_HEADER = "X-IntelSOC-Defender-Ack-V2"
IP_BLOCK_ACK_HEADER = "X-IntelSOC-IP-Block-Ack-V1"
RESTRICTION_ACK_HEADER = "X-IntelSOC-Restriction-Ack-V1"
MAX_TIMED_ACK_BYTES = 1200
_DOMAIN = b"IntelSOC:lab-defender-ack:v2\x00"
_IP_BLOCK_DOMAIN = b"IntelSOC:ip-block-ack:v1\x00"
_RESTRICTION_DOMAIN = b"IntelSOC:restriction-ack:v1\x00"


@dataclass(frozen=True)
class ExecutionAcknowledgement:
    action_id: UUID
    attempt_id: UUID
    device_id: UUID
    credential_id: UUID
    authorization_digest: str
    issued_at: datetime
    expires_at: datetime
    acknowledged_at: datetime
    sampled_at: datetime
    nonce: str
    key_id: str

    def payload(self):
        if (not _is_digest(self.authorization_digest) or not _is_digest(self.key_id)
                or not valid_timing_nonce(self.nonce)
                or not self.issued_at <= self.acknowledged_at <= self.sampled_at < self.expires_at):
            raise ValueError("invalid Defender acknowledgement timing")
        return {
            "action_id": str(self.action_id), "attempt_id": str(self.attempt_id), "device_id": str(self.device_id),
            "credential_id": str(self.credential_id), "authorization_digest": self.authorization_digest,
            "issued_at": _wire_time(self.issued_at), "expires_at": _wire_time(self.expires_at),
            "acknowledged_at": _wire_time(self.acknowledged_at), "sampled_at": _wire_time(self.sampled_at),
            "nonce": self.nonce, "key_id": self.key_id,
        }

    def matches(self, authorization, wire: bytes) -> bool:
        return ((self.action_id, self.attempt_id, self.device_id, self.credential_id, self.key_id,
                 self.issued_at, self.expires_at, self.authorization_digest)
                == (authorization.action_id, authorization.attempt_id, authorization.action.device_id,
                    authorization.credential_id, authorization.key_id, authorization.issued_at,
                    authorization.expires_at, sha256(wire).hexdigest()))


DefenderAcknowledgement = ExecutionAcknowledgement


def _sign(ack: ExecutionAcknowledgement, signing_key, domain: bytes) -> str:
    if ack.key_id != signing_key.key_id:
        raise ValueError("Defender acknowledgement signer mismatch")
    payload = ack.payload()
    signature = signing_key._private_key.sign(domain + _canonical_json(payload))
    return _encode_base64url(_canonical_json({"payload": payload, "signature": _encode_base64url(signature)}))


def signed_acknowledgement(ack: ExecutionAcknowledgement, signing_key) -> str:
    return _sign(ack, signing_key, _DOMAIN)


def signed_ip_block_acknowledgement(ack: ExecutionAcknowledgement, signing_key) -> str:
    return _sign(ack, signing_key, _IP_BLOCK_DOMAIN)


def signed_restriction_acknowledgement(ack: ExecutionAcknowledgement, signing_key) -> str:
    return _sign(ack, signing_key, _RESTRICTION_DOMAIN)


def parse_signed_restriction_acknowledgement(encoded: str, trust: TrustedActionKeys) -> ExecutionAcknowledgement:
    return _parse(encoded, trust, _RESTRICTION_DOMAIN)[0]


def _verify(ack: ExecutionAcknowledgement, signature: str, trust: TrustedActionKeys, domain: bytes) -> None:
    key = trust.get(ack.key_id)
    if key is None:
        raise ValueError("Defender acknowledgement signer is not trusted")
    try:
        key.verify(_decode_base64url(signature, 64), domain + _canonical_json(ack.payload()))
    except InvalidSignature:
        raise ValueError("Defender acknowledgement signature is invalid") from None


def verify_ack_signature(ack: ExecutionAcknowledgement, signature: str, trust: TrustedActionKeys) -> None:
    _verify(ack, signature, trust, _DOMAIN)


def parse_signed_acknowledgement(encoded: str, trust: TrustedActionKeys) -> tuple[ExecutionAcknowledgement, str]:
    return _parse(encoded, trust, _DOMAIN)


def parse_signed_ip_block_acknowledgement(encoded: str, trust: TrustedActionKeys) -> ExecutionAcknowledgement:
    return _parse(encoded, trust, _IP_BLOCK_DOMAIN)[0]


def _parse(encoded: str, trust: TrustedActionKeys, domain: bytes) -> tuple[ExecutionAcknowledgement, str]:
    try:
        if type(encoded) is not str or not 0 < len(encoded) <= MAX_TIMED_ACK_BYTES or not encoded.isascii():
            raise ValueError
        import base64

        wire = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        if _encode_base64url(wire) != encoded:
            raise ValueError
        body = json.loads(wire, object_pairs_hook=_unique_object)
        if type(body) is not dict or body.keys() != {"payload", "signature"} or _canonical_json(body) != wire:
            raise ValueError
        payload = body["payload"]
        ack = ExecutionAcknowledgement(
            *(_parse_uuid(payload[field]) for field in ("action_id", "attempt_id", "device_id", "credential_id")),
            payload["authorization_digest"],
            *(_parse_time(payload[field]) for field in ("issued_at", "expires_at", "acknowledged_at", "sampled_at")),
            payload["nonce"], payload["key_id"],
        )
        if ack.payload() != payload:
            raise ValueError
        _verify(ack, body["signature"], trust, domain)
        return ack, body["signature"]
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid signed Defender acknowledgement") from None
