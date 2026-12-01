"""Independent evidence for the exact acknowledged primary IP mitigation."""

from datetime import timedelta

from .action_protocol import _canonical_json, _encode_base64url, _is_digest, _parse_time, _wire_time
from .action_signing_keys import ActionSigningKey
from .reversal_protocol import _read_signed


_DOMAIN = b"IntelSOC:ip-block-observation:v1\x00"
MAX_IP_BLOCK_RECEIPT = 1200


def _payload(identity, digest, acknowledged_at, checked_at, evidence, key_id):
    if not all(_is_digest(value) for value in (digest, evidence, key_id)):
        raise ValueError("invalid IP block evidence digest")
    return {"action_id": str(identity.action_id), "attempt_id": str(identity.attempt_id),
            "device_id": str(identity.device_id), "credential_id": str(identity.credential_id),
            "authorization_digest": digest, "acknowledged_at": _wire_time(acknowledged_at),
            "checked_at": _wire_time(checked_at), "evidence_digest": evidence, "key_id": key_id}


def sign_ip_block_receipt(ack, checked_at, evidence: str, observer_key: ActionSigningKey) -> bytes:
    if observer_key.key_id == ack.key_id or not ack.acknowledged_at <= checked_at < ack.expires_at:
        raise ValueError("invalid independent IP observer or evidence window")
    payload = _payload(ack, ack.authorization_digest, ack.acknowledged_at, checked_at, evidence, observer_key.key_id)
    signature = observer_key._private_key.sign(_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


def verify_ip_block_receipt(wire, attempt, trust, observer_key_id, now) -> str:
    from cryptography.exceptions import InvalidSignature

    try:
        if type(wire) is not bytes or not 0 < len(wire) <= MAX_IP_BLOCK_RECEIPT:
            raise ValueError
        payload = _read_signed(wire, trust, _DOMAIN)
        checked = _parse_time(payload["checked_at"])
        expiry = min(attempt.authorization_expires_at, attempt.lease_expires_at)
        if (payload != _payload(attempt.identity, attempt.authorization_digest, attempt.acknowledged_at,
                                checked, payload["evidence_digest"], observer_key_id)
                or not attempt.acknowledged_at <= checked <= now < expiry or now - checked > timedelta(seconds=30)):
            raise ValueError
        return payload["evidence_digest"]
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid independent IP block receipt") from None
