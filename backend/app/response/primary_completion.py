"""Server confirmation of a durably verified primary result."""

from cryptography.exceptions import InvalidSignature

from .action_protocol import _canonical_json, _encode_base64url, _is_digest, _wire_uuid
from .reversal_protocol import _read_signed


PRIMARY_COMPLETION_HEADER = "X-IntelSOC-Primary-Completion"
MAX_PRIMARY_COMPLETION = 1200
MAX_PRIMARY_OBSERVATION = 1200  # Existing primary journal schema limit.
_DOMAIN = b"IntelSOC:response-primary-completion:v1\x00"


def _payload(action_id, attempt_id, device_id, credential_id, authorization_digest, receipt_digest, key_id):
    if not all(_is_digest(value) for value in (authorization_digest, receipt_digest, key_id)):
        raise ValueError("invalid primary completion digest")
    return {
        "version": 1, "outcome": "postcondition_verified", "key_id": key_id,
        "action_id": _wire_uuid(action_id), "attempt_id": _wire_uuid(attempt_id),
        "device_id": _wire_uuid(device_id), "credential_id": _wire_uuid(credential_id),
        "authorization_digest": authorization_digest, "receipt_digest": receipt_digest,
    }


def sign_primary_completion(identity, authorization_digest, receipt_digest, signing_key):
    payload = _payload(identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id,
                       authorization_digest, receipt_digest, signing_key.key_id)
    signature = signing_key._private_key.sign(_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


def verify_primary_completion(wire, trusted, *, authorization, authorization_digest, receipt_digest):
    try:
        if type(wire) is not bytes or not 0 < len(wire) <= MAX_PRIMARY_COMPLETION:
            raise ValueError
        payload = _read_signed(wire, trusted, _DOMAIN)
        if payload != _payload(authorization.action_id, authorization.attempt_id, authorization.action.device_id,
                               authorization.credential_id, authorization_digest, receipt_digest, payload["key_id"]):
            raise ValueError
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("invalid signed primary completion") from None
