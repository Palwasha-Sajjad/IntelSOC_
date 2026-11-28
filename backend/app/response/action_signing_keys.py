"""Server-side Ed25519 signing key configuration."""

from collections.abc import Mapping
from hashlib import sha256
import os

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.response.action_protocol import (
    SigningKeyError as SigningKeyError, TrustedActionKeys as TrustedActionKeys,
    _decode_base64url, _encode_base64url as _encode_base64url,
)


class ActionSigningKey:
    """In-process signing key loaded with its separately configured public key."""

    def __init__(self, encoded_private: str, encoded_public: str) -> None:
        try:
            public = _decode_base64url(encoded_public, 32)
            private = Ed25519PrivateKey.from_private_bytes(_decode_base64url(encoded_private, 32))
            if private.public_key().public_bytes_raw() != public:
                raise ValueError
        except (ValueError, UnsupportedAlgorithm):
            raise SigningKeyError("invalid Ed25519 signing configuration") from None
        self._private_key = private
        self._key_id = sha256(public).hexdigest()

    @property
    def key_id(self) -> str:
        return self._key_id


def load_action_signing_key(settings: Mapping[str, str] | None = None) -> ActionSigningKey:
    """Load configuration only when explicitly called by a trusted server component."""
    settings = os.environ if settings is None else settings
    private = settings.get("INTELSOC_ACTION_SIGNING_PRIVATE_KEY")
    public = settings.get("INTELSOC_ACTION_SIGNING_PUBLIC_KEY")
    if private is None or public is None:
        raise SigningKeyError("Ed25519 signing configuration is missing")
    return ActionSigningKey(private, public)
