"""Explicit signing configuration and locally provisioned Ed25519 trust."""

from base64 import b64decode, urlsafe_b64encode
from collections.abc import Callable, Mapping
from hashlib import sha256
import os
import re
from types import MappingProxyType

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


# Upstream libsodium regression vector for CVE-2025-69277 (commit ad3004e).
# An older system libsodium can expose the same API yet accept this mixed-order point.
_SUBGROUP_TEST_POINT = b"\x95" + b"\x99" * 31


class SigningKeyError(ValueError):
    """Unavailable or invalid signing-key configuration."""


def _encode_base64url(value: bytes) -> str:
    return urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode_base64url(value: str, size: int) -> bytes:
    if type(value) is not str or len(value) != (size * 8 + 5) // 6 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("invalid base64url encoding")
    raw = b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    if len(raw) != size or _encode_base64url(raw) != value:
        raise ValueError("invalid base64url encoding")
    return raw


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


def _strict_point_validator() -> Callable[[bytes], bool]:
    # Resolve this only when verification trust is configured.
    try:
        from nacl.bindings import crypto_core_ed25519_is_valid_point

        if crypto_core_ed25519_is_valid_point(_SUBGROUP_TEST_POINT) is not False:
            raise RuntimeError
    except (AttributeError, ImportError, OSError, RuntimeError, TypeError):
        raise SigningKeyError("strict Ed25519 point validation is unavailable") from None
    return crypto_core_ed25519_is_valid_point


class TrustedActionKeys:
    """Explicit verification key set. Omitted or retired keys convey no trust."""

    def __init__(self, configured_keys: Mapping[str, str]) -> None:
        is_valid_point = _strict_point_validator()
        try:
            keys = {}
            for key_id, encoded in configured_keys.items():
                raw = _decode_base64url(encoded, 32)
                if type(key_id) is not str or key_id != sha256(raw).hexdigest():
                    raise ValueError
                if is_valid_point(raw) is not True:
                    raise ValueError
                keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)
        except (AttributeError, OSError, RuntimeError, TypeError, ValueError, UnsupportedAlgorithm):
            raise SigningKeyError("invalid trusted Ed25519 key configuration") from None
        self._keys = MappingProxyType(keys)

    def get(self, key_id: str) -> Ed25519PublicKey | None:
        return self._keys.get(key_id)
