"""Read administrator-selected trust manifests with independently pinned integrity."""

from hashlib import sha256
from hmac import compare_digest
import json
import re
from types import MappingProxyType

from app.response.action_protocol import TrustedActionKeys, _unique_object

from .config import ConfigurationError, _check_local_ca_file, _local_ca_path


MAX_MANIFEST_BYTES = 4096
MAX_KEYS = 32
_SHA256 = re.compile(r"[0-9a-f]{64}")


def _expected_public_keys(value: str) -> set[str]:
    if type(value) is not str or not 0 < len(value) <= MAX_MANIFEST_BYTES:
        raise ValueError
    identifiers = json.loads(value)
    if (type(identifiers) is not list or not 1 <= len(identifiers) <= MAX_KEYS
            or any(type(identifier) is not str or not _SHA256.fullmatch(identifier) for identifier in identifiers)):
        raise ValueError
    expected = set(identifiers)
    if len(expected) != len(identifiers):
        raise ValueError
    return expected


def load_public_keys(manifest: str, expected_digest: str, expected_fingerprints: str):
    """Admit a complete candidate without writing or altering any prior trust state."""
    try:
        if type(expected_digest) is not str or not _SHA256.fullmatch(expected_digest):
            raise ValueError
        expected = _expected_public_keys(expected_fingerprints)
        path = _local_ca_path(manifest)
        _check_local_ca_file(path)
        with open(path, "rb") as stream:
            raw = stream.read(MAX_MANIFEST_BYTES + 1)
        if not 0 < len(raw) <= MAX_MANIFEST_BYTES or not compare_digest(sha256(raw).hexdigest(), expected_digest):
            raise ValueError
        keys = json.loads(raw, object_pairs_hook=_unique_object)
        if type(keys) is not dict or keys.keys() != expected:
            raise ValueError
        TrustedActionKeys(keys)
        return MappingProxyType(keys)
    except (OSError, TypeError, ValueError, RecursionError):
        raise ConfigurationError("invalid endpoint public-key manifest") from None
