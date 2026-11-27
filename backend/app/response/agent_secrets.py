"""Exact response agent secret formats and verifier operations."""

import hmac
import re
from uuid import UUID, uuid4

from app.services.auth_security_service import generate_secure_token, hash_token


CREDENTIAL_PREFIX = "isra1"
ENROLLMENT_PREFIX = "isre1"
SECRET_LENGTH = 82  # prefix, two dots, 32 hex UUID characters, 43 base64url characters
_TOKEN = re.compile(r"(isra1|isre1)\.([0-9a-f]{32})\.[A-Za-z0-9_-]{43}")
_DUMMY_VERIFIER = "0" * 64


def contains_agent_secret(value: str) -> bool:
    return _TOKEN.search(value) is not None


def credential_identifier(value: str | None, prefix: str) -> UUID | None:
    if type(value) is not str or len(value) != SECRET_LENGTH:
        return None
    parts = _TOKEN.fullmatch(value)
    if parts is None or parts[1] != prefix:
        return None
    return UUID(hex=parts[2])


def generate_agent_secret(prefix: str) -> tuple[UUID, str]:
    identifier = uuid4()
    return identifier, f"{prefix}.{identifier.hex}.{generate_secure_token()}"


def matches_verifier(value: str, verifier: str | None) -> bool:
    equal = hmac.compare_digest(hash_token(value), verifier if verifier is not None else _DUMMY_VERIFIER)
    return verifier is not None and equal
