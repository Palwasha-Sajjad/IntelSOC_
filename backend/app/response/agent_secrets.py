"""Exact response agent secret formats and verifier operations."""

import hmac
from uuid import UUID, uuid4

from app.response.agent_wire import (
    CREDENTIAL_PREFIX as CREDENTIAL_PREFIX, ENROLLMENT_PREFIX as ENROLLMENT_PREFIX,
    SECRET_LENGTH as SECRET_LENGTH, contains_agent_secret as contains_agent_secret,
    credential_identifier as credential_identifier,
)
from app.services.auth_security_service import generate_secure_token, hash_token


_DUMMY_VERIFIER = "0" * 64


def generate_agent_secret(prefix: str) -> tuple[UUID, str]:
    identifier = uuid4()
    return identifier, f"{prefix}.{identifier.hex}.{generate_secure_token()}"


def matches_verifier(value: str, verifier: str | None) -> bool:
    equal = hmac.compare_digest(hash_token(value), verifier if verifier is not None else _DUMMY_VERIFIER)
    return verifier is not None and equal
