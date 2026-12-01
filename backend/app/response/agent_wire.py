"""Shared Response Agent credential formats and poll continuation codec."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import re
from uuid import UUID


POLL_CURSOR_LENGTH = 102
REVERSAL_COMPLETION_HEADER = "X-IntelSOC-Reversal-Completion"
POLL_CURSOR_HEADER = "X-IntelSOC-Poll-Cursor"
TIMING_NONCE_HEADER = "X-IntelSOC-Timing-Nonce-V1"
TIMING_TIME_HEADER = "X-IntelSOC-Timing-Server-Time-V1"
TIMING_HEALTH_HEADER = "X-IntelSOC-Timing-Health-V1"
_TIMING_NONCE = re.compile(r"[0-9a-f]{32}")


class TimingHealth(StrEnum):
    NOT_SAMPLED = "not_sampled"
    READY = "ready"
    UNAVAILABLE = "unavailable"
    INVALID_RESPONSE = "invalid_response"
    LATENCY = "excessive_latency"
    STALE = "stale"
    SUSPEND = "suspend"
    CLOCK_STEP = "clock_discontinuity"
    SERVER_CLOCK_STEP = "server_clock_discontinuity"


def valid_timing_nonce(value: object) -> bool:
    return type(value) is str and _TIMING_NONCE.fullmatch(value) is not None


CREDENTIAL_PREFIX = "isra1"
ENROLLMENT_PREFIX = "isre1"
SECRET_LENGTH = 82  # prefix, two dots, 32 hex UUID characters, 43 base64url characters
_TOKEN = re.compile(r"(isra1|isre1)\.([0-9a-f]{32})\.[A-Za-z0-9_-]{43}")


def contains_agent_secret(value: str) -> bool:
    return _TOKEN.search(value) is not None


def credential_identifier(value: str | None, prefix: str) -> UUID | None:
    if type(value) is not str or len(value) != SECRET_LENGTH:
        return None
    parts = _TOKEN.fullmatch(value)
    if parts is None or parts[1] != prefix:
        return None
    return UUID(hex=parts[2])


def agent_uuid(value) -> UUID:
    if type(value) is not str or len(value) != 36:
        raise ValueError("invalid response identifier")
    identifier = UUID(value)
    if not identifier.int or str(identifier) != value:
        raise ValueError("invalid response identifier")
    return identifier


@dataclass(frozen=True)
class PollCursor:
    cutoff: datetime
    created_at: datetime
    action_id: UUID


def _cursor_timestamp(timestamp: str) -> datetime:
    instant = datetime.fromisoformat(timestamp)
    if instant.utcoffset() != timedelta(0) or instant.isoformat(timespec="microseconds") != timestamp:
        raise ValueError("invalid poll cursor")
    return instant


def parse_poll_cursor(cursor: str) -> PollCursor:
    if type(cursor) is not str or len(cursor) != POLL_CURSOR_LENGTH:
        raise ValueError("invalid poll cursor")
    raw_cutoff, raw_created_at, action_id = cursor.split("|")
    cutoff = _cursor_timestamp(raw_cutoff)
    created_at = _cursor_timestamp(raw_created_at)
    if created_at >= cutoff:
        raise ValueError("invalid poll cursor")
    return PollCursor(cutoff, created_at, agent_uuid(action_id))


def format_poll_cursor(cursor: PollCursor) -> str:
    cutoff = cursor.cutoff.astimezone(timezone.utc).isoformat(timespec="microseconds")
    created = cursor.created_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    return f"{cutoff}|{created}|{cursor.action_id}"
