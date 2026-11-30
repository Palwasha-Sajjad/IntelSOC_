"""Read-only local eligibility checks before composing a managed execution service."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from app.response.agent_wire import TimingHealth

from .client import AgentClient, CredentialRejected
from .config import AgentCredential, AgentError, SecureCredentialStore
from .journal import ExecutionJournal, JournalError
from .timing import TimingTracker


class PreflightStatus(StrEnum):
    CHECKS_PASSED = "checks_passed"
    CREDENTIAL_MISSING = "credential_missing"
    CREDENTIAL_REJECTED = "credential_rejected"
    JOURNAL_UNAVAILABLE = "journal_unavailable"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    HEARTBEAT_UNAVAILABLE = "heartbeat_unavailable"
    TIMING_UNAVAILABLE = "timing_unavailable"


@dataclass(frozen=True)
class PreflightResult:
    status: PreflightStatus
    timing: TimingHealth = TimingHealth.NOT_SAMPLED
    uncertainty_ms: int | None = None


async def execution_preflight(client: AgentClient, store: SecureCredentialStore, credential: AgentCredential | None,
                              path: str, instance_id: UUID) -> PreflightResult:
    """Check existing credentials, journal identity and fresh server time without polling or running an action."""
    if credential is None:
        return PreflightResult(PreflightStatus.CREDENTIAL_MISSING)
    timing = TimingTracker()
    try:
        journal = ExecutionJournal.reopen(path, client.config, store, expected_instance_id=instance_id, inspect_only=True)
        if journal.has_unresolved_work():
            return PreflightResult(PreflightStatus.RECONCILIATION_REQUIRED)
    except JournalError:
        return PreflightResult(PreflightStatus.JOURNAL_UNAVAILABLE)
    try:
        await client.heartbeat(credential, timing=timing)
    except CredentialRejected:
        return PreflightResult(PreflightStatus.CREDENTIAL_REJECTED, timing.health)
    except AgentError:
        return PreflightResult(PreflightStatus.HEARTBEAT_UNAVAILABLE, timing.health)
    bounds = timing.bounds()
    if bounds is None:
        return PreflightResult(PreflightStatus.TIMING_UNAVAILABLE, timing.health)
    width = bounds.latest - bounds.earliest
    return PreflightResult(PreflightStatus.CHECKS_PASSED, timing.health, round(width.total_seconds() * 1000))
