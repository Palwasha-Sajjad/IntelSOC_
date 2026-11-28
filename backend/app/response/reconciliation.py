"""Read-only comparison of one historical attempt and one journal observation."""

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from uuid import UUID

from app.endpoint_agent.config import _https_origin
from app.endpoint_agent.journal import (
    JournalEntry, JournalEvent, JournalState, LocalObservation, _NEXT, _RECOVERY_REASON, _REQUIRES_FRESH,
)
from app.response.action_protocol import _is_digest
from app.response.execution_persistence import AttemptIdentity, AttemptState, ExecutionAttempt, OutcomeCode


class Availability(StrEnum):
    PRESENT = "present"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"
    UNREADABLE = "unreadable"
    INCONSISTENT = "inconsistent"


class JournalProvenance(StrEnum):
    UNVERIFIED = "unverified"
    CONTROLLED_CAPTURE = "controlled_capture"


class Finding(StrEnum):
    COMPATIBLE = "compatible"
    COMPATIBLE_UNCERTAIN = "compatible_uncertain"
    MISSING_RECORD = "missing_record"
    UNAVAILABLE_RECORD = "unavailable_record"
    IDENTITY_MISMATCH = "identity_mismatch"
    AUTHORIZATION_MISMATCH = "authorization_mismatch"
    CONTRADICTORY_OBSERVATIONS = "contradictory_observations"
    STALE_SNAPSHOT = "stale_snapshot"
    RESTORATION_CONCERN = "restoration_concern"
    UNVERIFIED_PROVENANCE = "unverified_provenance"


def _require_ids(*values: UUID) -> None:
    if any(type(value) is not UUID or not value.int for value in values):
        raise ValueError("historical identity requires nonzero UUIDs")


def _utc_time(value: datetime) -> datetime:
    try:
        if type(value) is datetime and value.utcoffset() is not None:
            return value.astimezone(UTC)
    except (OverflowError, TypeError, ValueError):
        pass
    raise ValueError("historical timestamp must be a valid timezone-aware datetime")


_TERMINAL_OUTCOMES = {
    AttemptState.SUCCEEDED: OutcomeCode.POSTCONDITION_VERIFIED,
    AttemptState.NO_OP: OutcomeCode.ALREADY_SATISFIED,
    AttemptState.FAILED: OutcomeCode.EXECUTION_FAILED,
}


def _historical_attempt(attempt: ExecutionAttempt) -> ExecutionAttempt:
    if (type(attempt) is not ExecutionAttempt or type(attempt.identity) is not AttemptIdentity
            or type(attempt.state) is not AttemptState):
        raise ValueError("invalid server attempt snapshot")

    # Compare instants, including within a repeated local hour.
    created, updated, lease_start, lease_end = (
        _utc_time(value) for value in (attempt.created_at, attempt.updated_at, attempt.lease_started_at,
                                      attempt.lease_expires_at)
    )
    dispatch, expiry, ack, completed = (
        _utc_time(value) if value is not None else None
        for value in (attempt.dispatched_at, attempt.authorization_expires_at, attempt.acknowledged_at,
                      attempt.completed_at)
    )
    state, outcome = attempt.state, attempt.outcome_code
    digest = attempt.authorization_digest

    # Match the historical field constraints in migration 019.
    if not created <= lease_start <= updated or not timedelta(0) < lease_end - lease_start <= timedelta(minutes=5):
        raise ValueError("invalid historical attempt lease")
    if dispatch is None:
        if digest is not None or expiry is not None:
            raise ValueError("historical authorization requires dispatch")
    elif (not created <= dispatch <= updated or not _is_digest(digest) or expiry is None
          or not timedelta(0) < expiry - dispatch <= timedelta(minutes=1) or expiry > lease_end):
        raise ValueError("invalid historical authorization window")
    if ack is not None and (dispatch is None or not dispatch <= ack <= updated or ack >= lease_end):
        raise ValueError("invalid historical acknowledgement")
    if completed is not None and not created <= completed <= updated:
        raise ValueError("invalid historical completion timestamp")
    if outcome is not None and type(outcome) is not OutcomeCode:
        raise ValueError("invalid historical outcome code")

    if state is AttemptState.RESERVED:
        valid = dispatch is None and completed is None and outcome is None
    elif state is AttemptState.ABANDONED:
        valid = dispatch is None and completed is not None and outcome in {
            OutcomeCode.LEASE_EXPIRED, OutcomeCode.ACTION_CANCELLED, OutcomeCode.ACTION_EXPIRED,
        }
    elif state is AttemptState.DISPATCHED:
        valid = dispatch is not None and ack is None and completed is None and outcome is None
    elif state is AttemptState.EXECUTING:
        valid = ack is not None and completed is None and outcome is None
    elif state is AttemptState.UNKNOWN:
        valid = dispatch is not None and completed is None and outcome in {
            OutcomeCode.INCONCLUSIVE, OutcomeCode.LEASE_EXPIRED,
        }
    else:
        valid = (ack is not None and completed is not None and ack <= completed < lease_end
                 and outcome is _TERMINAL_OUTCOMES[state])
    if not valid:
        raise ValueError("historical fields disagree with attempt state")
    return replace(
        attempt, created_at=created, updated_at=updated, lease_started_at=lease_start, lease_expires_at=lease_end,
        dispatched_at=dispatch, authorization_expires_at=expiry, acknowledged_at=ack, completed_at=completed,
    )


@dataclass(frozen=True)
class AttemptReference:
    action_id: UUID
    attempt_id: UUID
    device_id: UUID

    def __post_init__(self) -> None:
        _require_ids(self.action_id, self.attempt_id, self.device_id)


@dataclass(frozen=True)
class JournalIdentity:
    device_id: UUID
    origin: str
    instance_id: UUID

    def __post_init__(self) -> None:
        _require_ids(self.device_id, self.instance_id)
        try:
            if _https_origin(self.origin) == self.origin:
                return
        except ValueError:
            pass
        raise ValueError("invalid journal origin")


@dataclass(frozen=True)
class VerifiedConclusion:
    """Projection of an existing verified server record."""

    target: AttemptReference
    record_id: UUID
    outcome: OutcomeCode
    verified_at: datetime
    source_id: UUID
    disputes_id: UUID | None = None

    def __post_init__(self) -> None:
        _require_ids(self.record_id, self.source_id)
        if type(self.target) is not AttemptReference:
            raise ValueError("invalid conclusion identity")
        if self.disputes_id is not None:
            _require_ids(self.disputes_id)
        object.__setattr__(self, "verified_at", _utc_time(self.verified_at))
        if type(self.outcome) is not OutcomeCode or self.outcome not in {
            OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.ALREADY_SATISFIED, OutcomeCode.EXECUTION_FAILED,
        }:
            raise ValueError("invalid historical conclusion")


def _validate_snapshot(target: AttemptReference, availability: Availability, record) -> None:
    if type(target) is not AttemptReference or type(availability) is not Availability:
        raise ValueError("invalid historical snapshot")
    if (availability is Availability.PRESENT) != (record is not None):
        raise ValueError("snapshot availability disagrees with its record")


@dataclass(frozen=True)
class ServerSnapshot:
    target: AttemptReference
    captured_at: datetime
    availability: Availability
    attempt: ExecutionAttempt | None = None
    adjudication: VerifiedConclusion | None = None
    dispute: VerifiedConclusion | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "captured_at", _utc_time(self.captured_at))
        _validate_snapshot(self.target, self.availability, self.attempt)
        if self.attempt is None:
            if self.adjudication is not None or self.dispute is not None:
                raise ValueError("historical conclusions require an attempt")
            return
        object.__setattr__(self, "attempt", _historical_attempt(self.attempt))
        for conclusion in (self.adjudication, self.dispute):
            if conclusion is not None and (
                type(conclusion) is not VerifiedConclusion or conclusion.target != self.target
            ):
                raise ValueError("invalid verified conclusion projection")
        if self.adjudication is not None and self.adjudication.disputes_id is not None:
            raise ValueError("adjudication cannot be a dispute")
        if self.dispute is not None and (
            self.adjudication is None or self.dispute.disputes_id != self.adjudication.record_id
            or self.dispute.record_id == self.adjudication.record_id or self.dispute.outcome is self.adjudication.outcome
        ):
            raise ValueError("verified dispute requires a distinct original conclusion")


@dataclass(frozen=True)
class JournalObservation:
    target: AttemptReference
    credential_id: UUID
    envelope_digest: str
    authorization_expires_at: datetime
    history: tuple[JournalEvent, ...]

    def __post_init__(self) -> None:
        _require_ids(self.credential_id)
        object.__setattr__(self, "authorization_expires_at", _utc_time(self.authorization_expires_at))
        if type(self.target) is not AttemptReference or not _is_digest(self.envelope_digest):
            raise ValueError("invalid journal authorization projection")
        if type(self.history) is not tuple or not 1 <= len(self.history) <= 7:
            raise ValueError("invalid journal observation history")
        events = []
        previous = None
        for event in self.history:
            if type(event) is not JournalEvent or type(event.state) is not JournalState:
                raise ValueError("invalid journal event")
            event = replace(event, at=_utc_time(event.at))
            if previous is None:
                if event.state is not JournalState.RECEIVED or event.at >= self.authorization_expires_at:
                    raise ValueError("invalid journal receipt")
            elif event.state not in _NEXT.get(previous.state, ()) or event.at < previous.at:
                raise ValueError("invalid journal event sequence")
            if (event.state in _REQUIRES_FRESH and event.at >= self.authorization_expires_at
                    or event.state is JournalState.EXPIRED and event.at < self.authorization_expires_at):
                raise ValueError("journal event disagrees with signed expiry")
            if event.state is JournalState.OUTCOME_RECORDED:
                LocalObservation(event.code)
            elif event.state is JournalState.RECOVERY_REQUIRED:
                if event.code != _RECOVERY_REASON[previous.state]:
                    raise ValueError("invalid journal recovery reason")
            elif event.code is not None:
                raise ValueError("unexpected journal event code")
            events.append(event)
            previous = event
        object.__setattr__(self, "history", tuple(events))

    @classmethod
    def from_entry(cls, entry: JournalEntry) -> "JournalObservation":
        """Copy a decoded historical entry without retaining its signed envelope."""
        authorization = entry.authorization
        return cls(
            AttemptReference(authorization.action_id, authorization.attempt_id, authorization.action.device_id),
            authorization.credential_id, entry.digest, authorization.expires_at, entry.history,
        )


@dataclass(frozen=True)
class EndpointSnapshot:
    target: AttemptReference
    captured_at: datetime
    availability: Availability
    journal: JournalIdentity | None
    provenance: JournalProvenance = JournalProvenance.UNVERIFIED
    observation: JournalObservation | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "captured_at", _utc_time(self.captured_at))
        _validate_snapshot(self.target, self.availability, self.observation)
        if (
            self.journal is not None and type(self.journal) is not JournalIdentity
            or type(self.provenance) is not JournalProvenance
        ):
            raise ValueError("invalid journal snapshot metadata")
        if self.availability in {Availability.PRESENT, Availability.MISSING} and self.journal is None:
            raise ValueError("observed journal identity is required")
        if self.observation is not None and type(self.observation) is not JournalObservation:
            raise ValueError("invalid endpoint observation projection")


@dataclass(frozen=True)
class Comparison:
    findings: tuple[Finding, ...]
    server_availability: Availability
    endpoint_availability: Availability
    endpoint_provenance: JournalProvenance
    adjudication: VerifiedConclusion | None
    dispute: VerifiedConclusion | None


def _restoration_concern(endpoint: EndpointSnapshot, previous: EndpointSnapshot | None) -> bool:
    if (
        previous is None or previous.journal != endpoint.journal or previous.target != endpoint.target
        or previous.provenance is not JournalProvenance.CONTROLLED_CAPTURE
        or endpoint.provenance is not JournalProvenance.CONTROLLED_CAPTURE
        or previous.observation is None or previous.observation.target != endpoint.target
        or previous.observation.history[-1].at > previous.captured_at
    ):
        return False
    if endpoint.captured_at < previous.captured_at or endpoint.availability is Availability.MISSING:
        return True
    current = endpoint.observation
    if current is None or current.target != endpoint.target:
        return False
    original = previous.observation
    return (
        current.credential_id != original.credential_id
        or current.envelope_digest != original.envelope_digest
        or current.authorization_expires_at != original.authorization_expires_at
        or current.history[:len(original.history)] != original.history
    )


def compare_history(
    server: ServerSnapshot, endpoint: EndpointSnapshot, *, expected_journal: JournalIdentity,
    reference_time: datetime, max_age: timedelta, previous_endpoint: EndpointSnapshot | None = None,
) -> Comparison:
    """Compare supplied records using explicit capture time and an optional earlier baseline."""
    reference_time = _utc_time(reference_time)
    if type(max_age) is not timedelta or max_age <= timedelta(0):
        raise ValueError("snapshot age limit must be positive")
    if type(expected_journal) is not JournalIdentity:
        raise ValueError("expected journal identity is required")

    findings = set()
    for snapshot in (server, endpoint):
        if snapshot.availability is Availability.MISSING:
            findings.add(Finding.MISSING_RECORD)
        elif snapshot.availability is not Availability.PRESENT:
            findings.add(Finding.UNAVAILABLE_RECORD)
        if not timedelta(0) <= reference_time - snapshot.captured_at <= max_age:
            findings.add(Finding.STALE_SNAPSHOT)

    attempt = server.attempt
    observation = endpoint.observation
    server_identity_matches = attempt is None or AttemptReference(
        attempt.identity.action_id, attempt.identity.attempt_id, attempt.identity.device_id,
    ) == server.target
    journal_matches = endpoint.journal == expected_journal
    if (
        server.target != endpoint.target or not server_identity_matches
        or endpoint.target.device_id != expected_journal.device_id
        or endpoint.journal is not None and not journal_matches
        or observation is not None and observation.target != endpoint.target
        or attempt is not None and observation is not None and attempt.identity.credential_id != observation.credential_id
    ):
        findings.add(Finding.IDENTITY_MISMATCH)
    if endpoint.provenance is JournalProvenance.UNVERIFIED:
        findings.add(Finding.UNVERIFIED_PROVENANCE)
    if journal_matches and _restoration_concern(endpoint, previous_endpoint):
        findings.add(Finding.RESTORATION_CONCERN)
    chronology_inconsistent = (
        attempt is not None and (
            attempt.updated_at > server.captured_at
            or attempt.acknowledged_at is not None and attempt.acknowledged_at > server.captured_at
        )
        or observation is not None and observation.history[-1].at > endpoint.captured_at
        or any(record is not None and record.verified_at > server.captured_at
               for record in (server.adjudication, server.dispute))
    )
    if chronology_inconsistent:
        findings.add(Finding.STALE_SNAPSHOT)

    if attempt is not None and observation is not None and Finding.IDENTITY_MISMATCH not in findings:
        if (attempt.authorization_digest != observation.envelope_digest
                or attempt.authorization_expires_at != observation.authorization_expires_at):
            findings.add(Finding.AUTHORIZATION_MISMATCH)
        else:
            states = {event.state for event in observation.history}
            local_confirmed = JournalState.ACKNOWLEDGED in states
            server_acknowledged = attempt.acknowledged_at is not None
            if not chronology_inconsistent and (
                local_confirmed and not server_acknowledged and server.captured_at >= endpoint.captured_at
                or server_acknowledged and JournalState.ACK_PENDING not in states
                and endpoint.captured_at >= server.captured_at
            ):
                findings.add(Finding.CONTRADICTORY_OBSERVATIONS)
            else:
                uncertain = (
                    bool(findings) or local_confirmed != server_acknowledged
                    or attempt.state is AttemptState.UNKNOWN or server.dispute is not None
                    or observation.history[-1].state in {
                        JournalState.ACK_PENDING, JournalState.EXECUTING, JournalState.OUTCOME_RECORDED,
                        JournalState.REPORTED, JournalState.RECOVERY_REQUIRED,
                    }
                )
                findings.add(Finding.COMPATIBLE_UNCERTAIN if uncertain else Finding.COMPATIBLE)

    # A verified server record may be useful even if the journal is missing.
    return Comparison(
        tuple(finding for finding in Finding if finding in findings),
        server.availability, endpoint.availability, endpoint.provenance,
        server.adjudication if server_identity_matches else None,
        server.dispute if server_identity_matches else None,
    )
