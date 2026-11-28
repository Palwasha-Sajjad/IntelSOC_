"""Synthetic record comparison. Fixtures contain no executable instructions."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from uuid import UUID

import pytest

from app.endpoint_agent.journal import JournalEvent, JournalState
from app.response.execution_persistence import AttemptIdentity, AttemptState, ExecutionAttempt, OutcomeCode
from app.response.reconciliation import (
    AttemptReference, Availability, EndpointSnapshot, Finding, JournalIdentity, JournalObservation,
    JournalProvenance, ServerSnapshot, VerifiedConclusion, compare_history,
)


NOW = datetime(2026, 1, 1, tzinfo=UTC)
ISSUED = NOW - timedelta(seconds=20)
EXPIRES = NOW + timedelta(seconds=10)
TARGET = AttemptReference(UUID(int=1), UUID(int=2), UUID(int=3))
CREDENTIAL = UUID(int=4)
JOURNAL = JournalIdentity(TARGET.device_id, "https://fixture.invalid", UUID(int=5))
ENVELOPE_DIGEST = "a" * 64
RECEIVED = JournalEvent(JournalState.RECEIVED, ISSUED)
PENDING = JournalEvent(JournalState.ACK_PENDING, ISSUED + timedelta(seconds=1))
ACK = JournalEvent(JournalState.ACKNOWLEDGED, ISSUED + timedelta(seconds=2))
EXECUTING = JournalEvent(JournalState.EXECUTING, ISSUED + timedelta(seconds=3))
OUTCOME = JournalEvent(JournalState.OUTCOME_RECORDED, ISSUED + timedelta(seconds=4), "EFFECT_UNVERIFIED")


@pytest.fixture
def records():
    attempt = ExecutionAttempt(
        AttemptIdentity(TARGET.action_id, TARGET.attempt_id, TARGET.device_id, CREDENTIAL, UUID(int=6)),
        AttemptState.DISPATCHED, ISSUED, ISSUED, ISSUED, EXPIRES, ISSUED, EXPIRES,
        ENVELOPE_DIGEST, None, None, None,
    )
    server = ServerSnapshot(TARGET, NOW, Availability.PRESENT, attempt)
    observation = JournalObservation(TARGET, CREDENTIAL, ENVELOPE_DIGEST, EXPIRES, (RECEIVED,))
    endpoint = EndpointSnapshot(
        TARGET, NOW, Availability.PRESENT, JOURNAL, JournalProvenance.CONTROLLED_CAPTURE, observation,
    )
    return server, endpoint


def compare(server, endpoint, *, previous=None):
    return compare_history(
        server, endpoint, expected_journal=JOURNAL, reference_time=NOW,
        max_age=timedelta(minutes=1), previous_endpoint=previous,
    )


def with_history(endpoint, *history):
    return replace(endpoint, observation=replace(endpoint.observation, history=history))


def with_ack(server):
    return replace(server, attempt=replace(
        server.attempt, state=AttemptState.EXECUTING, updated_at=ACK.at, acknowledged_at=ACK.at,
    ))


def test_compatible_records_are_deterministic_and_do_not_infer_an_outcome(records):
    server, endpoint = records
    result = compare(server, endpoint)
    assert result == compare(server, endpoint)
    assert result.findings == (Finding.COMPATIBLE,)
    assert result.adjudication is None and result.dispute is None


@pytest.mark.parametrize("side", ["server", "endpoint"])
@pytest.mark.parametrize("availability", [
    Availability.MISSING, Availability.UNAVAILABLE, Availability.UNREADABLE, Availability.INCONSISTENT,
])
def test_missing_is_distinct_from_unavailable_or_invalid(records, side, availability):
    server, endpoint = records
    if side == "server":
        server = replace(server, availability=availability, attempt=None)
    else:
        endpoint = replace(endpoint, availability=availability, observation=None)
    result = compare(server, endpoint)
    assert result.server_availability is server.availability
    assert result.endpoint_availability is endpoint.availability
    expected = Finding.MISSING_RECORD if availability is Availability.MISSING else Finding.UNAVAILABLE_RECORD
    assert result.findings == (expected,)


def test_unreadable_journal_does_not_require_an_observed_identity(records):
    server, endpoint = records
    assert compare(server, replace(
        endpoint, availability=Availability.UNREADABLE, journal=None, observation=None,
        provenance=JournalProvenance.UNVERIFIED,
    )).findings == (Finding.UNAVAILABLE_RECORD, Finding.UNVERIFIED_PROVENANCE)
    with pytest.raises(ValueError):
        replace(endpoint, availability=Availability.MISSING, journal=None, observation=None)


@pytest.mark.parametrize("field", ["action_id", "attempt_id", "device_id", "credential_id", "origin", "instance_id"])
def test_records_cannot_match_using_partial_historical_identity(records, field):
    server, endpoint = records
    if field in {"origin", "instance_id"}:
        value = "https://different.invalid" if field == "origin" else UUID(int=7)
        endpoint = replace(endpoint, journal=replace(endpoint.journal, **{field: value}))
    elif field == "credential_id":
        endpoint = replace(endpoint, observation=replace(endpoint.observation, credential_id=UUID(int=7)))
    else:
        reference = replace(endpoint.observation.target, **{field: UUID(int=7)})
        endpoint = replace(endpoint, observation=replace(endpoint.observation, target=reference))
    assert compare(server, endpoint).findings == (Finding.IDENTITY_MISMATCH,)


def test_server_row_must_match_requested_scope_even_when_endpoint_is_missing(records):
    server, endpoint = records
    wrong_target = replace(server.target, action_id=UUID(int=17))
    server = replace(server, target=wrong_target, adjudication=VerifiedConclusion(
        wrong_target, UUID(int=15), OutcomeCode.POSTCONDITION_VERIFIED, NOW, UUID(int=10),
    ))
    endpoint = replace(endpoint, target=server.target, availability=Availability.MISSING, observation=None)
    result = compare(server, endpoint)
    assert result.findings == (Finding.MISSING_RECORD, Finding.IDENTITY_MISMATCH)
    assert result.adjudication is None


@pytest.mark.parametrize("changes", [
    {"authorization_digest": "b" * 64},
    {"authorization_digest": None, "authorization_expires_at": None, "dispatched_at": None,
     "state": AttemptState.RESERVED},
    {"authorization_expires_at": EXPIRES - timedelta(seconds=1)},
])
def test_digest_and_signed_expiry_must_match(records, changes):
    server, endpoint = records
    server = replace(server, attempt=replace(server.attempt, **changes))
    assert compare(server, endpoint).findings == (Finding.AUTHORIZATION_MISMATCH,)


def test_unverified_capture_provenance_is_explicit_even_with_matching_digest(records):
    server, endpoint = records
    endpoint = replace(endpoint, provenance=JournalProvenance.UNVERIFIED)
    result = compare(server, endpoint)
    assert result.findings == (Finding.COMPATIBLE_UNCERTAIN, Finding.UNVERIFIED_PROVENANCE)
    assert result.endpoint_provenance is JournalProvenance.UNVERIFIED


@pytest.mark.parametrize("seconds", [-61, 1])
def test_stale_or_future_capture_does_not_hide_agreement(records, seconds):
    server, endpoint = records
    endpoint = replace(endpoint, captured_at=NOW + timedelta(seconds=seconds))
    assert compare(server, endpoint).findings == (Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT)


def test_observation_newer_than_capture_is_flagged(records):
    server, endpoint = records
    endpoint = replace(with_history(endpoint, RECEIVED, PENDING, ACK), captured_at=PENDING.at)
    assert compare(with_ack(server), endpoint).findings == (Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT)


@pytest.mark.parametrize("newer", ["server", "endpoint"])
def test_acknowledgement_contradictions_require_comparable_capture_order(records, newer):
    server, endpoint = records
    if newer == "server":
        endpoint = with_history(endpoint, RECEIVED, PENDING, ACK)
        older = replace(server, captured_at=PENDING.at)
        before, after = (older, endpoint), (server, endpoint)
    else:
        server = with_ack(server)
        older = replace(endpoint, captured_at=PENDING.at)
        before, after = (server, older), (server, endpoint)
    assert compare(*before).findings == (Finding.COMPATIBLE_UNCERTAIN,)
    assert compare(*after).findings == (Finding.CONTRADICTORY_OBSERVATIONS,)


def test_lost_acknowledgement_response_and_unverified_observation_remain_uncertain(records):
    server, endpoint = records
    server = with_ack(server)
    assert compare(server, with_history(endpoint, RECEIVED, PENDING)).findings == (Finding.COMPATIBLE_UNCERTAIN,)

    server = replace(server, attempt=replace(
        server.attempt, state=AttemptState.UNKNOWN, outcome_code=OutcomeCode.INCONCLUSIVE, updated_at=OUTCOME.at,
    ))
    endpoint = with_history(endpoint, RECEIVED, PENDING, ACK, EXECUTING, OUTCOME)
    assert compare(server, endpoint).findings == (Finding.COMPATIBLE_UNCERTAIN,)
    assert compare(server, endpoint).adjudication is None


@pytest.mark.parametrize("change", ["older_capture", "missing", "shorter_history", "divergence"])
def test_prior_controlled_capture_detects_possible_restore(records, change):
    server, endpoint = records
    previous = with_history(endpoint, RECEIVED, PENDING)
    if change == "older_capture":
        endpoint = replace(previous, captured_at=NOW - timedelta(seconds=1))
    elif change == "missing":
        endpoint = replace(endpoint, availability=Availability.MISSING, observation=None)
    elif change == "divergence":
        endpoint = with_history(endpoint, RECEIVED, replace(PENDING, at=PENDING.at + timedelta(seconds=1)))
    result = compare(server, endpoint, previous=previous)
    assert Finding.RESTORATION_CONCERN in result.findings
    assert Finding.COMPATIBLE not in result.findings


def test_normal_append_and_unverified_baseline_do_not_imply_restore(records):
    server, endpoint = records
    advanced = with_history(endpoint, RECEIVED, PENDING, ACK)
    assert compare(with_ack(server), advanced, previous=endpoint).findings == (Finding.COMPATIBLE,)
    previous = replace(advanced, provenance=JournalProvenance.UNVERIFIED)
    assert compare(server, endpoint, previous=previous).findings == (Finding.COMPATIBLE,)


def test_verified_conclusion_and_dispute_remain_separate_from_execution(records):
    server, endpoint = records
    adjudication = VerifiedConclusion(TARGET, UUID(int=7), OutcomeCode.POSTCONDITION_VERIFIED, NOW, UUID(int=10))
    dispute = VerifiedConclusion(TARGET, UUID(int=8), OutcomeCode.EXECUTION_FAILED, NOW, UUID(int=11), UUID(int=7))
    server = replace(server, attempt=replace(
        server.attempt, state=AttemptState.UNKNOWN, outcome_code=OutcomeCode.INCONCLUSIVE,
    ), adjudication=adjudication)
    endpoint = replace(endpoint, availability=Availability.MISSING, observation=None)
    result = compare(server, endpoint)
    assert result.findings == (Finding.MISSING_RECORD,)
    assert result.adjudication == adjudication and result.dispute is None

    disputed = compare(replace(server, dispute=dispute), endpoint)
    assert disputed.findings == result.findings
    assert disputed.adjudication == adjudication and disputed.dispute == dispute
    assert server.attempt.state is AttemptState.UNKNOWN
    assert server.attempt.outcome_code is OutcomeCode.INCONCLUSIVE


def test_verified_history_requires_exact_attempt_and_adjudication_links(records):
    server, _ = records
    adjudication = VerifiedConclusion(TARGET, UUID(int=7), OutcomeCode.POSTCONDITION_VERIFIED, NOW, UUID(int=10))
    dispute = VerifiedConclusion(TARGET, UUID(int=8), OutcomeCode.EXECUTION_FAILED, NOW, UUID(int=11), UUID(int=7))
    foreign_target = replace(TARGET, attempt_id=UUID(int=12))
    with pytest.raises(ValueError):
        replace(server, adjudication=replace(adjudication, target=foreign_target))
    with pytest.raises(ValueError):
        replace(server, adjudication=adjudication, dispute=replace(dispute, disputes_id=UUID(int=12)))


@pytest.mark.parametrize("changes", [
    {"history": [RECEIVED]},
    {"history": (PENDING,)},
    {"history": (RECEIVED, ACK)},
    {"history": (RECEIVED, replace(PENDING, at=EXPIRES))},
    {"history": (RECEIVED, replace(PENDING, code="unexpected"))},
    {"history": (RECEIVED,) * 8},
    {"envelope_digest": "A" * 64},
])
def test_invalid_history_is_rejected_without_coercion(records, changes):
    _, endpoint = records
    with pytest.raises(ValueError):
        replace(endpoint.observation, **changes)


def test_snapshot_requires_consistent_availability_and_timestamps(records):
    server, endpoint = records
    with pytest.raises(ValueError):
        replace(server, attempt=None)
    with pytest.raises(ValueError):
        replace(endpoint, availability=Availability.MISSING)
    with pytest.raises(ValueError):
        replace(endpoint, captured_at=NOW.replace(tzinfo=None))
    with pytest.raises(ValueError):
        compare_history(server, endpoint, expected_journal=JOURNAL, reference_time=NOW, max_age=timedelta(0))


class RepeatedHour(tzinfo):
    """Synthetic fallback offsets without a dependency on host timezone data."""

    def utcoffset(self, value):
        return timedelta(hours=-5 if value.fold else -4)

    def dst(self, value):
        return timedelta(0 if value.fold else 1)


FALLBACK = RepeatedHour()


def compare_at(server, endpoint, reference_time, *, previous=None):
    return compare_history(
        server, endpoint, expected_journal=JOURNAL, reference_time=reference_time,
        max_age=timedelta(minutes=1), previous_endpoint=previous,
    )


def test_fallback_separates_an_hour_old_capture_from_the_repeated_reference_time(records):
    server, endpoint = records
    earlier = datetime(2026, 11, 1, 1, 10, tzinfo=FALLBACK)
    later = earlier.replace(fold=1)
    server = replace(server, captured_at=earlier)
    endpoint = replace(endpoint, captured_at=earlier)
    result = compare_at(server, endpoint, later)
    assert result.findings == (Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT)
    assert compare_at(server, endpoint, later, previous=replace(endpoint, captured_at=later)).findings == (
        Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT, Finding.RESTORATION_CONCERN,
    )
    assert compare_at(server, endpoint, later) == result


def test_fallback_does_not_hide_future_capture(records):
    server, endpoint = records
    earlier = datetime(2026, 11, 1, 1, 10, tzinfo=FALLBACK)
    server = replace(server, captured_at=earlier)
    endpoint = replace(endpoint, captured_at=earlier.replace(fold=1))
    assert compare_at(server, endpoint, earlier).findings == (Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT)


@pytest.mark.parametrize("age,expected", [(60, (Finding.COMPATIBLE,)),
                                          (61, (Finding.COMPATIBLE_UNCERTAIN, Finding.STALE_SNAPSHOT))])
def test_freshness_boundary_uses_absolute_elapsed_time(records, age, expected):
    server, endpoint = records
    alternate_offset = timezone(timedelta(hours=5, minutes=45))
    reference = (NOW + timedelta(seconds=age)).astimezone(alternate_offset)
    assert compare_at(server, endpoint, reference).findings == expected


def test_fallback_distinguishes_expiries_and_accepts_equivalent_offsets(records):
    server, endpoint = records
    expiry = datetime(2026, 11, 1, 1, 10, tzinfo=FALLBACK)
    issue_time = expiry.astimezone(UTC) - timedelta(seconds=30)
    later = expiry.replace(fold=1)
    server = replace(server, captured_at=expiry, attempt=replace(
        server.attempt, created_at=issue_time, dispatched_at=issue_time, updated_at=issue_time,
        lease_started_at=issue_time, lease_expires_at=expiry, authorization_expires_at=expiry,
    ))
    endpoint = replace(endpoint, captured_at=expiry, observation=replace(
        endpoint.observation, history=(replace(RECEIVED, at=issue_time),), authorization_expires_at=later,
    ))
    assert compare_at(server, endpoint, expiry).findings == (Finding.AUTHORIZATION_MISMATCH,)

    other_offset = timezone(timedelta(hours=5, minutes=45))
    equivalent = replace(endpoint, observation=replace(
        endpoint.observation, authorization_expires_at=expiry.astimezone(other_offset),
    ))
    previous = replace(equivalent, observation=replace(
        equivalent.observation, authorization_expires_at=expiry,
        history=(replace(RECEIVED, at=issue_time.astimezone(other_offset)),),
    ))
    assert compare_at(server, equivalent, expiry, previous=previous).findings == (Finding.COMPATIBLE,)


def test_journal_ordering_and_restoration_use_absolute_instants_at_fallback(records):
    server, endpoint = records
    before = datetime(2026, 11, 1, 1, 59, 59, tzinfo=FALLBACK)
    after = datetime(2026, 11, 1, 1, 0, tzinfo=FALLBACK, fold=1)
    expiry = after.astimezone(UTC) + timedelta(seconds=10)
    observation = replace(
        endpoint.observation, authorization_expires_at=expiry,
        history=(replace(RECEIVED, at=before), replace(PENDING, at=after)),
    )
    assert observation.history[1].at - observation.history[0].at == timedelta(seconds=1)
    with pytest.raises(ValueError, match="event sequence"):
        replace(observation, history=(replace(RECEIVED, at=after), replace(PENDING, at=before)))

    repeated = after.replace(minute=10)
    current = replace(observation, authorization_expires_at=expiry + timedelta(minutes=11),
                      history=(replace(RECEIVED, at=repeated),))
    original = replace(current, history=(replace(RECEIVED, at=repeated.replace(fold=0)),))
    server = replace(server, captured_at=repeated)
    snapshot = replace(endpoint, captured_at=repeated, observation=current)
    previous = replace(snapshot, observation=original)
    assert Finding.RESTORATION_CONCERN in compare_at(server, snapshot, repeated, previous=previous).findings


@pytest.mark.parametrize("changes", [
    {"dispatched_at": None},
    {"dispatched_at": None, "authorization_digest": None, "authorization_expires_at": None},
    {"authorization_digest": None},
    {"authorization_expires_at": None},
    {"authorization_expires_at": ISSUED},
    {"authorization_expires_at": EXPIRES + timedelta(seconds=1)},
    {"acknowledged_at": ISSUED},
    {"completed_at": ISSUED},
    {"lease_started_at": ISSUED.replace(tzinfo=None)},
    {"lease_expires_at": ISSUED},
    {"state": AttemptState.RESERVED},
    {"state": AttemptState.ABANDONED, "dispatched_at": None, "authorization_digest": None,
     "authorization_expires_at": None, "outcome_code": OutcomeCode.LEASE_EXPIRED},
    {"state": AttemptState.EXECUTING},
    {"state": AttemptState.UNKNOWN, "outcome_code": OutcomeCode.EXECUTION_FAILED},
    {"state": AttemptState.UNKNOWN, "outcome_code": "lease_expired"},
    {"state": AttemptState.SUCCEEDED, "acknowledged_at": ISSUED, "outcome_code": OutcomeCode.POSTCONDITION_VERIFIED},
    {"state": AttemptState.NO_OP, "acknowledged_at": ISSUED, "completed_at": ISSUED,
     "outcome_code": OutcomeCode.POSTCONDITION_VERIFIED},
    {"state": AttemptState.FAILED, "acknowledged_at": ISSUED, "completed_at": ISSUED,
     "outcome_code": None},
])
def test_historical_attempt_boundary_rejects_inconsistent_fields(records, changes):
    server, _ = records
    with pytest.raises(ValueError, match="historical"):
        replace(server, attempt=replace(server.attempt, **changes))


@pytest.mark.parametrize("outcome", [OutcomeCode.LEASE_EXPIRED, OutcomeCode.INCONCLUSIVE])
def test_unknown_attempt_without_acknowledgement_remains_compatible_uncertain(records, outcome):
    server, endpoint = records
    server = replace(server, attempt=replace(server.attempt, state=AttemptState.UNKNOWN, outcome_code=outcome))
    assert server.attempt.acknowledged_at is None and server.attempt.completed_at is None
    assert compare(server, endpoint).findings == (Finding.COMPATIBLE_UNCERTAIN,)
