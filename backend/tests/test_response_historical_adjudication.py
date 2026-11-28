"""Synthetic verification coverage with no operational adapter."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.adjudication import HistoricalAdjudicationService, HistoricalEvidence, VerifierIdentity
from app.response.authorization import OperatorPrincipal
from app.response.domain import Actor, ExecutionState
from app.response.execution_persistence import AttemptIdentity, AttemptState, ExecutionAttempt, OutcomeCode
from app.response.service import IdempotencyConflict, ResponseConflict, ResponseForbidden
from test_response_authorization import authenticated_principal
from test_response_service import NOW


@pytest.fixture
def historical(monkeypatch):
    identity = AttemptIdentity(*(uuid4() for _ in range(5)))
    reviewer, session, request = uuid4(), uuid4(), uuid4()
    principal = authenticated_principal(reviewer, "administrator", session_id=session)
    dispatch = NOW - timedelta(hours=2)
    attempt = ExecutionAttempt(
        identity=identity, state=AttemptState.UNKNOWN, created_at=dispatch, updated_at=dispatch + timedelta(minutes=2),
        lease_started_at=dispatch, lease_expires_at=dispatch + timedelta(minutes=2), dispatched_at=dispatch,
        authorization_expires_at=dispatch + timedelta(seconds=30), authorization_digest="a" * 64,
        acknowledged_at=None, completed_at=None, outcome_code=OutcomeCode.LEASE_EXPIRED,
    )
    repo = Mock()
    repo.operator.return_value = ("administrator", "active")
    repo.active_operator_session.return_value = True
    repo.get.return_value = SimpleNamespace(
        action_id=identity.action_id, device_id=identity.device_id, execution_state=ExecutionState.UNKNOWN,
    )
    repo.get_attempt.return_value = attempt
    repo.evidence_review_count.return_value = 1
    repo.adjudication.return_value = None
    repo.insert_adjudication.side_effect = lambda row: row
    repo.now.return_value = NOW
    active = []
    verifier_identity = VerifierIdentity(uuid4(), 1, 2)

    @contextmanager
    def transaction():
        active.append(True)
        try:
            yield None, repo
        finally:
            active.pop()

    def proof(binding):
        assert not active
        return HistoricalEvidence(
            binding, verifier_identity, (OutcomeCode.POSTCONDITION_VERIFIED,),
            dispatch + timedelta(seconds=2), dispatch + timedelta(seconds=10), NOW,
        )

    verifier = Mock(side_effect=proof)
    service = HistoricalAdjudicationService(verifier=verifier, verifier_identity=verifier_identity)
    monkeypatch.setattr(service, "_transaction", transaction)
    digest = "b" * 64

    def record(*, operator=principal, key=request, supplied_digest=digest):
        return service.record_adjudication(
            identity.action_id, identity.attempt_id, operator, request_id=key, evidence_digest=supplied_digest,
        )

    return SimpleNamespace(**locals())


@pytest.mark.parametrize("acknowledged", [False, True])
def test_historical_proof_is_separate_from_live_state_and_expired_lease(historical, acknowledged):
    w = historical
    attempt = replace(w.attempt, acknowledged_at=w.dispatch + timedelta(seconds=1)) if acknowledged else w.attempt
    w.repo.get_attempt.return_value = attempt
    record = w.record()
    assert record["authorization_digest"] == attempt.authorization_digest
    assert record["evidence_digest"] == w.digest and record["source_id"] == w.verifier_identity.source_id
    assert record["conclusion"] == "postcondition_verified" and record["decided_at"] == NOW
    assert w.verifier.call_args.args[0].attempt == attempt
    assert record["observed_to"] < attempt.lease_expires_at < record["verified_at"]
    w.repo.active_operator_session.assert_called_with(w.reviewer, w.session, 30 * 60)
    assert w.repo.active_operator_session.call_count == 2
    audit = w.repo.append_audit.call_args
    assert audit.args[1:5] == (Actor.ADMINISTRATOR, w.reviewer, "historical_adjudication_recorded", ExecutionState.UNKNOWN)
    assert audit.kwargs == {"attempt_id": attempt.identity.attempt_id, "audit_id": record["adjudication_id"]}
    w.repo.update_state.assert_not_called()
    w.repo.save_attempt.assert_not_called()


@pytest.mark.parametrize("invalid", [
    "missing", "boolean", "identity", "digest", "source", "verifier_version", "policy_version",
    "conflicting", "inconclusive", "naive", "stale", "future", "outside_lease", "outside_dispatch",
])
def test_invalid_or_unproven_historical_evidence_is_rejected(historical, invalid):
    w = historical

    def verify(binding):
        proof = w.proof(binding)
        changes = {
            "identity": {"binding": replace(binding, attempt=replace(
                binding.attempt, identity=replace(binding.attempt.identity, attempt_id=uuid4()),
            ))},
            "digest": {"binding": replace(binding, evidence_digest="c" * 64)},
            "source": {"verifier": replace(proof.verifier, source_id=uuid4())},
            "verifier_version": {"verifier": replace(proof.verifier, verifier_version=2)},
            "policy_version": {"verifier": replace(proof.verifier, policy_version=3)},
            "conflicting": {"conclusions": (OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.EXECUTION_FAILED)},
            "inconclusive": {"conclusions": (OutcomeCode.INCONCLUSIVE,)},
            "naive": {"verified_at": NOW.replace(tzinfo=None)},
            "stale": {"verified_at": NOW - timedelta(seconds=60)},
            "future": {"verified_at": NOW + timedelta(seconds=1)},
            "outside_lease": {"observed_to": w.attempt.lease_expires_at},
            "outside_dispatch": {"observed_from": w.dispatch - timedelta(seconds=1)},
        }
        if invalid == "missing":
            return None
        if invalid == "boolean":
            return True
        return replace(proof, **changes[invalid])

    w.verifier.side_effect = verify
    with pytest.raises(ResponseForbidden):
        w.record()
    w.repo.insert_adjudication.assert_not_called()
    w.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("change", ["demotion", "revocation", "review_count", "attempt", "confirmation_delay"])
def test_historical_adjudication_revalidates_after_verification(historical, change):
    w = historical

    def verify(binding):
        result = w.proof(binding)
        if change == "demotion":
            w.repo.operator.return_value = ("analyst", "active")
        elif change == "revocation":
            w.repo.active_operator_session.return_value = False
        elif change == "review_count":
            w.repo.evidence_review_count.return_value = 2
        elif change == "attempt":
            w.repo.get_attempt.return_value = replace(w.attempt, lease_expires_at=NOW)
        else:
            w.repo.now.return_value = NOW + timedelta(seconds=60)
        return result

    w.verifier.side_effect = verify
    with pytest.raises(ResponseConflict if change in {"review_count", "attempt"} else ResponseForbidden):
        w.record()
    w.repo.insert_adjudication.assert_not_called()
    w.repo.append_audit.assert_not_called()


def test_current_session_and_configured_verifier_required(historical, monkeypatch):
    w = historical
    unwired = HistoricalAdjudicationService()
    monkeypatch.setattr(unwired, "_transaction", w.transaction)
    with pytest.raises(ResponseForbidden, match="verification is unavailable"):
        unwired.record_adjudication(
            w.identity.action_id, w.identity.attempt_id, w.principal, request_id=w.request, evidence_digest=w.digest,
        )
    for operator in (
        OperatorPrincipal(w.reviewer), authenticated_principal(w.reviewer, "administrator"),
    ):
        with pytest.raises(ResponseForbidden):
            w.record(operator=operator)
    with pytest.raises(ValueError):
        w.record(supplied_digest="synthetic evidence reference")
    w.verifier.assert_not_called()
    w.repo.append_audit.assert_not_called()


def test_identical_adjudication_replays_without_verifier_or_duplicate_audit(historical):
    w = historical
    existing = w.record()
    w.repo.adjudication.return_value = existing
    assert w.record() is existing
    with pytest.raises(IdempotencyConflict):
        w.record(supplied_digest="c" * 64)
    with pytest.raises(ResponseConflict):
        w.record(key=uuid4())
    w.verifier.assert_called_once()
    w.repo.insert_adjudication.assert_called_once()
    w.repo.append_audit.assert_called_once()
