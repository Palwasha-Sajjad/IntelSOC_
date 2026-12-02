"""Internal lifecycle verification with isolated storage and agent authentication."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from app.response.action_signing_keys import ActionSigningKey, TrustedActionKeys, _encode_base64url
from app.response.agent_service import AgentPrincipal
from app.response.agent_secrets import CREDENTIAL_PREFIX, generate_agent_secret
from app.response.domain import Actor, ExecutionState, ProtectedTargets
from app.response.dispatch import ResponseDispatchService
from app.response.execution import ResponseExecutionService, VerifiedOutcome
from app.response.execution_persistence import AttemptIdentity, AttemptState, ExecutionAttempt, OutcomeCode
from app.response.service import ResponseConflict, ResponseForbidden, ResponseStorageError

from test_response_agent import agent
from test_response_service import NOW, setup


def ephemeral_dispatch_key():
    private_key = Ed25519PrivateKey.generate()
    public = _encode_base64url(private_key.public_key().public_bytes_raw())
    signing_key = ActionSigningKey(_encode_base64url(private_key.private_bytes_raw()), public)
    return signing_key, TrustedActionKeys({signing_key.key_id: public})


@pytest.fixture
def execution(setup, agent, monkeypatch):
    setup.repo.operator.return_value = ("administrator", "active")
    action_request = replace(setup.request, device_id=agent.device)
    approved = setup.service.create_manual(action_request, setup.principal, directly_authorized=True)
    queued = replace(approved, execution_state=ExecutionState.QUEUED)
    verifier = Mock(return_value=None)
    signing_key, trusted_keys = ephemeral_dispatch_key()
    service = ResponseDispatchService(signing_key=signing_key, outcome_verifier=verifier)
    monkeypatch.setattr(service, "_transaction", setup.service._transaction)
    principal = agent.service.authenticate(agent.credential, source_ip=None)
    identity = AttemptIdentity(queued.action_id, uuid4(), agent.device, agent.credential_id, uuid4())
    repo = setup.repo
    state = SimpleNamespace(action=queued, attempts={})
    repo.get.side_effect = lambda *_args, **_kwargs: state.action
    repo.get_attempt.side_effect = lambda _, attempt: state.attempts.get(attempt)
    repo.execution_approval.return_value = {
        "decision": "approved", "actor_type": "administrator",
        "actor_user_id": setup.principal.user_id, "decided_at": NOW, "authorization_policy_revision": 1,
    }
    repo.execution_readiness.return_value = {"last_heartbeat_at": NOW, "reported_capabilities": ["scan_endpoint"]}
    repo.ssh_blocks_legacy_execution.return_value = False
    repo.credential.return_value = {"status": "active"}

    def insert(ref, now, expiry):
        if any(row.state in {AttemptState.RESERVED, AttemptState.DISPATCHED, AttemptState.EXECUTING, AttemptState.UNKNOWN}
               for row in state.attempts.values()):
            return None
        result = ExecutionAttempt(ref, AttemptState.RESERVED, now, now, now, expiry, None, None, None, None, None, None)
        state.attempts[ref.attempt_id] = result
        return result

    def update_action(action, target, now):
        state.action = replace(action, execution_state=target, updated_at=now)
        return state.action

    def save(attempt):
        state.attempts[attempt.identity.attempt_id] = attempt
        return attempt

    repo.insert_attempt.side_effect = insert
    repo.update_state.side_effect = update_action
    repo.save_attempt.side_effect = save
    repo.reset_mock()

    def reserve(*, lease_seconds=45):
        return service.reserve(identity, lease_seconds=lease_seconds)

    def issue():
        service.dispatch(identity)
        return state.attempts[identity.attempt_id]

    def proof(outcome):
        verifier.return_value = outcome
        return service.verify_reported_outcome(identity, principal, outcome)

    def start():
        reserve()
        issue()
        return service.acknowledge(identity, principal)

    return SimpleNamespace(**locals())


def test_reservation_preserves_queued_state_and_is_idempotent(execution):
    r = execution
    result = r.reserve()
    assert r.reserve() == result and result.state is AttemptState.RESERVED
    assert result.identity == r.identity and result.lease_started_at == result.created_at == NOW
    assert result.lease_expires_at == NOW + timedelta(seconds=45)
    assert r.state.action.execution_state is ExecutionState.QUEUED
    assert result.dispatched_at is result.acknowledged_at is None
    r.repo.update_state.assert_not_called()
    r.repo.insert_attempt.assert_called_once()
    r.repo.append_audit.assert_called_once_with(
        r.queued, Actor.SERVICE, None, "execution_reserved", ExecutionState.QUEUED, NOW,
        attempt_id=r.identity.attempt_id,
    )
    r.repo.credential.assert_called_with(r.identity.device_id, r.identity.credential_id)


@pytest.mark.parametrize("seconds", [True, 0, -1, 301, 1.5, "30"])
def test_reservation_rejects_invalid_lease_before_storage(execution, seconds):
    with pytest.raises(ValueError):
        execution.reserve(lease_seconds=seconds)
    assert not execution.repo.method_calls


@pytest.mark.parametrize("case", [
    "approved", "cancelled", "deadline", "missing_approval", "not_approved", "cross_device",
    "inactive", "wrong_credential", "revoked", "superseded", "absent_heartbeat", "stale_heartbeat",
    "incompatible", "automatic", "protected", "bad_target", "detached_evidence", "stale_analyst_approval",
])
def test_reservation_checks_database_authority(execution, case):
    r = execution
    if case in {"approved", "cancelled"}:
        r.state.action = replace(r.queued, execution_state=ExecutionState(case.upper()))
    elif case == "deadline":
        r.state.action = replace(r.queued, execution_deadline=NOW)
    elif case == "missing_approval":
        r.repo.execution_approval.return_value = None
    elif case == "not_approved":
        r.repo.execution_approval.return_value["decision"] = "rejected"
    elif case == "cross_device":
        r.state.action = replace(r.queued, device_id=uuid4())
    elif case == "inactive":
        r.repo.device.return_value = replace(r.repo.device.return_value, status="disabled")
    elif case == "wrong_credential":
        r.repo.credential.return_value = None
    elif case in {"revoked", "superseded"}:
        r.repo.credential.return_value["status"] = case
    elif case == "absent_heartbeat":
        r.repo.execution_readiness.return_value = None
    elif case == "stale_heartbeat":
        r.repo.execution_readiness.return_value["last_heartbeat_at"] -= timedelta(seconds=91)
    elif case == "incompatible":
        r.repo.execution_readiness.return_value["reported_capabilities"] = ["block_ip"]
    elif case == "automatic":
        from app.response.domain import AuthorizationMode
        r.state.action = replace(r.queued, authorization_mode=AuthorizationMode.AUTOMATIC)
    elif case == "protected":
        r.service._protected_targets = ProtectedTargets(devices=frozenset({r.identity.device_id}))
    elif case == "bad_target":
        r.state.action = replace(r.queued, target_key="scan:unexpected")
    elif case == "detached_evidence":
        r.repo.evidence_matches.return_value = False
    else:
        r.repo.execution_approval.return_value.update({"actor_type": "analyst", "authorization_policy_revision": 2})
    with pytest.raises((ResponseForbidden, ResponseConflict)):
        r.reserve()
    r.repo.insert_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


def test_competing_or_incorrect_owner_cannot_use_reserved_attempt(execution):
    r = execution
    r.reserve()
    with pytest.raises(ResponseConflict):
        r.service.reserve(replace(r.identity, attempt_id=uuid4(), owner_id=uuid4()), lease_seconds=45)
    alien = replace(r.identity, owner_id=uuid4())
    with pytest.raises(ResponseConflict):
        r.service.renew(alien, lease_seconds=60)
    r.repo.save_attempt.assert_not_called()


def test_leases_extend_from_database_clock_and_never_shorten(execution):
    r = execution
    initial = r.reserve()
    r.repo.now.return_value = NOW + timedelta(seconds=10)
    assert r.service.renew(r.identity, lease_seconds=1) == initial
    renewal = r.service.renew(r.identity, lease_seconds=300)
    assert renewal.created_at == NOW
    assert renewal.lease_started_at == NOW + timedelta(seconds=10)
    assert renewal.lease_expires_at == NOW + timedelta(seconds=310)
    r.repo.now.return_value = renewal.lease_expires_at
    with pytest.raises(ResponseConflict):
        r.service.renew(r.identity, lease_seconds=60)


def test_reservation_expiry_at_boundary_allows_fresh_claim(execution):
    r = execution
    initial = r.reserve()
    r.repo.now.return_value = initial.lease_expires_at - timedelta(microseconds=1)
    with pytest.raises(ResponseConflict):
        r.service.expire_lease(r.identity.action_id, r.identity.attempt_id)
    r.repo.now.return_value = initial.lease_expires_at
    for operation in (r.reserve, r.issue):
        with pytest.raises(ResponseConflict):
            operation()
    abandoned = r.service.expire_lease(r.identity.action_id, r.identity.attempt_id)
    assert abandoned.state is AttemptState.ABANDONED and abandoned.outcome_code is OutcomeCode.LEASE_EXPIRED
    assert r.state.action.execution_state is ExecutionState.QUEUED
    new = replace(r.identity, attempt_id=uuid4(), owner_id=uuid4())
    assert r.service.reserve(new, lease_seconds=1).identity == new


@pytest.mark.parametrize("outcome,state", [
    (OutcomeCode.POSTCONDITION_VERIFIED, ExecutionState.SUCCEEDED),
    (OutcomeCode.ALREADY_SATISFIED, ExecutionState.NO_OP),
    (OutcomeCode.EXECUTION_FAILED, ExecutionState.FAILED),
])
def test_ordered_lifecycle_and_idempotent_authenticated_outcomes(execution, outcome, state):
    r = execution
    r.reserve()
    with pytest.raises(ResponseConflict):
        r.service.acknowledge(r.identity, r.principal)
    issued = r.issue()
    assert issued.state is AttemptState.DISPATCHED and issued.acknowledged_at is None
    assert r.state.action.execution_state is ExecutionState.DISPATCHED
    with pytest.raises(ResponseConflict):
        r.issue()
    with pytest.raises(ResponseConflict):
        r.service.report_outcome(r.identity, r.principal, outcome)
    started = r.service.acknowledge(r.identity, r.principal)
    assert started.state is AttemptState.EXECUTING and started.completed_at is None
    assert r.service.acknowledge(r.identity, r.principal) == started
    assert r.service.report_outcome(r.identity, r.principal, outcome) == started
    with pytest.raises(ResponseForbidden):
        r.service.finalize_outcome(r.identity, r.principal, outcome, verification=False)
    proof = r.proof(outcome)
    completed = r.service.finalize_outcome(r.identity, r.principal, outcome, verification=proof)
    assert r.state.action.execution_state is state and completed.state.value == state.value
    assert r.service.finalize_outcome(r.identity, r.principal, outcome, verification=proof) == completed
    assert r.service.acknowledge(r.identity, r.principal) == completed
    with pytest.raises(ResponseConflict):
        r.service.report_outcome(r.identity, r.principal, OutcomeCode.INCONCLUSIVE)
    assert r.repo.append_audit.call_count == 4


@pytest.mark.parametrize("started", [False, True])
def test_expired_delivered_execution_stays_unknown_and_unclaimable(execution, started):
    r = execution
    initial = r.reserve()
    r.issue()
    if started:
        r.service.acknowledge(r.identity, r.principal)
    r.repo.now.return_value = initial.lease_expires_at
    unknown = r.service.expire_lease(r.identity.action_id, r.identity.attempt_id)
    assert unknown.state is AttemptState.UNKNOWN and unknown.dispatched_at == NOW
    assert (unknown.acknowledged_at is not None) is started
    assert r.state.action.execution_state is ExecutionState.UNKNOWN
    assert r.service.expire_lease(r.identity.action_id, r.identity.attempt_id) == unknown
    with pytest.raises(ResponseConflict):
        r.service.reserve(replace(r.identity, attempt_id=uuid4()), lease_seconds=30)


def test_inconclusive_result_preserves_attempt_without_fabricating_completion(execution):
    r = execution
    r.reserve()
    r.issue()
    result = r.service.report_outcome(r.identity, r.principal, OutcomeCode.INCONCLUSIVE)
    assert result.completed_at is None and result.state is AttemptState.UNKNOWN
    assert r.service.report_outcome(r.identity, r.principal, OutcomeCode.INCONCLUSIVE) == result


def test_agent_identity_and_current_binding_rechecked_during_acknowledgement(execution):
    r = execution
    r.reserve()
    r.issue()
    r.repo.reset_mock()
    with pytest.raises(ResponseForbidden):
        r.service.acknowledge(r.identity, AgentPrincipal(r.identity.device_id, r.identity.credential_id))
    with pytest.raises(ResponseForbidden):
        r.service.acknowledge(replace(r.identity, device_id=uuid4()), r.principal)
    assert not r.repo.method_calls
    r.repo.credential.return_value = {"status": "superseded"}
    with pytest.raises(ResponseForbidden):
        r.service.acknowledge(r.identity, r.principal)
    r.repo.save_attempt.assert_not_called()


def test_issuance_rechecks_readiness_deadline_and_expiry_bounds(execution):
    r = execution
    r.reserve()
    r.state.action = replace(r.queued, execution_deadline=NOW)
    with pytest.raises(ResponseConflict):
        r.issue()
    r.state.action = r.queued
    r.repo.execution_readiness.return_value = None
    with pytest.raises(ResponseConflict):
        r.issue()
    assert r.state.action.execution_state is ExecutionState.QUEUED
    r.repo.save_attempt.assert_not_called()


def test_result_metadata_rejects_unbounded_or_secret_strings(execution):
    r = execution
    _, secret = generate_agent_secret(CREDENTIAL_PREFIX)
    with pytest.raises(ValueError) as caught:
        r.service.report_outcome(r.identity, r.principal, secret)
    assert secret not in str(caught.value)
    with pytest.raises(TypeError) as caught:
        r.service.dispatch(r.identity, authorization_digest=secret)
    assert secret not in str(caught.value)
    assert not r.repo.method_calls


def test_reservation_audit_failure_propagates(execution):
    r = execution
    r.repo.append_audit.side_effect = ResponseStorageError("synthetic failure")
    with pytest.raises(ResponseStorageError):
        r.reserve()



DEFINITIVE = OutcomeCode.POSTCONDITION_VERIFIED


@pytest.mark.parametrize("outcome", [
    OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.ALREADY_SATISFIED, OutcomeCode.EXECUTION_FAILED,
])
def test_raw_reports_and_the_original_boolean_cannot_finalize(execution, outcome):
    r = execution
    started = r.start()
    r.repo.reset_mock()
    with pytest.raises(TypeError):
        r.service.report_outcome(r.identity, r.principal, outcome, verified=True)
    with pytest.raises(ResponseForbidden):
        r.service.finalize_outcome(r.identity, r.principal, outcome, verification=True)
    assert r.service.report_outcome(r.identity, r.principal, outcome) == started
    assert r.state.action.execution_state is ExecutionState.EXECUTING
    r.verifier.assert_not_called()
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("supplied", ["object", "copied-fields", "dictionary", "other-service"])
def test_untrusted_verification_context_rejected_before_transaction(execution, supplied):
    r = execution
    r.start()
    trusted = r.proof(DEFINITIVE)
    if supplied == "object":
        context = object()
    elif supplied == "copied-fields":
        context = VerifiedOutcome(trusted.binding, trusted.checked_at, trusted.expires_at)
    elif supplied == "dictionary":
        context = vars(trusted).copy()
    else:
        other = ResponseExecutionService(outcome_verifier=r.verifier)
        other._transaction = r.service._transaction
        context = other.verify_reported_outcome(r.identity, r.principal, DEFINITIVE)
    r.repo.reset_mock()
    with pytest.raises(ResponseForbidden):
        r.service.finalize_outcome(r.identity, r.principal, DEFINITIVE, verification=context)
    assert not r.repo.method_calls


@pytest.mark.parametrize("behavior", ["missing", "denies", "boolean", "different-outcome", "error"])
def test_missing_and_invalid_independent_verification_fail_closed(execution, behavior):
    r = execution
    r.start()
    r.repo.reset_mock()
    if behavior == "missing":
        r.service._outcome_verifier = None
    elif behavior == "boolean":
        r.verifier.return_value = True
    elif behavior == "different-outcome":
        r.verifier.return_value = OutcomeCode.EXECUTION_FAILED
    elif behavior == "error":
        _, secret = generate_agent_secret(CREDENTIAL_PREFIX)
        r.verifier.side_effect = RuntimeError(secret)
    with pytest.raises(ResponseForbidden) as caught:
        r.service.verify_reported_outcome(r.identity, r.principal, DEFINITIVE)
    if behavior == "error":
        assert secret not in str(caught.value)
    if behavior == "missing":
        assert not r.repo.method_calls
    r.repo.update_state.assert_not_called()
    r.repo.append_audit.assert_not_called()


def test_independent_verifier_runs_outside_transaction_and_receives_only_safe_bound_fields(execution, monkeypatch):
    r = execution
    started = r.start()
    original = r.service._transaction
    open_transaction = False

    @contextmanager
    def track_transaction():
        nonlocal open_transaction
        with original() as transaction:
            open_transaction = True
            try:
                yield transaction
            finally:
                open_transaction = False

    def check(binding):
        assert not open_transaction
        assert binding.identity == r.identity and binding.outcome is DEFINITIVE
        assert binding.authorization_digest == started.authorization_digest
        assert binding.dispatched_at == started.dispatched_at and binding.acknowledged_at == started.acknowledged_at
        assert r.agent.credential not in repr(binding)
        return DEFINITIVE

    monkeypatch.setattr(r.service, "_transaction", track_transaction)
    r.verifier.side_effect = check
    proof = r.service.verify_reported_outcome(r.identity, r.principal, DEFINITIVE)
    assert r.service.finalize_outcome(r.identity, r.principal, DEFINITIVE, verification=proof).state == "SUCCEEDED"


@pytest.mark.parametrize("change", ["action", "attempt", "device", "credential", "owner", "outcome", "authorization"])
def test_trusted_verification_is_bound_to_authoritative_attempt(execution, change):
    r = execution
    started = r.start()
    proof = r.proof(DEFINITIVE)
    ref, outcome = r.identity, DEFINITIVE
    if change in {"action", "attempt", "owner"}:
        ref = replace(ref, **{f"{change}_id": uuid4()})
        r.state.action = replace(r.state.action, action_id=ref.action_id)
        r.state.attempts[ref.attempt_id] = replace(started, identity=ref)
    elif change in {"device", "credential"}:
        ref = replace(ref, **{f"{change}_id": uuid4()})
    elif change == "outcome":
        outcome = OutcomeCode.EXECUTION_FAILED
    else:
        r.state.attempts[ref.attempt_id] = replace(started, authorization_digest="b" * 64)
    r.repo.reset_mock()
    with pytest.raises(ResponseForbidden):
        r.service.finalize_outcome(ref, r.principal, outcome, verification=proof)
    r.repo.save_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("change", ["revoked", "replaced", "disabled", "expired", "stale", "wrong_state"])
def test_finalization_rechecks_database_after_verification(execution, change):
    r = execution
    r.reserve(lease_seconds=120)
    r.issue()
    started = r.service.acknowledge(r.identity, r.principal)
    proof = r.proof(DEFINITIVE)
    if change in {"revoked", "replaced"}:
        r.repo.credential.return_value["status"] = {"revoked": "revoked", "replaced": "superseded"}[change]
    elif change == "disabled":
        r.repo.device.return_value = replace(r.repo.device.return_value, status="disabled")
    elif change == "expired":
        r.repo.now.return_value = started.lease_expires_at
    elif change == "stale":
        r.repo.now.return_value = proof.expires_at
        assert proof.expires_at < started.lease_expires_at
    else:
        r.state.action = replace(r.state.action, execution_state=ExecutionState.UNKNOWN)
    r.repo.reset_mock()
    with pytest.raises((ResponseForbidden, ResponseConflict)):
        r.service.finalize_outcome(r.identity, r.principal, DEFINITIVE, verification=proof)
    r.repo.save_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


def test_conflicting_verified_outcomes_cannot_overwrite_terminal_result(execution):
    r = execution
    r.start()
    first = r.proof(DEFINITIVE)
    conflict = r.proof(OutcomeCode.EXECUTION_FAILED)
    result = r.service.finalize_outcome(r.identity, r.principal, DEFINITIVE, verification=first)
    r.repo.now.return_value = first.expires_at
    assert r.service.finalize_outcome(r.identity, r.principal, DEFINITIVE, verification=first) == result
    with pytest.raises(ResponseConflict):
        r.service.finalize_outcome(r.identity, r.principal, OutcomeCode.EXECUTION_FAILED, verification=conflict)
    assert r.state.action.execution_state is ExecutionState.SUCCEEDED
    assert r.repo.append_audit.call_count == 4
