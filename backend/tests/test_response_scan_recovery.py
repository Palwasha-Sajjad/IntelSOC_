"""Focused authorization tests for a successor to an unresolved scan."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.endpoint_agent.journal import JournalConflict, JournalState
from app.response.action_protocol import TrustedActionKeys, _canonical_json, _encode_base64url, _wire_time
from app.response.domain import ActionType, Actor, AuthorizationMode, ExecutionState
from app.response.execution_persistence import AttemptIdentity, AttemptState, OutcomeCode
from app.response.scan_recovery import (
    ScanRecoveryService, ScanReleaseScope, VerifiedQuiescence, admitted_predecessor, admitted_reconciled_predecessor,
    verify_scan_release,
)
from app.response.scan_recovery_protocol import (
    QUIESCENCE_DOMAIN, ScanChainReconciliation, sign_scan_reconciliation, verify_quiescence, verify_scan_reconciliation,
)
from app.response.service import ResponseConflict, ResponseForbidden
from test_response_service import NOW, setup
from test_response_signed_actions import signing
from test_endpoint_journal import credential, persisted, profile


@pytest.fixture
def recovery(signing):
    reviewer = uuid4()
    old = replace(signing.action, action_type=ActionType.SCAN_ENDPOINT, authorization_mode=AuthorizationMode.MANUAL,
                  parameters={"profile": "pilot-file"}, execution_state=ExecutionState.UNKNOWN)
    new = replace(old, action_id=uuid4(), execution_state=ExecutionState.APPROVED,
                  created_at=NOW - timedelta(seconds=1), execution_deadline=NOW + timedelta(minutes=10))
    scope = ScanReleaseScope(old.action_id, uuid4(), old.device_id, uuid4(), uuid4(), new.action_id, uuid4(),
                             "a" * 64, "b" * 64)
    attempt = SimpleNamespace(state=AttemptState.UNKNOWN, outcome_code=OutcomeCode.LEASE_EXPIRED,
                              completed_at=None, acknowledged_at=NOW - timedelta(minutes=2),
                              authorization_expires_at=NOW - timedelta(minutes=1),
                              lease_expires_at=NOW - timedelta(seconds=1),
                              authorization_digest=scope.authorization_digest,
                              identity=SimpleNamespace(device_id=scope.device_id, credential_id=scope.credential_id))
    repo = Mock()
    repo.execution_approval.return_value = {"decision": "approved", "actor_type": "administrator",
                                            "actor_user_id": reviewer, "decided_at": NOW}
    repo.cursor.execute.return_value.fetchone.side_effect = [(1,), None]
    repo.get_attempt.return_value = attempt
    repo.now.return_value = NOW
    repo.active_operator_session.return_value = True
    principal = SimpleNamespace(session_id=uuid4())
    verifier = Mock(return_value=VerifiedQuiescence(scope, NOW, uuid4()))
    service = ScanRecoveryService(quiescence_verifier=verifier)

    @contextmanager
    def transaction():
        yield None, repo

    service._transaction = transaction
    service._administrator = Mock(return_value=reviewer)
    service._current_policy = Mock()
    service._reviewable_action = Mock(side_effect=lambda repo, identifier: {old.action_id: old, new.action_id: new}[identifier])
    service._bound_device = Mock()
    return SimpleNamespace(**locals())


def test_signed_successor_keeps_historical_outcome_and_links_audit(recovery, signing):
    r = recovery
    wire = r.service.authorize_successor(r.scope, r.principal, signing_key=signing.key)
    assert verify_scan_release(wire, signing.trusted, now=NOW) == r.scope
    assert r.service._administrator.call_count == 2
    args = r.repo.append_audit.call_args
    assert args.args[:5] == (r.old, Actor.ADMINISTRATOR, r.reviewer,
                             "execution_scan_release_authorized", ExecutionState.UNKNOWN)
    assert args.kwargs["attempt_id"] == r.scope.attempt_id
    assert str(r.new.action_id) in args.kwargs["reason"]
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()
    with pytest.raises(ValueError):
        verify_scan_release(wire, signing.trusted, now=r.new.execution_deadline)
    with pytest.raises(ValueError):
        verify_scan_release(wire.replace(b"a" * 64, b"c" * 64), signing.trusted, now=NOW)


@pytest.mark.parametrize("failure", ["missing_verifier", "wrong_evidence", "stale_evidence", "not_admin", "revoked_session",
                                    "missing_review", "duplicate", "live_lease"])
def test_unsafe_successor_fails_without_audit_or_state_change(recovery, signing, failure):
    r = recovery
    if failure == "missing_verifier":
        r.service._quiescence_verifier = None
    elif failure == "wrong_evidence":
        r.verifier.return_value = VerifiedQuiescence(replace(r.scope, evidence_digest="c" * 64), NOW, uuid4())
    elif failure == "stale_evidence":
        r.verifier.return_value = VerifiedQuiescence(r.scope, NOW - timedelta(minutes=6), uuid4())
    elif failure == "not_admin":
        r.service._administrator.side_effect = ResponseForbidden
    elif failure == "revoked_session":
        r.repo.active_operator_session.side_effect = [True, False]
    elif failure == "missing_review":
        r.repo.cursor.execute.return_value.fetchone.side_effect = [None]
    elif failure == "duplicate":
        r.repo.cursor.execute.return_value.fetchone.side_effect = [(1,), (1,)]
    elif failure == "live_lease":
        r.attempt.lease_expires_at = NOW + timedelta(seconds=1)
    with pytest.raises((ResponseForbidden, ResponseConflict)):
        r.service.authorize_successor(r.scope, r.principal, signing_key=signing.key)
    r.repo.append_audit.assert_not_called()
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()


def test_observer_review_dispatch_and_durable_journal_share_one_exact_release(recovery, persisted, signing):
    r, local = recovery, persisted
    old = replace(r.old, target_key="scan:pilot-file", execution_deadline=NOW + timedelta(hours=1))
    successor = replace(r.new, target_key="scan:pilot-file", created_at=NOW + timedelta(seconds=61),
                        execution_deadline=NOW + timedelta(minutes=8))
    old_wire = local.wire(candidate=replace(old, execution_state=ExecutionState.APPROVED))
    local.journal.receive(old_wire)
    assert local.journal.begin_acknowledgement(*local.ids)
    assert local.journal.confirm_acknowledgement(*local.ids)
    assert local.journal.claim_execution(*local.ids)
    old_entry = local.journal.get(old.action_id)
    local.at = NOW + timedelta(minutes=3)
    r.attempt.lease_expires_at = NOW + timedelta(minutes=2)
    r.attempt.authorization_expires_at = old_entry.authorization.expires_at
    r.attempt.authorization_digest = old_entry.digest
    r.attempt.identity.credential_id = local.credentials.current.identifier
    r.repo.now.return_value = local.at
    r.repo.execution_approval.return_value["decided_at"] = local.at
    r.service._reviewable_action.side_effect = lambda repo, identifier: {
        old.action_id: old, successor.action_id: successor,
    }[identifier]
    scope = replace(r.scope, attempt_id=local.ids[1], credential_id=local.credentials.current.identifier,
                    journal_id=local.journal.instance_id, authorization_digest=old_entry.digest)
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    pin = sha256(raw).hexdigest()
    observer_trust = TrustedActionKeys({pin: _encode_base64url(raw)})
    body = {k:v for k,v in scope.document().items() if k not in {"review_id", "evidence_digest"}}
    body.update(checked_at=_wire_time(local.at), evidence_reference=str(uuid4()))
    proof = _canonical_json({"quiescence":body,"signature":_encode_base64url(key.sign(QUIESCENCE_DOMAIN + _canonical_json(body)))})
    scope = replace(scope, evidence_digest=sha256(proof).hexdigest())
    r.service._quiescence_verifier = lambda expected: verify_quiescence(proof, observer_trust, pin, expected)
    with pytest.raises(ValueError):
        verify_quiescence(proof, signing.trusted, signing.key_id, scope)
    grant = r.service.authorize_successor(scope, r.principal, signing_key=signing.key)
    r.repo.cursor.execute.return_value.fetchone.side_effect = None
    r.repo.cursor.execute.return_value.fetchone.return_value = (1,)
    dispatch = dict(device_id=scope.device_id, credential_id=scope.credential_id, successor_id=scope.successor_id,
                    now=local.at, key_id=signing.key_id)
    assert admitted_predecessor(r.repo, grant, signing.trusted, **dispatch) == scope.attempt_id
    assert admitted_predecessor(r.repo, grant, signing.trusted, **(dispatch | {"successor_id":uuid4()})) is None
    r.repo.cursor.execute.return_value.fetchone.return_value = None
    assert admitted_predecessor(r.repo, grant, signing.trusted, **dispatch) is None
    resumed = local.reopen(scan_release=grant)
    unchanged = local.path.read_bytes()
    assert resumed.has_unresolved_work()
    assert not resumed.has_unresolved_work(scan_successor_id=successor.action_id)
    with pytest.raises(JournalConflict):
        resumed.has_unresolved_work(scan_successor_id=uuid4())
    assert local.path.read_bytes() == unchanged
    new_ids = successor.action_id, uuid4()
    new_wire = local.wire(candidate=successor, attempt_id=new_ids[1], now=local.at, expires_at=local.at + timedelta(seconds=60))
    local.journal.receive(new_wire)
    with pytest.raises(JournalConflict):
        local.journal.begin_acknowledgement(*new_ids)
    assert resumed.has_unresolved_work(scan_successor_id=successor.action_id)
    assert resumed.begin_acknowledgement(*new_ids)
    assert resumed.confirm_acknowledgement(*new_ids)
    assert resumed.claim_instruction(*new_ids, expected_digest=sha256(new_wire).hexdigest())
    assert resumed.claim_instruction(*new_ids, expected_digest=sha256(new_wire).hexdigest()) is None
    assert resumed.get(old.action_id) == old_entry and old_entry.state is JournalState.EXECUTING

    from app.endpoint_agent.journal import LocalObservation

    assert resumed.record_outcome(*new_ids, LocalObservation.EFFECT_UNVERIFIED)
    assert resumed.mark_reported(*new_ids)
    next_action = replace(successor, action_id=uuid4(), created_at=local.at)
    chain = ScanChainReconciliation(scope, new_ids[1], sha256(new_wire).hexdigest(), next_action.action_id,
                                   local.at, local.at + timedelta(seconds=30))
    decision = sign_scan_reconciliation(chain, signing.key)
    journal = local.reopen(scan_reconciliation=decision)
    rows_before = local.path.read_bytes()
    assert journal.has_unresolved_work()
    assert not journal.has_unresolved_work(scan_successor_id=next_action.action_id)
    with pytest.raises(JournalConflict):
        journal.has_unresolved_work(scan_successor_id=uuid4())
    corrupt = sign_scan_reconciliation(replace(chain, successor_digest="e" * 64), signing.key)
    with pytest.raises(JournalConflict):
        local.reopen(scan_reconciliation=corrupt).has_unresolved_work(scan_successor_id=next_action.action_id)
    assert local.path.read_bytes() == rows_before
    next_ids = next_action.action_id, uuid4()
    next_wire = local.wire(candidate=next_action, attempt_id=next_ids[1], now=local.at,
                           expires_at=local.at + timedelta(seconds=40))
    assert journal.receive(next_wire)
    with pytest.raises(JournalConflict):
        local.journal.begin_acknowledgement(*next_ids)
    assert journal.begin_acknowledgement(*next_ids)
    assert journal.confirm_acknowledgement(*next_ids)
    local.at = chain.expires_at
    with pytest.raises(JournalConflict):
        journal.claim_instruction(*next_ids, expected_digest=sha256(next_wire).hexdigest())
    assert journal.get(next_ids[0]).state is JournalState.ACKNOWLEDGED
    assert journal.get(old.action_id) == old_entry
    assert journal.get(new_ids[0]).state is JournalState.REPORTED


@pytest.mark.parametrize("fault", [None, "absent_audit", "missing_outcome_audit", "forged_quiescence", "stale_quiescence",
                                   "revoked", "unverified_successor", "other_unresolved", "duplicate"])
def test_completed_scan_chain_requires_audited_link_and_fresh_independent_evidence(recovery, signing, fault):
    r = recovery
    release = r.service.authorize_successor(r.scope, r.principal, signing_key=signing.key)
    r.repo.append_audit.reset_mock()
    next_action = replace(r.new, action_id=uuid4(), execution_state=ExecutionState.QUEUED,
                         execution_deadline=NOW + timedelta(hours=1))
    successor = replace(r.new, execution_state=ExecutionState.SUCCEEDED)
    identity = AttemptIdentity(successor.action_id, uuid4(), r.scope.device_id, r.scope.credential_id, uuid4())
    finished = SimpleNamespace(identity=identity, state=AttemptState.SUCCEEDED, authorization_digest="c" * 64,
        outcome_code=OutcomeCode.INCONCLUSIVE if fault == "unverified_successor" else OutcomeCode.POSTCONDITION_VERIFIED,
        dispatched_at=NOW + timedelta(seconds=1), acknowledged_at=NOW + timedelta(seconds=2),
        completed_at=NOW + timedelta(seconds=5), authorization_expires_at=NOW + timedelta(seconds=45))
    current = NOW + timedelta(minutes=15)
    r.repo.now.return_value = current
    r.repo.get_attempt.side_effect = lambda action, attempt: r.attempt if action == r.old.action_id else finished
    r.repo.device_has_unresolved_except.return_value = fault == "other_unresolved"
    r.service._reviewable_action.side_effect = lambda repo, identifier: {
        item.action_id: item for item in (r.old, successor, next_action)
    }[identifier]
    r.service._require_execution_approval = Mock(return_value={"actor_type": "administrator", "decided_at": current})
    if fault == "revoked":
        r.repo.active_operator_session.side_effect = [True, False]

    observer = Ed25519PrivateKey.generate()
    public = observer.public_key().public_bytes_raw()
    pin = sha256(public).hexdigest()
    trust = TrustedActionKeys({pin: _encode_base64url(public)})
    scope = replace(r.scope, review_id=uuid4())
    body = {k: v for k, v in scope.document().items() if k not in {"review_id", "evidence_digest"}}
    checked = current - timedelta(minutes=6) if fault == "stale_quiescence" else current
    body.update(checked_at=_wire_time(checked), evidence_reference=str(uuid4()))
    quiescence_key = Ed25519PrivateKey.generate() if fault == "forged_quiescence" else observer
    proof = _canonical_json({"quiescence": body, "signature": _encode_base64url(
        quiescence_key.sign(QUIESCENCE_DOMAIN + _canonical_json(body)))})
    scope = replace(scope, evidence_digest=sha256(proof).hexdigest())
    r.repo.cursor.execute.return_value.fetchone.side_effect = [(1,) if fault != "absent_audit" else None,
        (1,) if fault != "missing_outcome_audit" else None, (1,),
        (1,) if fault == "duplicate" else None]
    opts = dict(archived_release=release, successor_attempt=identity.attempt_id, next_action=next_action.action_id,
        quiescence_wire=proof, signing_key=signing.key, signing_trust=signing.trusted,
        observer_trust=trust, observer_key_id=pin)
    if fault is not None:
        with pytest.raises((ResponseConflict, ResponseForbidden)):
            r.service.reconcile_completed_successor(scope, r.principal, **opts)
        r.repo.append_audit.assert_not_called()
    else:
        decision = r.service.reconcile_completed_successor(scope, r.principal, **opts)
        verified = verify_scan_reconciliation(decision, signing.trusted, now=current)
        assert verified.scope == scope and verified.next_action == next_action.action_id
        audit = r.repo.append_audit.call_args
        assert audit.args[3:5] == ("execution_scan_chain_reconciled", ExecutionState.UNKNOWN)
        reason = json.loads(audit.kwargs["reason"])
        assert reason["decision_sha256"] == sha256(decision).hexdigest()
        assert reason["scope"]["review_id"] == str(scope.review_id)
        assert reason["next_action"] == str(next_action.action_id)
        args = dict(device_id=scope.device_id, credential_id=scope.credential_id, next_action=verified.next_action,
                    now=current, key_id=signing.key.key_id)
        r.repo.cursor.execute.return_value.fetchone.side_effect = [(1,), None]
        assert admitted_reconciled_predecessor(r.repo, decision, signing.trusted, **args) == scope.attempt_id
        assert admitted_reconciled_predecessor(r.repo, decision, signing.trusted, **args) is None
        assert admitted_reconciled_predecessor(r.repo, decision, signing.trusted, **(args | {"next_action": uuid4()})) is None
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()
