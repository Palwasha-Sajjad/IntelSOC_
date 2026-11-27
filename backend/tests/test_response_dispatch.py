"""Focused signing and commit-boundary tests using owned, synthetic reservations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import copy_context
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from threading import Barrier
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response import dispatch as dispatch_module
from app.response.action_signing_keys import SigningKeyError
from app.response.dispatch import CommittedAuthorizationUnavailable
from app.response.domain import AuthorizationMode, ExecutionState, ProtectedTargets
from app.response.execution_persistence import AttemptState
from app.response.service import ResponseConflict, ResponseForbidden, ResponseStorageError
from app.response.signed_actions import ActionAuthorizationError, sign_approved_action, verify_action_envelope

from test_response_agent import agent
from test_response_execution import execution
from test_response_service import NOW, setup


@pytest.mark.parametrize(("lease", "deadline", "lifetime"), [(25, 120, 25), (120, 15, 15), (120, 180, 60)])
def test_dispatch_signs_locked_action_and_persists_exact_envelope(execution, lease, deadline, lifetime):
    r = execution
    r.state.action = replace(r.queued, execution_deadline=NOW + timedelta(seconds=deadline))
    original = r.state.action
    r.reserve(lease_seconds=lease)

    wire = r.service.dispatch(r.identity)
    envelope = json.loads(wire)
    proof = verify_action_envelope(
        wire, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
        expected_credential_id=r.identity.credential_id, now=NOW, protected_targets=ProtectedTargets(),
    )
    assert (proof.action_id, proof.attempt_id, proof.action.device_id, proof.credential_id) == (
        r.identity.action_id, r.identity.attempt_id, r.identity.device_id, r.identity.credential_id,
    )
    assert proof.action.parameters.model_dump() == original.parameters
    assert proof.action.target_key == original.target_key and proof.action.mode is original.authorization_mode
    assert proof.execution_deadline == original.execution_deadline
    assert proof.issued_at == NOW and proof.expires_at == NOW + timedelta(seconds=lifetime)
    assert proof.action_fingerprint == envelope["payload"]["action_fingerprint"]
    assert wire == sign_approved_action(
        replace(r.approved, execution_deadline=original.execution_deadline), attempt_id=r.identity.attempt_id,
        credential_id=r.identity.credential_id, signing_key=r.signing_key, now=NOW, expires_at=proof.expires_at,
        protected_targets=ProtectedTargets(),
    )
    attempt = r.state.attempts[r.identity.attempt_id]
    assert attempt.authorization_digest == sha256(wire).hexdigest()
    assert attempt.authorization_expires_at == proof.expires_at and attempt.dispatched_at == proof.issued_at
    assert attempt.state is AttemptState.DISPATCHED and attempt.acknowledged_at is None
    assert r.state.action.execution_state is ExecutionState.DISPATCHED
    assert [call.args[3] for call in r.repo.append_audit.call_args_list] == ["execution_reserved", "execution_issued"]


def test_arbitrary_queued_action_and_forged_or_replayed_context_cannot_sign(execution, monkeypatch):
    r = execution
    expiry = NOW + timedelta(seconds=25)
    arguments = dict(attempt_id=r.identity.attempt_id, credential_id=r.identity.credential_id,
                     signing_key=r.signing_key, now=NOW, expires_at=expiry, protected_targets=ProtectedTargets())
    with pytest.raises(ActionAuthorizationError):
        sign_approved_action(r.queued, **arguments)
    with pytest.raises(ResponseConflict):
        r.service.dispatch(r.identity)
    reserved = r.reserve(lease_seconds=25)
    forged = dispatch_module._DispatchAuthorization(r.queued, reserved, NOW, expiry)
    sign = dispatch_module._sign_action
    for context in (forged, True):
        with pytest.raises(ActionAuthorizationError):
            sign(r.queued, dispatch=context, **arguments)

    captured = []
    def inspect_grant(action, *, dispatch, **kwargs):
        captured.append(dispatch)
        assert dispatch.attempt.identity == r.identity
        assert dispatch.action is action is r.queued
        with pytest.raises(ActionAuthorizationError):
            sign(action, dispatch=replace(dispatch), **kwargs)
        for name, value in (("attempt_id", uuid4()), ("credential_id", uuid4()), ("expires_at", NOW)):
            with pytest.raises(ActionAuthorizationError):
                sign(action, dispatch=dispatch, **(kwargs | {name: value}))
        with pytest.raises(ActionAuthorizationError):
            sign(replace(action), dispatch=dispatch, **kwargs)
        return sign(action, dispatch=dispatch, **kwargs)

    monkeypatch.setattr(dispatch_module, "_sign_action", inspect_grant)
    assert isinstance(r.service.dispatch(r.identity), bytes)
    assert len(captured) == 1
    with pytest.raises(ActionAuthorizationError):
        sign(r.queued, dispatch=captured[0], **arguments)


@pytest.mark.parametrize("key", [None, object()])
def test_missing_or_invalid_key_fails_closed(execution, key, monkeypatch):
    r = execution
    r.reserve()
    r.repo.reset_mock()
    monkeypatch.setattr(r.service, "_signing_key", key)
    with pytest.raises(SigningKeyError):
        r.service.dispatch(r.identity)
    assert not r.repo.method_calls


@pytest.mark.parametrize("change,error", [
    ("owner", ResponseConflict), ("lease", ResponseConflict), ("deadline", ResponseConflict),
    ("approval", ResponseForbidden), ("revision", ResponseForbidden), ("policy", ResponseForbidden),
    ("automatic", ResponseForbidden), ("inactive", ResponseForbidden), ("revoked", ResponseForbidden),
    ("replaced", ResponseForbidden), ("stale", ResponseConflict), ("wrong_capability", ResponseConflict),
    ("other_heartbeat", ResponseConflict), ("protected", ResponseForbidden), ("parameters", ResponseForbidden),
])
def test_dispatch_revalidates_authority_before_signing(execution, monkeypatch, change, error):
    r = execution
    reserved = r.reserve()
    identity = r.identity
    if change == "owner":
        identity = replace(identity, owner_id=uuid4())
    elif change == "lease":
        r.repo.now.return_value = reserved.lease_expires_at
    elif change == "deadline":
        r.state.action = replace(r.queued, execution_deadline=NOW)
    elif change == "approval":
        r.repo.execution_approval.return_value = None
    elif change == "revision":
        r.repo.execution_approval.return_value["actor_type"] = "analyst"
        r.repo.policy.return_value["revision"] = 2
    elif change == "policy":
        r.repo.policy.return_value["settings"]["allowed_actions"] = []
    elif change == "automatic":
        r.state.action = replace(r.queued, authorization_mode=AuthorizationMode.AUTOMATIC)
    elif change == "inactive":
        r.repo.device.return_value = replace(r.repo.device.return_value, status="disabled")
    elif change in {"revoked", "replaced"}:
        r.repo.credential.return_value["status"] = "revoked" if change == "revoked" else "superseded"
    elif change == "stale":
        r.repo.execution_readiness.return_value["last_heartbeat_at"] = NOW - timedelta(seconds=91)
    elif change == "wrong_capability":
        r.repo.execution_readiness.return_value["reported_capabilities"] = ["block_ip"]
    elif change == "other_heartbeat":
        r.repo.execution_readiness.return_value = None
    elif change == "protected":
        r.service._protected_targets = ProtectedTargets(devices=frozenset({identity.device_id}))
    else:
        r.state.action = replace(r.queued, parameters={"profile": "quick", "extra": "synthetic"})

    r.repo.reset_mock()
    sign = Mock()
    monkeypatch.setattr(dispatch_module, "_sign_action", sign)
    with pytest.raises(error):
        r.service.dispatch(identity)
    sign.assert_not_called()
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


def test_signing_failure_clears_grant_and_never_writes(execution, monkeypatch):
    r = execution
    r.reserve()
    r.repo.reset_mock()
    observed = []

    def broken_signer(action, *, dispatch, **kwargs):
        assert dispatch_module._active_dispatch.get() is dispatch
        observed.append(dispatch)
        raise ActionAuthorizationError("synthetic signing failure")

    monkeypatch.setattr(dispatch_module, "_sign_action", broken_signer)
    with pytest.raises(ActionAuthorizationError, match="synthetic signing failure"):
        r.service.dispatch(r.identity)
    assert len(observed) == 1 and dispatch_module._active_dispatch.get() is None
    r.repo.update_state.assert_not_called()
    r.repo.save_attempt.assert_not_called()
    r.repo.append_audit.assert_not_called()


def test_dispatch_return_is_gated_by_transaction_exit(execution, monkeypatch):
    r = execution
    r.reserve()
    original = r.service._transaction
    events = []

    @contextmanager
    def interrupted_commit():
        with original() as value:
            yield value
            assert r.state.attempts[r.identity.attempt_id].state is AttemptState.DISPATCHED
            events.append("commit attempted")
            raise ResponseStorageError("synthetic commit failure")

    monkeypatch.setattr(r.service, "_transaction", interrupted_commit)
    with pytest.raises(ResponseStorageError, match="synthetic commit failure"):
        r.service.dispatch(r.identity)
        events.append("envelope returned")
    assert events == ["commit attempted"]


@pytest.mark.parametrize("exit_path", ["success", "signing_error", "commit_error"])
def test_copied_grant_is_revoked_on_every_scope_exit(execution, monkeypatch, exit_path):
    r = execution
    r.reserve()
    sign = dispatch_module._sign_action
    original = r.service._transaction
    copies = []

    def observe(action, *, dispatch, **kwargs):
        copies.append((copy_context(), action, dispatch, kwargs))
        if exit_path == "signing_error":
            raise ActionAuthorizationError("synthetic signing error")
        wire = sign(action, dispatch=dispatch, **kwargs)
        # The copy cannot reuse a grant even while the original scope is open.
        with pytest.raises(ActionAuthorizationError):
            copies[0][0].run(sign, action, dispatch=dispatch, **kwargs)
        return wire

    @contextmanager
    def interrupted_commit():
        before_action = r.state.action
        before_attempts = r.state.attempts.copy()
        with original() as pair:
            yield pair
            r.state.action = before_action
            r.state.attempts = before_attempts
            raise ResponseStorageError("synthetic commit failure")

    monkeypatch.setattr(dispatch_module, "_sign_action", observe)
    if exit_path == "commit_error":
        monkeypatch.setattr(r.service, "_transaction", interrupted_commit)
    if exit_path == "success":
        assert isinstance(r.service.dispatch(r.identity), bytes)
        assert r.state.action.execution_state is ExecutionState.DISPATCHED
    else:
        expected = ActionAuthorizationError if exit_path == "signing_error" else ResponseStorageError
        with pytest.raises(expected):
            r.service.dispatch(r.identity)
        assert r.state.action.execution_state is ExecutionState.QUEUED
        assert r.state.attempts[r.identity.attempt_id].state is AttemptState.RESERVED

    copied, action, captured, kwargs = copies[0]
    assert dispatch_module._active_dispatch.get() is None
    with pytest.raises(ActionAuthorizationError):
        copied.run(sign, action, dispatch=captured, **kwargs)


def test_concurrent_copied_contexts_can_only_consume_grant_once(execution, monkeypatch):
    r = execution
    r.reserve()
    sign = dispatch_module._sign_action
    both_ready = Barrier(2)

    def concurrent_sign(action, *, dispatch, **kwargs):
        def run_copied(copied):
            both_ready.wait(timeout=5)
            try:
                return copied.run(sign, action, dispatch=dispatch, **kwargs)
            except ActionAuthorizationError:
                return None

        with ThreadPoolExecutor(max_workers=2) as workers:
            left = workers.submit(run_copied, copy_context())
            right = workers.submit(run_copied, copy_context())
            results = [left.result(timeout=10), right.result(timeout=10)]
        assert results.count(None) == 1
        return next(result for result in results if result is not None)

    monkeypatch.setattr(dispatch_module, "_sign_action", concurrent_sign)
    wire = r.service.dispatch(r.identity)
    verified = verify_action_envelope(
        wire, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
        expected_credential_id=r.identity.credential_id, now=NOW, protected_targets=ProtectedTargets(),
    )
    assert verified.attempt_id == r.identity.attempt_id
    assert r.state.attempts[r.identity.attempt_id].authorization_digest == sha256(wire).hexdigest()
    assert [call.args[3] for call in r.repo.append_audit.call_args_list] == ["execution_reserved", "execution_issued"]


@pytest.mark.parametrize(("case", "error"), [
    ("fresh", None), ("exact_expiry", "expired before return"), ("after_expiry", "expired before return"),
    ("unavailable", "freshness could not be established"), ("slow_read", "expired before return"),
    ("database_clock_rewind", "freshness could not be established"),
    ("monotonic_clock_rewind", "freshness could not be established"),
])
def test_post_commit_freshness_withholds_bytes_and_preserves_issuance(execution, monkeypatch, case, error):
    r = execution
    reserved = r.reserve(lease_seconds=5)
    expiry = reserved.lease_expires_at
    one_us = timedelta(microseconds=1)
    post_commit = {
        "exact_expiry": expiry,
        "after_expiry": expiry + one_us,
        "unavailable": ResponseStorageError("synthetic clock read failure"),
        "slow_read": expiry - one_us,
        "database_clock_rewind": NOW - one_us,
    }.get(case, NOW + timedelta(seconds=1))
    r.repo.now.side_effect = [NOW, NOW, post_commit]
    elapsed = 1_000 if case == "slow_read" else -1 if case == "monotonic_clock_rewind" else 0
    monkeypatch.setattr(dispatch_module, "monotonic_ns", Mock(side_effect=[1000, 1000 + elapsed]))
    original = r.service._transaction
    committed = []

    @contextmanager
    def track_transaction():
        if committed:
            assert committed == [r.state.attempts[r.identity.attempt_id]]
        with original() as pair:
            yield pair
        if not committed:
            committed.append(r.state.attempts[r.identity.attempt_id])

    monkeypatch.setattr(r.service, "_transaction", track_transaction)
    if error:
        with pytest.raises(CommittedAuthorizationUnavailable, match=error):
            r.service.dispatch(r.identity)
    else:
        wire = r.service.dispatch(r.identity)
        verified = verify_action_envelope(
            wire, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
            expected_credential_id=r.identity.credential_id, now=post_commit, protected_targets=ProtectedTargets(),
        )
        assert verified.expires_at == expiry
        assert committed[0].authorization_digest == sha256(wire).hexdigest()

    attempt = r.state.attempts[r.identity.attempt_id]
    assert committed == [attempt] and attempt.state is AttemptState.DISPATCHED
    assert attempt.authorization_expires_at == expiry and attempt.authorization_digest is not None
    assert r.state.action.execution_state is ExecutionState.DISPATCHED
    assert [call.args[3] for call in r.repo.append_audit.call_args_list] == ["execution_reserved", "execution_issued"]
    with pytest.raises(ResponseConflict, match="issued once"):
        r.service.dispatch(r.identity)

    # Even when no envelope was returned, an issued attempt remains unresolved.
    if error:
        monkeypatch.setattr(r.service, "_transaction", original)
        r.repo.now.side_effect = None
        r.repo.now.return_value = expiry
        uncertain = r.service.expire_lease(r.identity.action_id, r.identity.attempt_id)
        assert uncertain.state is AttemptState.UNKNOWN and uncertain.authorization_digest == attempt.authorization_digest
        with pytest.raises(ResponseConflict):
            r.service.reserve(replace(r.identity, attempt_id=uuid4()), lease_seconds=5)
