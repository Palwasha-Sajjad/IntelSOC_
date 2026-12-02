"""Test server grant issuance against injected authoritative records and observer output."""

from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.domain import ActionType, ExecutionState
from app.response.execution_persistence import AttemptState, OutcomeCode
from app.response.reversal_protocol import verify_reversal_binding
from app.response.reversal_service import ResponseReversalService, VerifiedReversalOwnership
from app.response.service import ResponseConflict, ResponseForbidden
from test_response_reversal_protocol import grant, setup, signing


@pytest.mark.parametrize("fault", [None, "revoked", "unverified", "expired", "duplicate", "stale", "other_approver"])
def test_server_claim_grant_requires_current_approval_verified_original_and_exact_attempt(grant, signing, monkeypatch, fault):
    binding, previous, _ = grant
    now = binding.issued_at + timedelta(seconds=1)
    actor_id = uuid4()
    principal = SimpleNamespace(session_id=uuid4())
    original = replace(signing.action, action_id=binding.original_action_id, device_id=binding.action.device_id,
                       action_type=previous.action.action_type, target_key=previous.action.target_key,
                       parameters=previous.action.parameters.model_dump(), mitigation_duration_seconds=120,
                       execution_state=ExecutionState.SUCCEEDED)
    reverse = replace(original, action_id=binding.reversal_action_id, original_action_id=original.action_id,
                      action_type=binding.action.action_type, target_key=binding.action.target_key,
                      parameters=binding.action.parameters.model_dump(), mitigation_duration_seconds=None,
                      execution_state=ExecutionState.EXECUTING, execution_deadline=binding.execution_deadline)
    old = SimpleNamespace(identity=SimpleNamespace(device_id=original.device_id), completed_at=binding.issued_at,
                          outcome_code=OutcomeCode.INCONCLUSIVE if fault == "unverified" else OutcomeCode.POSTCONDITION_VERIFIED,
                          state=AttemptState.SUCCEEDED, authorization_digest=binding.original_authorization_digest)
    attempted = SimpleNamespace(identity=SimpleNamespace(device_id=reverse.device_id, credential_id=binding.credential_id,
                                attempt_id=binding.reversal_attempt_id), state=AttemptState.EXECUTING,
                                acknowledged_at=binding.acknowledged_at, authorization_expires_at=binding.expires_at,
                                authorization_digest="a" * 64, lease_expires_at=now if fault == "expired" else binding.lease_expires_at,
                                updated_at=binding.acknowledged_at)
    repo = Mock()
    repo.get.side_effect = lambda key, **kwargs: {original.action_id: original, reverse.action_id: reverse}[key]
    repo.get_attempt.side_effect = lambda first, second: old if first == original.action_id else attempted
    repo.active_operator_session.side_effect = [True, fault != "revoked"]
    repo.now.return_value = now
    repo.cursor.execute.return_value.fetchone.side_effect = [
        {"approval_id": binding.approval_id, "actor_user_id": uuid4() if fault == "other_approver" else actor_id,
         "decided_at": binding.acknowledged_at}, (1,) if fault == "duplicate" else None,
    ]
    policy = SimpleNamespace(revision=1, settings=SimpleNamespace(allowed_device_criticalities={"low"},
                             rollback_roles=lambda _: {"administrator"}))
    seen_at = now - timedelta(seconds=31) if fault == "stale" else now
    verifier = Mock(return_value=VerifiedReversalOwnership(binding, seen_at))
    service = ResponseReversalService(ownership_verifier=verifier, signing_key=signing.key)

    @contextmanager
    def transaction():
        yield None, repo

    monkeypatch.setattr(service, "_transaction", transaction)
    monkeypatch.setattr(service, "_administrator", lambda *_: actor_id)
    monkeypatch.setattr(service, "_current_policy", lambda _: policy)
    monkeypatch.setattr(service, "_bound_device", lambda *_, **__: SimpleNamespace(criticality="low"))
    if binding.action.action_type is ActionType.UNISOLATE_HOST:
        with pytest.raises(ResponseForbidden, match="recovery path"):
            service.issue_claim_grant(binding, principal)
        verifier.assert_not_called()
        repo.append_audit.assert_not_called()
    elif fault is not None:
        with pytest.raises((ResponseForbidden, ResponseConflict)):
            service.issue_claim_grant(binding, principal)
        repo.append_audit.assert_not_called()
    else:
        wire, actual = service.issue_claim_grant(binding, principal)
        assert actual.issued_at == now and actual.expires_at == attempted.authorization_expires_at
        verify_reversal_binding(wire, signing.trusted, expected=actual, earliest_at=now, latest_at=now)
        repo.append_audit.assert_called_once()
