"""Exercise the private operator contract without constructing a native executor."""

from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from app.main import app
from app.response.domain import ActionType, AuthorizationMode, ExecutionState, ROLLBACK_TYPES, validate_action
from app.response.execution_persistence import AttemptState, OutcomeCode
from app.response.reversal_exchange import OperatorReversalScope, ReversalExchangeService
from app.response.reversal_protocol import sign_reversal_offer
from test_response_api import api
from test_response_execution import ephemeral_dispatch_key
from test_response_service import NOW, setup


@pytest.fixture
def submission(api, monkeypatch):
    created = api.create()
    assert created.status_code == 200
    original_id = UUID(created.json()["action_id"])
    attempt_id = uuid4()
    api.user.update(role="administrator", session_id=uuid4())
    api.repo.active_operator_session.return_value = True
    operator_scope = OperatorReversalScope(uuid4(), uuid4(), "a" * 64)
    reader = Mock(return_value=operator_scope)
    key, trust = ephemeral_dispatch_key()
    observer, observer_trust = ephemeral_dispatch_key()
    exchange = ReversalExchangeService(device_id=api.setup.request.device_id, authorization_trust=trust,
        observer_trust=observer_trust, observer_key_id=observer.key_id, signing_key=key, ownership_verifier=Mock(),
        operator_actions=frozenset(ROLLBACK_TYPES.values()), operator_scope_reader=reader)
    monkeypatch.setattr(exchange, "_transaction", api.setup.service._transaction)
    prepare = Mock(side_effect=lambda binding, *_args, **_kwargs: sign_reversal_offer(binding, key))
    monkeypatch.setattr(exchange, "prepare_delivery", prepare)
    monkeypatch.setattr(app.state, "response_reversal_exchange", exchange, raising=False)
    attempt = SimpleNamespace(state=AttemptState.SUCCEEDED, outcome_code=OutcomeCode.POSTCONDITION_VERIFIED,
                              completed_at=NOW, authorization_digest="d" * 64)
    api.repo.get_attempt.return_value = attempt

    def set_original(kind, parameters):
        original = api.actions[original_id]
        spec = validate_action(original.device_id, kind, AuthorizationMode.MANUAL, parameters, duration_seconds=60)
        api.actions[original_id] = replace(original, action_type=kind, parameters=spec.parameters.model_dump(),
            target_key=spec.target_key, execution_state=ExecutionState.SUCCEEDED, mitigation_duration_seconds=60)

    set_original(ActionType.BLOCK_IP, {"ip": "10.1.2.3"})
    path = f"/actions/{original_id}/attempts/{attempt_id}/reversal"
    return SimpleNamespace(**locals())


@pytest.mark.parametrize("kind,parameters", [
    (ActionType.BLOCK_IP, {"ip": "10.1.2.3"}),
    (ActionType.LOCK_USER, {"account_id": "uid:1101", "restriction": "pilot-account"}),
    (ActionType.SINKHOLE_DOMAIN, {"domain": "fixture.test", "profile": "pilot-hosts"}),
])
def test_operator_reversal_maps_exact_original_and_only_returns_offer_metadata(submission, kind, parameters):
    s = submission
    s.set_original(kind, parameters)
    result = s.api.send("POST", s.path, json={"reason": "Reverse the disposable mitigation"})
    assert result.status_code == 201
    s.reader.assert_called_once_with(s.api.actions[s.original_id], s.attempt)
    binding, principal = s.prepare.call_args.args
    assert principal.session_id == s.api.user["session_id"]
    assert binding.owned_effect_digest == s.operator_scope.owned_effect_digest
    assert binding.credential_id == s.operator_scope.credential_id and binding.journal_id == s.operator_scope.journal_id
    assert binding.action.parameters.model_dump() == parameters
    assert binding.original_authorization_digest == s.attempt.authorization_digest
    assert result.json() == {"action_id": str(binding.reversal_action_id), "attempt_id": str(binding.reversal_attempt_id),
        "original_action_id": str(s.original_id), "original_attempt_id": str(s.attempt_id),
        "action_type": ROLLBACK_TYPES[kind].value, "state": "DISPATCHED",
        "offer_expires_at": binding.expires_at.isoformat().replace("+00:00", "Z")}


def test_host_restoration_cannot_create_an_offer_without_an_accepted_recovery_path(submission):
    s = submission
    s.set_original(ActionType.ISOLATE_HOST, {"profile": "pilot-isolation"})
    assert s.api.send("POST", s.path, json={"reason": "Restore the host"}).status_code == 403
    s.reader.assert_not_called()
    s.prepare.assert_not_called()


@pytest.mark.parametrize("failure,expected", [
    ("unconfigured", 403), ("wrong_origin", 403), ("anonymous", 401), ("viewer", 403), ("analyst", 403),
    ("revoked_session", 403), ("missing_attempt", 404), ("unverified", 409), ("unaccepted_action", 403),
    ("browser_supplied_scope", 422), ("missing_ownership", 403),
])
def test_operator_reversal_fails_closed_before_offer(submission, monkeypatch, failure, expected):
    s = submission
    args = {}
    body = {"reason": "Reverse the disposable mitigation"}
    if failure == "unconfigured":
        monkeypatch.setattr(app.state, "response_reversal_exchange", None)
    elif failure == "wrong_origin":
        args["origin"] = "https://untrusted.invalid"
    elif failure == "anonymous":
        args["token"] = None
    elif failure in {"viewer", "analyst"}:
        s.api.user["role"] = failure
    elif failure == "revoked_session":
        s.api.repo.active_operator_session.return_value = False
    elif failure == "missing_attempt":
        s.api.repo.get_attempt.return_value = None
    elif failure == "unverified":
        s.attempt.outcome_code = OutcomeCode.INCONCLUSIVE
    elif failure == "unaccepted_action":
        monkeypatch.setattr(s.exchange, "_operator_actions", frozenset({ActionType.UNLOCK_USER}))
    elif failure == "browser_supplied_scope":
        body["owned_effect_digest"] = "b" * 64
    elif failure == "missing_ownership":
        s.reader.return_value = None

    result = s.api.send("POST", s.path, json=body, **args)
    assert result.status_code == expected
    s.prepare.assert_not_called()
    if failure != "missing_ownership":
        s.reader.assert_not_called()
