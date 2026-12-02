"""Exercise HTTP lifecycle boundaries with repository doubles and ephemeral signing keys."""

from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from app.api.routes import response_agents as routes
from app.main import app
from app.response.action_protocol import TrustedActionKeys, verify_action_envelope
from app.response.defender_timing import IP_BLOCK_ACK_HEADER, parse_signed_ip_block_acknowledgement
from app.response.dispatch import ResponseDispatchService
from app.response.domain import ActionType, AuthorizationMode, ExecutionState, ProtectedTargets, validate_action
from app.response.execution_persistence import AttemptIdentity, AttemptState, OutcomeCode
from app.response.ip_block_receipt import sign_ip_block_receipt
from app.response.primary_completion import PRIMARY_COMPLETION_HEADER
from app.response.reversal_exchange import ReversalExchangeService
from app.response.reversal_protocol import (
    ReversalObservation, read_reversal_authorization, sign_reversal_observation, sign_reversal_offer, sign_reversal_ownership,
)
from test_response_agent import agent
from test_response_agent_communication import POLL, action_path, communication
from test_response_execution import ephemeral_dispatch_key, execution
from test_response_reversal_protocol import grant
from test_response_service import NOW, setup
from test_response_signed_actions import signing


def _queue(r, action, parameters, duration, platform):
    spec = validate_action(r.identity.device_id, action, AuthorizationMode.MANUAL, parameters,
                           duration_seconds=duration)
    r.state.action = replace(r.queued, action_type=action, parameters=spec.parameters.model_dump(),
                             target_key=spec.target_key, mitigation_duration_seconds=duration)
    r.repo.device.return_value = replace(r.repo.device.return_value, platform=platform)
    r.repo.execution_readiness.return_value["reported_capabilities"] = [action.value]


@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("action,parameters,duration", [
    (ActionType.BLOCK_IP, {"ip": "10.8.0.42"}, 60),
    (ActionType.KILL_PROCESS, {"pid": 420, "started_at": "2026-11-26T12:00:00Z"}, None),
    (ActionType.LOCK_USER, {"account_id": "uid:1101", "restriction": "pilot-account"}, 60),
    (ActionType.ISOLATE_HOST, {"profile": "pilot-isolation"}, 60),
    (ActionType.SINKHOLE_DOMAIN, {"domain": "fixture.test", "profile": "pilot-hosts"}, 60),
    (ActionType.SCAN_ENDPOINT, {"profile": "pilot-file"}, None),
])
def test_primary_contract_requires_capability_identity_and_independent_verification(
    communication, action, parameters, duration, platform,
):
    r, client, headers, _, _ = communication
    if action is ActionType.KILL_PROCESS:
        executable = "C:/Fixture/child.exe" if platform == "windows" else "/opt/fixture/child"
        parameters = parameters | {"executable": executable}
    if action is ActionType.LOCK_USER and platform == "windows":
        parameters = parameters | {"account_id": "S-1-5-21-101-102-103-1101"}
    _queue(r, action, parameters, duration, platform)
    r.repo.execution_readiness.return_value["reported_capabilities"] = []
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    r.repo.insert_attempt.assert_not_called()
    r.repo.execution_readiness.return_value["reported_capabilities"] = [action.value]
    response = client.post(POLL, json={}, headers=headers)
    if action is ActionType.ISOLATE_HOST:
        assert response.status_code == 204
        r.repo.insert_attempt.assert_not_called()
        return
    assert response.status_code == 200
    envelope = verify_action_envelope(response.content, trusted_keys=r.trusted_keys,
        expected_device_id=r.identity.device_id, expected_credential_id=r.identity.credential_id,
        now=NOW, protected_targets=ProtectedTargets())
    assert envelope.action.action_type is action
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    ack = action_path(envelope.action_id, "ack")
    result = action_path(envelope.action_id, "result")
    body = {"attempt_id": str(envelope.attempt_id)}
    assert client.post(ack, json={"attempt_id": str(uuid4())}, headers=headers).status_code == 404
    assert client.post(action_path(uuid4(), "result"), json=body | {"outcome": "inconclusive"},
                       headers=headers).status_code == 404
    first = client.post(ack, json=body, headers=headers)
    retry = client.post(ack, json=body, headers=headers)
    assert first.json() == retry.json() == body | {"state": "EXECUTING"}
    pending = client.post(result, json=body | {"outcome": "postcondition_verified"}, headers=headers)
    assert pending.json() == body | {"state": "EXECUTING", "outcome_verified": False}
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    r.verifier.return_value = outcome
    identity = r.state.attempts[envelope.attempt_id].identity
    evidence = r.service.verify_reported_outcome(identity, r.principal, outcome)
    saved = r.service.finalize_outcome(identity, r.principal, outcome, verification=evidence)
    assert saved.state is AttemptState.SUCCEEDED
    events = [call.args[3] for call in r.repo.append_audit.call_args_list]
    assert events == ["execution_reserved", "execution_issued", "execution_acknowledged", "execution_outcome"]


@pytest.mark.parametrize("field", ["device_id", "credential_id"])
@pytest.mark.parametrize("operation", ["ack", "result"])
def test_authenticated_alternate_scope_cannot_use_another_attempt(communication, monkeypatch, field, operation):
    r, client, headers, _, _ = communication
    payload = client.post(POLL, json={}, headers=headers).json()["payload"]
    alternate = replace(r.principal, **{field: uuid4()})
    object.__setattr__(alternate, "_provenance", r.principal._provenance)
    monkeypatch.setattr(app.dependency_overrides[routes.get_agent_service](),
                        "authenticate_communication", Mock(return_value=alternate))
    body = {"attempt_id": payload["attempt_id"]}
    if operation == "result":
        body["outcome"] = "inconclusive"
    assert client.post(action_path(payload["action_id"], operation), json=body, headers=headers).status_code == 404
    assert r.state.attempts[UUID(payload["attempt_id"])].state is AttemptState.DISPATCHED


@pytest.mark.parametrize("scope", ["valid", "no_observer", "shared_key", "unpinned", "malformed", "wrong_action"])
def test_configured_ip_service_controls_poll_ack_and_result(communication, monkeypatch, scope):
    r, client, headers, _, _ = communication
    observer, trust = ephemeral_dispatch_key()
    pins = {r.identity.device_id: (trust, observer.key_id)}
    if scope == "no_observer":
        pins.clear()
    if scope == "shared_key":
        pins[r.identity.device_id] = (r.trusted_keys, r.signing_key.key_id)
    if scope == "unpinned":
        pins[r.identity.device_id] = (TrustedActionKeys({}), observer.key_id)
    if scope == "malformed":
        pins[r.identity.device_id] = (trust,)
    service = ResponseDispatchService(signing_key=r.signing_key, ip_block_start=True, ip_block_observers=pins)
    monkeypatch.setattr(service, "_transaction", r.service._transaction)
    monkeypatch.setattr(app.state, "response_ip_execution_service", service, raising=False)
    for dependency in (routes.get_poll_service, routes.get_execution_service):
        monkeypatch.delitem(app.dependency_overrides, dependency)
    if scope != "wrong_action":
        _queue(r, ActionType.BLOCK_IP, {"ip": "10.8.0.42"}, 60, "linux")
    delivery = client.post(POLL, json={}, headers=headers)
    if scope != "valid":
        assert delivery.status_code == 204
        r.repo.insert_attempt.assert_not_called()
        return
    assert delivery.status_code == 200
    payload = delivery.json()["payload"]
    path = action_path(payload["action_id"], "ack")
    body = {"attempt_id": payload["attempt_id"]}
    assert client.post(path, json=body, headers=headers).status_code == 403
    assert client.post(path, json=body | {"ip_block_nonce": "a" * 32, "observer_timing_nonce": "b" * 32},
                       headers=headers).status_code == 422
    accepted = client.post(path, json=body | {"ip_block_nonce": "a" * 32}, headers=headers)
    assert accepted.status_code == 200
    proof = parse_signed_ip_block_acknowledgement(accepted.headers[IP_BLOCK_ACK_HEADER], r.trusted_keys)
    assert proof.authorization_digest == sha256(delivery.content).hexdigest()
    receipt = sign_ip_block_receipt(proof, NOW, "a" * 64, observer).decode("ascii")
    result = action_path(payload["action_id"], "result")
    body |= {"outcome": "postcondition_verified"}
    assert client.post(result, json=body | {"ip_block_receipt": receipt, "reversal_receipt": "other"},
                       headers=headers).status_code == 422
    forged = client.post(result, json=body | {"ip_block_receipt": "unverified"}, headers=headers)
    assert forged.status_code == 403
    assert r.state.action.execution_state is ExecutionState.EXECUTING
    accepted = client.post(result, json=body | {"ip_block_receipt": receipt}, headers=headers)
    assert accepted.json()["state"] == "SUCCEEDED"
    assert PRIMARY_COMPLETION_HEADER in accepted.headers


def test_acknowledgement_lost_before_expiry_never_redelivers(communication):
    r, client, headers, _, _ = communication
    payload = client.post(POLL, json={}, headers=headers).json()["payload"]
    attempt_id = UUID(payload["attempt_id"])
    ack = action_path(payload["action_id"], "ack")
    assert client.post(ack, json={"attempt_id": str(attempt_id)}, headers=headers).status_code == 200
    # The agent did not receive the acknowledgement. The committed lease
    # remains unresolved and a new poll cannot reserve another attempt.
    record = r.state.attempts[attempt_id]
    r.repo.now.return_value = record.lease_expires_at
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    expired = r.service.expire_lease(record.identity.action_id, attempt_id)
    assert expired.state is AttemptState.UNKNOWN and expired.outcome_code is OutcomeCode.LEASE_EXPIRED
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    r.repo.insert_attempt.assert_called_once()


@pytest.mark.parametrize("platform", ["windows", "linux"])
def test_reversal_poll_and_ack_keep_one_bound_grant_and_require_ownership(
    communication, monkeypatch, grant, signing, platform,
):
    r, client, headers, _, _ = communication
    binding, historical, _ = grant
    scoped_action = replace(binding.action, device_id=r.identity.device_id)
    offered = replace(binding, action=scoped_action, credential_id=r.identity.credential_id)
    offer = sign_reversal_offer(offered, signing.key)
    action = replace(r.queued, action_id=offered.reversal_action_id, action_type=scoped_action.action_type,
        target_key=scoped_action.target_key, parameters=scoped_action.parameters.model_dump(),
        original_action_id=offered.original_action_id, execution_deadline=offered.execution_deadline,
        execution_state=ExecutionState.DISPATCHED)
    original = replace(action, action_id=offered.original_action_id, action_type=historical.action.action_type,
        original_action_id=None, mitigation_duration_seconds=120, execution_state=ExecutionState.SUCCEEDED)
    identity = AttemptIdentity(action.action_id, offered.reversal_attempt_id, action.device_id,
                               offered.credential_id, uuid4())
    stored = r.repo.insert_attempt(identity, offered.issued_at, offered.lease_expires_at)
    r.state.attempts[identity.attempt_id] = replace(stored, state=AttemptState.DISPATCHED,
        dispatched_at=offered.issued_at, authorization_expires_at=offered.expires_at,
        authorization_digest=sha256(offer).hexdigest())
    r.state.action = action
    r.repo.get.side_effect = lambda action_id, **_: original if action_id == original.action_id else r.state.action
    read_attempt = r.repo.get_attempt.side_effect
    r.repo.get_attempt.side_effect = lambda act, attempt: (
        SimpleNamespace(state=AttemptState.SUCCEEDED, outcome_code=OutcomeCode.POSTCONDITION_VERIFIED,
                        authorization_digest=offered.original_authorization_digest, completed_at=offered.issued_at)
        if (act, attempt) == (original.action_id, offered.original_attempt_id) else read_attempt(act, attempt)
    )
    r.repo.now.return_value = offered.issued_at
    r.repo.execution_readiness.return_value["last_heartbeat_at"] = offered.issued_at
    r.repo.device.return_value = replace(r.repo.device.return_value, platform=platform)
    r.repo.active_operator_session.return_value = True
    observer, trust = ephemeral_dispatch_key()
    ownership = Mock(return_value=None)
    exchange = ReversalExchangeService(device_id=action.device_id, authorization_trust=signing.trusted,
        observer_trust=trust, observer_key_id=observer.key_id, signing_key=signing.key, ownership_verifier=ownership)
    monkeypatch.setattr(exchange, "_transaction", r.service._transaction)
    monkeypatch.setattr(app.state, "response_reversal_exchange", exchange, raising=False)
    monkeypatch.delitem(app.dependency_overrides, routes.get_poll_service)
    monkeypatch.delenv("INTELSOC_ACTION_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("INTELSOC_ACTION_SIGNING_PUBLIC_KEY", raising=False)
    row = {"offer": offer, "original_action_id": offered.original_action_id, "journal_id": offered.journal_id,
           "original_attempt_id": offered.original_attempt_id, "claim_authorization": None,
           "original_authorization_digest": offered.original_authorization_digest,
           "approver_id": r.repo.execution_approval.return_value["actor_user_id"], "session_id": uuid4(), "receipt_digest": None, "completion": None}

    def read(sql, parameters=()):
        if "SELECT exchange.offer" in sql:
            return Mock(fetchone=Mock(return_value={"offer": offer} if parameters[-1] == offered.journal_id else None))
        if "SET claim_authorization" in sql:
            row["claim_authorization"] = parameters[0]
        if "SET receipt_digest" in sql:
            row["receipt_digest"], row["completion"] = parameters[:2]
        return Mock(fetchone=Mock(return_value=row))

    r.repo.cursor.execute.side_effect = read
    poll = client.post(POLL, json={"reversal_journal_id": str(offered.journal_id)}, headers=headers)
    assert poll.status_code == 200 and poll.content == offer
    assert client.post(POLL, json={"reversal_journal_id": str(uuid4())}, headers=headers).status_code == 204
    ack = action_path(identity.action_id, "ack")
    result = action_path(identity.action_id, "result")
    body = {"attempt_id": str(identity.attempt_id)}
    assert client.post(ack, json=body, headers=headers).status_code == 403
    assert client.post(result, json=body | {"outcome": "inconclusive"}, headers=headers).status_code == 403
    request = body | {"reversal_offer_digest": sha256(offer).hexdigest()}
    assert client.post(ack, json=request, headers=headers).status_code == 403
    if action.action_type is ActionType.UNISOLATE_HOST:
        ownership.assert_not_called()
        assert row["claim_authorization"] is None
        return
    ownership.return_value = sign_reversal_ownership(offered, offered.issued_at, observer)
    assert client.post(ack, json=request | {"reversal_offer_digest": "b" * 64}, headers=headers).status_code == 409
    accepted = client.post(ack, json=request, headers=headers)
    assert accepted.status_code == 200, accepted.text
    assert client.post(ack, json=request, headers=headers).content == accepted.content
    claim = read_reversal_authorization(accepted.content, signing.trusted)
    report = body | {"outcome": "postcondition_verified"}
    assert client.post(result, json=report | {"reversal_receipt": "unverified"}, headers=headers).status_code == 403
    assert r.state.action.execution_state is ExecutionState.EXECUTING
    observation = ReversalObservation("restored", "b" * 64, offered.issued_at)
    receipt = sign_reversal_observation(accepted.content, claim, observation,
                                        authorization_trust=signing.trusted, observer_key=observer).decode("ascii")
    accepted = client.post(result, json=report | {"reversal_receipt": receipt}, headers=headers)
    assert accepted.json()["state"] == "SUCCEEDED"
    replay = client.post(result, json=report | {"reversal_receipt": receipt, "reversal_confirmation_only": True},
                         headers=headers)
    assert replay.status_code == 200
    assert replay.headers[routes.REVERSAL_COMPLETION_HEADER] == accepted.headers[routes.REVERSAL_COMPLETION_HEADER]
    events = [call.args[3] for call in r.repo.append_audit.call_args_list]
    assert events.count("execution_acknowledged") == events.count("execution_outcome") == 1
