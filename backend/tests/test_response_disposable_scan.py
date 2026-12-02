"""Scoped scan composition through in-process HTTP, inert storage and real SQLite."""

from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.api.routes import response, response_agents as routes
from app.endpoint_agent import client as endpoint_client, lab_scan_runtime as pilot
from app.endpoint_agent.client import AgentClient
from app.endpoint_agent.config import AgentConfig, AgentCredential
from app.endpoint_agent.journal import ExecutionJournal, JournalState, LocalObservation
from app.endpoint_agent.managed_scan import ManagedScanRuntime
from app.endpoint_agent.runtime import AgentRuntime
from app.endpoint_agent.transport import AgentReply, HEARTBEAT, HttpsTransport
from app.main import app
from app.response.action_protocol import TrustedActionKeys, _canonical_json, _encode_base64url, _wire_time, verify_action_envelope
from app.response.execution_persistence import AttemptState, OutcomeCode
from app.response.lab_scan_evidence import (
    _observation, configure_disposable_linux_scan, configure_disposable_scan, configure_live_scan_pilot,
)
from app.response.lab_scan_receipt import LINUX_PILOT_DEVICE, LIVE_RECEIPT_DOMAIN, PILOT_FIXTURE_DIGEST
from test_endpoint_agent import run
from test_endpoint_journal import Credentials
from test_response_agent import agent
from test_response_agent_communication import POLL, action_path, communication
from test_response_execution import execution
from test_response_service import NOW, setup


@pytest.fixture
def disposable(communication, monkeypatch):
    r, client, headers, _, _ = communication
    monkeypatch.setattr(app, "dependency_overrides", {})
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    pin = sha256(raw).hexdigest()
    signer = r.service._signing_key
    approver = uuid4()
    connect = Mock(side_effect=AssertionError("unexpected database connection"))
    r.repo.device.return_value = replace(r.repo.device.return_value, platform="linux")
    r.state.action = replace(r.state.action, parameters={"profile": "pilot-file"}, target_key="scan:pilot-file")
    r.repo.execution_approval.return_value["actor_user_id"] = approver
    config = dict(observer_trust=TrustedActionKeys({pin: _encode_base64url(raw)}), observer_key_id=pin,
                  signing_key=signer, signing_key_id=signer.key_id, authorization_trust=r.trusted_keys,
                  action_id=r.identity.action_id, device_id=r.identity.device_id, credential_id=r.identity.credential_id,
                  connect=connect, approver_id=approver)
    return r, client, headers, key, config


def _install(config, r, monkeypatch):
    configure_disposable_scan(app, **config)
    dispatch = app.dependency_overrides[routes.get_poll_service]()
    service = app.dependency_overrides[routes.get_execution_service]()
    authentication = app.dependency_overrides[routes.get_agent_service]()
    operator = app.dependency_overrides[response.get_response_service]()
    assert dispatch._connect is service._connect is authentication._connect is operator._connect is config["connect"]
    monkeypatch.setattr(type(dispatch), "_transaction", lambda self: r.service._transaction())
    monkeypatch.setattr(service, "_transaction", r.service._transaction)
    monkeypatch.setattr(authentication, "_transaction", r.agent.service._transaction)
    monkeypatch.setitem(app.dependency_overrides, routes.get_agent_service, lambda: authentication)
    return service


def test_disposable_windows_requires_timed_ack_and_independent_receipt(disposable, monkeypatch):
    from app.response.defender_timing import TIMED_ACK_HEADER, parse_signed_acknowledgement
    from app.response.lab_defender_receipt import WINDOWS_PILOT_FIXTURE_DIGEST, issue_defender_receipt
    from test_response_lab_defender_evidence import FIXTURE, SID, defender_event

    r, client, headers, observer, config = disposable
    r.repo.device.return_value = replace(r.repo.device.return_value, platform="windows")
    service = _install(config | {"platform": "windows"}, r, monkeypatch)
    assert service.requires_defender_timing
    delivery = client.post(POLL, json={}, headers=headers)
    assert delivery.status_code == 200
    attempt = delivery.json()["payload"]["attempt_id"]
    action = config["action_id"]
    body = {"attempt_id": attempt}
    ack = action_path(action, "ack")
    assert client.post(ack, json=body, headers=headers).status_code == 403
    nonce = "b" * 32
    response = client.post(ack, json=body | {"observer_timing_nonce": nonce}, headers=headers)
    proof, signature = parse_signed_acknowledgement(response.headers[TIMED_ACK_HEADER], r.trusted_keys)
    assert (proof.device_id, proof.credential_id, proof.nonce, proof.authorization_digest) == (
        config["device_id"], config["credential_id"], nonce, sha256(delivery.content).hexdigest(),
    )
    result = body | {"outcome": "postcondition_verified", "observer_receipt": "unverified"}
    response = client.post(action_path(action, "result"), json=result, headers=headers)
    assert response.json() == body | {"state": "EXECUTING", "outcome_verified": False}
    launched, observed = NOW + timedelta(seconds=1), NOW + timedelta(seconds=4)
    scan_id = uuid4()
    digest = WINDOWS_PILOT_FIXTURE_DIGEST
    receipt = issue_defender_receipt(delivery.content, action_trust=r.trusted_keys, observer_key=observer,
        action_id=action, device_id=config["device_id"], credential_id=config["credential_id"],
        fixture=FIXTURE, fixture_digest=digest, fixture_digest_before=digest, fixture_digest_after=digest,
        scanner_sid=SID, launched_at=launched, observed_at=observed, launch_record_id=10, returncode=0,
        event_xml=(defender_event(1000, 11, launched, scan_id, target=FIXTURE),
                   defender_event(1001, 12, observed, scan_id)),
        acknowledgement=proof, acknowledgement_signature=signature,
        server_started_earliest=launched, server_observed_latest=observed)
    r.repo.now.return_value = observed
    response = client.post(action_path(action, "result"), headers=headers,
                           json=result | {"observer_receipt": receipt.decode("ascii")})
    assert response.json() == body | {"state": "SUCCEEDED", "outcome_verified": True}


@pytest.mark.parametrize("failure", ["wrong_pin", "untrusted_signer", "same_observer", "legacy_device", "legacy_composer",
                                     "preconfigured_app"])
def test_disposable_configuration_refuses_untrusted_or_existing_scope(disposable, failure):
    _, _, _, _, config = disposable
    if failure == "wrong_pin":
        config["signing_key_id"] = "0" * 64
    if failure == "untrusted_signer":
        config["authorization_trust"] = config["observer_trust"]
    if failure == "same_observer":
        config |= {"observer_trust": config["authorization_trust"], "observer_key_id": config["signing_key_id"]}
    if failure == "legacy_device":
        config["device_id"] = LINUX_PILOT_DEVICE
    if failure == "preconfigured_app":
        app.dependency_overrides[routes.get_execution_service] = lambda: None
    before = dict(app.dependency_overrides)
    with pytest.raises(ValueError):
        if failure == "legacy_composer":
            configure_live_scan_pilot(app, **{key: value for key, value in config.items()
                if key not in {"connect", "authorization_trust", "signing_key_id", "approver_id"}})
        else:
            configure_disposable_linux_scan(app, **config)
    assert app.dependency_overrides == before


@pytest.mark.parametrize("failure", ["anonymous", "revoked_credential", "wrong_device", "wrong_platform", "analyst_approval",
                                     "self_approval", "demoted_approver", "wrong_action", "wrong_profile", "expired", "prior_unknown"])
def test_disposable_poll_does_not_reserve_ineligible_work(disposable, monkeypatch, failure):
    r, client, headers, _, config = disposable
    if failure == "anonymous":
        headers = {}
    if failure == "revoked_credential":
        r.agent.repo.credential.return_value["status"] = "revoked"
    if failure == "wrong_device":
        config["device_id"] = uuid4()
    if failure == "wrong_platform":
        r.repo.device.return_value = replace(r.repo.device.return_value, platform="windows")
    if failure == "analyst_approval":
        r.repo.execution_approval.return_value["actor_type"] = "analyst"
    if failure == "self_approval":
        r.state.action = replace(r.state.action, requested_by=config["approver_id"])
    if failure == "demoted_approver":
        r.repo.operator.return_value = ("analyst", "active")
    if failure == "wrong_action":
        r.repo.queued_candidates.return_value = [{"action_id": uuid4(), "created_at": NOW}]
    if failure == "wrong_profile":
        r.state.action = replace(r.state.action, parameters={"profile": "quick"}, target_key="scan:quick")
    if failure == "expired":
        r.state.action = replace(r.state.action, execution_deadline=NOW)
    if failure == "prior_unknown":
        r.repo.device_has_unresolved_attempt.side_effect = None
        r.repo.device_has_unresolved_attempt.return_value = True

    _install(config, r, monkeypatch)
    result = client.post(POLL, json={}, headers=headers)
    denied = {"anonymous": 401, "revoked_credential": 401, "wrong_device": 403, "wrong_platform": 403}
    assert result.status_code == denied.get(failure, 204)
    assert not r.state.attempts
    r.repo.append_audit.assert_not_called()
    config["connect"].assert_not_called()


@pytest.mark.parametrize("observer_available", [True, False])
def test_existing_managed_runtime_exercises_scoped_scan_composition(disposable, monkeypatch, tmp_path, observer_available):
    from asyncio import Event
    import json
    from unittest.mock import AsyncMock

    r, client, headers, key, config = disposable
    service = _install(config, r, monkeypatch)
    local_now = NOW
    account = AgentCredential(r.agent.credential)
    pin = config["signing_key_id"]
    public = config["signing_key"]._private_key.public_key().public_bytes_raw()
    endpoint = AgentConfig(server_url="https://disposable.fixture.invalid", device_id=config["device_id"],
        ca_file=tmp_path / "ca.pem", public_keys={pin: _encode_base64url(public)})
    directory = tmp_path / "journal"
    directory.mkdir(mode=0o700)
    journal = ExecutionJournal.initialize(directory / "attempts.sqlite3", endpoint,
        Credentials(endpoint.device_id, account), clock=lambda: local_now)
    ready = Mock()
    monkeypatch.setattr(pilot, "require_observer_ready", ready)
    monkeypatch.setattr(pilot, "_now", lambda: local_now)
    monkeypatch.setattr(pilot, "_clock_delays", lambda *_: (0, 0))

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return local_now

    monkeypatch.setattr(endpoint_client, "datetime", Clock)
    monkeypatch.setattr(HttpsTransport, "__init__", lambda self, config:
                        object.__setattr__(self, "profile", config.connection_profile))
    advertised = []

    async def transport(self, path, body, *, bearer, response_limit):
        assert headers["Authorization"] == "Bearer " + bearer
        if path == HEARTBEAT:
            capabilities = json.loads(body)["reported_capabilities"]
            advertised.append(capabilities)
            r.repo.execution_readiness.return_value = {"last_heartbeat_at": local_now, "reported_capabilities": capabilities}
            return AgentReply(200, (("Content-Type", "application/json"),), _canonical_json({
                "last_heartbeat_at": _wire_time(local_now), "heartbeat_interval_seconds": 30,
            }))
        result = client.post(path, content=body, headers=headers | {"Content-Type": "application/json"})
        return AgentReply(result.status_code, tuple(result.headers.items()), result.content)

    monkeypatch.setattr(HttpsTransport, "_send", transport)

    def observe(action_id, wire, *, observer_uid):
        nonlocal local_now
        attempt, = r.state.attempts.values()
        assert action_id == config["action_id"] and observer_uid == 1001
        assert attempt.acknowledged_at == NOW and journal.get(action_id).state is JournalState.EXECUTING
        assert attempt.authorization_digest == sha256(wire).hexdigest()
        if not observer_available:
            raise pilot.ObserverReadinessError("synthetic observer failure after acknowledgement")
        binding = service._outcome_binding(attempt, OutcomeCode.POSTCONDITION_VERIFIED)
        body = _observation(binding, PILOT_FIXTURE_DIGEST, NOW + timedelta(seconds=1), NOW + timedelta(seconds=2))
        del body["owner_id"], body["acknowledged_at"]
        local_now = NOW + timedelta(seconds=3)
        r.repo.now.return_value = local_now
        return _canonical_json({"observation": body,
            "signature": _encode_base64url(key.sign(LIVE_RECEIPT_DOMAIN + _canonical_json(body)))})

    observed = Mock(side_effect=observe)
    monkeypatch.setattr(pilot, "request_receipt", observed)
    managed_pilot = pilot.LabScanRuntime(endpoint, journal, Mock(), observer_uid=1001, approved_action=config["action_id"],
        linux_credential_id=account.identifier, lab_origin=endpoint.server_url)
    heartbeat = AgentRuntime(AgentClient(endpoint, HttpsTransport(endpoint)), account)
    monkeypatch.setattr(heartbeat, "run", AsyncMock())
    runtime = ManagedScanRuntime(managed_pilot, heartbeat, account, enabled=True)
    run(runtime.run(Event()))
    assert advertised == [[], ["scan_endpoint"], []]
    assert r.state.action.execution_state.value == ("SUCCEEDED" if observer_available else "EXECUTING")
    assert journal.get(config["action_id"]).state is (JournalState.REPORTED if observer_available else JournalState.EXECUTING)
    assert journal.has_unresolved_work()
    ready.assert_called_once()
    observed.assert_called_once()
    heartbeat.run.assert_awaited_once()


@pytest.mark.parametrize("outcome", ["verified", "forged_observer", "wrong_fixture", "wrong_attempt", "expired_receipt", "lost_report"])
def test_scoped_delivery_claim_verification_and_recovery(disposable, monkeypatch, tmp_path, outcome):
    r, client, headers, key, config = disposable
    service = _install(config, r, monkeypatch)
    offered = client.post(POLL, json={}, headers=headers)
    assert offered.status_code == 200
    authorization = verify_action_envelope(offered.content, trusted_keys=r.trusted_keys, expected_device_id=config["device_id"],
        expected_credential_id=config["credential_id"], now=NOW, protected_targets=service._protected_targets)
    ids = authorization.action_id, authorization.attempt_id
    body = {"attempt_id": str(ids[1])}
    assert client.post(action_path(uuid4(), "ack"), json=body, headers=headers).status_code == 403
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    assert client.post(POLL, json={"reversal_journal_id": str(uuid4())}, headers=headers).status_code == 403

    current = NOW
    credential = AgentCredential(r.agent.credential)
    public = r.service._signing_key._private_key.public_key().public_bytes_raw()
    local_config = AgentConfig(server_url="https://disposable.fixture.invalid", device_id=config["device_id"],
        ca_file=tmp_path / "ca.pem", public_keys={authorization.key_id: _encode_base64url(public)})
    directory = tmp_path / "journal"
    directory.mkdir(mode=0o700)
    store = Credentials(local_config.device_id, credential)
    journal = ExecutionJournal.initialize(directory / "attempts.sqlite3", local_config, store, clock=lambda: current)
    digest = journal.begin_delivered_acknowledgement(offered.content, authorization)
    assert client.post(action_path(ids[0], "ack"), json=body, headers=headers).status_code == 200
    assert journal.confirm_acknowledgement(*ids)
    assert journal.claim_instruction(*ids, expected_digest=digest)
    assert journal.claim_instruction(*ids, expected_digest=digest) is None
    assert journal.record_outcome(*ids, LocalObservation.EFFECT_UNVERIFIED)

    attempt = r.state.attempts[ids[1]]
    binding = service._outcome_binding(attempt, OutcomeCode.POSTCONDITION_VERIFIED)
    completed = NOW + timedelta(seconds=2)
    if outcome == "expired_receipt":
        completed = attempt.authorization_expires_at - timedelta(seconds=1)
    observation = _observation(binding, PILOT_FIXTURE_DIGEST, NOW + timedelta(seconds=1), completed)
    del observation["owner_id"], observation["acknowledged_at"]
    if outcome == "wrong_fixture":
        observation["fixture_sha256"] = "e" * 64
    if outcome == "wrong_attempt":
        observation["attempt_id"] = str(uuid4())
    if outcome == "forged_observer":
        key = Ed25519PrivateKey.generate()
    receipt = _canonical_json({"observation": observation, "signature": _encode_base64url(
        key.sign(LIVE_RECEIPT_DOMAIN + _canonical_json(observation)))}).decode("ascii")
    current = completed + timedelta(seconds=1)
    r.repo.now.return_value = current
    if outcome != "lost_report":
        submitted = body | {"outcome": "postcondition_verified", "observer_receipt": receipt}
        path = action_path(ids[0], "result")
        if outcome == "verified":
            for _ in range(2):
                assert client.post(path, json=submitted, headers=headers).json() == body | {
                    "state": "SUCCEEDED", "outcome_verified": True,
                }
            assert journal.mark_reported(*ids)
        else:
            assert client.post(path, json=submitted, headers=headers).json() == body | {
                "state": "EXECUTING", "outcome_verified": False,
            }

    if outcome != "verified":
        current = attempt.lease_expires_at
        r.repo.now.return_value = current
        assert service.expire_lease(*ids).state is AttemptState.UNKNOWN
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    reopened = ExecutionJournal.reopen(directory / "attempts.sqlite3", local_config, store,
                                      expected_instance_id=journal.instance_id, clock=lambda: current)
    assert reopened.has_unresolved_work()
    assert reopened.get(ids[0]).state is (JournalState.REPORTED if outcome == "verified" else JournalState.OUTCOME_RECORDED)
    assert len(r.state.attempts) == 1
    assert [call.args[3] for call in r.repo.append_audit.call_args_list].count("execution_outcome") == (outcome == "verified")
    config["connect"].assert_not_called()
