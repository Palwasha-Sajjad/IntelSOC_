"""Isolated signed lifecycle tests for the one-shot lab scan runtime."""

from dataclasses import replace
from datetime import datetime, timedelta
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import client, lab_scan_runtime as lab, native_scan
from app.endpoint_agent.config import AgentConfig, ConfigurationError
from app.endpoint_agent.journal import JournalState, LocalObservation
from app.endpoint_agent.transport import AgentReply, HEARTBEAT, HttpsTransport, NetworkError, POLL, ProtocolError
from app.response.domain import ScanParameters
from test_endpoint_agent import credential, profile, reply, run, setup, signing
from test_endpoint_journal import Fixture


@pytest.fixture
def scan(tmp_path, profile, signing, credential, monkeypatch):
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    saved = Fixture(directory / "scan.sqlite3", profile | {"server_url": lab.LAB_ORIGIN}, signing, credential)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return saved.clock()

    monkeypatch.setattr(client, "datetime", Clock)
    monkeypatch.setattr(native_scan, "_now", saved.clock)
    monkeypatch.setattr(lab, "_now", saved.clock)
    monkeypatch.setattr(HttpsTransport, "__init__", lambda self, config:
                        object.__setattr__(self, "profile", config.connection_profile))
    native = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(native_scan.subprocess, "run", native)
    adapter = Mock()
    adapter.command.return_value = ("synthetic-scan",)
    adapter.completed.side_effect = lambda code: code == 0
    runtime = lab.LabScanRuntime(saved.config, saved.journal, adapter)
    responses, posts = [], []

    async def send(self, path, body, *, bearer, response_limit):
        assert bearer == credential.value
        posts.append((path, json.loads(body)))
        item = responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(lab.LabScanTransport, "_send", send)
    return SimpleNamespace(**locals())


def offer(scan, profile_name=native_scan.PILOT_PROFILE):
    action = replace(scan.signing.action, parameters=ScanParameters(profile=profile_name),
                     target_key=f"scan:{profile_name}")
    return AgentReply(200, (("Content-Type", "application/json"),), scan.saved.wire(candidate=action))


def test_successful_observation_is_durable_replay_safe_and_unverified(scan):
    wire = offer(scan)
    action, attempt = scan.saved.ids
    scan.responses.extend([wire, reply(200, {"attempt_id": str(attempt), "state": "EXECUTING"}), wire])

    def process(*_args, **_options):
        assert scan.saved.journal.get(action).state is JournalState.EXECUTING
        return SimpleNamespace(returncode=0)

    scan.native.side_effect = process
    assert run(scan.runtime.run_once(scan.credential)) is lab.ScanStep.OBSERVATION_RECORDED
    assert run(scan.runtime.run_once(scan.credential)) is lab.ScanStep.DUPLICATE
    assert scan.posts == [(POLL, {}), (f"{lab._ACTION_ROOT}{action}/ack", {"attempt_id": str(attempt)}), (POLL, {})]
    assert scan.saved.reopen().get(action).history[-1].code == LocalObservation.EFFECT_UNVERIFIED
    scan.native.assert_called_once()


@pytest.mark.parametrize("failure", ["network", "unexpected_attempt", "unexpected_state"])
def test_uncertain_acknowledgement_preserves_journal_without_execution(scan, failure):
    action, attempt = scan.saved.ids
    replies = {"network": NetworkError("synthetic loss"),
               "unexpected_attempt": reply(200, {"attempt_id": str(uuid4()), "state": "EXECUTING"}),
               "unexpected_state": reply(200, {"attempt_id": str(attempt), "state": "UNKNOWN"})}
    scan.responses.extend([offer(scan), replies[failure]])
    assert run(scan.runtime.run_once(scan.credential)) is lab.ScanStep.RECONCILIATION_REQUIRED
    assert scan.saved.reopen().get(action).state is JournalState.ACK_PENDING
    assert len(scan.posts) == 2
    scan.native.assert_not_called()


@pytest.mark.parametrize("at_ack", [False, True])
def test_shutdown_preserves_committed_scan_without_starting_native_work(scan, monkeypatch, at_ack):
    from asyncio import Event

    stop = Event()
    scan.responses.append(offer(scan))
    if at_ack:
        acknowledge = AsyncMock(side_effect=lambda *_: stop.set())
        monkeypatch.setattr(scan.runtime._client, "acknowledge_scan", acknowledge)
    else:
        poll = scan.runtime._client.poll_delivery

        async def poll_then_stop(*args, **kwargs):
            delivery = await poll(*args, **kwargs)
            stop.set()
            return delivery

        monkeypatch.setattr(scan.runtime._client, "poll_delivery", poll_then_stop)

    assert run(scan.runtime.run_once(scan.credential, stop=stop)) is lab.ScanStep.STOPPED
    assert scan.saved.reopen().get(scan.saved.ids[0]).state is (
        JournalState.ACKNOWLEDGED if at_ack else JournalState.RECEIVED)
    scan.native.assert_not_called()
    assert [path for path, _ in scan.posts] == [POLL]


@pytest.mark.parametrize("accepted", [True, False])
def test_native_error_only_reports_inconclusive_and_preserves_uncertainty(scan, accepted):
    action, attempt = scan.saved.ids
    scan.native.return_value = SimpleNamespace(returncode=2)
    scan.responses.extend([offer(scan), reply(200, {"attempt_id": str(attempt), "state": "EXECUTING"}),
                           reply(200, {"attempt_id": str(attempt), "state": "UNKNOWN", "outcome_verified": False})
                           if accepted else NetworkError("synthetic loss")])
    result = run(scan.runtime.run_once(scan.credential))
    assert result is (lab.ScanStep.INCONCLUSIVE_REPORTED if accepted else lab.ScanStep.RECONCILIATION_REQUIRED)
    assert scan.saved.journal.get(action).state is (JournalState.REPORTED if accepted else JournalState.OUTCOME_RECORDED)
    assert scan.posts[-1] == (f"{lab._ACTION_ROOT}{action}/result", {"attempt_id": str(attempt), "outcome": "inconclusive"})
    scan.native.assert_called_once()


def test_other_profile_is_rejected_without_claim_or_acknowledgement(scan):
    scan.responses.append(offer(scan, "quick"))
    assert run(scan.runtime.run_once(scan.credential)) is lab.ScanStep.UNSUPPORTED
    assert scan.saved.journal.get(scan.saved.ids[0]) is None and len(scan.posts) == 1
    scan.native.assert_not_called()


def test_fresh_managed_scan_requires_exact_configured_origin_and_credential(scan):
    origin = "https://response-pilot.example.invalid"
    new = Fixture(scan.directory / "new.sqlite3", scan.profile | {"server_url": origin}, scan.signing, scan.credential)
    settings = {"observer_uid": 1001, "approved_action": new.ids[0], "lab_origin": origin}
    with pytest.raises(ConfigurationError, match="explicit Linux pilot"):
        lab.LabScanRuntime(new.config, new.journal, scan.adapter, **settings)
    with pytest.raises(ConfigurationError, match="isolated lab origin"):
        lab.LabScanRuntime(new.config, new.journal, scan.adapter,
                           **(settings | {"lab_origin": "https://another.example.invalid"}),
                           linux_credential_id=scan.credential.identifier)
    current = uuid4()
    runtime = lab.LabScanRuntime(new.config, new.journal, scan.adapter, **settings, linux_credential_id=current)
    assert runtime._client.config.server_url == origin and runtime._pilot_credential == current
    assert run(runtime._run_once(scan.credential)) is lab.ScanStep.UNAVAILABLE
    assert scan.posts == []
    scan.native.assert_not_called()


@pytest.mark.parametrize("accepted", [True, False])
def test_observed_scan_claims_once_before_calling_observer_and_reports_once(scan, monkeypatch, accepted):
    action, attempt = scan.saved.ids
    wire = offer(scan)
    monkeypatch.setattr(lab, "PILOT_DEVICE", scan.saved.config.device_id)
    monkeypatch.setattr(lab, "PILOT_CREDENTIAL", scan.credential.identifier)
    ready = Mock()
    monkeypatch.setattr(lab, "require_observer_ready", ready)
    heartbeat = Mock()
    heartbeat.heartbeat = AsyncMock(return_value=scan.saved.clock())
    monkeypatch.setattr(lab, "AgentClient", Mock(return_value=heartbeat))
    advertise = AsyncMock()
    monkeypatch.setattr(lab.LabScanRuntime, "_advertise", advertise)
    runtime = lab.LabScanRuntime(scan.saved.config, scan.saved.journal, scan.adapter,
                                 observer_uid=1001, approved_action=action)

    def observe(action_id, offered, *, observer_uid):
        assert scan.saved.reopen().get(action).state is JournalState.EXECUTING
        assert (action_id, offered, observer_uid) == (action, wire.body, 1001)
        return b'{"synthetic_receipt":true}'

    call_observer = Mock(side_effect=observe)
    monkeypatch.setattr(lab, "request_receipt", call_observer)
    scan.responses.extend([wire, reply(200, {"attempt_id": str(attempt), "state": "EXECUTING"}),
                           reply(200, {"attempt_id": str(attempt), "state": "SUCCEEDED" if accepted else "EXECUTING",
                                       "outcome_verified": accepted}), wire])
    expected = lab.ScanStep.VERIFIED_REPORTED if accepted else lab.ScanStep.RECONCILIATION_REQUIRED
    assert run(runtime.run_once(scan.credential)) is expected
    assert run(runtime.run_once(scan.credential)) is lab.ScanStep.DUPLICATE
    assert scan.saved.reopen().get(action).state is (JournalState.REPORTED if accepted else JournalState.OUTCOME_RECORDED)
    assert scan.posts[2] == (f"{lab._ACTION_ROOT}{action}/result", {
        "attempt_id": str(attempt), "outcome": "postcondition_verified", "observer_receipt": '{"synthetic_receipt":true}',
    })
    call_observer.assert_called_once()
    assert ready.call_count == advertise.await_count == 2
    assert heartbeat.heartbeat.await_count == 4
    scan.native.assert_not_called()


@pytest.mark.parametrize("poll_reply,cleanup_failed", [(422, False), (404, True)])
def test_probe_logs_safe_stages_and_never_requests_authorization(scan, monkeypatch, caplog, poll_reply, cleanup_failed):
    action, _ = scan.saved.ids
    monkeypatch.setattr(lab, "PILOT_DEVICE", scan.saved.config.device_id)
    monkeypatch.setattr(lab, "PILOT_CREDENTIAL", scan.credential.identifier)
    ready = Mock(side_effect=lambda *_: scan.posts.append(("observer", {})))
    monkeypatch.setattr(lab, "require_observer_ready", ready)
    monkeypatch.setattr(HttpsTransport, "_send", lab.LabScanTransport._send)
    runtime = lab.LabScanRuntime(scan.saved.config, scan.saved.journal, scan.adapter,
                                 observer_uid=1001, approved_action=action)
    heartbeat = reply(200, {"last_heartbeat_at": scan.saved.clock().isoformat(), "heartbeat_interval_seconds": 30})
    scan.responses.extend([
        heartbeat, heartbeat,
        reply(poll_reply, {"detail": {"code": "invalid_request", "message": "Invalid response request"}}),
        NetworkError("synthetic-sensitive-text") if cleanup_failed else heartbeat,
    ])
    result = run(runtime.run_once(scan.credential, probe=True))
    expected = lab.ScanStep.RECONCILIATION_REQUIRED if cleanup_failed else lab.ScanStep.DELIVERY_PROBE_PASSED
    assert result is expected
    assert [path for path, _ in scan.posts] == ["observer", HEARTBEAT, HEARTBEAT, POLL, HEARTBEAT]
    assert scan.posts[1][1]["reported_capabilities"] == scan.posts[4][1]["reported_capabilities"] == []
    assert scan.posts[2][1]["reported_capabilities"] == ["scan_endpoint"]
    assert scan.posts[3] == (POLL, {"cursor": ""})
    assert scan.saved.journal.get(action) is None
    assert "synthetic-sensitive-text" not in caplog.text and scan.credential.value not in caplog.text
    if cleanup_failed:
        assert "stage=poll_route_probe reason=protocol_rejected http_status=404" in caplog.text
        assert "stage=capability_cleanup reason=https_failed http_status=None" in caplog.text
    else:
        assert "stage=poll_route_probe status=ok http_status=422" in caplog.text
    scan.native.assert_not_called()


def test_heartbeat_clock_discrepancy_stops_before_advertising_or_polling(scan, monkeypatch, caplog):
    action, _ = scan.saved.ids
    monkeypatch.setattr(lab, "PILOT_DEVICE", scan.saved.config.device_id)
    monkeypatch.setattr(lab, "PILOT_CREDENTIAL", scan.credential.identifier)
    monkeypatch.setattr(lab, "require_observer_ready", Mock())
    monkeypatch.setattr(HttpsTransport, "_send", lab.LabScanTransport._send)
    runtime = lab.LabScanRuntime(scan.saved.config, scan.saved.journal, scan.adapter,
                                 observer_uid=1001, approved_action=action)
    ahead = scan.saved.clock() + timedelta(seconds=3.937095)
    scan.responses.append(reply(200, {"last_heartbeat_at": ahead.isoformat(), "heartbeat_interval_seconds": 30}))
    assert run(runtime.run_once(scan.credential)) is lab.ScanStep.RECONCILIATION_REQUIRED
    assert [path for path, _ in scan.posts] == [HEARTBEAT]
    assert scan.posts[0][1]["reported_capabilities"] == []
    assert scan.saved.journal.get(action) is None
    assert "stage=clock_alignment reason=clock_not_aligned" in caplog.text
    scan.native.assert_not_called()


def test_clock_delays_cross_both_bounds_without_changing_wall_time(scan):
    before = scan.saved.clock()
    after = before + timedelta(milliseconds=400)
    server = before + timedelta(milliseconds=250)
    assert lab._clock_delays(before, server, after, 0.4) == pytest.approx((0.30, 0.20))
    with pytest.raises(lab.PilotClockError):
        lab._clock_delays(before, server, after, 0.02)


def test_transport_rejects_non_lab_origin_and_noncanonical_routes(scan):
    with pytest.raises(ConfigurationError):
        lab.LabScanTransport(AgentConfig(**scan.profile))
    for route in ("/api/v1/response/agent/heartbeat", f"{lab._ACTION_ROOT}{uuid4()}/ack?x=1",
                  f"{lab._ACTION_ROOT}{str(uuid4()).upper()}/result"):
        with pytest.raises(ProtocolError):
            run(lab.LabScanTransport(scan.saved.config).post(route, b"{}", bearer=scan.credential.value,
                                                             response_limit=lab.MAX_METADATA_BYTES))
    assert scan.posts == []


@pytest.mark.parametrize("cleanup_failed", [False, True])
def test_empty_poll_requires_successful_capability_withdrawal(scan, monkeypatch, cleanup_failed):
    action, _ = scan.saved.ids
    monkeypatch.setattr(lab, "PILOT_DEVICE", scan.saved.config.device_id)
    monkeypatch.setattr(lab, "PILOT_CREDENTIAL", scan.credential.identifier)
    monkeypatch.setattr(lab, "require_observer_ready", Mock())
    monkeypatch.setattr(lab, "_clock_delays", lambda *_: (0, 0))
    monkeypatch.setattr(HttpsTransport, "_send", lab.LabScanTransport._send)
    runtime = lab.LabScanRuntime(scan.saved.config, scan.saved.journal, scan.adapter,
                                 observer_uid=1001, approved_action=action)
    heartbeat = reply(200, {"last_heartbeat_at": scan.saved.clock().isoformat(), "heartbeat_interval_seconds": 30})
    scan.responses.extend([
        heartbeat, heartbeat, AgentReply(204, (), b""),
        NetworkError("synthetic cleanup failure") if cleanup_failed else heartbeat,
    ])
    expected = lab.ScanStep.RECONCILIATION_REQUIRED if cleanup_failed else lab.ScanStep.NO_DELIVERY
    assert run(runtime.run_once(scan.credential)) is expected
    assert [path for path, _ in scan.posts] == [HEARTBEAT, HEARTBEAT, POLL, HEARTBEAT]
    assert scan.posts[-1][1]["reported_capabilities"] == []
    assert scan.saved.journal.get(action) is None
    scan.native.assert_not_called()
