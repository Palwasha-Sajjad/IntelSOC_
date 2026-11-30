"""Isolated signed lifecycle tests for the one-shot lab scan runtime."""

from dataclasses import replace
from datetime import datetime
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import client, lab_scan_runtime as lab, native_scan
from app.endpoint_agent.config import AgentConfig, ConfigurationError
from app.endpoint_agent.journal import JournalState, LocalObservation
from app.endpoint_agent.transport import AgentReply, HttpsTransport, NetworkError, POLL, ProtocolError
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


def test_transport_rejects_non_lab_origin_and_noncanonical_routes(scan):
    with pytest.raises(ConfigurationError):
        lab.LabScanTransport(AgentConfig(**scan.profile))
    for route in ("/api/v1/response/agent/heartbeat", f"{lab._ACTION_ROOT}{uuid4()}/ack?x=1",
                  f"{lab._ACTION_ROOT}{str(uuid4()).upper()}/result"):
        with pytest.raises(ProtocolError):
            run(lab.LabScanTransport(scan.saved.config).post(route, b"{}", bearer=scan.credential.value,
                                                             response_limit=lab.MAX_METADATA_BYTES))
    assert scan.posts == []
