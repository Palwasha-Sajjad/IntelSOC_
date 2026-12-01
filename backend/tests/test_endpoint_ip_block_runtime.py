"""Exercise signed start, durable native claims, and controlled cleanup with intercepted OS writes."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from ipaddress import ip_network
import json
import sqlite3
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import ip_block_actuator as native
from app.endpoint_agent.ip_block_effect import IPFirewallSnapshot
from app.endpoint_agent.ip_block_ledger import NativeIPLedger
from app.endpoint_agent.ip_block_native import linux_block_plan, windows_block_plan
from app.endpoint_agent.journal import ClaimedInstruction
from app.endpoint_agent.timing import TimeBounds, TimingTracker
from app.response.defender_timing import ExecutionAcknowledgement, signed_acknowledgement, signed_ip_block_acknowledgement
from app.response.domain import ProtectedTargets
from test_endpoint_ip_block_observation import _windows_rules, _wire
from test_endpoint_reversal_claim import credential, persisted, profile, reversal, setup, signing
from test_endpoint_timing import FakeClock


@pytest.mark.parametrize("platform", ["linux", "windows"])
@pytest.mark.parametrize("fault", [None, "fresh_ack", "wrong_nonce", "wrong_domain", "management", "cleanup_uncertain"])
def test_native_ip_start_and_restart_safe_expiry(reversal, monkeypatch, platform, fault):
    saved, scope, wire = reversal
    primary = saved.journal.get(scope.original_action_id).authorization
    pair = native.owned_ip_block_rules(primary.action_id, primary.action)
    identity = {"device": primary.action.device_id, "journal": scope.journal_id}
    state = saved.path.with_name("protected-native.sqlite")
    ledger = NativeIPLedger(state, **identity, initialize=True)
    simulated_clock = FakeClock()
    tracker = TimingTracker(clock=simulated_clock, nonce_factory=lambda: "c"*32)
    wait = Mock(side_effect=lambda seconds: simulated_clock.advance(round(seconds*1_000_000_000)))
    monkeypatch.setattr(native, "sleep", wait)
    active = False
    observed = saved.at

    def read(_):
        if platform == "windows":
            rows = _wire(_windows_rules(pair) if active else [])
            return IPFirewallSnapshot(platform, rows, observed, rows)
        table = {"family": "inet", "name": "intelsoc_response"}
        chains = [{"chain": table | {"table": table["name"], "name": direction, "hook": direction,
                                     "type": "filter", "policy": "accept"}} for direction in ("input", "output")]
        rules = [{"rule": item["add"]["rule"] | {"handle": i+10}}
                 for i, item in enumerate(json.loads(linux_block_plan(pair))["nftables"])]
        return IPFirewallSnapshot(platform, _wire({"nftables": [{"table": table}, *chains, *(rules if active else [])]}),
                                  observed)

    def submit(received_platform, plan, timeout):
        nonlocal active
        assert received_platform == platform and timeout <= 5
        with sqlite3.connect(state) as db:
            armed = db.execute("SELECT authorization, removal_started FROM mitigations").fetchall()
            assert armed == [(wire, int(active))]
        if active and fault == "cleanup_uncertain":
            raise native.NativeIPChangeError("native_timeout")
        active = not active

    mutator = Mock(side_effect=submit)
    monkeypatch.setattr(native, "_submit_owned_rules", mutator)
    monkeypatch.setattr(native, "detect_platform", lambda: platform)
    config = identity | {"credential": primary.credential_id, "trust": saved.config.trusted_keys, "snapshot": read,
        "enabled": True, "block_clock": tracker, "management": ProtectedTargets(networks=(ip_network("10.20.0.0/24"),)),
        "management_ready": lambda: fault != "management", "timing": lambda: TimeBounds(observed, observed)}
    actuator = native.ProtectedIPActuator(**config, ledger=ledger)
    nonce = actuator.begin_block_start()
    ack = ExecutionAcknowledgement(primary.action_id, primary.attempt_id, primary.action.device_id, primary.credential_id,
        sha256(wire).hexdigest(), primary.issued_at, primary.expires_at,
        observed if fault == "fresh_ack" else observed-timedelta(milliseconds=500), observed,
        ("e"*32 if fault == "wrong_nonce" else nonce), saved.signing.key.key_id)
    sign = signed_acknowledgement if fault == "wrong_domain" else signed_ip_block_acknowledgement
    permit = sign(ack, saved.signing.key)
    claim = ClaimedInstruction(primary.action_id, primary.attempt_id, ack.authorization_digest, primary.action)
    if fault in {"wrong_nonce", "wrong_domain", "management"}:
        with pytest.raises(native.NativeIPChangeError):
            actuator.block(claim, wire, permit)
        mutator.assert_not_called()
        return
    actuator.block(claim, wire, permit)
    assert wait.call_count == (1 if fault == "fresh_ack" else 0)
    assert mutator.call_args.args[1] == (windows_block_plan(pair) if platform == "windows" else linux_block_plan(pair))
    assert active
    assert not ledger.consume(primary.attempt_id)
    reopened = native.ProtectedIPActuator(**config, ledger=NativeIPLedger(state, **identity))
    assert reopened.restore_due() == 0
    with pytest.raises(native.NativeIPChangeError, match="protected IP change"):
        reopened.block(claim, wire, permit)
    observed = primary.issued_at + timedelta(seconds=primary.action.duration_seconds)
    assert reopened.restore_due() == (0 if fault == "cleanup_uncertain" else 1)
    assert active is (fault == "cleanup_uncertain")
    assert reopened.restore_due() == 0
    assert mutator.call_count == 2


def test_protected_claims_for_expiry_and_reversal_are_mutually_exclusive(reversal):
    saved, scope, wire = reversal
    ledger = NativeIPLedger(saved.path.with_name("native.sqlite"), device=scope.action.device_id,
                            journal=scope.journal_id, initialize=True)
    assert ledger.arm(attempt=scope.original_attempt_id, action=scope.original_action_id, target="10.8.0.21/32",
                      expires=saved.at, wire=wire, permit="synthetic")
    assert not ledger.consume_reversal(uuid4(), scope.original_action_id, b"wrong authorization")
    assert ledger.consume_reversal(scope.reversal_attempt_id, scope.original_action_id, wire)

    def recover(_, *, claim_cleanup):
        assert claim_cleanup() is False
        return True  # Separately confirmed absence.

    assert ledger.restore_due(saved.at, recover) == 1
    assert not ledger.consume(scope.reversal_attempt_id)


@pytest.mark.parametrize("mode", ["enabled", "delayed_window", "disabled", "no_readiness", "lost_result"])
def test_managed_primary_ip_lifecycle_preserves_uncertainty(persisted, monkeypatch, mode):
    from asyncio import Event, run
    from unittest.mock import AsyncMock

    from app.endpoint_agent.client import AgentClient
    from app.endpoint_agent.ip_block_effect import ControlledIPObservation, observe_ip_block
    from app.endpoint_agent.ip_block_runtime import ManagedIPClient, ManagedIPRuntime
    from app.endpoint_agent.journal import JournalState
    from app.endpoint_agent.runtime import AgentRuntime
    from app.endpoint_agent.transport import POLL, AgentReply
    from app.response.action_protocol import _canonical_json
    from app.response.defender_timing import IP_BLOCK_ACK_HEADER
    from app.response.domain import ActionType, AuthorizationMode, validate_action
    from test_response_execution import ephemeral_dispatch_key

    saved = persisted
    saved.at += timedelta(seconds=1)
    device, credential = saved.config.device_id, saved.credentials.current
    spec = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": "10.8.0.21"}, duration_seconds=60)
    action = replace(saved.signing.action, action_type=spec.action_type, parameters=spec.parameters.model_dump(),
                     target_key=spec.target_key, mitigation_duration_seconds=60)
    wire = saved.wire(candidate=action)
    primary = saved.signing.verify(wire, now=saved.at, expected_credential_id=credential.identifier)
    pair = native.owned_ip_block_rules(primary.action_id, spec)
    nonce = "f" * 32
    ack = ExecutionAcknowledgement(primary.action_id, primary.attempt_id, device, credential.identifier, sha256(wire).hexdigest(),
                                   primary.issued_at, primary.expires_at, saved.at, saved.at, nonce, saved.signing.key.key_id)
    permit = signed_ip_block_acknowledgement(ack, saved.signing.key)
    observer, _ = ephemeral_dispatch_key()
    bounds = TimeBounds(primary.issued_at-timedelta(milliseconds=40) if mode == "delayed_window" else saved.at,
                        saved.at)
    timing = TimingTracker()
    monkeypatch.setattr(TimingTracker, "bounds", lambda self: bounds)
    monkeypatch.setattr("app.endpoint_agent.ip_block_effect.detect_platform", lambda: "windows")

    async def advance(seconds):
        nonlocal bounds
        assert seconds > 0
        bounds = TimeBounds(saved.at, saved.at)

    wait = AsyncMock(side_effect=advance)
    monkeypatch.setattr("app.endpoint_agent.ip_block_runtime.sleep", wait)
    journal = saved.reopen(timing=timing.bounds)
    seen = []

    class Transport:
        async def post(self, path, body, *, bearer, response_limit):
            assert bearer == credential.value
            seen.append(path.rsplit("/", 1)[-1])
            media = (("Content-Type", "application/json"),)
            if path == POLL:
                return AgentReply(200, media, wire)
            payload = json.loads(body)
            assert payload["attempt_id"] == str(primary.attempt_id)
            if path.endswith("/ack"):
                assert payload["ip_block_nonce"] == nonce
                assert journal.get(primary.action_id).state is JournalState.ACK_PENDING
                return AgentReply(200, (*media, (IP_BLOCK_ACK_HEADER, permit)), _canonical_json({
                    "attempt_id": str(primary.attempt_id), "state": "EXECUTING",
                }))
            assert "ip_block_receipt" in payload
            return AgentReply(503 if mode == "lost_result" else 200, media, _canonical_json({
                "attempt_id": str(primary.attempt_id), "state": "SUCCEEDED", "outcome_verified": True,
            }))

    async def execute(claim, instruction, proof):
        assert (claim.action_id, instruction, proof) == (primary.action_id, wire, permit)
        assert journal.get(primary.action_id).state is JournalState.EXECUTING

    async def observe(instruction, proof):
        rows = _wire(_windows_rules(pair))
        effects = ControlledIPObservation(ack.authorization_digest, pair[0].remote_address, saved.at,
                                          "observed_drop", "observed_drop", True)
        return observe_ip_block(instruction, proof, device=device, credential=credential.identifier,
            trust=saved.config.trusted_keys, observer_key=observer, timing=bounds, native_finished_at=saved.at,
            snapshot=IPFirewallSnapshot("windows", rows, saved.at, rows), packets=effects)

    client = ManagedIPClient.__new__(ManagedIPClient)
    AgentClient.__init__(client, saved.config, Transport())
    heartbeat = AgentRuntime(client, credential)
    heartbeat.run = AsyncMock()
    client._heartbeat_report = AsyncMock()
    runtime = ManagedIPRuntime(client, heartbeat, journal, credential, timing,
        enabled=mode != "disabled", preflight=AsyncMock(return_value=mode != "no_readiness"),
        begin=AsyncMock(return_value=nonce), execute=execute, observe=observe)
    run(runtime.run(Event()))
    heartbeat.run.assert_awaited_once()
    if mode in {"disabled", "no_readiness"}:
        assert not seen and journal.get(primary.action_id) is None
        client._heartbeat_report.assert_not_awaited()
        return
    assert seen == ["poll", "ack", "result"]
    assert wait.await_count == (1 if mode == "delayed_window" else 0)
    assert [entry.kwargs["capabilities"] for entry in client._heartbeat_report.await_args_list] == [("block_ip",), ()]
    status = JournalState.OUTCOME_RECORDED if mode == "lost_result" else JournalState.REPORTED
    assert journal.get(primary.action_id).state is status
    run(runtime.run(Event()))
    assert seen == ["poll", "ack", "result"]


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_native_inventory_is_read_only_and_uses_the_authenticated_capture_time(reversal, monkeypatch, platform):
    from base64 import b64decode
    from pathlib import Path
    from types import SimpleNamespace

    saved, scope, _ = reversal
    primary = saved.journal.get(scope.original_action_id).authorization
    pair = native.owned_ip_block_rules(primary.action_id, primary.action)
    monkeypatch.setattr(native, "detect_platform", lambda: platform)
    monkeypatch.setattr(native, "_system_directory", lambda: Path("C:/Windows/System32"))
    monkeypatch.setattr(native, "_protected_path", lambda path, **_: (path, None))
    document = {"active": [], "persistent": []} if platform == "windows" else {"nftables": []}
    launcher = Mock(return_value=SimpleNamespace(stdout=_wire(document)))
    monkeypatch.setattr(native.subprocess, "run", launcher)
    inventory = native.read_native_ip_inventory(pair, lambda: TimeBounds(saved.at, saved.at))
    (command,), options = launcher.call_args
    assert options["check"] is True and options["shell"] is False and options["timeout"] == 3
    assert inventory.captured_at == saved.at and inventory.platform == platform
    if platform == "linux":
        assert command[1:] == ("--json", "--handle", "list", "table", "inet", "intelsoc_response")
    else:
        script = b64decode(command[-1]).decode("utf-16-le")
        assert "NetSecurity\\Get-NetFirewallRule" in script and "Read-OwnedRules 'ActiveStore'" in script
        assert "Read-OwnedRules 'PersistentStore'" in script
        assert "New-NetFirewallRule" not in script and "Remove-NetFirewallRule" not in script
