"""Exercise the twenty endpoint action contracts over an inert transport and real SQLite."""

import asyncio
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import config, ip_block_runtime, lab_scan_runtime as scan, managed_peers, native_process
from app.endpoint_agent.client import AgentClient
from app.endpoint_agent.config import ConfigurationError
from app.endpoint_agent.ip_block_runtime import ManagedIPClient, ManagedIPRuntime
from app.endpoint_agent.journal import JournalState, LocalObservation
from app.endpoint_agent.lab_defender_pipe import DefenderObserverPipe
from app.endpoint_agent.managed_peers import IPPeerAdapter, ManagedPeer
from app.endpoint_agent.native_scan import ClamAVScan, DefenderScan, ScanUnavailable
from app.endpoint_agent.restriction_peers import RestrictionPeerAdapter
from app.endpoint_agent.reversal_runtime import ManagedReversalRuntime, ReversalClient
from app.endpoint_agent.runtime import AgentRuntime
from app.endpoint_agent.timing import TimeBounds, TimingTracker
from app.endpoint_agent.transport import AgentReply, HEARTBEAT, HttpsTransport, NetworkError, POLL, ProtocolError
from app.response.defender_timing import (
    ExecutionAcknowledgement, IP_BLOCK_ACK_HEADER, RESTRICTION_ACK_HEADER,
    signed_ip_block_acknowledgement, signed_restriction_acknowledgement,
)
from app.response.domain import ActionType, AuthorizationMode, ROLLBACK_TYPES, validate_action
from app.response.primary_completion import PRIMARY_COMPLETION_HEADER, sign_primary_completion
from app.response.reversal_protocol import (
    ReversalBinding, ReversalObservation, sign_reversal_binding, sign_reversal_completion,
    sign_reversal_observation, sign_reversal_offer, sign_reversal_ownership,
)
from app.response.agent_wire import REVERSAL_COMPLETION_HEADER
from test_endpoint_agent import credential, profile, reply, run, setup, signing
from test_endpoint_journal import Fixture
from test_response_execution import ephemeral_dispatch_key


RESTRICTIONS = {ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN, ActionType.ISOLATE_HOST}


class InertTransport:
    def __init__(self, credential):
        self.credential = credential
        self.handlers = {}
        self.posts = []

    async def post(self, path, body, *, bearer, response_limit):
        assert bearer == self.credential.value
        payload = json.loads(body)
        self.posts.append((path, payload))
        response = self.handlers[path](payload)
        assert len(response.body) <= response_limit
        return response


def wire_reply(wire):
    return AgentReply(200, (("Content-Type", "application/json"),), wire)


@pytest.fixture(params=["windows", "linux"])
def platform(request, monkeypatch):
    name = request.param
    monkeypatch.setattr(config.platform, "system", lambda: name.capitalize())
    monkeypatch.setattr(managed_peers, "sys", SimpleNamespace(platform="win32" if name == "windows" else "linux"))
    return name


@pytest.fixture
def endpoint(tmp_path, profile, signing, credential, platform, monkeypatch):
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    timing = TimingTracker()
    transport = InertTransport(credential)

    def create(*, windows_scan=False):
        settings = profile | {"server_url": scan.LAB_ORIGIN}
        if windows_scan:
            settings["device_id"] = scan.WINDOWS_PILOT_DEVICE
        saved = Fixture(folder / "journal.sqlite3", settings, signing, credential)
        monkeypatch.setattr(timing, "bounds", lambda: TimeBounds(saved.at, saved.at))
        return saved

    return SimpleNamespace(create=create, transport=transport, timing=timing, platform=platform, credential=credential)


def signed_action(saved, kind, platform):
    fields = {
        ActionType.BLOCK_IP: {"ip": "10.8.0.42"},
        ActionType.LOCK_USER: {"account_id": "S-1-5-21-10-20-30-1550" if platform == "windows" else "uid:1550",
                          "restriction": "pilot-account"},
        ActionType.SINKHOLE_DOMAIN: {"domain": "fixture.test", "profile": "pilot-hosts"},
        ActionType.ISOLATE_HOST: {"profile": "pilot-isolation"},
        ActionType.SCAN_ENDPOINT: {"profile": "pilot-file"},
        ActionType.KILL_PROCESS: {"pid": 4242, "started_at": saved.at.isoformat(),
                             "executable": r"C:\Fixture\child.exe" if platform == "windows" else "/opt/fixture/child"},
    }[kind]
    duration = 60 if kind in ROLLBACK_TYPES else None
    spec = validate_action(saved.config.device_id, kind, AuthorizationMode.MANUAL, fields, duration_seconds=duration)
    action = replace(saved.signing.action, device_id=spec.device_id, action_type=kind, target_key=spec.target_key,
                     parameters=spec.parameters.model_dump(), mitigation_duration_seconds=duration)
    wire = saved.wire(candidate=action)
    authorization = saved.signing.verify(wire, now=saved.at, expected_device_id=spec.device_id,
                                        expected_credential_id=saved.credentials.current.identifier)
    return wire, authorization


@pytest.mark.parametrize("action,observer_lost", [
    (ActionType.BLOCK_IP, False), (ActionType.LOCK_USER, False), (ActionType.SINKHOLE_DOMAIN, False), (ActionType.ISOLATE_HOST, False),
    (ActionType.BLOCK_IP, True), (ActionType.LOCK_USER, True), (ActionType.SINKHOLE_DOMAIN, True),
])
def test_protected_primary_matrix(endpoint, action, observer_lost, monkeypatch):
    saved = endpoint.create()
    credential, timing, transport = endpoint.credential, endpoint.timing, endpoint.transport
    wire, authorization = signed_action(saved, action, endpoint.platform)
    saved.journal.enable_primary_completion()
    journal = saved.reopen(timing=timing.bounds)
    ids = saved.ids
    restricted = action in RESTRICTIONS
    peer_type = RestrictionPeerAdapter if restricted else IPPeerAdapter
    identities = (("S-1-5-21-10-20-30-1850", "S-1-5-21-10-20-30-1851")
                  if endpoint.platform == "windows" else (0, 1851))
    adapter = peer_type(ManagedPeer(journal.instance_id, "actuator", identities[0]),
                        ManagedPeer(journal.instance_id, "observer", identities[1]))
    client = ManagedIPClient.__new__(ManagedIPClient)
    AgentClient.__init__(client, saved.config, transport)
    heartbeat = AgentRuntime(client, credential)
    if action is ActionType.ISOLATE_HOST:
        with pytest.raises(ConfigurationError, match="protected adapter"):
            ManagedIPRuntime(client, heartbeat, journal, credential, timing, adapter=adapter,
                             primary_action=action, enabled=True)
        assert not transport.posts and not journal.has_unresolved_work()
        return

    calls = []
    stop = asyncio.Event()
    loop = None
    receipt = b"inert separately observed fixture"
    completion = sign_primary_completion(
        SimpleNamespace(action_id=ids[0], attempt_id=ids[1], device_id=saved.config.device_id,
                        credential_id=credential.identifier),
        sha256(wire).hexdigest(), sha256(receipt).hexdigest(), saved.signing.key,
    )

    def peer_call(peer, raw, *, timeout):
        assert peer.identity == identities[peer.role == "observer"]
        if raw == b"ready?":
            return b"ready"
        if raw == b"begin":
            assert peer.role == "actuator"
            return b"a" * 32
        operation = json.loads(raw)["operation"]
        if operation == "baseline":
            assert restricted and peer.role == "observer"
            return b"inert baseline"
        if operation == "observe":
            assert peer.role == "observer"
            if observer_lost:
                loop.call_soon_threadsafe(stop.set)
                raise managed_peers.ProtectedPeerError("inert observer interrupted after claim")
            return receipt
        assert operation == ("restrict" if restricted else "block") and peer.role == "actuator"
        assert saved.reopen().get(ids[0]).state is JournalState.EXECUTING
        calls.append(operation)
        return b"done"

    monkeypatch.setattr(ManagedPeer, "call", peer_call)
    transport.handlers[POLL] = lambda body: wire_reply(wire)
    api = f"/api/v1/response/agent/actions/{ids[0]}"
    attempt = str(ids[1])
    nonce_key = "restriction_nonce" if restricted else "ip_block_nonce"
    ack_header = RESTRICTION_ACK_HEADER if restricted else IP_BLOCK_ACK_HEADER

    def acknowledge(body):
        assert body == {"attempt_id": attempt, nonce_key: "a" * 32}
        assert journal.get(ids[0]).state is JournalState.ACK_PENDING
        ack = ExecutionAcknowledgement(*ids, saved.config.device_id, credential.identifier, sha256(wire).hexdigest(),
                                       authorization.issued_at, authorization.expires_at, saved.at, saved.at,
                                       body[nonce_key], saved.signing.key.key_id)
        sign = signed_restriction_acknowledgement if restricted else signed_ip_block_acknowledgement
        return reply(200, {"attempt_id": attempt, "state": "EXECUTING"}, headers=((ack_header, sign(ack, saved.signing.key)),))

    def result(body):
        assert body["attempt_id"] == attempt and body["outcome"] == "postcondition_verified"
        assert body["observer_receipt" if restricted else "ip_block_receipt"] == receipt.decode()
        assert journal.pending_primary_confirmation(action_type=action) == (*ids, receipt)
        return reply(200, {"attempt_id": attempt, "state": "SUCCEEDED", "outcome_verified": True},
                     headers=((PRIMARY_COMPLETION_HEADER, completion.decode()),))

    transport.handlers[api + "/ack"] = acknowledge
    transport.handlers[api + "/result"] = result
    reports = []

    async def heartbeat_report(_credential, *, timing, capabilities):
        reports.append(capabilities)

    async def withdraw(_credential):
        reports.append(())

    monkeypatch.setattr(client, "_heartbeat_report", heartbeat_report)
    monkeypatch.setattr(client, "heartbeat", withdraw)
    original = transport.handlers[api + "/result"]

    def finish(body):
        stop.set()
        return original(body)

    transport.handlers[api + "/result"] = finish
    runtime = ManagedIPRuntime(client, heartbeat, journal, credential, timing, adapter=adapter,
                               primary_action=action, enabled=True)

    async def start():
        nonlocal loop
        loop = asyncio.get_running_loop()
        await runtime.run(stop)

    run(start())
    assert calls == ["restrict" if restricted else "block"] and reports == [(action.value,), ()]
    if observer_lost:
        assert [path for path, _ in transport.posts] == [POLL, api + "/ack"]
        restarted = saved.reopen(timing=timing.bounds)
        assert restarted.get(ids[0]).state is JournalState.EXECUTING and restarted.has_unresolved_work()
        stop.clear()

        async def restarted_heartbeat(_credential, *, timing, capabilities):
            assert capabilities == ()
            stop.set()

        monkeypatch.setattr(client, "_heartbeat_report", restarted_heartbeat)
        resumed = ManagedIPRuntime(client, heartbeat, restarted, credential, timing, adapter=adapter,
                                   primary_action=action, enabled=True)
        run(resumed.run(stop))
        assert [path for path, _ in transport.posts] == [POLL, api + "/ack"]
        assert not restarted.receive(wire)
        return
    reopened = saved.reopen()
    assert reopened.get(ids[0]).state is JournalState.REPORTED and not reopened.has_unresolved_work()
    assert not reopened.receive(wire)


def test_unconfirmed_capability_withdrawal_pauses_managed_polling(endpoint, monkeypatch):
    saved = endpoint.create()
    saved.journal.enable_primary_completion()
    timing, credential = endpoint.timing, endpoint.credential
    journal = saved.reopen(timing=timing.bounds)
    client = ManagedIPClient.__new__(ManagedIPClient)
    AgentClient.__init__(client, saved.config, endpoint.transport)
    heartbeat = AgentRuntime(client, credential)
    readiness = AsyncMock(side_effect=[True, False, True, True])
    heartbeats = AsyncMock()
    withdraw = AsyncMock(side_effect=NetworkError("inert interrupted withdrawal"))
    monkeypatch.setattr(client, "_heartbeat_report", heartbeats)
    monkeypatch.setattr(client, "heartbeat", withdraw)
    stop = asyncio.Event()
    clock = 0

    async def advance(waiter, *, timeout):
        nonlocal clock
        waiter.close()
        if clock:
            stop.set()
        else:
            clock += 60
        raise TimeoutError

    monkeypatch.setattr(ip_block_runtime, "get_running_loop", lambda: SimpleNamespace(time=lambda: clock))
    monkeypatch.setattr(ip_block_runtime, "wait_for", advance)
    runtime = ManagedIPRuntime(client, heartbeat, journal, credential, timing, enabled=True,
        preflight=readiness, begin=AsyncMock(), execute=AsyncMock(), observe=AsyncMock())
    run(runtime.run(stop))
    withdraw.assert_awaited_once()
    assert [call.kwargs["capabilities"] for call in heartbeats.await_args_list] == [("block_ip",), ()]
    assert not endpoint.transport.posts and not journal.has_unresolved_work()


@pytest.mark.parametrize("kind", [ActionType.KILL_PROCESS, ActionType.SCAN_ENDPOINT])
def test_scoped_process_and_scan_matrix(endpoint, kind, monkeypatch):
    windows = endpoint.platform == "windows"
    saved = endpoint.create(windows_scan=windows and kind is ActionType.SCAN_ENDPOINT)
    wire, authorization = signed_action(saved, kind, endpoint.platform)
    ids = saved.ids
    attempt = str(ids[1])
    transport = endpoint.transport
    api = f"/api/v1/response/agent/actions/{ids[0]}"
    def acknowledge(body):
        assert body == {"attempt_id": attempt}
        assert saved.journal.get(ids[0]).state is JournalState.ACK_PENDING
        return reply(200, {"attempt_id": attempt, "state": "EXECUTING"})

    transport.handlers[api + "/ack"] = acknowledge
    transport.handlers[POLL] = lambda body: wire_reply(wire)
    receipt = b"inert independently observed fixture"
    def result(body):
        assert body["attempt_id"] == attempt and body["observer_receipt"] == receipt.decode()
        headers = ()
        if kind is ActionType.KILL_PROCESS:
            identity = SimpleNamespace(action_id=ids[0], attempt_id=ids[1], device_id=saved.config.device_id,
                                       credential_id=endpoint.credential.identifier)
            confirmation = sign_primary_completion(identity, sha256(wire).hexdigest(), sha256(receipt).hexdigest(),
                                                   saved.signing.key)
            headers = ((PRIMARY_COMPLETION_HEADER, confirmation.decode()),)
        return reply(200, {"attempt_id": attempt, "state": "SUCCEEDED", "outcome_verified": True}, headers=headers)

    transport.handlers[api + "/result"] = result
    monkeypatch.setattr(HttpsTransport, "__init__", lambda self, cfg:
                        object.__setattr__(self, "profile", cfg.connection_profile))
    monkeypatch.setattr(scan.LabScanTransport, "post", lambda self, *a, **kw: transport.post(*a, **kw))

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return saved.at

    monkeypatch.setattr("app.endpoint_agent.client.datetime", Clock)
    client = scan.LabScanClient(saved.config)
    if kind is ActionType.KILL_PROCESS:
        saved.journal.enable_primary_completion()
        delivery = run(client.poll_delivery(endpoint.credential, now=saved.at))
        target = native_process.DisposableProcess.__new__(native_process.DisposableProcess)
        parameters = authorization.action.parameters
        target._process = SimpleNamespace(pid=parameters.pid)
        target.started_at = saved.at
        target.executable = parameters.executable
        monkeypatch.setattr(native_process, "_now", saved.clock)
        terminate = Mock()

        def terminate_inert(_):
            assert saved.reopen().get(ids[0]).state is JournalState.EXECUTING
            terminate()

        monkeypatch.setattr(native_process.DisposableProcess, "terminate", terminate_inert)
        monkeypatch.setattr(native_process.DisposableProcess, "observe_exit", lambda self, timeout: saved.at)
        observer = AsyncMock(return_value=receipt)
        assert run(native_process.accept_disposable_process_delivery(saved.journal, client, endpoint.credential,
            delivery, approved_action=ids[0], target=target, read_observer_receipt=observer))
        assert not run(native_process.accept_disposable_process_delivery(saved.reopen(), client, endpoint.credential,
            delivery, approved_action=ids[0], target=target, read_observer_receipt=observer))
        terminate.assert_called_once()
        observer.assert_awaited_once_with(ids[1])
    else:
        monkeypatch.setattr(scan, "_now", saved.clock)
        transport.handlers[HEARTBEAT] = lambda body: reply(200, {"last_heartbeat_at": saved.at.isoformat(),
                                                              "heartbeat_interval_seconds": 30})
        monkeypatch.setattr(scan._PilotHeartbeatTransport, "post", lambda self, *a, **kw: transport.post(*a, **kw))
        monkeypatch.setattr(scan, "_clock_delays", lambda *_: (0, 0))
        observer = Mock(return_value=receipt)
        readiness = Mock(side_effect=ScanUnavailable("inert observer offline"))
        if windows:
            pipe = DefenderObserverPipe.__new__(DefenderObserverPipe)
            pipe.action_id = ids[0]
            monkeypatch.setattr(pipe, "ready", readiness)
            monkeypatch.setattr(pipe, "receipt", observer)
            runtime = scan.LabScanRuntime(saved.config, saved.journal, DefenderScan("inert", "inert"),
                approved_action=ids[0], defender_observer=pipe, defender_credential_id=endpoint.credential.identifier)
        else:
            monkeypatch.setattr(ClamAVScan, "command", lambda self: ("inert-clamscan",))
            monkeypatch.setattr(scan, "require_observer_ready", readiness)
            monkeypatch.setattr(scan, "request_receipt", observer)
            runtime = scan.LabScanRuntime(saved.config, saved.journal, ClamAVScan("inert", "inert", "inert"),
                approved_action=ids[0], observer_uid=1851, linux_credential_id=endpoint.credential.identifier)
        assert run(runtime.run_once(endpoint.credential)) is scan.ScanStep.RECONCILIATION_REQUIRED
        assert not transport.posts and saved.reopen().get(ids[0]) is None
        readiness.side_effect = None
        assert run(runtime.run_once(endpoint.credential)) is scan.ScanStep.VERIFIED_REPORTED
        assert [body["reported_capabilities"] for path, body in transport.posts if path == HEARTBEAT] == [
            [], ["scan_endpoint"], [],
        ]
        observer.assert_called_once()
    assert saved.reopen().get(ids[0]).state is JournalState.REPORTED
    assert not saved.reopen().receive(wire)


@pytest.mark.parametrize("primary", tuple(ROLLBACK_TYPES))
def test_managed_reversal_matrix(endpoint, primary):
    saved = endpoint.create()
    wire, original = signed_action(saved, primary, endpoint.platform)
    rollback = validate_action(saved.config.device_id, ROLLBACK_TYPES[primary], AuthorizationMode.MANUAL,
                               original.action.parameters.model_dump())
    credential, timing, transport = endpoint.credential, endpoint.timing, endpoint.transport
    saved.journal.enable_reversal_claims()
    saved.journal.enable_reversal_completion()
    journal = saved.reopen(timing=timing.bounds)
    observer, trust = ephemeral_dispatch_key()
    client = ReversalClient.__new__(ReversalClient)
    AgentClient.__init__(client, saved.config, transport)
    options = dict(accepted_actions=frozenset({rollback.action_type}), enabled=True,
                   observer_trust=trust, observer_key_id=observer.key_id)
    heartbeat = AgentRuntime(client, credential)
    execute, inspect, observe = AsyncMock(), AsyncMock(), AsyncMock()

    def compose(current_journal):
        return ManagedReversalRuntime(client, heartbeat, current_journal, credential, timing,
            inspect_ownership=inspect, execute=execute, observe_outcome=observe, **options)

    if primary is ActionType.ISOLATE_HOST:
        with pytest.raises(ConfigurationError, match="isolated reversal"):
            compose(journal)
        assert not transport.posts and not journal.has_unresolved_work()
        return
    assert journal.receive(wire)
    assert journal.begin_acknowledgement(*saved.ids) and journal.confirm_acknowledgement(*saved.ids)
    assert journal.claim_instruction(*saved.ids, expected_digest=sha256(wire).hexdigest())
    assert journal.record_outcome(*saved.ids, LocalObservation.EFFECT_UNVERIFIED) and journal.mark_reported(*saved.ids)
    history = journal.get(saved.ids[0])
    saved.at += timedelta(seconds=1)
    now = saved.at
    binding = ReversalBinding(*saved.ids, uuid4(), uuid4(), credential.identifier, journal.instance_id, uuid4(),
        history.digest, "b" * 64, rollback, now, now, now + timedelta(seconds=20),
        now + timedelta(seconds=25), now + timedelta(seconds=30))
    key = saved.signing.key
    offer, grant = sign_reversal_offer(binding, key), sign_reversal_binding(binding, key)
    observation = ReversalObservation("restored", "e" * 64, now)
    receipt = sign_reversal_observation(grant, binding, observation, authorization_trust=saved.config.trusted_keys,
                                        observer_key=observer)
    completion = sign_reversal_completion(binding, sha256(grant).hexdigest(), sha256(receipt).hexdigest(), "restored", key)
    inspect.return_value = sign_reversal_ownership(binding, now, observer)
    observe.return_value = receipt
    def poll(body):
        assert body == {"reversal_journal_id": str(journal.instance_id)}
        return wire_reply(offer)

    transport.handlers[POLL] = poll
    root = f"/api/v1/response/agent/actions/{binding.reversal_action_id}"
    attempt = str(binding.reversal_attempt_id)

    def acknowledge(body):
        assert body == {"attempt_id": attempt, "reversal_offer_digest": sha256(offer).hexdigest()}
        return wire_reply(grant)

    def interrupted(body):
        assert body["reversal_receipt"] == receipt.decode() and "reversal_confirmation_only" not in body
        raise NetworkError("inert interrupted result")

    def recover(body):
        assert body["reversal_receipt"] == receipt.decode() and body["reversal_confirmation_only"] is True
        return reply(200, {"attempt_id": attempt, "state": "SUCCEEDED", "outcome_verified": True},
                     headers=((REVERSAL_COMPLETION_HEADER, completion.decode()),))

    transport.handlers[root + "/ack"] = acknowledge
    transport.handlers[root + "/result"] = interrupted
    runtime = compose(journal)
    if primary is ActionType.LOCK_USER:
        wrong_account = "uid:1550" if endpoint.platform == "windows" else "S-1-5-21-10-20-30-1550"
        wrong = validate_action(saved.config.device_id, ActionType.UNLOCK_USER, AuthorizationMode.MANUAL,
                                rollback.parameters.model_dump() | {"account_id": wrong_account})
        transport.handlers[POLL] = lambda body: wire_reply(sign_reversal_offer(replace(binding, action=wrong), key))
        with pytest.raises(ProtocolError, match="endpoint platform"):
            run(runtime.process_once(asyncio.Event()))
        inspect.assert_not_awaited()
        execute.assert_not_awaited()
        transport.posts.clear()
        transport.handlers[POLL] = poll
    with pytest.raises(NetworkError):
        run(runtime.process_once(asyncio.Event()))
    claim, linked, grant_wire = execute.await_args.args
    assert claim.attempt_id == binding.reversal_attempt_id and linked == binding and grant_wire == grant
    assert journal.get(saved.ids[0]) == history
    assert journal.pending_reversal_confirmation(observer_trust=trust, observer_key_id=observer.key_id) is not None
    saved.at = binding.expires_at + timedelta(seconds=1)
    transport.handlers[root + "/result"] = recover
    restarted = compose(saved.reopen(timing=timing.bounds))
    assert run(restarted.process_once(asyncio.Event(), confirmation_only=True))
    assert not run(restarted.process_once(asyncio.Event(), confirmation_only=True))
    assert [path for path, _ in transport.posts] == [POLL, root + "/ack", root + "/result", root + "/result"]
    execute.assert_awaited_once()
    assert saved.reopen().get(saved.ids[0]) == history
