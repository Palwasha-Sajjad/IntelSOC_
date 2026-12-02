"""Exercise protected restriction peers with native reads and writes intercepted."""

import asyncio
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import os
import sqlite3
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.endpoint_agent.client import AgentClient, PolledAuthorization
from app.endpoint_agent.ip_block_ledger import NativeIPLedger
from app.endpoint_agent.ip_block_runtime import ManagedIPClient, ManagedIPRuntime
from app.endpoint_agent.managed_peers import ManagedPeer, ProtectedPeerError, _handle
from app.endpoint_agent.native_account import NativeTestAccount
from app.endpoint_agent.native_domain import NativeTestDomain
from app.endpoint_agent.restriction_peers import (
    CommittedRestriction, ProtectedRestrictionActuator, ProtectedRestrictionObserver, RestrictionPeerAdapter,
    RestrictionPeerHandler, _request,
)
from app.endpoint_agent.reversal_runtime import ManagedReversalRuntime, ReversalClient
from app.endpoint_agent.runtime import AgentRuntime
from app.endpoint_agent.timing import TimeBounds, TimingTracker
from app.response.defender_timing import ExecutionAcknowledgement, signed_acknowledgement, signed_restriction_acknowledgement
from app.response.domain import ActionType, AuthorizationMode, ROLLBACK_TYPES, validate_action
from app.response.primary_completion import sign_primary_completion
from app.response.restriction_evidence import RestrictionReadback, verify_restriction_outcome
from app.response.reversal_protocol import (
    ReversalBinding, domain_effect_digest, sign_reversal_binding, sign_reversal_completion, sign_reversal_offer,
)
from test_endpoint_journal import credential, persisted, profile, setup, signing
from test_endpoint_timing import FakeClock
from test_response_execution import ephemeral_dispatch_key


@pytest.mark.parametrize("domain", [False, True])
@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("mode", ["reverse", "restart_expiry", "foreign_generation", "cleanup_uncertain", "wrong_permit",
                                  "forged_baseline"])
def test_managed_restriction_uses_distinct_peers_and_native_claims(persisted, tmp_path, monkeypatch, domain, platform, mode):
    s = persisted
    windows = platform == "windows"
    monkeypatch.setattr("app.endpoint_agent.managed_peers.sys", SimpleNamespace(platform="win32" if windows else "linux"))
    monkeypatch.setattr("app.endpoint_agent.journal.detect_platform", lambda: platform)
    account_id = "S-1-5-21-10-20-30-1550" if windows else "uid:1550"
    kind = ActionType.SINKHOLE_DOMAIN if domain else ActionType.LOCK_USER
    params = ({"domain": "fixture.test", "profile": "pilot-hosts"} if domain else
              {"account_id": account_id, "restriction": "pilot-account"})
    fixture = {"domain": NativeTestDomain("fixture.test")} if domain else {
        "account": NativeTestAccount(account_id, "intelsoc-t-alpha")}
    spec = validate_action(s.config.device_id, kind, AuthorizationMode.MANUAL, params, duration_seconds=60)
    candidate = replace(s.signing.action, action_type=kind, target_key=spec.target_key, parameters=spec.parameters.model_dump(),
                        mitigation_duration_seconds=60)
    wire = s.wire(candidate=candidate)
    signed = s.signing.verify(wire, now=s.at, expected_credential_id=s.credentials.current.identifier)
    s.at += timedelta(seconds=1)
    digest = sha256(wire).hexdigest()
    owned = domain_effect_digest(signed, digest) if domain else "d" * 64
    observer, observer_trust = ephemeral_dispatch_key()
    clock = FakeClock()
    start_clock = TimingTracker(clock=clock, nonce_factory=lambda: "e" * 32)
    monkeypatch.setattr("app.endpoint_agent.restriction_peers.sleep", lambda seconds: clock.advance(round(seconds * 1e9)))
    monkeypatch.setattr("app.endpoint_agent.restriction_peers.verify_windows_private_storage", lambda *_, **__: None)
    monkeypatch.setattr("app.endpoint_agent.protected_storage.verify_windows_private_storage", lambda *_, **__: None)
    timing = TimingTracker()
    monkeypatch.setattr(timing, "bounds", lambda: TimeBounds(s.at, s.at))
    journal = s.reopen(timing=timing.bounds)
    journal.enable_primary_completion()
    enrolled = s.credentials.current
    identity = {"device": s.config.device_id, "credential": enrolled.identifier, "journal": journal.instance_id}
    paths = [tmp_path / name for name in ("actuator", "observer")]
    for path in paths:
        path.mkdir(mode=0o700)
    ledger_path = paths[0] / "claims.sqlite3"
    key_path = paths[1] / "observer.key"
    fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    ledger_identity = {"device": s.config.device_id, "journal": journal.instance_id, "protected": True}
    ledger = NativeIPLedger(ledger_path, initialize=True, **ledger_identity)
    active = False
    mutations = []
    events = []
    committed = {}

    def capture(_):
        generation = uuid4() if mode == "foreign_generation" and s.at >= signed.expires_at else signed.attempt_id
        addresses = (("127.0.0.1", "::1") if active else ("192.0.2.20",)) if domain else None
        return RestrictionReadback(s.at, spec.target_key, active, ("b" if active else "a") * 64, "c" * 64,
                                   owned if active else None, generation if active else None, addresses)

    def change(_fixture, *_, restricted):
        nonlocal active
        with sqlite3.connect(ledger_path) as db:
            stored = db.execute("SELECT authorization,removal_started FROM mitigations").fetchone()
            assert stored == (wire, int(not restricted))
        assert active is not restricted
        if not restricted and mode == "cleanup_uncertain":
            mutations.append(restricted)
            raise OSError("synthetic native timeout")
        active = restricted
        mutations.append(restricted)
        s.at += timedelta(milliseconds=50)

    fixture_type = NativeTestDomain if domain else NativeTestAccount
    monkeypatch.setattr(fixture_type, "restricted", lambda *_: active)
    monkeypatch.setattr(fixture_type, "change", change)
    common = identity | fixture | {"trust": s.config.trusted_keys, "observer_trust": observer_trust,
        "timing": timing.bounds, "enabled": True, "readiness": lambda: True}
    actuator_config = common | {"observer_key_id": observer.key_id, "start_clock": start_clock}
    if not domain:
        actuator_config["account_readback"] = capture
    actuator = ProtectedRestrictionActuator(**actuator_config, ledger=ledger)
    observer_peer = ProtectedRestrictionObserver(**common, key=observer, key_path=key_path, capture=capture,
                                                 read_committed=committed.get)
    handlers = {"actuator": RestrictionPeerHandler(actuator), "observer": RestrictionPeerHandler(observer_peer)}
    roles = (("S-1-5-21-10-20-30-1850", "S-1-5-21-10-20-30-1851") if windows else (0, 1851))
    adapter = RestrictionPeerAdapter(ManagedPeer(journal.instance_id, "actuator", roles[0]),
                                     ManagedPeer(journal.instance_id, "observer", roles[1]))

    def local(peer, raw, *, timeout):
        assert peer.identity == roles[peer.role == "observer"] and timeout <= 20
        events.append(peer.role)
        outcome = _handle(handlers[peer.role], raw)
        if outcome == b"rejected":
            raise ProtectedPeerError("fixture peer rejected")
        if mode == "forged_baseline" and b'"operation":"baseline"' in raw:
            return b"forged"
        return outcome

    monkeypatch.setattr(ManagedPeer, "call", local)
    assert _handle(handlers["observer"], b"begin") == b"rejected"
    assert _handle(handlers["actuator"], _request("baseline", wire)) == b"rejected"
    client = object.__new__(ManagedIPClient)
    AgentClient.__init__(client, s.config, object())
    permit = None
    ack = None

    async def poll(*_, **__):
        return PolledAuthorization(wire, signed)

    async def acknowledge(_credential, action, attempt, nonce, *, restriction):
        nonlocal permit, ack
        assert restriction and (action, attempt) == s.ids
        s.at += timedelta(milliseconds=100)
        ack = ExecutionAcknowledgement(action, attempt, s.config.device_id, enrolled.identifier, digest, signed.issued_at,
                                      signed.expires_at, s.at, s.at, nonce, s.signing.key.key_id)
        sign = signed_acknowledgement if mode == "wrong_permit" else signed_restriction_acknowledgement
        permit = sign(ack, s.signing.key)
        return permit

    async def report(_credential, action, attempt, receipt, *, restriction, confirmation_only=False):
        assert restriction and not confirmation_only and (action, attempt) == s.ids
        verify_restriction_outcome(ack, wire, receipt, authorization_trust=s.config.trusted_keys, observer_trust=observer_trust,
                                   observer_key_id=observer.key_id, now=s.at)
        completion = sign_primary_completion(ack, digest, sha256(receipt).hexdigest(), s.signing.key)
        committed[action] = CommittedRestriction(wire, permit, receipt, completion, s.at)
        return completion

    monkeypatch.setattr(client, "poll_delivery", poll)
    monkeypatch.setattr(client, "acknowledge_block", acknowledge)
    monkeypatch.setattr(client, "report_block", report)
    runtime = ManagedIPRuntime(client, AgentRuntime(client, enrolled), journal, enrolled, timing,
                               adapter=adapter, primary_action=kind, enabled=True)
    if mode in {"wrong_permit", "forged_baseline"}:
        with pytest.raises((ValueError, ProtectedPeerError)):
            asyncio.run(runtime._once(asyncio.Event()))
        assert not mutations and journal.has_unresolved_work() and not committed
        return
    assert asyncio.run(runtime._once(asyncio.Event()))
    assert events[:4] == ["observer", "actuator", "actuator", "observer"]
    assert mutations == [True] and not journal.has_unresolved_work()
    if mode in {"restart_expiry", "foreign_generation", "cleanup_uncertain"}:
        s.at = signed.issued_at + timedelta(seconds=60)
        reopened = ProtectedRestrictionActuator(**actuator_config, ledger=NativeIPLedger(ledger_path, **ledger_identity))
        foreign = mode == "foreign_generation" and not domain
        assert reopened.restore_due() == (0 if foreign or mode == "cleanup_uncertain" else 1)
        reopened = ProtectedRestrictionActuator(**actuator_config, ledger=NativeIPLedger(ledger_path, **ledger_identity))
        assert reopened.restore_due() == 0
        assert mutations == ([True] if foreign else [True, False])
        return

    s.at += timedelta(seconds=1)
    reversal = validate_action(spec.device_id, ROLLBACK_TYPES[kind], AuthorizationMode.MANUAL, params)
    grant = ReversalBinding(*s.ids, uuid4(), uuid4(), enrolled.identifier, journal.instance_id, uuid4(), digest, owned,
        reversal, s.at, s.at, s.at + timedelta(seconds=15), s.at + timedelta(seconds=20), s.at + timedelta(seconds=25))
    offer_wire = sign_reversal_offer(grant, s.signing.key)
    grant_wire = sign_reversal_binding(grant, s.signing.key)
    revert_client = object.__new__(ReversalClient)
    AgentClient.__init__(revert_client, s.config, object())

    async def poll_reversal(*_):
        return grant, offer_wire

    async def acknowledge_reversal(*_):
        return grant, grant_wire

    async def report_reversal(_credential, binding, receipt, observed):
        assert binding == grant and observed.outcome == "restored"
        return sign_reversal_completion(grant, sha256(grant_wire).hexdigest(), sha256(receipt).hexdigest(), "restored", s.signing.key)

    monkeypatch.setattr(revert_client, "poll_reversal", poll_reversal)
    monkeypatch.setattr(revert_client, "acknowledge_reversal", acknowledge_reversal)
    monkeypatch.setattr(revert_client, "report_reversal", report_reversal)
    revert = ManagedReversalRuntime(revert_client, AgentRuntime(revert_client, enrolled), journal, enrolled, timing,
        restriction_peer=adapter, observer_trust=observer_trust, observer_key_id=observer.key_id,
        accepted_actions=frozenset({reversal.action_type}), enabled=True)
    assert asyncio.run(revert.process_once(asyncio.Event()))
    assert mutations == [True, False] and not journal.has_unresolved_work()
    assert _handle(handlers["actuator"], _request("restore", offer_wire, proof=b"fake")) == b"rejected"
