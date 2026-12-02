"""Exercise signed host isolation and recovery with system calls intercepted."""

import asyncio
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent.host_isolation import IsolationPathObservation, NativeHostIsolation, sign_isolation_path_observation
from app.endpoint_agent.host_isolation_native import IsolationError, IsolationInterfaces, IsolationRoutes, _linux_objects, _owner
from app.endpoint_agent.ip_block_ledger import NativeIPLedger
from app.endpoint_agent.managed_peers import ProtectedPeerError
from app.endpoint_agent.restriction_peers import CommittedRestriction, ProtectedRestrictionActuator, ProtectedRestrictionObserver
from app.endpoint_agent.timing import TimeBounds, TimingTracker
from app.response.defender_timing import ExecutionAcknowledgement, signed_restriction_acknowledgement
from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.primary_completion import sign_primary_completion
from app.response.restriction_evidence import verify_restriction_outcome
from app.response.reversal_protocol import ReversalBinding, sign_reversal_binding, verify_reversal_observation
from test_endpoint_journal import credential, persisted, profile, setup, signing
from test_endpoint_timing import FakeClock
from test_response_execution import ephemeral_dispatch_key


def inventory(platform, action, interface, status):
    owner = _owner(action)
    if platform == "linux":
        return {"nftables": [] if not status else _linux_objects(owner, interface)}
    rows = []
    for direction in ("inbound", "outbound")[:status]:
        rows.append({"name": f"{owner}_{direction}", "source": "Local", "profile": "Any", "primary_status": "OK",
            "direction": direction.capitalize(), "enabled": "True", "action": "Block", "local_address": ["Any"],
            "remote_address": ["Any"], "protocol": 256, "program": "Any", "package": "Any", "service": "Any",
            "interface_alias": [interface], "interface_type": "Any", "local_port": ["Any"], "remote_port": ["Any"],
            "authentication": "NotRequired", "encryption": "NotRequired", "local_user": "Any", "remote_user": "Any",
            "remote_machine": "Any"})
    return {"active": rows, "persistent": rows}


@pytest.mark.parametrize("platform", ["windows", "linux"])
@pytest.mark.parametrize("mode", ["reversal", "restart", "shutdown", "path_failure", "partial_apply", "foreign_inventory",
                                  "wrong_route", "forged_witness"])
def test_protected_host_isolation_and_recovery(persisted, tmp_path, monkeypatch, platform, mode):
    s = persisted
    spec = validate_action(s.config.device_id, ActionType.ISOLATE_HOST, AuthorizationMode.MANUAL,
                           {"profile": "pilot-isolation"}, duration_seconds=60)
    wire = s.wire(candidate=replace(s.signing.action, action_type=spec.action_type, target_key=spec.target_key,
        parameters=spec.parameters.model_dump(), mitigation_duration_seconds=60))
    credential = s.credentials.current
    signed = s.signing.verify(wire, now=s.at, expected_credential_id=credential.identifier)
    s.at += timedelta(seconds=1)
    scope = IsolationInterfaces("Data", "Management", "Recovery", "192.0.2.4", "198.51.100.4")
    observer, observer_trust = ephemeral_dispatch_key()
    witness, witness_trust = ephemeral_dispatch_key()
    clock = FakeClock()
    start_clock = TimingTracker(clock=clock, nonce_factory=lambda: "f" * 32)
    state = 0
    changes = []
    online = True
    committed = {}

    def timing():
        return TimeBounds(s.at, s.at) if online else None

    def paths(action_id, digest):
        assert action_id == signed.action_id
        proof = IsolationPathObservation(action_id, digest, s.at, online, online, ("owned_drop" if state else "delivered",) * 4)
        return sign_isolation_path_observation(proof, observer if mode == "forged_witness" else witness)

    def routes(*_):
        return IsolationRoutes(frozenset({"Data", "Management", "Recovery"}),
                               "Data" if mode == "wrong_route" else "Management", "Recovery")

    def observed(_platform, action):
        return inventory(platform, action, "Management" if mode == "foreign_inventory" and not online else "Data", state)

    def native(_platform, plan):
        nonlocal state
        encoded = plan.decode() if type(plan) is bytes else " ".join(plan)
        assert _owner(signed.action_id) in encoded
        assert all(name not in encoded for name in ("Management", "Recovery"))
        changes.append(plan)
        removing = "delete" in encoded or "Remove-NetFirewallRule" in encoded
        if not removing and mode == "partial_apply":
            state = int(platform == "windows")
            raise OSError("synthetic native invocation interrupted")
        state = 0 if removing else 2
        s.at += timedelta(milliseconds=40)

    host = NativeHostIsolation(platform=platform, interfaces=scope, timing=timing, witness=paths,
        witness_trust=witness_trust, witness_key_id=witness.key_id, read_routes=routes, read_inventory=observed, submit=native)
    observer_host = NativeHostIsolation(platform=platform, interfaces=scope, timing=timing, witness=paths,
        witness_trust=witness_trust, witness_key_id=witness.key_id, read_routes=routes, read_inventory=observed,
        submit=Mock(side_effect=AssertionError("observer cannot change the firewall")))
    monkeypatch.setattr("app.endpoint_agent.restriction_peers.sleep", lambda delay: clock.advance(round(delay * 1e9)))
    monkeypatch.setattr("app.endpoint_agent.protected_storage.verify_windows_private_storage", lambda *_, **__: None)
    native_dir = tmp_path / "native"
    native_dir.mkdir(mode=0o700)
    ledger_path = native_dir / "native-claims.sqlite3"
    journal = s.journal.instance_id
    ledger_ids = {"device": spec.device_id, "journal": journal, "protected": True}
    ledger = NativeIPLedger(ledger_path, initialize=True, **ledger_ids)
    shared = {"device": spec.device_id, "credential": credential.identifier, "journal": journal, "trust": s.config.trusted_keys,
              "observer_trust": observer_trust, "timing": timing, "readiness": lambda: True, "enabled": True}
    actor_args = shared | {"observer_key_id": observer.key_id, "host": host, "start_clock": start_clock}
    actor = ProtectedRestrictionActuator(**actor_args, ledger=ledger)
    peer = ProtectedRestrictionObserver(**shared, key=observer, host=observer_host,
        key_path=tmp_path / "unused-in-direct-provider-test", capture=None, read_committed=committed.get)
    if mode in {"wrong_route", "forged_witness"}:
        with pytest.raises(IsolationError, match="path"):
            peer.baseline(wire)
        assert not changes
        return
    baseline = peer.baseline(wire)
    nonce = actor.begin().decode("ascii")
    s.at += timedelta(milliseconds=60)
    digest = sha256(wire).hexdigest()
    ack = ExecutionAcknowledgement(*s.ids, spec.device_id, credential.identifier, digest, signed.issued_at, signed.expires_at,
                                    s.at, s.at, nonce, s.signing.key.key_id)
    permit = signed_restriction_acknowledgement(ack, s.signing.key)
    if mode == "partial_apply":
        with pytest.raises(ProtectedPeerError, match="recovery"):
            actor.apply(wire, permit, baseline)
        assert state == 0 and len(changes) == (2 if platform == "windows" else 1)
        return
    actor.apply(wire, permit, baseline)
    assert len(changes) == 1 and state == 2 and actor.restore_due() == 0
    receipt = peer.observe(wire, permit, baseline)
    _, after = verify_restriction_outcome(ack, wire, receipt, authorization_trust=s.config.trusted_keys,
        observer_trust=observer_trust, observer_key_id=observer.key_id, now=s.at)
    completion = sign_primary_completion(ack, digest, sha256(receipt).hexdigest(), s.signing.key)
    committed[signed.action_id] = CommittedRestriction(wire, permit, receipt, completion, s.at)
    if mode != "reversal":
        online = mode == "shutdown"
        if mode == "shutdown":
            async def shutdown():
                stop = asyncio.Event()
                stop.set()
                await actor.supervise_expiry(stop)

            asyncio.run(shutdown())
            assert len(changes) == 2 and state == 0 and actor.restore_due() == 0
            return
        if mode == "restart":
            actor = ProtectedRestrictionActuator(**actor_args, ledger=NativeIPLedger(ledger_path, **ledger_ids))
        if mode == "foreign_inventory":
            with pytest.raises(IsolationError, match="ownership|filters"):
                actor.restore_due()
            assert len(changes) == 1
        else:
            assert actor.restore_due() == 1 and state == 0 and actor.restore_due() == 0
            assert len(changes) == 2
        return
    s.at += timedelta(seconds=1)
    spec_restore = validate_action(spec.device_id, ActionType.UNISOLATE_HOST, AuthorizationMode.MANUAL, {"profile": "pilot-isolation"})
    grant = ReversalBinding(*s.ids, uuid4(), uuid4(), credential.identifier, journal, uuid4(), digest, after.owned_effect_digest,
        spec_restore, s.at, s.at, s.at + timedelta(seconds=10), s.at + timedelta(seconds=15), s.at + timedelta(seconds=20))
    grant_wire = sign_reversal_binding(grant, s.signing.key)
    ownership = peer.reversal(grant_wire)
    actor.restore(grant_wire, ownership)
    proof = peer.reversal(grant_wire, proof=ownership)
    assert verify_reversal_observation(proof, grant_wire, grant, authorization_trust=s.config.trusted_keys,
        observer_trust=observer_trust, observer_key_id=observer.key_id, acknowledged_at=grant.acknowledged_at, now=s.at).outcome == "restored"
    assert len(changes) == 2 and state == 0
    with pytest.raises(ProtectedPeerError):
        actor.restore(grant_wire, ownership)
