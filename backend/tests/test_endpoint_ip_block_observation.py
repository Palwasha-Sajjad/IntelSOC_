"""Validate read-only rule snapshots of both native platforms with inert fixtures."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
import json
from uuid import uuid4

import pytest

from test_endpoint_reversal_claim import reversal, persisted, profile, credential, setup, signing

from app.endpoint_agent.ip_block import IPBlockRejected, admit_ip_block, owned_ip_block_rules
from app.endpoint_agent.ip_block_effect import (
    ControlledIPObservation, IPFirewallSnapshot, ip_ownership_digest, observe_ip_reversal_ownership, observe_ip_unblock,
    plan_expired_ip_mitigation, verify_ip_postcondition,
)
from app.endpoint_agent.ip_block_native import linux_block_plan, linux_unblock_plan, windows_block_plan, windows_unblock_plan
from app.endpoint_agent.ip_block_observation import linux_ip_block_observed, windows_ip_block_absent, windows_ip_block_observed
from app.endpoint_agent.timing import TimeBounds
from app.response.domain import ActionType, AuthorizationMode, ProtectedTargets, validate_action


@pytest.fixture(params=["10.0.0.21", "fd00:5678::21"])
def expected(request):
    action = validate_action(uuid4(), ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": request.param}, duration_seconds=60)
    management = ProtectedTargets(networks=(ip_network("10.20.0.0/24"),))
    return admit_ip_block(uuid4(), action, protected=ProtectedTargets(), management=management)


def _wire(value):
    return json.dumps(value).encode()


def _windows_rules(expected):
    return [{"name": rule.name, "remote_address": [rule.remote_address], "direction": rule.direction.capitalize(),
              "enabled": "True", "action": "Block", "source": "Local", "profile": "Any", "primary_status": "OK",
              "local_address": ["Any"], "protocol": "Any", "program": "Any", "package": "Any", "service": "Any",
              "interface_alias": ["Any"], "interface_type": "Any", "local_port": ["Any"], "remote_port": ["Any"],
              "authentication": "NotRequired", "encryption": "NotRequired", "local_user": "Any",
              "remote_user": "Any", "remote_machine": "Any"} for rule in expected]


def test_windows_requires_two_exact_active_local_rules(expected):
    rules = _windows_rules(expected)
    assert windows_ip_block_observed(_wire(rules), expected)
    create = windows_block_plan(expected)
    remove = windows_unblock_plan(expected, _wire(rules), _wire(rules))
    for index, rule in enumerate(expected):
        assert f"-Name '{rule.name}'" in create[index] and f"-RemoteAddress '{rule.remote_address}'" in create[index]
        assert f"-Name '{rule.name}'" in remove[index] and "-PolicyStore PersistentStore" in remove[index]
    assert windows_ip_block_absent(b"[]", b"[]", expected)
    assert not windows_ip_block_absent(b"[]", _wire([{"name": expected[0].name.upper()}]), expected)
    with pytest.raises(IPBlockRejected):
        windows_unblock_plan(expected, _wire(rules), b"[]")
    with pytest.raises(IPBlockRejected):
        windows_block_plan((replace(expected[0], name="arbitrary' command"), expected[1]))
    assert not windows_ip_block_observed(_wire(rules[:1]), expected)
    assert not windows_ip_block_observed(_wire([*rules, rules[0]]), expected)
    assert not windows_ip_block_observed(_wire([*rules, {"name": rules[0]["name"].upper()}]), expected)
    for key, value in (("enabled", "False"), ("source", "GroupPolicy"), ("action", "Allow"),
                       ("remote_address", [rules[1]["remote_address"][0], "10.8.0.5"])):
        assert not windows_ip_block_observed(_wire([rules[0], rules[1] | {key: value}]), expected)
    with pytest.raises(IPBlockRejected):
        windows_ip_block_observed(b'{"name":"a","name":"b"}', expected)


def test_windows_unrestricted_package_matches_native_inventory_in_both_stores(expected):
    rules = _windows_rules(expected)
    for row, rule in zip(rules, expected, strict=True):
        row["package"] = ""
        row["remote_address"] = [str(ip_network(rule.remote_address).network_address)]

    assert windows_ip_block_observed(_wire(rules), expected)
    assert len(windows_unblock_plan(expected, _wire(rules), _wire(rules))) == 2

    for value in ("S-1-15-2-12345", None, " ", []):
        restricted = _wire([rules[0], rules[1] | {"package": value}])
        assert not windows_ip_block_observed(restricted, expected)
        with pytest.raises(IPBlockRejected):
            windows_unblock_plan(expected, _wire(rules), restricted)
        with pytest.raises(IPBlockRejected):
            windows_unblock_plan(expected, restricted, _wire(rules))
    assert not windows_ip_block_observed(_wire([rules[0], rules[1] | {"program": ""}]), expected)
    with pytest.raises(IPBlockRejected):
        windows_ip_block_observed(_wire([rules[0], {key: value for key, value in rules[1].items()
                                                   if key != "package"}]), expected)


def test_linux_requires_exact_drop_on_active_input_and_output_hooks(expected):
    scope = {"family": "inet", "table": "intelsoc_response"}
    table = {"table": {"family": "inet", "name": "intelsoc_response"}}
    chains = [{"chain": scope | {"name": name, "hook": name, "type": "filter", "policy": "accept"}}
              for name in ("input", "output")]
    rules = []
    for handle, (rule, chain, field) in enumerate(zip(expected, ("input", "output"), ("saddr", "daddr"), strict=True), 10):
        remote = ip_network(rule.remote_address)
        payload = {"protocol": "ip" if remote.version == 4 else "ip6", "field": field}
        expr = [{"match": {"op": "==", "left": {"payload": payload}, "right": str(remote.network_address)}}, {"drop": None}]
        rules.append({"rule": scope | {"chain": chain, "comment": rule.name, "expr": expr, "handle": handle}})
    def observed(*records):
        return linux_ip_block_observed(_wire({"nftables": list(records)}), expected)

    assert observed(table, *chains, *rules)
    snapshot = _wire({"nftables": [table, *chains, *rules]})
    adds = json.loads(linux_block_plan(expected))["nftables"]
    assert [item["add"]["rule"]["expr"] for item in adds] == [item["rule"]["expr"] for item in rules]
    deletes = json.loads(linux_unblock_plan(expected, snapshot))["nftables"]
    assert [(item["delete"]["rule"]["chain"], item["delete"]["rule"]["handle"]) for item in deletes] == [
        ("input", 10), ("output", 11),
    ]
    assert not linux_ip_block_observed(snapshot, expected, absent=True)
    assert linux_ip_block_observed(_wire({"nftables": [table, *chains]}), expected, absent=True)
    with pytest.raises(IPBlockRejected):
        linux_unblock_plan(expected, _wire({"nftables": [table, *chains, rules[0]]}))
    assert not observed(table, *chains, rules[0])
    assert not observed(table, *chains, *rules, rules[0])
    assert not observed({"table": table["table"] | {"flags": ["dormant"]}}, *chains, *rules)
    assert not observed(table, *chains, {"rule": scope | {"chain": "input", "expr": [{"accept": None}]}}, *rules)
    assert not observed(table, *chains, {"rule": rules[0]["rule"] | {"chain": "output"}}, rules[1])
    with pytest.raises(IPBlockRejected):
        linux_ip_block_observed(b'{}', expected)


@pytest.mark.parametrize("platform", ["linux", "windows"])
@pytest.mark.parametrize("fault", [None, "missing_rule", "management", "stale", "shared_key"])
def test_reversal_ownership_proof_requires_fresh_independent_native_inventory(reversal, monkeypatch, platform, fault):
    from app.response.reversal_protocol import verify_reversal_ownership
    from test_response_execution import ephemeral_dispatch_key

    saved, scope, _ = reversal
    primary = saved.journal.get(scope.original_action_id)
    pair = owned_ip_block_rules(scope.original_action_id, primary.authorization.action)
    scope = replace(scope, owned_effect_digest=ip_ownership_digest(primary.digest, pair))
    at = scope.issued_at + timedelta(seconds=5)
    captured = at - timedelta(seconds=4) if fault == "stale" else at
    if platform == "windows":
        rows = _windows_rules(pair)
        active = persistent = _wire(rows[:1] if fault == "missing_rule" else rows)
    else:
        table = {"family": "inet", "name": "intelsoc_response"}
        chains = [{"chain": table | {"table": table["name"], "name": name, "hook": name,
                                       "type": "filter", "policy": "accept"}} for name in ("input", "output")]
        rows = [{"rule": item["add"]["rule"]} for item in json.loads(linux_block_plan(pair))["nftables"]]
        active = _wire({"nftables": [{"table": table}, *chains, *(rows[:1] if fault == "missing_rule" else rows)]})
        persistent = None
    monkeypatch.setattr("app.endpoint_agent.ip_block_effect.detect_platform", lambda: platform)
    observer, observer_trust = ephemeral_dispatch_key()
    args = dict(identity=(scope.action.device_id, scope.credential_id, scope.journal_id),
                trust=saved.config.trusted_keys, observer_key=saved.signing.key if fault == "shared_key" else observer,
                timing=TimeBounds(at, at), snapshot=IPFirewallSnapshot(platform, active, captured, persistent),
                management_reachable=fault != "management")
    if fault:
        with pytest.raises(IPBlockRejected):
            observe_ip_reversal_ownership(scope, primary, **args)
        return
    wire = observe_ip_reversal_ownership(scope, primary, **args)
    assert verify_reversal_ownership(wire, observer_trust, binding=scope, observer_key_id=observer.key_id) == at


@pytest.mark.parametrize("fault", [None, "packet_timeout", "wrong_attempt", "wrong_target", "management", "stale_rules"])
def test_ip_observation_requires_independent_scoped_packet_and_rule_evidence(expected, fault):
    at = datetime(2026, 12, 1, tzinfo=timezone.utc)
    digest = "a" * 64
    window = {"authorization_digest": digest, "started_at": at, "latest_at": at + timedelta(seconds=15)}
    observations = ControlledIPObservation(digest, expected[0].remote_address, at, "observed_drop", "observed_drop", True)
    rules = _wire(_windows_rules(expected))
    snapshot = IPFirewallSnapshot("windows", rules, at, rules)
    if fault == "stale_rules":
        snapshot = replace(snapshot, captured_at=at - timedelta(seconds=1))
    elif fault:
        observations = replace(observations, **{
            "packet_timeout": {"outbound": "timeout"},
            "wrong_attempt": {"authorization_digest": "b" * 64},
            "wrong_target": {"target": "10.1.0.13/32"},
            "management": {"management_reachable": False},
        }[fault])
    if fault:
        with pytest.raises(IPBlockRejected, match="packet evidence"):
            verify_ip_postcondition(expected, snapshot, observations, blocked=True, **window)
        return
    first = verify_ip_postcondition(expected, snapshot, observations, blocked=True, **window)
    assert first == verify_ip_postcondition(expected, snapshot, observations, blocked=True, **window)
    restored = replace(observations, inbound="observed_delivery", outbound="observed_delivery")
    cleared = replace(snapshot, active=b"[]", persistent=b"[]")
    assert first != verify_ip_postcondition(expected, cleared, restored, blocked=False, **window)


def test_expiry_plan_reopens_the_journal_and_preserves_exact_ownership(reversal):
    saved, scope, _ = reversal
    entry = saved.reopen().get(scope.original_action_id)
    pair = owned_ip_block_rules(scope.original_action_id, entry.authorization.action)
    end = entry.authorization.issued_at + timedelta(seconds=entry.authorization.action.duration_seconds)
    rules = _wire(_windows_rules(pair))
    snapshot = IPFirewallSnapshot("windows", rules, end, rules)
    trust = {"trusted_keys": saved.config.trusted_keys}
    assert plan_expired_ip_mitigation(entry, snapshot, timing=TimeBounds(end - timedelta(milliseconds=1), end), **trust) is None
    assert plan_expired_ip_mitigation(entry, snapshot, timing=TimeBounds(end, end), **trust) == windows_unblock_plan(pair, rules, rules)
    assert plan_expired_ip_mitigation(entry, replace(snapshot, active=b"[]", persistent=b"[]"),
                                     timing=TimeBounds(end, end), **trust) is None
    snapshot = replace(snapshot, persistent=_wire(_windows_rules(pair)[:1]))
    with pytest.raises(IPBlockRejected, match="ownership"):
        plan_expired_ip_mitigation(entry, snapshot, timing=TimeBounds(end, end), **trust)
    assert saved.reopen().get(scope.original_action_id) == entry


@pytest.mark.parametrize("platform", ["linux", "windows"])
@pytest.mark.parametrize("fault", [None, "disabled", "forgery", "ownership", "claim", "expired",
                                   "insufficient_budget", "stale_inventory", "already_absent", "ambiguous", "native_timeout",
                                   "management_unavailable", "management_unconfigured"])
def test_native_unblock_requires_signed_scope_and_an_independent_exclusive_claim(reversal, monkeypatch, platform, fault):
    from base64 import b64decode
    from hashlib import sha256
    from pathlib import Path
    import subprocess
    from unittest.mock import Mock

    from app.endpoint_agent import ip_block_actuator as native
    from app.endpoint_agent.journal import ClaimedInstruction
    from app.response.reversal_protocol import sign_reversal_binding

    saved, scope, _ = reversal
    original = saved.reopen().get(scope.original_action_id)
    pair = owned_ip_block_rules(scope.original_action_id, original.authorization.action)
    scope = replace(scope, owned_effect_digest=ip_ownership_digest(original.digest, pair))
    if fault == "ownership":
        scope = replace(scope, owned_effect_digest="0" * 64)
    wire = sign_reversal_binding(scope, saved.signing.key)
    if fault == "forgery":
        wire = wire + b" "
    claim = ClaimedInstruction(scope.reversal_action_id, scope.reversal_attempt_id, sha256(wire).hexdigest(), scope.action)
    at = scope.issued_at + timedelta(seconds=5)
    observed_at = at - timedelta(seconds=4) if fault == "stale_inventory" else at
    if platform == "windows":
        rows = _windows_rules(pair)
        active = _wire([] if fault == "already_absent" else rows)
        persistent = _wire([] if fault == "already_absent" else rows[:1] if fault == "ambiguous" else rows)
    else:
        table = {"family": "inet", "name": "intelsoc_response"}
        chains = [{"chain": {"family": "inet", "table": table["name"], "name": name, "hook": name,
                             "type": "filter", "policy": "accept"}} for name in ("input", "output")]
        rules = [{"rule": item["add"]["rule"] | {"handle": index + 10}}
                 for index, item in enumerate(json.loads(linux_block_plan(pair))["nftables"])]
        active = _wire({"nftables": [{"table": table}, *chains,
                       *(rules[:1] if fault == "ambiguous" else [] if fault == "already_absent" else rules)]})
        persistent = None
    snapshot = Mock(return_value=IPFirewallSnapshot(platform, active, observed_at, persistent))
    consume = Mock(side_effect=[fault != "claim", False])
    run = Mock(side_effect=subprocess.TimeoutExpired("private process arguments", 5) if fault == "native_timeout" else None)
    monkeypatch.setattr(native, "detect_platform", lambda: platform)
    monkeypatch.setattr(native, "_system_directory", lambda: Path("C:/Windows/System32"))
    monkeypatch.setattr(native, "_protected_path", lambda path, **_: (path, None))
    monkeypatch.setattr(native.subprocess, "run", run)
    current = scope.expires_at if fault == "expired" else at
    if fault == "insufficient_budget":
        current = scope.expires_at - timedelta(seconds=4)
    executor = native.ProtectedIPActuator(device=scope.action.device_id, credential=scope.credential_id,
        journal=scope.journal_id, trust=saved.config.trusted_keys, timing=lambda: TimeBounds(current, current),
        snapshot=snapshot, consume=consume, enabled=fault != "disabled",
        management_ready=None if fault == "management_unconfigured" else lambda: fault != "management_unavailable")

    rejected = {"disabled": "disabled", "forgery": "authorization_scope", "ownership": "authorization_scope",
                "claim": "native_claim_conflict", "expired": "authorization_window",
                "insufficient_budget": "authorization_window",
                "stale_inventory": "native_ownership_stale", "ambiguous": "native_ownership",
                "native_timeout": "native_timeout", "management_unavailable": "management_unavailable",
                "management_unconfigured": "management_unavailable"}
    if fault in rejected:
        with pytest.raises(native.NativeIPChangeError) as error:
            executor.unblock(claim, wire, original)
        assert error.value.stage == rejected[fault]
        assert "private process arguments" not in str(error.value)
        assert run.call_count == (1 if fault == "native_timeout" else 0)
        if error.value.stage == "management_unavailable":
            consume.assert_not_called()
        return
    executor.unblock(claim, wire, original)
    consume.assert_called_once_with(scope.reversal_attempt_id)
    snapshot.assert_called_once_with(pair)
    with pytest.raises(native.NativeIPChangeError) as error:
        executor.unblock(claim, wire, original)
    assert error.value.stage == "native_claim_conflict"
    if fault == "already_absent":
        run.assert_not_called()
        return
    run.assert_called_once()
    (command,), options = run.call_args
    assert options["shell"] is False and options["check"] is True
    assert options["timeout"] <= 5
    if platform == "linux":
        assert command == ("/usr/sbin/nft", "--json", "--file", "-")
        assert json.loads(options["input"]) == json.loads(linux_unblock_plan(pair, active))
    else:
        assert "-NoProfile" in command and "-NonInteractive" in command
        script = b64decode(command[-1]).decode("utf-16-le")
        assert all(line in script for line in windows_unblock_plan(pair, active, persistent))
        assert "Bypass" not in script and "New-NetFirewallRule" not in script


def test_observer_signs_only_exact_authenticated_reversal_packet_and_native_evidence(reversal, monkeypatch):
    from hashlib import sha256

    from app.response.reversal_protocol import sign_reversal_binding, verify_reversal_observation
    from test_response_execution import ephemeral_dispatch_key

    monkeypatch.setattr("app.endpoint_agent.ip_block_effect.detect_platform", lambda: "windows")
    saved, scope, _ = reversal
    original = saved.reopen().get(scope.original_action_id)
    pair = owned_ip_block_rules(scope.original_action_id, original.authorization.action)
    scope = replace(scope, owned_effect_digest=ip_ownership_digest(original.digest, pair))
    wire = sign_reversal_binding(scope, saved.signing.key)
    digest = sha256(wire).hexdigest()
    observer, observer_trust = ephemeral_dispatch_key()
    at = scope.issued_at + timedelta(seconds=1)
    accepted = {"identity": (scope.action.device_id, scope.credential_id, scope.journal_id),
                "trust": saved.config.trusted_keys, "timing": TimeBounds(at, at), "native_finished_at": at,
                "observer_key": observer, "snapshot": IPFirewallSnapshot("windows", b"[]", at, b"[]"),
                "packets": ControlledIPObservation(digest, pair[0].remote_address, at,
                                                   "observed_delivery", "observed_delivery", True)}
    receipt = observe_ip_unblock(wire, original, **accepted)
    result = verify_reversal_observation(receipt, wire, scope, authorization_trust=saved.config.trusted_keys,
        observer_trust=observer_trust, observer_key_id=observer.key_id, acknowledged_at=scope.acknowledged_at, now=at)
    assert result.outcome == "restored" and result.checked_at == at
    for change in (
        {"observer_key": saved.signing.key},
        {"timing": TimeBounds(at, scope.expires_at)},
        {"packets": replace(accepted["packets"], authorization_digest="0" * 64)},
        {"packets": replace(accepted["packets"], inbound="timeout")},
        {"packets": replace(accepted["packets"], observed_at=at - timedelta(milliseconds=1))},
        {"snapshot": replace(accepted["snapshot"], active=_wire(_windows_rules(pair)))},
        {"identity": (scope.action.device_id, uuid4(), scope.journal_id)},
    ):
        with pytest.raises(ValueError):
            observe_ip_unblock(wire, original, **{**accepted, **change})
