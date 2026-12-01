"""Validate read-only rule snapshots of both native platforms with inert fixtures."""

from dataclasses import replace
from ipaddress import ip_network
import json
from uuid import uuid4

import pytest

from app.endpoint_agent.ip_block import IPBlockRejected, admit_ip_block
from app.endpoint_agent.ip_block_native import linux_block_plan, linux_unblock_plan, windows_block_plan, windows_unblock_plan
from app.endpoint_agent.ip_block_observation import linux_ip_block_observed, windows_ip_block_absent, windows_ip_block_observed
from app.response.domain import ActionType, AuthorizationMode, ProtectedTargets, validate_action


@pytest.fixture(params=["10.0.0.21", "fd00:5678::21"])
def expected(request):
    action = validate_action(uuid4(), ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": request.param}, duration_seconds=60)
    management = ProtectedTargets(networks=(ip_network("10.20.0.0/24"),))
    return admit_ip_block(uuid4(), action, protected=ProtectedTargets(), management=management)


def _wire(value):
    return json.dumps(value).encode()


def test_windows_requires_two_exact_active_local_rules(expected):
    rules = [{"name": rule.name, "remote_address": [rule.remote_address], "direction": rule.direction.capitalize(),
              "enabled": "True", "action": "Block", "source": "Local", "profile": "Any", "primary_status": "OK",
              "local_address": ["Any"], "protocol": "Any", "program": "Any", "package": "Any", "service": "Any",
              "interface_alias": ["Any"], "interface_type": "Any", "local_port": ["Any"], "remote_port": ["Any"],
              "authentication": "NotRequired", "encryption": "NotRequired", "local_user": "Any",
              "remote_user": "Any", "remote_machine": "Any"} for rule in expected]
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
    for key, value in (("enabled", "False"), ("source", "GroupPolicy"), ("action", "Allow"),
                       ("remote_address", [rules[1]["remote_address"][0], "10.8.0.5"])):
        assert not windows_ip_block_observed(_wire([rules[0], rules[1] | {key: value}]), expected)
    with pytest.raises(IPBlockRejected):
        windows_ip_block_observed(b'{"name":"a","name":"b"}', expected)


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
