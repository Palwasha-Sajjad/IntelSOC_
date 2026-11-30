"""Test exact-address admission and reversal scopes against inert native inventories."""

from dataclasses import replace
from ipaddress import ip_network
from uuid import uuid4

import pytest

from app.endpoint_agent.ip_block import IPBlockRejected, admit_ip_block, select_ip_reversal, verify_ip_block_rules
from app.response.domain import ActionType, AuthorizationMode, ProtectedTargets, validate_action


MANAGEMENT = ProtectedTargets(networks=(ip_network("10.20.0.0/24"), ip_network("fd00:1234::/64")))


@pytest.mark.parametrize(("input_address", "host"), [
    ("10.0.0.21", "10.0.0.21/32"), ("::ffff:10.0.0.21", "10.0.0.21/32"),
    ("fd00:5678::22", "fd00:5678::22/128"),
])
def test_block_pair_uses_exact_canonical_host_and_action_owner(input_address, host):
    action_id, device = uuid4(), uuid4()
    block = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": input_address}, duration_seconds=60)
    inbound, outbound = admit_ip_block(action_id, block, protected=ProtectedTargets(), management=MANAGEMENT)
    assert inbound.remote_address == outbound.remote_address == host
    assert (inbound.direction, outbound.direction) == ("inbound", "outbound")
    assert action_id.hex in inbound.name and action_id.hex in outbound.name and inbound.name != outbound.name
    assert verify_ip_block_rules((inbound, outbound), (outbound, inbound))
    assert not verify_ip_block_rules((inbound, outbound), (inbound,))
    assert not verify_ip_block_rules((inbound, outbound), (inbound, outbound, inbound))
    assert not verify_ip_block_rules((inbound, outbound), (inbound, replace(outbound, enabled=False)))
    assert not verify_ip_block_rules((inbound, outbound), (inbound, replace(outbound, blocks_traffic=False)))


@pytest.mark.parametrize("case", ["no_management", "gateway", "mapped_gateway", "protected_device", "forged_target", "automatic"])
def test_block_rejects_unsafe_scope(case):
    device = uuid4()
    ip = {"gateway": "10.20.0.5", "mapped_gateway": "::ffff:10.20.0.5"}.get(case, "10.0.0.21")
    block = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": ip}, duration_seconds=60)
    if case == "forged_target":
        block = replace(block, target_key="ip:10.0.0.22")
    if case == "automatic":
        block = replace(block, mode=AuthorizationMode.AUTOMATIC)
    with pytest.raises(IPBlockRejected):
        admit_ip_block(uuid4(), block,
                       protected=ProtectedTargets(devices=frozenset({device}) if case == "protected_device" else frozenset()),
                       management=ProtectedTargets() if case == "no_management" else MANAGEMENT)


def test_reversal_selects_only_prior_exact_rules():
    action_id, device = uuid4(), uuid4()
    block = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, {"ip": "10.0.0.21"}, duration_seconds=60)
    reversal = validate_action(device, ActionType.UNBLOCK_IP, AuthorizationMode.MANUAL, {"ip": "10.0.0.21"})
    rules = admit_ip_block(action_id, block, protected=ProtectedTargets(), management=MANAGEMENT)
    unrelated = admit_ip_block(uuid4(), block, protected=ProtectedTargets(), management=MANAGEMENT)
    assert select_ip_reversal(action_id, block, reversal, (*rules, *unrelated)) == rules
    for invalid in (replace(reversal, device_id=uuid4()), replace(reversal, parameters=type(reversal.parameters)(ip="10.0.0.22"))):
        with pytest.raises(IPBlockRejected):
            select_ip_reversal(action_id, block, invalid, rules)
    for observed in (unrelated, rules[:1], (replace(rules[0], remote_address="10.0.0.0/24"), rules[1])):
        with pytest.raises(IPBlockRejected):
            select_ip_reversal(action_id, block, reversal, observed)
