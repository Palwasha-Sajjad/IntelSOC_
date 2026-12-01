"""Prepare exact, platform-native firewall changes for an explicitly owned IP pair.

The caller owns the durable claim, expiry supervisor, and independent native read.
This module does not invoke a process or change a firewall.
"""

from ipaddress import ip_network
import re

from app.response.action_protocol import _canonical_json

from .ip_block import IPBlockRejected, IPBlockRule
from .ip_block_observation import _CHAIN, _TABLE, _document, linux_ip_block_observed, windows_ip_block_observed


_RULE_NAME = re.compile(r"intelsoc_response_([0-9a-f]{32})_(in|out)", re.ASCII)


def _validated_pair(pair: tuple[IPBlockRule, IPBlockRule]):
    try:
        if type(pair) is not tuple or len(pair) != 2 or any(type(rule) is not IPBlockRule for rule in pair):
            raise ValueError
        inbound, outbound = pair
        first = _RULE_NAME.fullmatch(inbound.name)
        last = _RULE_NAME.fullmatch(outbound.name)
        address = ip_network(inbound.remote_address)
        if (first is None or last is None or first[1] != last[1] or int(first[1], 16) == 0
                or (first[2], last[2]) != ("in", "out") or (inbound.direction, outbound.direction) != ("inbound", "outbound")
                or address.prefixlen != address.max_prefixlen or "%" in inbound.remote_address
                or str(address) != inbound.remote_address or str(address) != outbound.remote_address
                or any(rule.enabled is not True or rule.blocks_traffic is not True for rule in pair)):
            raise ValueError
    except (TypeError, ValueError):
        raise IPBlockRejected("invalid native IP rule scope") from None
    return address


def windows_block_plan(pair: tuple[IPBlockRule, IPBlockRule]) -> tuple[str, str]:
    """Prepare exact local NetSecurity rule additions for an authorized pair."""
    _validated_pair(pair)
    return tuple(
        f"NetSecurity\\New-NetFirewallRule -PolicyStore PersistentStore -Name '{rule.name}' -DisplayName '{rule.name}' "
        f"-Enabled True -Profile Any -Action Block -Direction {rule.direction.capitalize()} "
        f"-RemoteAddress '{rule.remote_address}' -ErrorAction Stop"
        for rule in pair
    )


def windows_unblock_plan(pair: tuple[IPBlockRule, IPBlockRule], active: bytes, persistent: bytes) -> tuple[str, str]:
    """Prepare removal only after both native stores match the owned rule pair."""
    _validated_pair(pair)
    if not windows_ip_block_observed(active, pair) or not windows_ip_block_observed(persistent, pair):
        raise IPBlockRejected("Windows rule ownership is not verified")
    return tuple(f"NetSecurity\\Remove-NetFirewallRule -PolicyStore PersistentStore -Name '{rule.name}' -ErrorAction Stop"
                 for rule in pair)


def linux_block_plan(pair: tuple[IPBlockRule, IPBlockRule]) -> bytes:
    """Prepare a single nftables JSON transaction targeting the dedicated table."""
    address = _validated_pair(pair)
    protocol = "ip" if address.version == 4 else "ip6"
    commands = []
    for rule in pair:
        field = "saddr" if rule.direction == "inbound" else "daddr"
        expression = [{"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}},
                                 "right": str(address.network_address)}}, {"drop": None}]
        commands.append({"add": {"rule": {"family": "inet", "table": _TABLE, "chain": _CHAIN[rule.direction],
                                          "comment": rule.name, "expr": expression}}})
    return _canonical_json({"nftables": commands})


def linux_unblock_plan(pair: tuple[IPBlockRule, IPBlockRule], snapshot: bytes) -> bytes:
    """Select only the exact matched kernel handles from an independent snapshot."""
    _validated_pair(pair)
    if not linux_ip_block_observed(snapshot, pair):
        raise IPBlockRejected("Linux rule ownership is not verified")
    names = {rule.name for rule in pair}
    rules = [item["rule"] for item in _document(snapshot)["nftables"]
             if "rule" in item and item["rule"].get("comment") in names]
    if any(type(rule.get("handle")) is not int or not 0 < rule["handle"] < 2**64 for rule in rules):
        raise IPBlockRejected("native Linux handles are unavailable")
    if len({rule["handle"] for rule in rules}) != 2:
        raise IPBlockRejected("native Linux handles are ambiguous")
    return _canonical_json({"nftables": [{"delete": {"rule": {"family": "inet", "table": _TABLE,
        "chain": rule["chain"], "handle": rule["handle"]}}} for rule in rules]})
