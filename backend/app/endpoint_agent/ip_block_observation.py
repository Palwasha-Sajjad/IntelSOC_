"""Normalize bounded read-only native firewall snapshots for exact IP rule checks."""

from ipaddress import ip_network
import json

from app.response.action_protocol import _unique_object

from .ip_block import IPBlockRejected, IPBlockRule, verify_ip_block_rules


_MAX_BYTES = 256 * 1024
_MAX_OBJECTS = 1024
_TABLE = "intelsoc_response"
_CHAIN = {"inbound": "input", "outbound": "output"}


def _document(raw: bytes):
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
        raise ValueError
    return json.loads(raw, object_pairs_hook=_unique_object)


def _exact_address(value: str) -> str:
    if type(value) is not str or "%" in value:
        raise ValueError
    network = ip_network(value)
    if network.prefixlen != network.max_prefixlen:
        raise ValueError
    return str(network)


def windows_ip_block_observed(raw: bytes, expected: tuple[IPBlockRule, IPBlockRule]) -> bool:
    """Check an independent ActiveStore projection of exact native rules and filters."""
    try:
        rows = _document(raw)
        if type(rows) is not list or len(rows) > _MAX_OBJECTS:
            raise ValueError
        observed = []
        names = {rule.name.casefold(): rule.name for rule in expected}
        for row in rows:
            if type(row) is not dict or type(row.get("name")) is not str:
                raise ValueError
            name = names.get(row["name"].casefold())
            if name is None:
                continue
            # NetSecurity serializes an unrestricted package selector as an empty string on Windows.
            if (row["name"] != name or row["source"] != "Local" or row["profile"] != "Any" or row["primary_status"] != "OK"
                    or row["local_address"] != ["Any"] or type(row["remote_address"]) is not list
                    or len(row["remote_address"]) != 1 or row["protocol"] not in ("Any", 256)
                    or row["program"] != "Any" or row["package"] not in ("Any", "") or row["service"] != "Any"
                    or row["interface_alias"] != ["Any"] or row["interface_type"] != "Any"
                    or row["local_port"] != ["Any"] or row["remote_port"] != ["Any"]
                    or row["authentication"] != "NotRequired" or row["encryption"] != "NotRequired"
                    or any(row[name] != "Any" for name in ("local_user", "remote_user", "remote_machine"))):
                return False
            observed.append(IPBlockRule(row["name"], _exact_address(row["remote_address"][0]), row["direction"].lower(),
                                        row["enabled"] == "True", row["action"] == "Block"))
        return verify_ip_block_rules(expected, tuple(observed))
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise IPBlockRejected("Windows firewall observation is unavailable or malformed") from None


def windows_ip_block_absent(active: bytes, persistent: bytes, expected: tuple[IPBlockRule, IPBlockRule]) -> bool:
    """Require absence from two successful reads of the Windows policy stores."""
    names = {rule.name.casefold() for rule in expected}
    for raw in (active, persistent):
        try:
            rows = _document(raw)
            if type(rows) is not list or len(rows) > _MAX_OBJECTS:
                raise ValueError
            for row in rows:
                if type(row) is not dict or type(row.get("name")) is not str:
                    raise ValueError
                if row["name"].casefold() in names:
                    return False
        except (OverflowError, RecursionError, TypeError, ValueError):
            raise IPBlockRejected("Windows firewall observation is unavailable or malformed") from None
    return True


def linux_ip_block_observed(raw: bytes, expected: tuple[IPBlockRule, IPBlockRule], *, absent=False) -> bool:
    """Check an independent nftables JSON snapshot of the dedicated inet table."""
    try:
        document = _document(raw)
        if type(document) is not dict or document.keys() != {"nftables"}:
            raise ValueError
        items = document["nftables"]
        if type(items) is not list or len(items) > _MAX_OBJECTS or any(type(item) is not dict for item in items):
            raise ValueError
        if any(len(item) != 1 or not item.keys() <= {"metainfo", "table", "chain", "rule"} for item in items):
            return False
        tables = [item["table"] for item in items if "table" in item]
        chains = [item["chain"] for item in items if "chain" in item]
        if (len(tables) != 1 or tables[0]["family"] != "inet" or tables[0]["name"] != _TABLE
                or tables[0].get("flags", []) != [] or len(chains) != 2):
            return False
        if ({(chain["name"], chain["hook"]) for chain in chains} != {("input", "input"), ("output", "output")}
                or any((chain["family"], chain["table"], chain["type"], chain["policy"]) !=
                       ("inet", _TABLE, "filter", "accept") for chain in chains)):
            return False
        observed = []
        names = {rule.name: rule for rule in expected}
        for item in items:
            if "rule" not in item:
                continue
            rule = item["rule"]
            if (rule["family"], rule["table"], rule["chain"]) not in {("inet", _TABLE, "input"), ("inet", _TABLE, "output")}:
                return False
            requested = names.get(rule.get("comment"))
            if requested is None:
                expressions = rule["expr"]
                # Another rule in this table must not short circuit the managed drop.
                if (type(expressions) is not list or len(expressions) != 2 or type(expressions[0]) is not dict
                        or expressions[0].keys() != {"match"} or expressions[1] != {"drop": None}):
                    return False
                continue
            remote = ip_network(requested.remote_address)
            if (rule["family"], rule["table"], rule["chain"]) != ("inet", _TABLE, _CHAIN[requested.direction]):
                return False
            protocol = "ip" if remote.version == 4 else "ip6"
            field = "saddr" if requested.direction == "inbound" else "daddr"
            expression = [{"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field}},
                                     "right": str(remote.network_address)}}, {"drop": None}]
            if rule["expr"] != expression:
                return False
            observed.append(requested)
        return not observed if absent else verify_ip_block_rules(expected, tuple(observed))
    except (AttributeError, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise IPBlockRejected("Linux firewall observation is unavailable or malformed") from None


_WINDOWS_INVENTORY = r"""
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Read-OwnedRules([string] $store) {
    $rules = @(NetSecurity\Get-NetFirewallRule -PolicyStore $store -TracePolicyStore |
        Where-Object { $names -contains $_.Name } | Select-Object -First 9)
    if ($rules.Count -gt 8) { throw 'ambiguous scoped rule inventory' }
    foreach ($rule in $rules) {
        $address = $rule | NetSecurity\Get-NetFirewallAddressFilter
        $port = $rule | NetSecurity\Get-NetFirewallPortFilter
        $application = $rule | NetSecurity\Get-NetFirewallApplicationFilter
        $service = $rule | NetSecurity\Get-NetFirewallServiceFilter
        $interface = $rule | NetSecurity\Get-NetFirewallInterfaceFilter
        $interfaceType = $rule | NetSecurity\Get-NetFirewallInterfaceTypeFilter
        $security = $rule | NetSecurity\Get-NetFirewallSecurityFilter
        @{
            name = [string]$rule.Name; source = [string]$rule.PolicyStoreSourceType
            profile = [string]$rule.Profile; primary_status = [string]$rule.PrimaryStatus
            direction = [string]$rule.Direction; enabled = [string]$rule.Enabled; action = [string]$rule.Action
            local_address = @($address.LocalAddress); remote_address = @($address.RemoteAddress)
            protocol = if ($port.Protocol -eq 256) { 256 } else { [string]$port.Protocol }
            program = [string]$application.Program; package = [string]$application.Package; service = [string]$service.Service
            interface_alias = @($interface.InterfaceAlias); interface_type = [string]$interfaceType.InterfaceType
            local_port = @($port.LocalPort); remote_port = @($port.RemotePort)
            authentication = [string]$security.Authentication; encryption = [string]$security.Encryption
            local_user = [string]$security.LocalUser; remote_user = [string]$security.RemoteUser
            remote_machine = [string]$security.RemoteMachine
        }
    }
}
ConvertTo-Json -InputObject @{active = @(Read-OwnedRules 'ActiveStore'); persistent = @(Read-OwnedRules 'PersistentStore')} -Compress -Depth 4
"""
