"""Native, interface-scoped firewall isolation for an explicitly provisioned lab host."""

from dataclasses import dataclass
from ipaddress import ip_address
import json
import re
import subprocess
from uuid import UUID

from app.response.action_protocol import _canonical_json, _unique_object

from .ip_block_actuator import _NATIVE_TIMEOUT, _WINDOWS_INVENTORY, _submit_owned_rules, _windows_command
from .native_scan import _protected_path


_INTERFACE = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,14}", re.ASCII)
_DIRECTIONS = ("inbound", "outbound")


class IsolationError(ValueError):
    """The native isolation target, inventory or management paths could not be established."""


@dataclass(frozen=True)
class IsolationInterfaces:
    data: str
    management: str
    recovery: str
    management_address: str
    recovery_address: str

    def __post_init__(self):
        names = (self.data, self.management, self.recovery)
        if (any(type(name) is not str or not _INTERFACE.fullmatch(name) for name in names)
                or len(set(map(str.casefold, names))) != 3 or {"lo", "any"} & set(map(str.casefold, names))):
            raise IsolationError("isolation requires separate data, management and recovery interfaces")
        endpoints = tuple(ip_address(value) for value in (self.management_address, self.recovery_address))
        if (endpoints[0] == endpoints[1] or any(address.is_unspecified or address.is_multicast or address.is_loopback
                or address.is_link_local or getattr(address, "ipv4_mapped", None) is not None
                or getattr(address, "scope_id", None) is not None for address in endpoints)
                or tuple(map(str, endpoints)) != (self.management_address, self.recovery_address)):
            raise IsolationError("isolation requires two distinct management and recovery destinations")


@dataclass(frozen=True)
class IsolationRoutes:
    interfaces: frozenset[str]
    management: str
    recovery: str

    def matches(self, scope: IsolationInterfaces) -> bool:
        return (self.interfaces == {scope.data, scope.management, scope.recovery}
                and (self.management, self.recovery) == (scope.management, scope.recovery))


def _owner(action_id):
    if type(action_id) is not UUID or not action_id.int:
        raise IsolationError("invalid isolation rule owner")
    return "intelsoc_isolation_" + action_id.hex


def _linux_objects(owner, interface):
    table = {"family": "inet", "name": owner}
    chains = [{"family": "inet", "table": owner, "name": hook, "type": "filter", "hook": hook,
               "prio": 0, "policy": "accept"} for hook in ("input", "output")]
    rules = [{"family": "inet", "table": owner, "chain": hook, "comment": f"{owner}_{hook}", "expr": [
        {"match": {"op": "==", "left": {"meta": {"key": selector}}, "right": interface}}, {"drop": None},
    ]} for hook, selector in (("input", "iifname"), ("output", "oifname"))]
    return [{"table": table}, *({"chain": chain} for chain in chains), *({"rule": rule} for rule in rules)]


def _windows_names(owner):
    return {f"{owner}_{direction}": direction.capitalize() for direction in _DIRECTIONS}


def add_isolation_plan(platform, action_id, scope):
    owner = _owner(action_id)
    if type(scope) is not IsolationInterfaces:
        raise IsolationError("invalid isolation interfaces")
    if platform == "linux":
        objects = _linux_objects(owner, scope.data)
        # The table must be absent and the entire change commits as one transaction.
        return _canonical_json({"nftables": [{"create": objects[0]}, *({"add": item} for item in objects[1:])]})
    if platform == "windows":
        return tuple(f"NetSecurity\\New-NetFirewallRule -PolicyStore PersistentStore -Name '{name}' -DisplayName '{name}' "
                     f"-Enabled True -Profile Any -Action Block -Direction {direction} -InterfaceAlias '{scope.data}' -ErrorAction Stop"
                     for name, direction in _windows_names(owner).items())
    raise IsolationError("unsupported native isolation platform")


def _windows_isolation_row(row, names, interface):
    if type(row) is not dict or row.get("name") not in names:
        raise IsolationError("isolation inventory includes an unrelated rule")
    expected = {"source": "Local", "profile": "Any", "primary_status": "OK", "direction": names[row["name"]],
                "enabled": "True", "action": "Block", "local_address": ["Any"], "remote_address": ["Any"],
                "protocol": 256, "program": "Any", "package": "Any", "service": "Any", "interface_alias": [interface],
                "interface_type": "Any", "local_port": ["Any"], "remote_port": ["Any"], "authentication": "NotRequired",
                "encryption": "NotRequired", "local_user": "Any", "remote_user": "Any", "remote_machine": "Any"}
    # Match effective filters as well as the marker before allowing any removal.
    normalized = {k: v for k, v in row.items() if k != "name"}
    if normalized.get("protocol") == "Any":
        normalized["protocol"] = 256
    if normalized != expected:
        raise IsolationError("owned isolation rule filters changed")
    return row["name"]


def isolation_inventory(platform, action_id, scope, native) -> tuple[bool, bytes | tuple[str, ...] | None]:
    """Return full application status and an exact, ownership-checked removal plan."""
    owner = _owner(action_id)
    if type(scope) is not IsolationInterfaces or type(native) is not dict:
        raise IsolationError("invalid isolation inventory")
    if platform == "linux":
        if native.keys() != {"nftables"} or type(native["nftables"]) is not list:
            raise IsolationError("unrecognized isolation table inventory")
        entries = []
        for item in native["nftables"]:
            if type(item) is not dict or len(item) != 1:
                raise IsolationError("unrecognized isolation table entry")
            kind, fields = next(iter(item.items()))
            if kind == "metainfo":
                continue
            if type(fields) is not dict:
                raise IsolationError("unrecognized isolation table attributes")
            normalized = {key: value for key, value in fields.items() if key != "handle"}
            if kind == "table" and normalized.get("flags") == []:
                del normalized["flags"]
            entries.append({kind: normalized})
        if not entries:
            return False, None
        if sorted(entries, key=_canonical_json) != sorted(_linux_objects(owner, scope.data), key=_canonical_json):
            raise IsolationError("isolation table ownership changed")
        return True, _canonical_json({"nftables": [{"delete": {"table": {"family": "inet", "name": owner}}}]})
    if platform == "windows":
        if native.keys() != {"active", "persistent"} or any(type(native[store]) is not list for store in native):
            raise IsolationError("unrecognized isolation rule inventory")
        names = _windows_names(owner)
        seen = {}
        for store, rows in native.items():
            matches = [_windows_isolation_row(row, names, scope.data) for row in rows]
            if len(matches) != len(set(matches)):
                raise IsolationError("ambiguous native isolation rule ownership")
            seen[store] = set(matches)
        if not seen["active"] <= seen["persistent"]:
            raise IsolationError("isolation rule is not owned in the persistent store")
        persistent = seen["persistent"]
        removal = tuple(f"NetSecurity\\Remove-NetFirewallRule -PolicyStore PersistentStore -Name '{name}' -ErrorAction Stop"
                        for name in sorted(persistent)) if persistent else None
        return seen["active"] == persistent == set(names), removal
    raise IsolationError("unsupported native isolation platform")


def _read_json(command, options):
    try:
        result = subprocess.run(command, **options, check=True, timeout=4, shell=False,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        if not 0 < len(result.stdout) <= 32768:
            raise ValueError
        return json.loads(result.stdout, object_pairs_hook=_unique_object)
    except (OSError, subprocess.SubprocessError, TypeError, ValueError):
        raise IsolationError("bounded native isolation inventory is unavailable") from None


def read_isolation_inventory(platform, action_id):
    owner = _owner(action_id)
    if platform == "windows":
        names = ",".join(f"'{name}'" for name in _windows_names(owner))
        command, options = _windows_command((f"$names = @({names})", _WINDOWS_INVENTORY))
        return _read_json(command, options)
    if platform != "linux":
        raise IsolationError("unsupported native isolation platform")
    binary, _ = _protected_path("/usr/sbin/nft", windows=False)
    options = {"stdin": subprocess.DEVNULL, "cwd": "/", "env": {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}}
    tables = _read_json((str(binary), "--json", "list", "tables"), options)
    if type(tables) is not dict or type(tables.get("nftables")) is not list:
        raise IsolationError("Linux isolation table inventory is unavailable")
    if any(type(item) is not dict or ("table" in item and type(item["table"]) is not dict) for item in tables["nftables"]):
        raise IsolationError("Linux isolation table inventory is malformed")
    if not any(item.get("table", {}).get("name") == owner for item in tables["nftables"]):
        return {"nftables": []}
    return _read_json((str(binary), "--json", "list", "table", "inet", owner), options)


def read_isolation_routes(platform, scope):
    """Read the effective route to the two protected destinations without sending packets."""
    if type(scope) is not IsolationInterfaces:
        raise IsolationError("invalid isolation interfaces")
    if platform == "linux":
        binary, _ = _protected_path("/usr/sbin/ip", windows=False)
        options = {"stdin": subprocess.DEVNULL, "cwd": "/", "env": {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}}
        links = _read_json((str(binary), "-j", "link", "show", "up"), options)
        names = frozenset(link["ifname"] for link in links if link["ifname"] != "lo")
        routes = [_read_json((str(binary), "-j", "route", "get", address), options)
                  for address in (scope.management_address, scope.recovery_address)]
        if any(type(route) is not list or len(route) != 1 for route in routes):
            raise IsolationError("protected Linux routes are ambiguous")
        for pathname in ("/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"):
            with open(pathname, encoding="ascii") as setting:
                if setting.read(8).strip() != "0":
                    raise IsolationError("forwarding must be disabled for the isolation fixture")
        return IsolationRoutes(names, routes[0][0]["dev"], routes[1][0]["dev"])
    if platform != "windows":
        raise IsolationError("unsupported native isolation platform")
    script = r"""
$modules = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Modules\NetTCPIP'
Import-Module (Join-Path $modules 'NetTCPIP.psd1') -ErrorAction Stop
function Route-Alias([string]$address) {
    $routes = @(NetTCPIP\Find-NetRoute -RemoteIPAddress $address -ErrorAction Stop | Where-Object { $_.DestinationPrefix })
    if ($routes.Count -ne 1) { throw 'ambiguous protected route' }
    [string]$routes[0].InterfaceAlias
}
$connected = @(NetTCPIP\Get-NetIPInterface | Where-Object { $_.ConnectionState -eq 'Connected' -and $_.ifIndex -ne 1 })
if ($connected | Where-Object { $_.Forwarding -ne 'Disabled' }) { throw 'forwarding is enabled' }
$interfaces = @($connected | Select-Object -ExpandProperty InterfaceAlias -Unique)
ConvertTo-Json -InputObject @{interfaces=$interfaces; management=(Route-Alias $management); recovery=(Route-Alias $recovery)} -Compress
"""
    command, options = _windows_command((f"$management='{scope.management_address}';$recovery='{scope.recovery_address}'", script))
    result = _read_json(command, options)
    if type(result) is not dict or result.keys() != {"interfaces", "management", "recovery"} or type(result["interfaces"]) is not list:
        raise IsolationError("Windows protected routes are ambiguous")
    return IsolationRoutes(frozenset(result["interfaces"]), result["management"], result["recovery"])


def submit_isolation_plan(platform, plan):
    _submit_owned_rules(platform, plan, _NATIVE_TIMEOUT)
