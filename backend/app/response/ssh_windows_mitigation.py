"""Ownership and independent inventory for Windows SSH IP and domain mitigations."""

import base64
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import re
from uuid import UUID

from app.endpoint_agent.ip_block import admit_ip_block, owned_ip_block_rules
from app.endpoint_agent.ip_block_native import windows_block_plan, windows_unblock_plan
from app.endpoint_agent.ip_block_observation import _WINDOWS_INVENTORY, windows_ip_block_absent, windows_ip_block_observed
from app.response.action_protocol import _unique_object
from app.response.domain import (
    ActionSpec, ActionType, AuthorizationMode, ProtectedTargets, canonical_account, canonical_domain, canonical_ip,
    normalize_device_id, validate_action, validate_rollback,
)
from app.response.ssh_windows_process import ProcessPhase, ProcessTiming


_PRIVATE_TEST_NETWORKS = tuple(IPv4Network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_SID = re.compile(r"S-1-5-21(?:-[0-9]{1,10}){4}")
_STATES = frozenset({"absent", "owned", "conflict"})
IP_ACTIONS = frozenset({ActionType.BLOCK_IP, ActionType.UNBLOCK_IP})
DOMAIN_ACTIONS = frozenset({ActionType.SINKHOLE_DOMAIN, ActionType.UNSINKHOLE_DOMAIN})
ACCOUNT_ACTIONS = frozenset({ActionType.LOCK_USER, ActionType.UNLOCK_USER})
_ACCOUNT_NAME = re.compile(r"intelsoc-t-[a-z0-9]{1,8}")


def fixed_inventory_script() -> bytes:
    source = Path(__file__).with_suffix(".ps1").read_bytes()
    return source + b"\n" + _WINDOWS_INVENTORY.encode("ascii")


def ip_script() -> bytes:
    return Path(__file__).with_name("ssh_windows_ip.ps1").read_bytes()


def fixed_ip_script() -> bytes:
    return ip_script() + b"\nInvoke-SSHIPAddress\n"


def domain_script() -> bytes:
    return Path(__file__).with_name("ssh_windows_domain.ps1").read_bytes()


def fixed_domain_script() -> bytes:
    return domain_script() + b"\n. {\n" + ip_script() + b"\n}\nInvoke-SSHDomain\n"


_DOMAIN_OBSERVE_ERRORS = frozenset({
    "expiry_task_mismatch", "expiry_task_lookup", "claim_read", "claim_binding",
    "hosts_open", "hosts_read", "writer_lock", "identity", "runner_unavailable",
})
_MITIGATION_EXECUTION_ERRORS = frozenset({"timing_window", "claim_write", "expiry_setup", "native_operation", "identity"})


class DomainObservationError(OSError):
    """Only a bounded diagnostic code crosses the SSH observation boundary."""


class IPObservationError(OSError):
    """A bounded diagnostic from the fixed read-only IP observer."""


_IP_OBSERVATION_ERRORS = frozenset({
    "claim_marker", "writer_lock", "ownership_record", "inventory", "scope", "expiry_task", "runner_unavailable",
    "timing_sample", "expiry_script", "expiry_readiness", "management_path", "firewall_policy",
})


class MitigationExecutionError(OSError):
    """A classified failure from the fixed Windows execution path."""


def fixed_mitigation_executor(script: bytes, entry_point: bytes, *, quiet: bool = False) -> bytes:
    # The fixed IP protocol writes its reply directly to Console.Out. Suppress
    # PowerShell cmdlet streams independently of that reply.
    invocation = entry_point + (b" *> $null" if quiet else b"")
    return script.removesuffix(entry_point + b"\n") + b"\ntry { " + invocation + br""" } catch {
    $trace = $_.ScriptStackTrace
    $reason = 'native_operation'
    if ($trace -match '\b(Read-IPTiming|Confirm-IPWindow)\b' -or $_.Exception.Message -ceq 'clock') { $reason = 'timing_window' }
    elseif ($trace -match '\bRegister-IPExpiry\b') { $reason = 'expiry_setup' }
    elseif ($trace -match '\b(Write-DomainRecord|New-IPClaim)\b') { $reason = 'claim_write' }
    elseif ($_.Exception.Message -ceq 'identity') { $reason = 'identity' }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{execution_error=$reason} -Compress))
}
"""


def _raise_execution_error(result):
    if (type(result) is dict and result.keys() == {"execution_error"}
            and type(result["execution_error"]) is str and result["execution_error"] in _MITIGATION_EXECUTION_ERRORS):
        raise MitigationExecutionError(result["execution_error"])


def fixed_ip_observer(script: bytes) -> bytes:
    # This wrapper is sent over SSH. The installed expiry runner stays pinned.
    return script.removesuffix(b"Invoke-SSHIPAddress\n") + br"""
$originalAssertIPStorage = ${function:Assert-IPStorage}
function Assert-IPStorage($path, [bool] $isDirectory) {
    try { & $originalAssertIPStorage $path $isDirectory }
    catch {
        if ($path -eq (Join-Path $directory "$($q.job).claim")) { throw 'claim marker' }
        throw
    }
}
$originalReadIPRecord = ${function:Read-IPRecord}
function Read-IPRecord($owner) {
    $record = & $originalReadIPRecord $owner
    if ($null -ne $q.missing_reversal_job) {
        if ($q.phase -cne 'observe' -or -not $q.reverse -or $q.job -cne $q.token -or
            $q.missing_reversal_job -cnotmatch '^[0-9a-f]{32}$' -or $q.missing_reversal_job -ceq $q.job -or
            [DateTime]::UtcNow.Ticks -lt $record.expires) { throw 'missing reversal review denied' }
        # The observer holds the same writer lock as the executor's cutoff check.
        $path = Join-Path $directory "$($q.missing_reversal_job).claim"
        try { Get-Item -LiteralPath $path -Force -ErrorAction Stop | Out-Null }
        catch [System.Management.Automation.ItemNotFoundException] { return $record }
        throw 'reversal claim exists'
    }
    $record
}
try { Invoke-SSHIPAddress *> $null } catch {
    $trace = $_.ScriptStackTrace
    $reason = 'runner_unavailable'
    if ($trace -match '\bEnter-IPLock\b') { $reason = 'writer_lock' }
    elseif ($trace -match '\bRead-IPOwnedRules\b') { $reason = 'inventory' }
    elseif ($trace -match '\bRead-IPRecord\b' -or $_.Exception.Message -ceq 'ownership') { $reason = 'ownership_record' }
    elseif ($_.Exception.Message -cin @('claim','claim marker') -or
        $_.InvocationInfo.Line -match '\$(marker|proof)\b') { $reason = 'claim_marker' }
    elseif ($trace -match '\bRead-IPTiming\b') { $reason = 'timing_sample' }
    elseif ($_.Exception.Message -ceq 'expiry script') { $reason = 'expiry_script' }
    elseif ($_.Exception.Message -ceq 'expiry readiness') { $reason = 'expiry_readiness' }
    elseif ($_.Exception.Message -ceq 'local firewall policy') { $reason = 'firewall_policy' }
    elseif ($trace -match '\bConfirm-IPConnectivity\b') { $reason = 'management_path' }
    elseif ($trace -match '\bAssert-IPScope\b' -or $_.Exception.Message -ceq 'identity') { $reason = 'scope' }
    elseif ($trace -match '\bConfirm-IPExpiryTask\b' -or
        $_.FullyQualifiedErrorId -like '*,Get-ScheduledTask') { $reason = 'expiry_task' }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{observation_error=$reason} -Compress))
}
"""



def fixed_ip_primary_review(script: bytes) -> bytes:
    return fixed_ip_observer(script).replace(
        b"    try { & $originalAssertIPStorage",
        br"""
    if ($q.missing_primary_review -eq $true -and $path -ceq (Join-Path $directory "$($q.job).claim")) {
        if ($q.phase -cne 'observe' -or $q.reverse -or $q.job -cne $q.token) { throw 'primary review scope' }
        # The native observer already holds the writer lock. The server only
        # requests this review after the original execution cutoff has elapsed.
        $markerMissing = $false
        try { Get-Item -LiteralPath $path -Force -ErrorAction Stop | Out-Null }
        catch [System.Management.Automation.ItemNotFoundException] { $markerMissing = $true }
        if ($markerMissing) {
            $recordPath = Join-Path $directory "$($q.owner).json"
            $recordMissing = $false
            try { Get-Item -LiteralPath $recordPath -Force -ErrorAction Stop | Out-Null }
            catch [System.Management.Automation.ItemNotFoundException] { $recordMissing = $true }
            if (-not $recordMissing -or (Read-IPOwnedRules $q.owner $q.ip $q.token).Count) {
                throw 'primary ownership remains'
            }
            $taskName = "IntelSOC-SSH-IP-$($q.owner)"
            if (@(ScheduledTasks\Get-ScheduledTask -ErrorAction Stop | Where-Object TaskName -eq $taskName).Count) {
                throw 'primary expiry task remains'
            }
            throw 'missing primary quiescent'
        }
    }
""" + b"    try { & $originalAssertIPStorage", 1,
    ).replace(
        b"try { Invoke-SSHIPAddress *> $null } catch {\n",
        br"""try { Invoke-SSHIPAddress *> $null } catch {
    if ($_.Exception.Message -ceq 'missing primary quiescent') {
        [Console]::Out.WriteLine('{"quiescence":"no_record_no_owned_state"}')
        return
    }
""", 1,
    )


def fixed_domain_observer() -> bytes:
    # Apply diagnostics to the streamed observer without replacing the installed
    # expiry script or invalidating the pin for an existing unresolved job.
    body = fixed_domain_script().removesuffix(b"Invoke-SSHDomain\n")
    return body + br"""
$readOriginalDomainRecord = ${function:Get-DomainRecord}
function Get-DomainRecord($id) {
    if ($q.missing_record_review -eq $true -and $q.phase -ceq 'observe' -and -not $q.reverse -and
        $id -ceq $q.job -and $q.job -ceq $q.token) {
        $recordPath = Join-Path $directory "$id.json"
        try { Get-Item -LiteralPath $recordPath -Force -ErrorAction Stop | Out-Null }
        catch [System.Management.Automation.ItemNotFoundException] {
            # The caller holds the native writer lock. A late executor must
            # pass its expired cutoff inside this same lock before writing.
            if ($rows.state -cne 'absent' -or $rows.offsets[0] -ne -1 -or $rows.offsets[1] -ne -1) { throw }
            $taskName = "IntelSOC-SSH-IP-$($q.owner)"
            if (@(ScheduledTasks\Get-ScheduledTask | Where-Object TaskName -eq $taskName).Count) { throw }
            throw 'missing record quiescent'
        }
    }
    & $readOriginalDomainRecord $id
}
try {
    Invoke-SSHDomain
} catch {
    $trace = $_.ScriptStackTrace
    $reason = 'runner_unavailable'
    if ($_.Exception.Message -ceq 'missing record quiescent') {
        [Console]::Out.WriteLine('{"quiescence":"no_record_no_owned_state"}')
        return
    }
    if ($trace -match '\bConfirm-IPExpiryTask\b') { $reason = 'expiry_task_mismatch' }
    elseif ($_.FullyQualifiedErrorId -like '*,Get-ScheduledTask') { $reason = 'expiry_task_lookup' }
    elseif ($trace -match '\bGet-DomainRecord\b') { $reason = 'claim_read' }
    elseif ($_.Exception.Message -ceq 'claim') { $reason = 'claim_binding' }
    elseif ($trace -match '\bOpen-DomainHosts\b') { $reason = 'hosts_open' }
    elseif ($trace -match '\b(Read-DomainText|Read-DomainRows)\b') { $reason = 'hosts_read' }
    elseif ($trace -match '\bEnter-IPLock\b') { $reason = 'writer_lock' }
    elseif ($_.Exception.Message -ceq 'identity') { $reason = 'identity' }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject @{observation_error=$reason} -Compress))
}
"""

def account_script() -> bytes:
    return Path(__file__).with_name("ssh_windows_account.ps1").read_bytes()


def fixed_account_script() -> bytes:
    return account_script() + b"\n. {\n" + ip_script() + b"\n}\nInvoke-SSHAccount\n"


def _reversal_recovery_observer(script: bytes, entry: bytes, reader: bytes, suffix: bytes) -> bytes:
    # Reuse the primary observer on the original job. Its record reader runs
    # inside the same writer lock as the reversal's cutoff and marker creation.
    return script.removesuffix(entry + b"\n") + br"""
$readOriginalRecord = ${function:RECORD_READER}
function RECORD_READER($id) {
    if ($q.phase -cne 'observe' -or $q.reverse -or $q.job -cne $q.token -or
        $q.denied_reversal -cnotmatch '^[0-9a-f]{32}$' -or $q.denied_reversal -ceq $q.job) {
        throw 'reversal recovery scope'
    }
    $record = & $readOriginalRecord $id
    if ($record.expires -isnot [long] -or [DateTime]::UtcNow.Ticks -ge $record.expires) {
        throw 'original ownership expired'
    }
    $path = Join-Path $directory "$($q.denied_reversal)MARKER_SUFFIX"
    try { Get-Item -LiteralPath $path -Force -ErrorAction Stop | Out-Null }
    catch [System.Management.Automation.ItemNotFoundException] { return $record }
    throw 'denied reversal marker exists'
}
""".replace(b"RECORD_READER", reader).replace(b"MARKER_SUFFIX", suffix) + entry + b" *> $null\n"


@dataclass(frozen=True)
class WindowsIPAcceptance:
    device_id: UUID
    address: str

    def __post_init__(self):
        target = canonical_ip(self.address)
        if not any(target in network for network in _PRIVATE_TEST_NETWORKS) or str(target) != self.address:
            raise ValueError("an exact private acceptance address is required")

    @property
    def digest(self) -> str:
        return sha256(f"windows-ip-v1:{self.device_id}:{self.address}".encode("ascii")).hexdigest()

    @classmethod
    def from_environment(cls):
        return cls(normalize_device_id(os.environ["INTELSOC_SSH_DISPOSABLE_DEVICE"]),
                   os.environ["INTELSOC_SSH_TEST_BLOCK_IP"])

    def require_action(self, spec: ActionSpec) -> None:
        if (spec.device_id != self.device_id or spec.action_type not in IP_ACTIONS
                or not is_disposable_target(spec, test_ip=self.address)
                or (spec.action_type is ActionType.BLOCK_IP and not 120 <= spec.duration_seconds <= 900)):
            raise ValueError("action is outside the Windows IP acceptance scope")


@dataclass(frozen=True)
class WindowsDomainAcceptance:
    device_id: UUID
    domain: str

    def __post_init__(self):
        if canonical_domain(self.domain) != self.domain or not self.domain.endswith(".test"):
            raise ValueError("an exact reserved .test domain is required")

    @property
    def digest(self) -> str:
        return sha256(f"windows-domain-v1:{self.device_id}:{self.domain}".encode("ascii")).hexdigest()

    @classmethod
    def from_environment(cls):
        return cls(normalize_device_id(os.environ["INTELSOC_SSH_DISPOSABLE_DEVICE"]),
                   os.environ["INTELSOC_SSH_TEST_DOMAIN"])

    def require_action(self, spec: ActionSpec):
        if (spec.device_id != self.device_id or spec.action_type not in DOMAIN_ACTIONS
                or spec.parameters.domain != self.domain or spec.parameters.profile != "hosts"
                or (spec.action_type is ActionType.SINKHOLE_DOMAIN and not 120 <= spec.duration_seconds <= 900)):
            raise ValueError("action is outside the Windows domain acceptance scope")


@dataclass(frozen=True)
class WindowsAccountAcceptance:
    device_id: UUID
    sid: str
    name: str

    def __post_init__(self):
        if (type(self.sid) is not str or not _SID.fullmatch(self.sid) or canonical_account(self.sid) != self.sid
                or int(self.sid.rsplit("-", 1)[1]) < 1000
                or type(self.name) is not str or not _ACCOUNT_NAME.fullmatch(self.name)):
            raise ValueError("an exact disposable local account SID and fixture name are required")

    @property
    def digest(self) -> str:
        return sha256(f"windows-account-v1:{self.device_id}:{self.sid}:{self.name}".encode("ascii")).hexdigest()

    @classmethod
    def from_environment(cls):
        return cls(normalize_device_id(os.environ["INTELSOC_SSH_DISPOSABLE_DEVICE"]),
                   os.environ["INTELSOC_SSH_TEST_ACCOUNT_SID"], os.environ["INTELSOC_SSH_TEST_ACCOUNT_NAME"])

    def require_action(self, spec: ActionSpec):
        if (spec.device_id != self.device_id or spec.action_type not in ACCOUNT_ACTIONS
                or spec.parameters.account_id != self.sid or spec.parameters.restriction != "disabled"
                or (spec.action_type is ActionType.LOCK_USER and not 120 <= spec.duration_seconds <= 900)):
            raise ValueError("action is outside the Windows account acceptance scope")


MITIGATION_SCOPES = (WindowsIPAcceptance, WindowsDomainAcceptance, WindowsAccountAcceptance)


def is_disposable_target(spec: ActionSpec, *, test_ip: str | None = None) -> bool:
    """The operator acceptance scope. Production admission uses protected targets."""
    if spec.action_type in {ActionType.BLOCK_IP, ActionType.UNBLOCK_IP}:
        address = canonical_ip(spec.parameters.ip)
        return (test_ip is not None and address == canonical_ip(test_ip)
                and any(address in network for network in _PRIVATE_TEST_NETWORKS))
    return (spec.action_type in {ActionType.SINKHOLE_DOMAIN, ActionType.UNSINKHOLE_DOMAIN}
            and spec.parameters.domain.endswith(".test"))


@dataclass(frozen=True)
class WindowsMitigationPlan:
    """Plan an exact native effect. The caller owns job admission and expiry."""

    owner: UUID
    original: ActionSpec
    requested: ActionSpec
    protected: ProtectedTargets
    management: ProtectedTargets

    def __post_init__(self) -> None:
        if (type(self.owner) is not UUID or not self.owner.int
                or type(self.original) is not ActionSpec or type(self.requested) is not ActionSpec
                or self.original.action_type not in {ActionType.BLOCK_IP, ActionType.SINKHOLE_DOMAIN, ActionType.LOCK_USER}
                or self.original.mode is AuthorizationMode.AUTOMATIC
                or self.requested.mode is AuthorizationMode.AUTOMATIC):
            raise ValueError("invalid Windows mitigation lineage")
        if self.requested != self.original:
            validate_rollback(self.original, self.requested)
        elif self.is_ip:
            self.rules()
        elif not self.is_account:
            if not self.management.domains:
                raise ValueError("management domains must be provisioned")
            protected = replace(self.protected, domains=self.protected.domains | self.management.domains,
                                devices=self.protected.devices | self.management.devices)
            if validate_action(self.original.device_id, self.original.action_type, self.original.mode,
                               self.original.parameters.model_dump(), protected=protected,
                               duration_seconds=self.original.duration_seconds) != self.original:
                raise ValueError("non-canonical domain mitigation")
        elif validate_action(self.original.device_id, self.original.action_type, self.original.mode,
                             self.original.parameters.model_dump(), protected=self.protected,
                             duration_seconds=self.original.duration_seconds) != self.original:
            raise ValueError("non-canonical account mitigation")

    @property
    def is_ip(self) -> bool:
        return self.original.action_type is ActionType.BLOCK_IP

    @property
    def is_account(self) -> bool:
        return self.original.action_type is ActionType.LOCK_USER

    @property
    def reversal(self) -> bool:
        return self.requested.action_type in {ActionType.UNBLOCK_IP, ActionType.UNSINKHOLE_DOMAIN, ActionType.UNLOCK_USER}

    def rules(self):
        if self.reversal:
            return owned_ip_block_rules(self.owner, self.original)
        return admit_ip_block(self.owner, self.original, protected=self.protected, management=self.management)

    def firewall_commands(self, inventory: "WindowsFirewallInventory") -> tuple[str, str]:
        rules = self.rules()
        if self.reversal:
            return windows_unblock_plan(rules, inventory.active, inventory.persistent)
        if not windows_ip_block_absent(inventory.active, inventory.persistent, rules):
            raise ValueError("the proposed firewall owner already exists")
        return windows_block_plan(rules)

    def firewall_postcondition(self, inventory: "WindowsFirewallInventory") -> bool:
        rules = self.rules()
        if self.reversal:
            return windows_ip_block_absent(inventory.active, inventory.persistent, rules)
        return (windows_ip_block_observed(inventory.active, rules)
                and windows_ip_block_observed(inventory.persistent, rules))

    def hosts_patch(self, contents: bytes) -> bytes:
        if self.is_ip or self.is_account:
            raise ValueError("a domain action is required")
        before, owned = hosts_contents(contents, self.original.parameters.domain, self.owner)
        if owned == self.reversal:
            if self.reversal:
                return before
            newline = b"\r\n" if b"\r\n" in before else b"\n"
            updated = before + b"".join(_hosts_rows(self.original.parameters.domain, self.owner, newline))
            if len(updated) > 128 * 1024:
                raise ValueError("hosts file limit exceeded")
            return updated
        raise ValueError("managed hosts entries do not match the expected prior state")

    def domain_postcondition(self, before: "WindowsHostsInventory", after: "WindowsHostsInventory") -> bool:
        expected = ("owned", "absent") if self.reversal else ("absent", "owned")
        return (before.state, after.state) == expected and before.unrelated_sha256 == after.unrelated_sha256


def _hosts_rows(domain: str, owner: UUID, newline: bytes) -> tuple[bytes, bytes]:
    field = domain.encode("ascii") + b" # IntelSOC SSH:" + owner.hex.encode("ascii") + newline
    return b"127.0.0.1 " + field, b"::1 " + field


def hosts_contents(contents: bytes, domain: str, owner: UUID) -> tuple[bytes, bool]:
    """Read the exact owned rows and preserve every other byte."""
    if (type(owner) is not UUID or not owner.int or type(domain) is not str or canonical_domain(domain) != domain
            or type(contents) is not bytes or len(contents) > 128 * 1024 or b"\0" in contents
            or b"\r" in contents.replace(b"\r\n", b"")
            or (contents and not contents.endswith(b"\n"))):
        raise ValueError("unsupported hosts format")
    contents.decode("utf-8")
    lines = contents.splitlines(keepends=True)
    rows = _hosts_rows(domain, owner, b"\r\n" if b"\r\n" in contents else b"\n")
    marker = b"# intelsoc ssh:" + owner.hex.encode("ascii")
    selected = []
    for line in lines:
        mapping, _, comment = line.removeprefix(b"\xef\xbb\xbf").partition(b"#")
        aliases = mapping.lower().split()[1:]
        if (domain.encode("ascii") in {alias.rstrip(b".") for alias in aliases}
                or (b"#" + comment).lower().strip() == marker):
            selected.append(line)
    if not selected:
        return contents, False
    if tuple(selected) != rows:
        raise ValueError("competing or malformed hosts entry")
    return b"".join(line for line in lines if line not in rows), True


@dataclass(frozen=True)
class WindowsFirewallInventory:
    active: bytes
    persistent: bytes


@dataclass(frozen=True)
class WindowsHostsInventory:
    state: str
    unrelated_sha256: str


@dataclass(frozen=True)
class WindowsMitigationInventoryRequest:
    plan: WindowsMitigationPlan
    expected_sid: str

    def payload(self, target) -> bytes:
        if (type(self.plan) is not WindowsMitigationPlan or type(self.expected_sid) is not str
                or not _SID.fullmatch(self.expected_sid)):
            raise ValueError("invalid Windows inventory request")
        plan = self.plan
        scope = {"rules": [rule.name for rule in plan.rules()]} if plan.is_ip else {
            "domain": plan.original.parameters.domain, "owner": plan.owner.hex,
        }
        request = {"machine": target.expected_hostname, "account": f"{target.expected_hostname}\\{target.username}",
                   "sid": self.expected_sid, **scope}
        return base64.b64encode(json.dumps(request).encode("ascii")) + b"\n" + fixed_inventory_script()

    def decode(self, raw: bytes) -> WindowsFirewallInventory | WindowsHostsInventory:
        data = json.loads(raw, object_pairs_hook=_unique_object)
        if type(data) is not dict:
            raise ValueError("invalid Windows mitigation inventory")
        if (self.plan.is_ip and data.keys() == {"active", "persistent"}
                and all(type(rows) is list for rows in data.values())):
            return WindowsFirewallInventory(*(json.dumps(data[name]).encode("ascii") for name in ("active", "persistent")))
        if (not self.plan.is_ip and data.keys() == {"state", "unrelated_sha256"}
                and type(data["state"]) is str and data["state"] in _STATES
                and type(data["unrelated_sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", data["unrelated_sha256"])):
            return WindowsHostsInventory(**data)
        raise ValueError("invalid Windows mitigation inventory")


@dataclass(frozen=True)
class WindowsMitigationOperation:
    plan: WindowsMitigationPlan
    job_id: UUID
    owner_job_id: UUID
    expected_sid: str
    phase: ProcessPhase
    timing: ProcessTiming | None = None
    cutoff: int | None = None
    denied_reversal: UUID | None = field(default=None, kw_only=True)

    def __post_init__(self):
        if (type(self.plan) is not WindowsMitigationPlan or type(self.job_id) is not UUID or not self.job_id.int
                or type(self.owner_job_id) is not UUID or not self.owner_job_id.int
                or type(self.phase) is not ProcessPhase or type(self.expected_sid) is not str
                or not _SID.fullmatch(self.expected_sid)
                or (not self.plan.reversal and self.owner_job_id != self.job_id)):
            raise ValueError("invalid Windows mitigation operation")
        if self.denied_reversal is not None and (
            type(self.denied_reversal) is not UUID or not self.denied_reversal.int
            or self.denied_reversal == self.job_id or self.plan.reversal or self.phase is not ProcessPhase.OBSERVE
        ):
            raise ValueError("reversal recovery requires a distinct denied job and a primary observation")
        if self.phase is ProcessPhase.EXECUTE:
            if (type(self.timing) is not ProcessTiming or type(self.cutoff) is not int
                    or not self.timing.counter < self.cutoff < 2**63
                    or self.cutoff - self.timing.counter > 120 * self.timing.frequency):
                raise ValueError("invalid Windows IP cutoff")
        elif self.timing is not None or self.cutoff is not None:
            raise ValueError("read-only Windows operations do not carry an execution window")

    def _binding(self, target) -> dict:
        payload = dict(
            machine=target.expected_hostname, account=f"{target.expected_hostname}\\{target.username}",
            sid=self.expected_sid, port=target.port, phase=self.phase.value, job=self.job_id.hex,
            owner=self.plan.owner.hex, token=self.owner_job_id.hex,
            reverse=self.plan.reversal, duration=self.plan.original.duration_seconds,
        )
        if self.denied_reversal is not None:
            payload['denied_reversal'] = self.denied_reversal.hex
        if self.timing is not None:
            payload.update(asdict(self.timing), cutoff=self.cutoff)
        return payload

    def decode(self, raw: bytes) -> dict:
        result = json.loads(raw, object_pairs_hook=_unique_object)
        if self.phase is ProcessPhase.PREPARE and type(result) is dict and result.keys() == {"boot", "counter", "frequency", "utc"}:
            ProcessTiming(**result)
            return result
        states = {"invoked"} if self.phase is ProcessPhase.EXECUTE else {"owned", "partial", "absent"}
        if (self.phase is not ProcessPhase.PREPARE and type(result) is dict and result.keys() == {"status"}
                and type(result["status"]) is str and result["status"] in states):
            return result
        raise ValueError("invalid Windows IP response")


@dataclass(frozen=True)
class WindowsIPOperation(WindowsMitigationOperation):
    review_missing_reversal: bool = False
    review_missing_primary: bool = False

    def __post_init__(self):
        super().__post_init__()
        if (not self.plan.is_ip or type(self.review_missing_reversal) is not bool
                or type(self.review_missing_primary) is not bool):
            raise ValueError("invalid Windows IP operation")
        if self.review_missing_reversal and (
            not self.plan.reversal or self.phase is not ProcessPhase.OBSERVE or self.job_id == self.owner_job_id
        ):
            raise ValueError("missing reversal review requires a distinct reversal observation")
        if self.review_missing_primary and (self.plan.reversal or self.phase is not ProcessPhase.OBSERVE
                                            or self.denied_reversal is not None):
            raise ValueError("missing primary review requires a primary quiescence observation")

    def payload(self, target) -> bytes:
        payload = self._binding(target)
        if self.review_missing_reversal:
            payload.update(job=self.owner_job_id.hex, missing_reversal_job=self.job_id.hex)
        if self.review_missing_primary:
            payload["missing_primary_review"] = True
        payload.update(ip=self.plan.original.parameters.ip, script=sha256(ip_script()).hexdigest())
        return base64.b64encode(json.dumps(payload).encode("ascii")) + b"\n" + self.script()

    def script(self) -> bytes:
        script = fixed_ip_script()
        if self.denied_reversal is not None:
            return _reversal_recovery_observer(script, b"Invoke-SSHIPAddress", b"Read-IPRecord", b".claim")
        if self.phase is ProcessPhase.EXECUTE:
            return fixed_mitigation_executor(script, b"Invoke-SSHIPAddress", quiet=True)
        if self.review_missing_primary:
            return fixed_ip_primary_review(script)
        if self.phase in (ProcessPhase.OBSERVE, ProcessPhase.PREPARE):
            return fixed_ip_observer(script)
        return script

    def decode(self, raw: bytes) -> dict:
        if self.phase is ProcessPhase.EXECUTE:
            _raise_execution_error(json.loads(raw, object_pairs_hook=_unique_object))
        if self.phase in (ProcessPhase.OBSERVE, ProcessPhase.PREPARE):
            result = json.loads(raw, object_pairs_hook=_unique_object)
            if self.review_missing_primary and result == {"quiescence": "no_record_no_owned_state"}:
                return {"status": "absent"}
            if (type(result) is dict and result.keys() == {"observation_error"}
                    and type(result["observation_error"]) is str
                    and result["observation_error"] in _IP_OBSERVATION_ERRORS):
                raise IPObservationError(result["observation_error"])
        return super().decode(raw)


@dataclass(frozen=True)
class WindowsDomainOperation(WindowsMitigationOperation):
    expected_unrelated: str | None = None
    missing_record_review: bool = False

    def __post_init__(self):
        super().__post_init__()
        if self.plan.is_ip or not is_disposable_target(self.plan.requested):
            raise ValueError("invalid Windows domain operation")
        if (type(self.missing_record_review) is not bool or
                (self.missing_record_review and (self.plan.reversal or self.phase is not ProcessPhase.OBSERVE))):
            raise ValueError("missing-record review requires observing a primary sinkhole")
        if self.phase is ProcessPhase.EXECUTE:
            if type(self.expected_unrelated) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.expected_unrelated):
                raise ValueError("domain execution requires a fresh independent baseline")
        elif self.expected_unrelated is not None:
            raise ValueError("unexpected domain baseline")

    def payload(self, target) -> bytes:
        payload = self._binding(target)
        payload.update(domain=self.plan.original.parameters.domain, helper=sha256(ip_script()).hexdigest(),
                       script=sha256(domain_script()).hexdigest(), baseline=self.expected_unrelated,
                       missing_record_review=self.missing_record_review)
        return base64.b64encode(json.dumps(payload).encode("ascii")) + b"\n" + self.script()

    def script(self) -> bytes:
        if self.denied_reversal is not None:
            return _reversal_recovery_observer(fixed_domain_script(), b"Invoke-SSHDomain", b"Get-DomainRecord", b".json")
        if self.phase is ProcessPhase.OBSERVE:
            return fixed_domain_observer()
        script = fixed_domain_script()
        return fixed_mitigation_executor(script, b"Invoke-SSHDomain") if self.phase is ProcessPhase.EXECUTE else script

    def decode(self, raw: bytes) -> dict:
        if self.phase is ProcessPhase.PREPARE:
            return super().decode(raw)
        result = json.loads(raw, object_pairs_hook=_unique_object)
        if self.phase is ProcessPhase.EXECUTE:
            _raise_execution_error(result)
            if result in ({"status": "invoked"}, {"status": "precondition_failed"}):
                return result
            raise ValueError("invalid domain invocation result")
        if self.missing_record_review and result == {"quiescence": "no_record_no_owned_state"}:
            return result
        if (type(result) is dict and result.keys() == {"observation_error"}
                and type(result["observation_error"]) is str and result["observation_error"] in _DOMAIN_OBSERVE_ERRORS):
            raise DomainObservationError(result["observation_error"])
        if (type(result) is dict and result.keys() == {"state", "unrelated_sha256", "baseline"}
                and type(result["state"]) is str and result["state"] in {"absent","owned","partial"}
                and all(type(result[key]) is str and re.fullmatch(r"[0-9a-f]{64}", result[key])
                        for key in ("unrelated_sha256","baseline"))):
            return result
        raise ValueError("invalid domain evidence")


@dataclass(frozen=True)
class WindowsAccountOperation(WindowsMitigationOperation):
    scope: WindowsAccountAcceptance | None = None

    def __post_init__(self):
        super().__post_init__()
        if not self.plan.is_account or type(self.scope) is not WindowsAccountAcceptance:
            raise ValueError("invalid Windows account operation")
        self.scope.require_action(self.plan.requested)
        if (self.scope.sid == self.expected_sid
                or self.scope.sid.rsplit("-", 1)[0] != self.expected_sid.rsplit("-", 1)[0]):
            raise ValueError("the account must be distinct and local to the SSH endpoint")

    def payload(self, target) -> bytes:
        payload = self._binding(target)
        payload.update(targetSid=self.scope.sid, name=self.scope.name, helper=sha256(ip_script()).hexdigest(),
                       script=sha256(account_script()).hexdigest())
        return base64.b64encode(json.dumps(payload).encode("ascii")) + b"\n" + self.script()

    def script(self) -> bytes:
        script = fixed_account_script()
        if self.denied_reversal is not None:
            return _reversal_recovery_observer(script, b"Invoke-SSHAccount", b"Read-AccountRecord", b".json")
        return script

    def decode(self, raw: bytes) -> dict:
        if self.phase is ProcessPhase.PREPARE:
            return super().decode(raw)
        result = json.loads(raw, object_pairs_hook=_unique_object)
        if self.phase is ProcessPhase.EXECUTE:
            if result in ({"status": "invoked"}, {"status": "precondition_failed"}):
                return result
        elif (type(result) is dict and result.keys() == {"status", "sid"} and result["sid"] == self.scope.sid
              and type(result["status"]) is str
              and result["status"] in {"open", "owned", "tagged", "foreign_disabled", "conflict"}):
            return result
        raise ValueError("invalid Windows account observation")
