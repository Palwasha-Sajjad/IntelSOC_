"""Protected native changes for acknowledged and exact IP mitigations."""

from base64 import b64encode
from asyncio import to_thread, wait_for
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
import logging
import subprocess
from threading import Lock
from time import sleep
from typing import Callable
from uuid import UUID

from app.response.action_protocol import TrustedActionKeys, _canonical_json, _utc, _wire_time, verify_action_envelope
from app.response.defender_timing import parse_signed_ip_block_acknowledgement
from app.response.domain import ProtectedTargets

from .config import AgentError, detect_platform
from .ip_block import admit_ip_block, owned_ip_block_rules
from .ip_block_effect import IPFirewallSnapshot, _authorized_ip_unblock
from .ip_block_ledger import NativeIPLedger, NativeIPLedgerError
from .ip_block_native import _validated_pair, linux_block_plan, windows_block_plan
from .ip_block_observation import _TABLE, _document
from .journal import ClaimedInstruction, JournalEntry
from .lab_defender_observer import _system_directory
from .native_scan import _protected_path
from .timing import TimeBounds, TimingTracker, execution_window_wait


_NATIVE_TIMEOUT = 5.0
_START_BUDGET = timedelta(seconds=_NATIVE_TIMEOUT + 1)
log = logging.getLogger(__name__)


class NativeIPChangeError(AgentError):
    """Sanitized actuator stage, with a numeric exit status when available."""

    def __init__(self, stage: str, *, exit_code: int | None = None):
        super().__init__("protected IP change did not complete")
        self.stage = stage
        self.exit_code = exit_code


class ProtectedIPActuator:
    """Compose inside an isolated service with its own clock, claim store and native inventory."""

    def __init__(self, *, device: UUID, credential: UUID, journal: UUID, trust: TrustedActionKeys,
                 timing: Callable[[], TimeBounds | None], snapshot: Callable[..., IPFirewallSnapshot],
                 consume: Callable[[UUID], bool] | None = None, enabled: bool = False,
                 ledger: NativeIPLedger | None = None, block_clock: TimingTracker | None = None,
                 management: ProtectedTargets | None = None, protected: ProtectedTargets = ProtectedTargets(),
                 management_ready: Callable[[], bool] | None = None):
        if (not all(type(value) is UUID and value.int for value in (device, credential, journal))
                or type(trust) is not TrustedActionKeys or type(enabled) is not bool
                or not all(callable(provider) for provider in (timing, snapshot))
                or (ledger is None and not callable(consume))
                or (ledger is not None and (type(ledger) is not NativeIPLedger or not ledger.matches(device, journal)))):
            raise ValueError("invalid protected actuator configuration")
        self._identity = device, credential, journal
        self._trust, self._timing, self._snapshot = trust, timing, snapshot
        self._consume = ledger.consume if ledger is not None else consume
        self._ledger, self._block_clock, self._management, self._protected = ledger, block_clock, management, protected
        self._management_ready = management_ready
        self._challenge, self._start_lock = None, Lock()
        self._enabled = enabled

    def begin_block_start(self) -> str:
        if (not self._enabled or self._ledger is None or type(self._block_clock) is not TimingTracker
                or type(self._management) is not ProtectedTargets or not self._management.networks
                or not callable(self._management_ready)):
            raise NativeIPChangeError("block_not_ready")
        with self._start_lock:
            self._challenge = self._block_clock.begin(self._identity[1])
            return self._challenge.nonce

    def _verified_block(self, wire, permit, *, expected_credential=None):
        ack = parse_signed_ip_block_acknowledgement(permit, self._trust)
        primary = verify_action_envelope(wire, trusted_keys=self._trust, expected_device_id=self._identity[0],
            expected_credential_id=ack.credential_id, now=ack.issued_at, protected_targets=ProtectedTargets())
        if not ack.matches(primary, wire) or (expected_credential is not None and ack.credential_id != expected_credential):
            raise ValueError
        return ack, primary

    def block(self, claim: ClaimedInstruction, wire: bytes, permit: str) -> None:
        """Start one approved block after committing its native claim and expiry obligation."""
        with self._start_lock:
            challenge, self._challenge = self._challenge, None
            if not self._enabled or challenge is None:
                raise NativeIPChangeError("block_not_ready")
            try:
                ack, primary = self._verified_block(wire, permit, expected_credential=self._identity[1])
                if (type(claim) is not ClaimedInstruction or
                        (claim.action_id, claim.attempt_id, claim.digest, claim.action) !=
                        (primary.action_id, primary.attempt_id, ack.authorization_digest, primary.action)):
                    raise ValueError
                pair = admit_ip_block(primary.action_id, primary.action, protected=self._protected, management=self._management)
                expiry = primary.issued_at + timedelta(seconds=primary.action.duration_seconds)
                self._block_clock.receive(challenge, ack.nonce, ack.sampled_at.isoformat(timespec="microseconds"))
            except (AttributeError, OSError, TypeError, ValueError):
                self._block_clock.fail(challenge)
                raise NativeIPChangeError("block_authorization") from None
            cutoff = min(ack.expires_at, expiry)
            try:
                delay = execution_window_wait(self._block_clock.bounds(), ack.acknowledged_at, cutoff,
                                              budget=_START_BUDGET)
            except (TypeError, ValueError):
                raise NativeIPChangeError("authorization_window") from None
            if delay:
                sleep(delay)

            def check_time():
                bounds = self._block_clock.bounds()
                if bounds is None or not bounds.fits_window(ack.acknowledged_at, cutoff, budget=_START_BUDGET):
                    raise NativeIPChangeError("authorization_window")
                return bounds

            check_time()
            try:
                inventory = self._snapshot(pair)
                bounds = check_time()
                platform = detect_platform()
                if (type(inventory) is not IPFirewallSnapshot or inventory.platform != platform
                        or not max(ack.acknowledged_at, bounds.latest - timedelta(seconds=3)) <=
                        _utc(inventory.captured_at) <= bounds.latest or not inventory.matches(pair, blocked=False)
                        or self._management_ready() is not True):
                    raise ValueError
            except (AttributeError, OSError, TypeError, ValueError):
                raise NativeIPChangeError("block_preflight") from None
            try:
                armed = self._ledger.arm(attempt=primary.attempt_id, action=primary.action_id,
                                         target=pair[0].remote_address, expires=expiry, wire=wire, permit=permit)
            except NativeIPLedgerError:
                raise NativeIPChangeError("native_claim_storage") from None
            if not armed:
                raise NativeIPChangeError("native_claim_conflict")
            check_time()
            plan = windows_block_plan(pair) if platform == "windows" else linux_block_plan(pair)
            _submit_owned_rules(platform, plan, _NATIVE_TIMEOUT)

    def restore_due(self) -> int:
        """Restore only signed, durably armed mitigations after their original expiry."""
        if not self._enabled or self._ledger is None:
            return 0
        timing = self._timing()
        if type(timing) is not TimeBounds or not _utc(timing.earliest) <= _utc(timing.latest):
            return 0

        def restore(record, *, claim_cleanup):
            try:
                _, primary = self._verified_block(record.authorization, record.permit)
                pair = owned_ip_block_rules(primary.action_id, primary.action)
                expiry = primary.issued_at + timedelta(seconds=primary.action.duration_seconds)
                if ((record.attempt, record.action, record.target, record.expires) !=
                        (str(primary.attempt_id), str(primary.action_id), pair[0].remote_address, _wire_time(expiry))):
                    raise ValueError
                inventory = self._snapshot(pair)
                current = self._timing()
                platform = detect_platform()
                if (type(current) is not TimeBounds or type(inventory) is not IPFirewallSnapshot
                        or inventory.platform != platform or current.earliest < expiry
                        or not max(expiry, current.latest - timedelta(seconds=3)) <= _utc(inventory.captured_at) <= current.latest):
                    raise ValueError
                if inventory.matches(pair, blocked=False):
                    return True
                plan = inventory.removal_plan(pair)
                if not claim_cleanup():
                    return False
                _submit_owned_rules(platform, plan, _NATIVE_TIMEOUT)
                after = self._snapshot(pair)
                return (type(after) is IPFirewallSnapshot and after.platform == platform
                        and _utc(after.captured_at) >= _utc(inventory.captured_at) and after.matches(pair, blocked=False))
            except (AttributeError, OSError, TypeError, ValueError):
                raise NativeIPChangeError("expiry_ownership") from None

        def try_restore(record, *, claim_cleanup):
            try:
                return restore(record, claim_cleanup=claim_cleanup)
            except NativeIPChangeError as error:
                log.warning("IP expiry needs reconciliation stage=%s exit_code=%s", error.stage, error.exit_code)
                return False

        return self._ledger.restore_due(timing.earliest, try_restore)

    async def supervise_expiry(self, stop) -> None:
        """Resume authorized expiry obligations after a protected service restart."""
        if not self._enabled or self._ledger is None:
            return
        while not stop.is_set():
            try:
                await to_thread(self.restore_due)
            except (NativeIPLedgerError, OSError, ValueError):
                log.warning("IP expiry suspended stage=protected_state")
            try:
                await wait_for(stop.wait(), timeout=5)
            except TimeoutError:
                continue

    def _current_window(self, binding, *, budget: timedelta = timedelta(0)):
        try:
            bounds = self._timing()
            if (type(bounds) is not TimeBounds
                    or not bounds.fits_window(binding.issued_at, binding.expires_at, budget=budget)):
                raise ValueError
            return bounds
        except (AttributeError, OSError, TypeError, ValueError):
            raise NativeIPChangeError("authorization_window") from None

    def unblock(self, claim: ClaimedInstruction, authorization: bytes, original: JournalEntry) -> None:
        """Remove an exact owned pair once. Native success alone does not establish the outcome."""
        if not self._enabled:
            raise NativeIPChangeError("disabled")
        try:
            binding, pair = _authorized_ip_unblock(authorization, original, self._trust, self._identity)
            if (type(claim) is not ClaimedInstruction
                    or (claim.action_id, claim.attempt_id, claim.digest, claim.action)
                    != (binding.reversal_action_id, binding.reversal_attempt_id, sha256(authorization).hexdigest(), binding.action)):
                raise ValueError
        except (AttributeError, TypeError, ValueError):
            raise NativeIPChangeError("authorization_scope") from None
        self._current_window(binding, budget=_START_BUDGET)
        try:
            management_ready = callable(self._management_ready) and self._management_ready() is True
        except (OSError, ValueError):
            management_ready = False
        if not management_ready:
            raise NativeIPChangeError("management_unavailable")
        self._current_window(binding, budget=_START_BUDGET)
        try:
            if self._ledger is None:
                consumed = self._consume(binding.reversal_attempt_id)
            else:
                consumed = self._ledger.consume_reversal(binding.reversal_attempt_id, binding.original_action_id,
                                                         original._wire)
            if consumed is not True:
                raise NativeIPChangeError("native_claim_conflict")
        except (NativeIPLedgerError, OSError):
            raise NativeIPChangeError("native_claim_storage") from None

        try:
            inventory = self._snapshot(pair)
            bounds = self._current_window(binding)
            platform = detect_platform()
            if (type(inventory) is not IPFirewallSnapshot or inventory.platform != platform
                    or not _utc(binding.acknowledged_at) <= _utc(inventory.captured_at) <= _utc(bounds.latest)):
                raise ValueError
            if inventory.matches(pair, blocked=False):
                return
            plan = inventory.removal_plan(pair)
        except (AttributeError, OSError, TypeError, ValueError):
            raise NativeIPChangeError("native_ownership") from None
        bounds = self._current_window(binding, budget=_START_BUDGET)
        if (bounds.latest - _utc(inventory.captured_at)).total_seconds() > 3:
            raise NativeIPChangeError("native_ownership_stale")
        _submit_owned_rules(platform, plan, _NATIVE_TIMEOUT)


def _windows_command(commands: tuple[str, ...]):
    system = _system_directory()
    powershell = system / "WindowsPowerShell" / "v1.0"
    binary, _ = _protected_path(str(powershell / "powershell.exe"), windows=True)
    module, _ = _protected_path(str(powershell / "Modules" / "NetSecurity" / "NetSecurity.psd1"), windows=True)
    escaped = str(module).replace("'", "''")
    script = "\n".join(("$ErrorActionPreference = 'Stop'", "$PSModuleAutoLoadingPreference = 'None'",
                        f"Import-Module -Name '{escaped}' -ErrorAction Stop", *commands))
    encoded = b64encode(script.encode("utf-16-le")).decode("ascii")
    command = (str(binary), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
    options = {"stdin": subprocess.DEVNULL, "cwd": Path(system), "env": {
        "SystemRoot": str(system.parent), "WINDIR": str(system.parent), "PATH": str(system),
        "PSModulePath": str(powershell / "Modules"),
    }}
    return command, options


def read_native_ip_inventory(pair, timing: Callable[[], TimeBounds | None]) -> IPFirewallSnapshot:
    """Run an exact read-only inventory inside the separately protected service."""
    try:
        _validated_pair(pair)
        platform = detect_platform()
        if platform == "linux":
            binary, _ = _protected_path("/usr/sbin/nft", windows=False)
            command = (str(binary), "--json", "--handle", "list", "table", "inet", _TABLE)
            options = {"stdin": subprocess.DEVNULL, "cwd": "/", "env": {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}}
        elif platform == "windows":
            names = ",".join(f"'{rule.name}'" for rule in pair)
            command, options = _windows_command((f"$names = @({names})", _WINDOWS_INVENTORY))
        else:
            raise ValueError
        result = subprocess.run(command, **options, check=True, timeout=3, shell=False,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        snapshot = _document(result.stdout)
        bounds = timing()
        if type(bounds) is not TimeBounds or bounds.earliest > bounds.latest:
            raise ValueError
        if platform == "linux":
            return IPFirewallSnapshot(platform, result.stdout, bounds.latest)
        if type(snapshot) is not dict or snapshot.keys() != {"active", "persistent"}:
            raise ValueError
        return IPFirewallSnapshot(platform, _canonical_json(snapshot["active"]), bounds.latest,
                                 _canonical_json(snapshot["persistent"]))
    except subprocess.CalledProcessError as error:
        raise NativeIPChangeError("inventory_exit", exit_code=error.returncode) from None
    except subprocess.TimeoutExpired:
        raise NativeIPChangeError("inventory_timeout") from None
    except (OSError, TypeError, ValueError):
        raise NativeIPChangeError("inventory_unavailable") from None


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


def _submit_owned_rules(platform: str, plan: bytes | tuple[str, str], timeout: float):
    try:
        if platform == "linux" and type(plan) is bytes:
            binary, _ = _protected_path("/usr/sbin/nft", windows=False)
            command = (str(binary), "--json", "--file", "-")
            kwargs = {"input": plan, "cwd": "/", "env": {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}}
        elif platform == "windows" and type(plan) is tuple:
            command, kwargs = _windows_command(plan)
        else:
            raise ValueError
        subprocess.run(command, **kwargs, check=True, timeout=timeout, shell=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.CalledProcessError as error:
        raise NativeIPChangeError("native_exit", exit_code=error.returncode) from None
    except subprocess.TimeoutExpired:
        raise NativeIPChangeError("native_timeout") from None
    except (OSError, ValueError):
        raise NativeIPChangeError("native_dependency") from None
