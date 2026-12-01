"""Protected native removal of exact IntelSOC rules for an acknowledged reversal."""

from base64 import b64encode
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
import subprocess
from typing import Callable
from uuid import UUID

from app.response.action_protocol import TrustedActionKeys, _utc

from .config import AgentError, detect_platform
from .ip_block_effect import IPFirewallSnapshot, _authorized_ip_unblock
from .journal import ClaimedInstruction, JournalEntry
from .lab_defender_observer import _system_directory
from .native_scan import _protected_path
from .timing import TimeBounds


_NATIVE_TIMEOUT = 5.0
_START_BUDGET = timedelta(seconds=_NATIVE_TIMEOUT + 1)


class NativeIPChangeError(AgentError):
    """Sanitized actuator stage, with a numeric exit status when available."""

    def __init__(self, stage: str, *, exit_code: int | None = None):
        super().__init__("protected IP reversal did not complete")
        self.stage = stage
        self.exit_code = exit_code


class ProtectedIPActuator:
    """Compose inside an isolated service with its own clock, claim store and native inventory."""

    def __init__(self, *, device: UUID, credential: UUID, journal: UUID, trust: TrustedActionKeys,
                 timing: Callable[[], TimeBounds | None], snapshot: Callable[..., IPFirewallSnapshot],
                 consume: Callable[[UUID], bool], enabled: bool = False):
        if (not all(type(value) is UUID and value.int for value in (device, credential, journal))
                or type(trust) is not TrustedActionKeys or type(enabled) is not bool
                or not all(callable(provider) for provider in (timing, snapshot, consume))):
            raise ValueError("invalid protected actuator configuration")
        self._identity = device, credential, journal
        self._trust, self._timing, self._snapshot, self._consume = trust, timing, snapshot, consume
        self._enabled = enabled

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
            if self._consume(binding.reversal_attempt_id) is not True:
                raise NativeIPChangeError("native_claim_conflict")
        except OSError:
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
        _remove_owned_rules(platform, plan, _NATIVE_TIMEOUT)


def _remove_owned_rules(platform: str, plan: bytes | tuple[str, str], timeout: float):
    try:
        if platform == "linux" and type(plan) is bytes:
            binary, _ = _protected_path("/usr/sbin/nft", windows=False)
            command = (str(binary), "--json", "--file", "-")
            kwargs = {"input": plan, "cwd": "/", "env": {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"}}
        elif platform == "windows" and type(plan) is tuple:
            system = _system_directory()
            powershell = system / "WindowsPowerShell" / "v1.0"
            binary, _ = _protected_path(str(powershell / "powershell.exe"), windows=True)
            module, _ = _protected_path(str(powershell / "Modules" / "NetSecurity" / "NetSecurity.psd1"), windows=True)
            escaped_module = str(module).replace("'", "''")
            script = "\n".join(("$ErrorActionPreference = 'Stop'", "$PSModuleAutoLoadingPreference = 'None'",
                                 f"Import-Module -Name '{escaped_module}' -ErrorAction Stop", *plan))
            encoded = b64encode(script.encode("utf-16-le")).decode("ascii")
            command = (str(binary), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
            kwargs = {"stdin": subprocess.DEVNULL, "cwd": Path(system), "env": {
                "SystemRoot": str(system.parent), "WINDIR": str(system.parent), "PATH": str(system),
                "PSModulePath": str(powershell / "Modules"),
            }}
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
