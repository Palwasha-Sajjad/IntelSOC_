"""Journal-gated native scanner adapters for the disposable endpoint pilot."""

import os
import stat
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePath
from typing import Protocol
from uuid import UUID

from app.response.domain import ActionSpec, ActionType, AuthorizationMode, ScanParameters

from .config import _ca_path_info, _local_ca_path, _windows_drive_type, detect_platform
from .journal import ExecutionJournal, JournalState, LocalObservation


PILOT_PROFILE = "pilot-file"
_MAX_TARGET_BYTES = 1024 * 1024
_MAX_SCAN_SECONDS = 45
_REPORT_MARGIN_SECONDS = 10


class ScanUnavailable(RuntimeError):
    """The configured native scan cannot be started safely."""


class NativeScanAdapter(Protocol):
    """Translate a locally configured pilot profile into one scanner invocation."""

    def command(self) -> tuple[str, ...]: ...

    def completed(self, returncode: int) -> bool: ...


def _protected_path(value: str, *, windows: bool, directory: bool = False) -> tuple[PurePath, os.stat_result]:
    path = _local_ca_path(value, windows=windows)
    if windows and _windows_drive_type(path.anchor) != 3:
        raise ValueError
    for parent in reversed(path.parents):
        info = _ca_path_info(parent)
        if not stat.S_ISDIR(info.st_mode) or (not windows and not _protected_linux(info)):
            raise ValueError
    info = _ca_path_info(path)
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or (not windows and not _protected_linux(info)):
        raise ValueError
    return path, info


def _protected_linux(info: os.stat_result) -> bool:
    return info.st_uid == 0 and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def _scan_paths(executable: str, target: str, *, windows: bool) -> tuple[PurePath, PurePath]:
    binary, _ = _protected_path(executable, windows=windows)
    fixture, info = _protected_path(target, windows=windows)
    if (fixture == binary or info.st_nlink != 1 or not 0 < info.st_size <= _MAX_TARGET_BYTES
            or not os.access(fixture, os.R_OK) or not os.access(binary, os.X_OK)):
        raise ValueError
    return binary, fixture


@dataclass(frozen=True)
class DefenderScan:
    executable: str
    target: str

    def command(self) -> tuple[str, ...]:
        if detect_platform() != "windows":
            raise ScanUnavailable("Microsoft Defender requires a Windows endpoint")
        try:
            binary, fixture = _scan_paths(self.executable, self.target, windows=True)
            if binary.name.casefold() != "mpcmdrun.exe":
                raise ValueError
        except (OSError, TypeError, ValueError):
            raise ScanUnavailable("invalid Microsoft Defender pilot configuration") from None
        return (str(binary), "-Scan", "-ScanType", "3", "-File", str(fixture), "-DisableRemediation")

    def completed(self, returncode: int) -> bool:
        # Exit code 2 conflates a detection with a scan error.
        return returncode == 0


@dataclass(frozen=True)
class ClamAVScan:
    executable: str
    target: str
    database: str

    def command(self) -> tuple[str, ...]:
        if detect_platform() != "linux" or os.geteuid() == 0:
            raise ScanUnavailable("ClamAV requires an unprivileged Linux endpoint account")
        try:
            binary, fixture = _scan_paths(self.executable, self.target, windows=False)
            database, _ = _protected_path(self.database, windows=False, directory=True)
            if binary.name != "clamscan" or not os.access(database, os.R_OK | os.X_OK):
                raise ValueError
        except (OSError, TypeError, ValueError):
            raise ScanUnavailable("invalid ClamAV pilot configuration") from None
        return (str(binary), f"--database={database}", "--official-db-only=yes", "--fail-if-cvd-older-than=7",
                "--follow-dir-symlinks=0", "--follow-file-symlinks=0", str(fixture))

    def completed(self, returncode: int) -> bool:
        return returncode in (0, 1)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _is_pilot_scan(action: ActionSpec) -> bool:
    return (action.action_type is ActionType.SCAN_ENDPOINT and action.mode is AuthorizationMode.MANUAL
            and isinstance(action.parameters, ScanParameters) and action.parameters.profile == PILOT_PROFILE)


def run_journal_scan(journal: ExecutionJournal, adapter: NativeScanAdapter, action_id: UUID,
                     attempt_id: UUID, *, expected_digest: str) -> LocalObservation | None:
    """Run at most once after a durable claim. Neither result is verified outcome evidence."""
    entry = journal.get(action_id)
    if entry is None or entry.state is not JournalState.ACKNOWLEDGED:
        return None
    authorization = entry.authorization
    if (authorization.action_id != action_id or authorization.attempt_id != attempt_id
            or entry.digest != expected_digest or not _is_pilot_scan(authorization.action)):
        return None

    # Dispatch bounds signed expiry by the original lease and execution deadline.
    cutoff = authorization.expires_at
    if (cutoff - _now()).total_seconds() <= _REPORT_MARGIN_SECONDS:
        return None
    command = adapter.command()
    claim = journal.claim_instruction(action_id, attempt_id, expected_digest=expected_digest)
    if claim is None:
        return None

    seconds = min(_MAX_SCAN_SECONDS, (cutoff - _now()).total_seconds() - _REPORT_MARGIN_SECONDS)
    observation = LocalObservation.HANDLER_ERROR
    if seconds > 0:
        # Use the scanner's protected directory and avoid user-controlled loader settings.
        env = {"SystemRoot": os.environ["SystemRoot"]} if os.name == "nt" and "SystemRoot" in os.environ else {}
        try:
            result = subprocess.run(command, cwd=os.path.dirname(command[0]), env=env, timeout=seconds,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    check=False, shell=False)
        except (OSError, subprocess.TimeoutExpired):
            pass  # The engine may still be running after its local CLI times out.
        else:
            if _now() < cutoff and adapter.completed(result.returncode):
                observation = LocalObservation.EFFECT_UNVERIFIED

    if not journal.record_outcome(action_id, attempt_id, observation):
        raise ScanUnavailable("scan observation requires manual reconciliation")
    return observation
