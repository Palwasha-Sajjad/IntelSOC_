"""Journal-gated termination of a locally created disposable lab process."""

from asyncio import to_thread
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import signal
import subprocess
import sys
from uuid import UUID

from app.response.domain import ActionType, AuthorizationMode, ProcessParameters, executable_identity

from .client import PolledAuthorization
from .config import AgentCredential
from .journal import ExecutionJournal, JournalState, LocalObservation
from .lab_scan_runtime import LabScanClient


def _now():
    return datetime.now(timezone.utc)


def _windows_started_at(process):
    import ctypes
    from ctypes import wintypes

    get_times = ctypes.WinDLL("kernel32.dll", use_last_error=True).GetProcessTimes
    get_times.argtypes = (wintypes.HANDLE, *(ctypes.POINTER(wintypes.FILETIME),) * 4)
    get_times.restype = wintypes.BOOL
    times = tuple(wintypes.FILETIME() for _ in range(4))
    if not get_times(int(process._handle), *(ctypes.byref(value) for value in times)):
        raise OSError("could not identify the disposable process")
    ticks = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)


def _linux_started_at(pid):
    fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
    ticks = int(fields[19])  # Field 22, after removing fields 1 and 2.
    with Path("/proc/stat").open(encoding="ascii") as stat:
        boot = next(int(line.split()[1]) for line in stat if line.startswith("btime "))
    microseconds = ticks * 1_000_000 // os.sysconf("SC_CLK_TCK")
    return datetime.fromtimestamp(boot, timezone.utc) + timedelta(microseconds=microseconds)


class DisposableProcess:
    """Hold the native process instance created by this local pilot."""

    def __init__(self):
        if sys.platform == "linux":
            if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
                raise OSError("Linux process descriptors are unavailable")
        elif sys.platform != "win32":
            raise OSError("unsupported process platform")
        self.executable = str(Path(sys._base_executable).resolve(strict=True))
        self._fd = None
        self._closed = False
        # No caller-controlled executable, arguments, shell, or PID.
        self._process = subprocess.Popen(
            (self.executable, "-I", "-S", "-B", "-c", "import time; time.sleep(60)"),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
        )
        try:
            if sys.platform == "linux":
                self._fd = os.pidfd_open(self._process.pid)
                self.started_at = _linux_started_at(self._process.pid)
            else:
                self.started_at = _windows_started_at(self._process)
        except BaseException:
            # A creation failure may still leave the child alive. Wait for its fixed timeout.
            self.close()
            raise

    @property
    def pid(self):
        return self._process.pid

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self._process.wait(timeout=65)
        finally:
            if self._fd is not None:
                os.close(self._fd)

    def terminate(self):
        if self._closed or self._process.poll() is not None:
            raise ProcessLookupError("disposable process already exited")
        if self._fd is not None:
            signal.pidfd_send_signal(self._fd, signal.SIGTERM)
        else:
            self._process.terminate()  # CPython uses the retained Windows handle.

    def observe_exit(self, *, timeout: float) -> datetime:
        """Return when the held instance actually exits, or raise on timeout."""
        self._process.wait(timeout=timeout)
        return _now()


def _matches_fixture(authorization, target):
    spec = authorization.action
    params = spec.parameters
    return (type(target) is DisposableProcess and spec.action_type is ActionType.KILL_PROCESS
            and spec.mode is AuthorizationMode.MANUAL and type(params) is ProcessParameters
            and params.pid == target.pid and datetime.fromisoformat(params.started_at) == target.started_at
            and executable_identity(params.executable) == executable_identity(target.executable))


def run_journal_process(journal: ExecutionJournal, action_id: UUID, attempt_id: UUID, *, expected_digest: str,
                        target: DisposableProcess) -> LocalObservation | None:
    """Execute once against the held fixture. A local exit remains unverified."""
    if type(target) is not DisposableProcess or type(journal) is not ExecutionJournal:
        return None
    entry = journal.get(action_id)
    if entry is None or entry.state is not JournalState.ACKNOWLEDGED or entry.digest != expected_digest:
        return None
    auth = entry.authorization
    if auth.attempt_id != attempt_id or not _matches_fixture(auth, target):
        return None
    if (_now() >= auth.expires_at
            or journal.claim_instruction(action_id, attempt_id, expected_digest=expected_digest) is None):
        return None
    observation = LocalObservation.HANDLER_ERROR
    try:
        if _now() < auth.expires_at:
            target.terminate()
            if target.observe_exit(timeout=2) < auth.expires_at:
                observation = LocalObservation.EFFECT_UNVERIFIED
    except (OSError, subprocess.TimeoutExpired):
        pass
    if not journal.record_outcome(action_id, attempt_id, observation):
        return None
    return observation


async def report_disposable_process(journal: ExecutionJournal, client: LabScanClient, credential: AgentCredential, action_id: UUID,
                                    attempt_id: UUID, *, expected_digest: str, target: DisposableProcess,
                                    read_observer_receipt) -> bool:
    """Execute an already acknowledged claim and relay only independently supplied evidence."""
    if (type(journal) is not ExecutionJournal or type(client) is not LabScanClient
            or type(credential) is not AgentCredential
            or client.config is not journal._config or not callable(read_observer_receipt)):
        return False
    entry = journal.get(action_id)
    if entry is None or entry.authorization.credential_id != credential.identifier:
        return False
    result = await to_thread(run_journal_process, journal, action_id, attempt_id,
                             expected_digest=expected_digest, target=target)
    if result is not LocalObservation.EFFECT_UNVERIFIED:
        return False
    receipt = await read_observer_receipt(attempt_id)
    if receipt is None:
        return False
    if journal.primary_completion_enabled():
        journal.record_primary_observation(action_id, attempt_id, receipt)
        completion = await client.report_observed(action_id, attempt_id, credential, receipt, signed_completion=True)
        return journal.mark_primary_completed(action_id, attempt_id, completion)
    await client.report_observed(action_id, attempt_id, credential, receipt)
    return journal.mark_reported(action_id, attempt_id)


async def confirm_disposable_process(journal: ExecutionJournal, client: LabScanClient, credential: AgentCredential, *,
                                     approved_action: UUID) -> bool:
    """Read committed closure for an exact pending observation without polling or executing."""
    if (type(journal) is not ExecutionJournal or type(client) is not LabScanClient or client.config is not journal._config
            or type(approved_action) is not UUID or type(credential) is not AgentCredential):
        return False
    pending = journal.pending_primary_confirmation(action_type=ActionType.KILL_PROCESS)
    if pending is None or pending[0] != approved_action:
        return False
    action_id, attempt_id, receipt = pending
    entry = journal.get(action_id)
    if entry is None or entry.authorization.credential_id != credential.identifier:
        return False
    completion = await client.report_observed(action_id, attempt_id, credential, receipt, signed_completion=True,
                                              confirmation_only=True)
    return journal.mark_primary_completed(action_id, attempt_id, completion)


async def accept_disposable_process_delivery(journal: ExecutionJournal, client: LabScanClient,
                                             credential: AgentCredential, delivery: PolledAuthorization, *,
                                             approved_action: UUID, target: DisposableProcess,
                                             read_observer_receipt) -> bool:
    """Use common delivery intake for one scoped process, without advertising or polling."""
    if (type(journal) is not ExecutionJournal or type(client) is not LabScanClient
            or client.config is not journal._config or type(credential) is not AgentCredential
            or type(delivery) is not PolledAuthorization or type(approved_action) is not UUID
            or not callable(read_observer_receipt)):
        return False
    signed = delivery.authorization
    if (signed.action_id != approved_action or signed.credential_id != credential.identifier
            or signed.action.device_id != client.config.device_id or _now() >= signed.expires_at
            or not _matches_fixture(signed, target) or journal.has_unresolved_work()):
        return False
    digest = journal.begin_delivered_acknowledgement(delivery.wire, signed)
    if digest is None:
        return False
    await client.acknowledge_scan(signed.action_id, signed.attempt_id, credential)
    if not journal.confirm_acknowledgement(signed.action_id, signed.attempt_id):
        return False
    return await report_disposable_process(journal, client, credential, signed.action_id, signed.attempt_id,
        expected_digest=digest, target=target, read_observer_receipt=read_observer_receipt)
