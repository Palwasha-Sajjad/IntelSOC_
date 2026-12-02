"""SSH response worker foundation and read-only worker-context acceptance probe."""

import argparse
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
from threading import Event
from time import monotonic
from uuid import UUID, uuid4

from app.response.domain import ActionType, ExecutionState
from app.response.service import ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError
from app.response.ssh_execution import DEFINITIVE_OUTCOMES, SSHClaim, SSHDevice, SSHExecutionService, SSHJob
from app.response.ssh_transport import ProbeResult, ProbeStatus, SSHTransport
from app.response.ssh_windows_process import ProcessOperation, ProcessPhase, ProcessTiming, WindowsProcessFixture
from app.workers.response_worker import WorkerConnectionConfigurationError, _configured_connection


@dataclass(frozen=True)
class SSHVerifiedResult:
    job_id: UUID
    action_id: UUID
    device_id: UUID
    state: ExecutionState
    evidence_id: UUID

    def matches(self, claim: SSHClaim) -> bool:
        job = claim.job
        return (
            (self.job_id, self.action_id, self.device_id) == (job.job_id, job.action_id, job.device_id)
            and type(self.state) is ExecutionState and self.state in DEFINITIVE_OUTCOMES
            and type(self.evidence_id) is UUID and self.evidence_id.int != 0
        )


class ProcessPreparationDenied(RuntimeError):
    """The process executor did not enter its effect-capable phase."""


@dataclass(frozen=True)
class SSHActionHandler:
    """Trusted per-action callbacks must enforce the supplied monotonic deadline.

    The verifier obtains independent evidence and receives no output from the
    executor. Neither callback is populated from requests or device settings.
    A native executor must enforce pinned host and account identity in the
    execution session itself, since the read-only preflight is a separate SSH
    connection.
    """

    execute: Callable[[SSHClaim, float], None]
    verify: Callable[[SSHClaim, float], SSHVerifiedResult | None]

    def __post_init__(self) -> None:
        if not callable(self.execute) or not callable(self.verify) or self.execute is self.verify:
            raise ValueError("an action executor and a separate verifier are required")


class SSHResponseWorker:
    def __init__(
        self, service: SSHExecutionService, public_keys: Path, *,
        handlers: Mapping[ActionType, SSHActionHandler] | None = None, transport: SSHTransport | None = None,
        process_fixture: WindowsProcessFixture | None = None,
    ) -> None:
        if not public_keys.is_absolute() or not public_keys.is_dir():
            raise ValueError("an absolute worker public-identity directory is required")
        self._public_keys = public_keys
        self._service = service
        self._transport = SSHTransport() if transport is None else transport
        self._handlers = dict(handlers or {})
        self._process_fixture = process_fixture
        if process_fixture is not None:
            if type(process_fixture) is not WindowsProcessFixture or self._handlers:
                raise ValueError("invalid disposable Windows action registry")
            self._handlers = {ActionType.KILL_PROCESS: SSHActionHandler(self._execute_process, self._verify_process)}
        if any(type(action) is not ActionType or type(handler) is not SSHActionHandler
               for action, handler in self._handlers.items()):
            raise ValueError("invalid SSH action registry")
        self._supported = frozenset(self._handlers)
        self._owner = uuid4()

    def enqueue(self, principal, action_id: UUID) -> SSHJob:
        return self._service._enqueue(principal, action_id, self._supported, scope=self._process_fixture)

    @classmethod
    def disposable_windows(cls, service, public_keys: Path | None = None):
        if (os.environ.get("POSTGRES_HOST") != "127.0.0.1" or os.environ.get("POSTGRES_PORT") != "25433"
                or os.environ.get("POSTGRES_DB") != "intelsoc_response_acceptance"):
            raise ValueError("the disposable PostgreSQL configuration is required")
        keys = Path(os.environ["INTELSOC_SSH_WINDOWS_PUBLIC_KEYS"]) if public_keys is None else public_keys
        return cls(service, keys, process_fixture=WindowsProcessFixture.from_environment())

    def _read_identity_path(self, device: SSHDevice) -> Path:
        identity = self._public_keys / (device.configuration.identity_ref + ".pub")
        if identity.is_symlink() or not identity.is_file():
            raise ValueError("worker identity is unavailable")
        return identity

    def probe(self, device: SSHDevice, *, budget_seconds: float | None = None) -> ProbeResult:
        configuration = device.configuration
        try:
            identity = self._read_identity_path(device)
        except (OSError, ValueError):
            return ProbeResult(ProbeStatus.INVALID_CONFIGURATION)
        result = self._transport.probe_windows(configuration.target(identity), budget_seconds=budget_seconds)
        if result.status is ProbeStatus.VERIFIED and (
            result.exit_code != 0 or result.identity is None
            or result.identity.hostname.casefold() != configuration.expected_hostname.casefold()
            or result.identity.account.casefold() != (
                f"{configuration.expected_hostname}\\{configuration.username}".casefold()
            )
            or result.identity.sid != configuration.expected_sid or result.identity.administrator is not True
        ):
            return ProbeResult(ProbeStatus.IDENTITY_MISMATCH, result.exit_code)
        return result

    def _process_operation(self, phase, claim, deadline, **timing):
        configuration = claim.device.configuration
        target = configuration.target(self._read_identity_path(claim.device))
        operation = ProcessOperation(phase, claim.job.job_id, self._process_fixture, claim.spec,
                                     configuration.expected_sid, **timing)
        return self._transport.windows_process(target, operation, budget_seconds=deadline - monotonic())

    def _execute_process(self, claim: SSHClaim, deadline: float) -> None:
        try:
            result = self._process_operation(ProcessPhase.PREPARE, claim, deadline)
            timing = ProcessTiming(**result)
            if not self._service._may_start(claim):
                raise TimeoutError("SSH execution authority changed")
            cutoff = timing.cutoff(deadline)
        except (OSError, TypeError, ValueError, ResponseStorageError):
            raise ProcessPreparationDenied from None
        self._process_operation(ProcessPhase.EXECUTE, claim, deadline, timing=timing, cutoff=cutoff)

    def _verify_process(self, claim: SSHClaim, deadline: float) -> SSHVerifiedResult | None:
        result = self._process_operation(ProcessPhase.OBSERVE, claim, deadline)
        if result["status"] == "absent":
            job = claim.job
            return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())
        return None

    def reconcile_process(self, principal, action_id: UUID, job_id: UUID, reason: str) -> SSHJob:
        if self._process_fixture is None:
            raise ResponseForbidden("Windows process reconciliation is unavailable")
        return self._service.reconcile_quiescent_process(
            principal, action_id, job_id, reason, self._process_fixture,
            lambda claim: self._process_operation(ProcessPhase.OBSERVE, claim, monotonic() + 15)["status"] == "absent",
        )

    def process_once(self, *, action_id: UUID | None = None) -> SSHJob | None:
        if self._process_fixture is not None and action_id is None:
            raise ValueError("one explicit disposable Windows action is required")
        recovered = self._service.reconcile_expired(action_id=action_id)
        if recovered is not None or not self._supported:
            return recovered
        before_claim = monotonic()
        claim = self._service._claim(self._supported, self._owner, action_id=action_id, scope=self._process_fixture)
        if claim is None:
            return None
        job = claim.job
        deadline = before_claim + (job.claim_expires_at - job.claimed_at).total_seconds()
        probe = self.probe(claim.device, budget_seconds=deadline - monotonic())
        if probe.status is not ProbeStatus.VERIFIED or not self._service._may_start(claim) or monotonic() >= deadline:
            code = "identity_mismatch" if probe.status is ProbeStatus.IDENTITY_MISMATCH else "preflight_denied"
            return self._service._finish(claim, ExecutionState.FAILED, code)

        handler = self._handlers[claim.spec.action_type]
        try:
            handler.execute(claim, deadline)
        except ProcessPreparationDenied:
            return self._service._finish(claim, ExecutionState.FAILED, "preflight_denied")
        except Exception:
            # An exception cannot establish whether work reached the remote side.
            return self._service._finish(claim, ExecutionState.UNKNOWN, "executor_unavailable")
        if monotonic() >= deadline:
            return self._service._finish(claim, ExecutionState.UNKNOWN, "claim_expired")
        try:
            proof = handler.verify(claim, deadline)
        except Exception:
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_unavailable")
        if monotonic() >= deadline:
            return self._service._finish(claim, ExecutionState.UNKNOWN, "claim_expired")
        if proof is None:
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_unavailable")
        if type(proof) is not SSHVerifiedResult or not proof.matches(claim):
            return self._service._finish(claim, ExecutionState.UNKNOWN, "verification_rejected")
        return self._service._finish(claim, proof.state, DEFINITIVE_OUTCOMES[proof.state], proof.evidence_id)

    def run(self, stop: Event) -> None:
        """Process at most one job or reconciliation per cycle."""
        while not stop.is_set():
            try:
                self.process_once()
            except ResponseStorageError:
                stop.wait(5)
            else:
                stop.wait(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--probe-device", type=UUID)
    operation.add_argument("--process-disposable-action", type=UUID)
    parser.add_argument("--public-keys", required=True, type=Path)
    args = parser.parse_args()
    try:
        service = SSHExecutionService(connect=_configured_connection())
        if args.process_disposable_action is not None:
            worker = SSHResponseWorker.disposable_windows(service, args.public_keys)
            job = worker.process_once(action_id=args.process_disposable_action)
            if job is None:
                print(json.dumps({"status": "no_eligible_claim"}))
                return 2
            print(json.dumps({"job_id": str(job.job_id), "state": job.state, "outcome_code": job.outcome_code}))
            return 0 if job.state == "SUCCEEDED" else 2
        result = SSHResponseWorker(service, args.public_keys).probe(service.probe_configuration(args.probe_device))
    except (ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError):
        print(json.dumps({"status": "device_or_storage_unavailable"}))
        return 2
    except (KeyError, ValueError, OSError, WorkerConnectionConfigurationError):
        print(json.dumps({"status": "invalid_configuration"}))
        return 2
    print(json.dumps(asdict(result)))
    return 0 if result.status is ProbeStatus.VERIFIED else 2


if __name__ == "__main__":
    raise SystemExit(main())
