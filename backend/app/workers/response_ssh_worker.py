"""SSH response worker foundation and read-only worker-context acceptance probe."""

import argparse
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass
import json
from pathlib import Path
from threading import Event
from time import monotonic
from uuid import UUID, uuid4

from app.response.domain import ActionType, ExecutionState
from app.response.service import ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError
from app.response.ssh_execution import DEFINITIVE_OUTCOMES, SSHClaim, SSHDevice, SSHExecutionService, SSHJob
from app.response.ssh_transport import ProbeResult, ProbeStatus, SSHTransport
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
    ) -> None:
        if not public_keys.is_absolute() or not public_keys.is_dir():
            raise ValueError("an absolute worker public-identity directory is required")
        self._public_keys = public_keys
        self._service = service
        self._transport = SSHTransport() if transport is None else transport
        self._handlers = dict(handlers or {})
        if any(type(action) is not ActionType or type(handler) is not SSHActionHandler
               for action, handler in self._handlers.items()):
            raise ValueError("invalid SSH action registry")
        self._supported = frozenset(self._handlers)
        self._owner = uuid4()

    def enqueue(self, principal, action_id: UUID) -> SSHJob:
        return self._service._enqueue(principal, action_id, self._supported)

    def probe(self, device: SSHDevice, *, budget_seconds: float | None = None) -> ProbeResult:
        configuration = device.configuration
        identity = self._public_keys / (configuration.identity_ref + ".pub")
        if identity.is_symlink() or not identity.is_file():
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

    def process_once(self) -> SSHJob | None:
        recovered = self._service.reconcile_expired()
        if recovered is not None or not self._supported:
            return recovered
        before_claim = monotonic()
        claim = self._service._claim(self._supported, self._owner)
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
    parser.add_argument("--probe-device", required=True, type=UUID)
    parser.add_argument("--public-keys", required=True, type=Path)
    args = parser.parse_args()
    try:
        service = SSHExecutionService(connect=_configured_connection())
        worker = SSHResponseWorker(service, args.public_keys)
        result = worker.probe(service.probe_configuration(args.probe_device))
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
