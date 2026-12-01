"""Check an independently observed process exit against the signed attempt."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from uuid import UUID

from .action_protocol import MAX_ENVELOPE_BYTES, TrustedActionKeys, _utc, verify_action_envelope
from .domain import ActionType, ProcessParameters, ProtectedTargets, executable_identity
from .execution import OutcomeBinding
from .execution_persistence import OutcomeCode


@dataclass(frozen=True)
class ProcessExitObservation:
    """Positive exit evidence captured by a trusted observer holding the process identity."""

    attempt_id: UUID
    authorization_digest: str
    pid: int
    started_at: datetime
    executable: str
    exited_at: datetime


def verify_process_exit(binding: OutcomeBinding, wire: bytes, observation: ProcessExitObservation, *,
                        trust: TrustedActionKeys, now: datetime) -> OutcomeCode | None:
    """Evidence admissibility only. The caller must authenticate the independent source."""
    try:
        if (type(binding) is not OutcomeBinding or type(observation) is not ProcessExitObservation
                or binding.outcome is not OutcomeCode.POSTCONDITION_VERIFIED or type(wire) is not bytes
                or not 0 < len(wire) <= MAX_ENVELOPE_BYTES or type(observation.pid) is not int
                or (observation.attempt_id, observation.authorization_digest)
                    != (binding.identity.attempt_id, binding.authorization_digest)
                or sha256(wire).hexdigest() != binding.authorization_digest):
            return None
        identity = binding.identity
        verified = verify_action_envelope(wire, trusted_keys=trust, expected_device_id=identity.device_id,
            expected_credential_id=identity.credential_id, now=binding.dispatched_at, protected_targets=ProtectedTargets())
        spec = verified.action
        if (spec.action_type is not ActionType.KILL_PROCESS or type(spec.parameters) is not ProcessParameters
                or (verified.action_id, verified.attempt_id, verified.issued_at, verified.expires_at)
                    != (identity.action_id, identity.attempt_id, binding.dispatched_at, binding.authorization_expires_at)):
            return None
        requested_start = datetime.fromisoformat(spec.parameters.started_at)
        started, exited, checked = map(_utc, (observation.started_at, observation.exited_at, now))
        if (observation.pid != spec.parameters.pid or started != requested_start
                or executable_identity(observation.executable) != executable_identity(spec.parameters.executable)
                or not started <= _utc(binding.dispatched_at) <= _utc(binding.acknowledged_at) <= exited <= checked
                or checked >= _utc(binding.authorization_expires_at)):
            return None
        return OutcomeCode.POSTCONDITION_VERIFIED
    except (AttributeError, TypeError, ValueError, OverflowError):
        return None
