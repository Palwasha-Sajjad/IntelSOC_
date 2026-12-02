"""Check an independently observed process exit against the signed attempt."""

from datetime import datetime, timezone
from hashlib import sha256
from uuid import UUID
from cryptography.exceptions import InvalidSignature

from .action_protocol import MAX_ENVELOPE_BYTES, TrustedActionKeys, _utc, verify_action_envelope
from .domain import ActionType, AuthorizationMode, ProcessParameters, ProtectedTargets, executable_identity
from .execution import OutcomeBinding
from .execution_persistence import OutcomeCode
from .process_receipt import ProcessExitObservation, read_process_exit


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
        if (spec.action_type is not ActionType.KILL_PROCESS or spec.mode is not AuthorizationMode.MANUAL
                or type(spec.parameters) is not ProcessParameters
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


class ProcessExitVerifier:
    """Verify only the explicitly configured process attempt scope."""

    def __init__(self, *, scope, authorization_trust, observer_trust, observer_key_id, read_envelope, read_receipt):
        if (type(scope) is not tuple or len(scope) != 3 or
                any(type(value) is not UUID or not value.int for value in scope)
                or type(authorization_trust) is not TrustedActionKeys or type(observer_trust) is not TrustedActionKeys
                or observer_trust.get(observer_key_id) is None or authorization_trust.get(observer_key_id) is not None
                or not callable(read_envelope) or not callable(read_receipt)):
            raise ValueError("invalid process observer configuration")
        self._scope, self._authorization_trust = scope, authorization_trust
        self._observer_trust, self._observer_key_id = observer_trust, observer_key_id
        self._read_envelope, self._read_receipt = read_envelope, read_receipt

    def __call__(self, binding):
        return self.verify_at(binding, datetime.now(timezone.utc))

    def verify_at(self, binding, now):
        try:
            identity = binding.identity
            if (identity.action_id, identity.device_id, identity.credential_id) != self._scope:
                return None
            wire = self._read_envelope(identity.attempt_id)
            observation = read_process_exit(self._read_receipt(identity.attempt_id), self._observer_trust,
                                            observer_key_id=self._observer_key_id)
            return verify_process_exit(binding, wire, observation, trust=self._authorization_trust, now=now)
        except (AttributeError, InvalidSignature, KeyError, OSError, RecursionError, TypeError, ValueError):
            return None
