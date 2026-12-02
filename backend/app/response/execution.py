"""Internal attempt lifecycle for authorized defensive response actions."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID

from app.response.agent_service import AgentPrincipal
from app.response.agent_state import availability
from app.response.domain import (
    ActionType, Actor, ExecutionState, InvalidTransition, transition_execution,
)
from app.response.execution_persistence import (
    AttemptIdentity, AttemptState, ExecutionAttempt, ExecutionRepository, OutcomeCode,
)
from app.response.policy import ResponsePolicy
from app.response.primary_completion import sign_primary_completion
from app.response.service import (
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseService, response_transaction,
)


MAX_LEASE_SECONDS = 300
_VERIFICATION_LIFETIME = timedelta(seconds=60)
_LIVE_STATES = {AttemptState.RESERVED, AttemptState.DISPATCHED, AttemptState.EXECUTING}
_RESULTS = {
    OutcomeCode.POSTCONDITION_VERIFIED: ExecutionState.SUCCEEDED,
    OutcomeCode.ALREADY_SATISFIED: ExecutionState.NO_OP,
    OutcomeCode.EXECUTION_FAILED: ExecutionState.FAILED,
    OutcomeCode.INCONCLUSIVE: ExecutionState.UNKNOWN,
}


@dataclass(frozen=True)
class OutcomeBinding:
    """Immutable, bounded reference used by a configured independent verifier."""

    identity: AttemptIdentity
    outcome: OutcomeCode
    authorization_digest: str
    dispatched_at: datetime
    authorization_expires_at: datetime
    acknowledged_at: datetime


@dataclass(frozen=True)
class VerifiedOutcome:
    binding: OutcomeBinding
    checked_at: datetime
    expires_at: datetime
    _provenance: object | None = field(default=None, init=False, repr=False, compare=False)


OutcomeVerifier = Callable[[OutcomeBinding], OutcomeCode | None]


def _lease_duration(seconds: int) -> timedelta:
    if type(seconds) is not int or not 1 <= seconds <= MAX_LEASE_SECONDS:
        raise ValueError("execution leases must have a duration from 1 to 300 seconds")
    return timedelta(seconds=seconds)


def _require_identity(identity: AttemptIdentity) -> None:
    if type(identity) is not AttemptIdentity:
        raise ValueError("a typed execution identity is required")


def _require_agent(identity: AttemptIdentity, principal: AgentPrincipal) -> None:
    if (type(principal) is not AgentPrincipal or not principal.is_authenticated()
            or (principal.device_id, principal.credential_id) != (identity.device_id, identity.credential_id)):
        raise ResponseForbidden("invalid execution agent identity")


class ResponseExecutionService(ResponseService):
    def __init__(self, *, outcome_verifier: OutcomeVerifier | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self._outcome_verifier = outcome_verifier
        self._outcome_provenance = object()

    @contextmanager
    def _transaction(self):
        with response_transaction(self._connect, ExecutionRepository) as (connection, repo):
            repo.cursor.execute("SET LOCAL lock_timeout = '5s'")
            repo.cursor.execute("SET LOCAL statement_timeout = '10s'")
            yield connection, repo

    def _lock_attempt(self, repo, identity):
        action = self._reviewable_action(repo, identity.action_id)
        attempt = repo.get_attempt(identity.action_id, identity.attempt_id)
        if attempt is None or attempt.identity != identity or action.device_id != identity.device_id:
            raise ResponseConflict("execution attempt or owner does not match")
        expected = ExecutionState.QUEUED.value if attempt.state is AttemptState.RESERVED else attempt.state.value
        if attempt.state is not AttemptState.ABANDONED and action.execution_state.value != expected:
            raise ResponseConflict("execution attempt and response action states do not match")
        return action, attempt

    @staticmethod
    def _require_live(attempt, now):
        if attempt.state not in _LIVE_STATES or now >= attempt.lease_expires_at or now < attempt.updated_at:
            raise ResponseConflict("execution lease is unavailable")

    @staticmethod
    def _bound_device(repo, identity, *, exclusive: bool = False):
        device = repo.device(identity.device_id, exclusive=True) if exclusive else repo.device(identity.device_id)
        if device is None or device.status != "active" or device.platform not in {"windows", "linux"}:
            raise ResponseForbidden("execution device is unavailable")
        credential = repo.credential(identity.device_id, identity.credential_id)
        if credential is None or credential["status"] != "active":
            raise ResponseForbidden("execution credential is unavailable")
        return device

    def _eligibility(self, repo, action, identity, policy: ResponsePolicy, *, exclusive_device: bool = False) -> datetime:
        if action.execution_state is not ExecutionState.QUEUED or action.device_id != identity.device_id:
            raise ResponseConflict("response action is not eligible for reservation or issuance")
        if action.action_type is ActionType.ISOLATE_HOST:
            raise ResponseForbidden("host isolation has no accepted native recovery path")
        approval = self._require_execution_approval(repo, action)
        device = (self._bound_device(repo, identity, exclusive=True) if exclusive_device
                  else self._bound_device(repo, identity))
        if repo.ssh_blocks_legacy_execution(identity.action_id, identity.device_id):
            raise ResponseConflict("SSH execution owns the action or has unresolved work on the device")
        ready = repo.execution_readiness(identity.device_id, identity.credential_id)
        spec = self._validate_execution_authority(repo, action, approval, device, policy)
        now = repo.now()
        self._require_current_deadline(action, ExecutionState.DISPATCHED, now)
        self._require_approval_time(action, approval, now)
        if (ready is None or availability("active", "active", ready["last_heartbeat_at"], now) != "online"
                or spec.action_type.value not in ready["reported_capabilities"]):
            raise ResponseConflict("current response agent is unavailable or incompatible")
        return now

    @staticmethod
    def _transition(repo, action, attempt, target, actor, event, now, *, verified=False, **updates):
        try:
            transition_execution(action.execution_state, target, actor, verified=verified)
        except InvalidTransition:
            raise ResponseConflict("response action is not eligible for this execution transition") from None
        result = repo.update_state(action, target, now)
        saved = repo.save_attempt(replace(attempt, state=AttemptState(target.value), updated_at=now, **updates))
        repo.append_audit(result, actor, None, event, action.execution_state, now,
                          attempt_id=attempt.identity.attempt_id)
        return saved

    def reserve(self, identity: AttemptIdentity, *, lease_seconds: int) -> ExecutionAttempt:
        _require_identity(identity)
        duration = _lease_duration(lease_seconds)
        # Shared order for eligibility paths: policy -> action -> attempt -> device
        # -> credential -> heartbeat -> evidence. Lifecycle mutations share the action lock.
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, identity.action_id)
            existing = repo.get_attempt(identity.action_id, identity.attempt_id)
            now = self._eligibility(repo, action, identity, policy)
            if existing is not None:
                if existing.identity != identity or existing.state is not AttemptState.RESERVED:
                    raise ResponseConflict("execution reservation identity is already in use")
                self._require_live(existing, now)
                return existing
            return self._reserve_attempt(repo, action, identity, now, duration)

    @staticmethod
    def _reserve_attempt(repo, action, identity, now, duration):
        attempt = repo.insert_attempt(identity, now, now + duration)
        if attempt is None:
            raise ResponseConflict("response action already has an unresolved execution attempt")
        repo.append_audit(action, Actor.SERVICE, None, "execution_reserved", action.execution_state,
                          now, attempt_id=identity.attempt_id)
        return attempt

    def agent_attempt_identity(self, action_id: UUID, attempt_id: UUID, principal: AgentPrincipal) -> AttemptIdentity:
        if type(principal) is not AgentPrincipal or not principal.is_authenticated():
            raise ResponseForbidden("invalid execution agent identity")
        with self._transaction() as (_, repo):
            self._bound_device(repo, principal)
            identity = repo.agent_attempt_identity(action_id, attempt_id, principal.device_id, principal.credential_id)
            if identity is None:
                raise ResponseNotFound("execution attempt is unavailable")
            return identity

    def renew(self, identity: AttemptIdentity, *, lease_seconds: int) -> ExecutionAttempt:
        _require_identity(identity)
        duration = _lease_duration(lease_seconds)
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            if getattr(action, "original_action_id", None) is not None:
                raise ResponseForbidden("signed reversal requires the scoped exchange")
            self._bound_device(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            if attempt.state is AttemptState.RESERVED:
                if action.execution_state is not ExecutionState.QUEUED:
                    raise ResponseConflict("response action is no longer queued")
                self._require_current_deadline(action, ExecutionState.DISPATCHED, now)
            expires = now + duration
            if expires <= attempt.lease_expires_at:
                return attempt
            renewed = repo.save_attempt(replace(attempt, updated_at=now, lease_started_at=now, lease_expires_at=expires))
            repo.append_audit(action, Actor.SERVICE, None, "execution_lease_renewed", action.execution_state,
                              now, attempt_id=identity.attempt_id)
            return renewed

    def acknowledge(self, identity: AttemptIdentity, principal: AgentPrincipal) -> ExecutionAttempt:
        """Record a start acknowledgement, without asserting an execution outcome."""
        _require_identity(identity)
        _require_agent(identity, principal)
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            if getattr(action, "original_action_id", None) is not None:
                raise ResponseForbidden("signed reversal requires the scoped exchange")
            self._bound_device(repo, identity)
            if attempt.acknowledged_at is not None:
                return attempt
            if action.action_type is ActionType.ISOLATE_HOST:
                raise ResponseForbidden("host isolation has no accepted native recovery path")
            now = repo.now()
            self._require_live(attempt, now)
            if attempt.state is not AttemptState.DISPATCHED:
                raise ResponseConflict("execution attempt is not awaiting acknowledgement")
            if attempt.authorization_expires_at is None or now >= attempt.authorization_expires_at:
                raise ResponseConflict("execution authorization has expired")
            return self._transition(repo, action, attempt, ExecutionState.EXECUTING, Actor.AGENT_GATEWAY,
                                    "execution_acknowledged", now, acknowledged_at=now)

    @staticmethod
    def _result_state(outcome: OutcomeCode) -> ExecutionState:
        if type(outcome) is not OutcomeCode or outcome not in _RESULTS:
            raise ValueError("invalid execution outcome")
        return _RESULTS[outcome]

    @staticmethod
    def _outcome_binding(attempt: ExecutionAttempt, outcome: OutcomeCode) -> OutcomeBinding:
        if (attempt.authorization_digest is None or attempt.dispatched_at is None
                or attempt.authorization_expires_at is None or attempt.acknowledged_at is None):
            raise ResponseConflict("execution attempt requires issuance and a start acknowledgement")
        return OutcomeBinding(
            attempt.identity, outcome, attempt.authorization_digest, attempt.dispatched_at,
            attempt.authorization_expires_at, attempt.acknowledged_at,
        )

    def report_outcome(
        self, identity: AttemptIdentity, principal: AgentPrincipal, outcome: OutcomeCode,
    ) -> ExecutionAttempt:
        """Accept an authenticated report. Definitive claims leave the attempt unresolved."""
        _require_identity(identity)
        _require_agent(identity, principal)
        target = self._result_state(outcome)
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            if getattr(action, "original_action_id", None) is not None:
                raise ResponseForbidden("signed reversal requires the scoped exchange")
            self._bound_device(repo, identity)
            if attempt.outcome_code is not None:
                if attempt.outcome_code is outcome:
                    return attempt
                raise ResponseConflict("execution outcome already recorded")
            now = repo.now()
            self._require_live(attempt, now)
            if target is not ExecutionState.UNKNOWN:
                self._outcome_binding(attempt, outcome)
                return attempt
            if attempt.state not in {AttemptState.DISPATCHED, AttemptState.EXECUTING}:
                raise ResponseConflict("execution attempt cannot accept an outcome")
            return self._transition(
                repo, action, attempt, target, Actor.AGENT_GATEWAY, "execution_outcome", now, outcome_code=outcome,
            )

    def verify_reported_outcome(
        self, identity: AttemptIdentity, principal: AgentPrincipal, outcome: OutcomeCode,
    ) -> VerifiedOutcome:
        """Ask the composition-time verifier for independent evidence outside all database locks."""
        _require_identity(identity)
        _require_agent(identity, principal)
        if self._result_state(outcome) is ExecutionState.UNKNOWN:
            raise ValueError("only definitive outcomes can be verified")
        verifier = self._outcome_verifier
        if verifier is None:
            raise ResponseForbidden("independent execution verification is unavailable")
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            if getattr(action, "original_action_id", None) is not None:
                raise ResponseForbidden("signed reversal requires the scoped exchange")
            self._bound_device(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            if attempt.state is not AttemptState.EXECUTING:
                raise ResponseConflict("execution attempt cannot accept verification")
            binding = self._outcome_binding(attempt, outcome)
            expires = self._verification_expiry(binding, attempt.lease_expires_at, now)
            if now >= expires:
                raise ResponseForbidden("execution verification is no longer current")
        try:
            confirmed = self._evaluate_outcome_verifier(verifier, binding, now)
        except Exception:
            raise ResponseForbidden("independent execution verification is unavailable") from None
        if confirmed is not outcome:
            raise ResponseForbidden("execution outcome lacks independent verification")
        verification = VerifiedOutcome(binding, now, expires)
        object.__setattr__(verification, "_provenance", self._outcome_provenance)
        return verification

    def _verification_expiry(self, binding, lease_expires_at, now):
        return min(lease_expires_at, now + _VERIFICATION_LIFETIME)

    def _evaluate_outcome_verifier(self, verifier, binding, now):
        return verifier(binding)

    def finalize_outcome(
        self, identity: AttemptIdentity, principal: AgentPrincipal, outcome: OutcomeCode, *,
        verification: VerifiedOutcome,
    ) -> ExecutionAttempt:
        _require_identity(identity)
        _require_agent(identity, principal)
        target = self._result_state(outcome)
        if (target is ExecutionState.UNKNOWN or type(verification) is not VerifiedOutcome
                or verification._provenance is not self._outcome_provenance):
            raise ResponseForbidden("trusted execution verification is required")
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            if getattr(action, "original_action_id", None) is not None:
                raise ResponseForbidden("signed reversal requires the scoped exchange")
            self._bound_device(repo, identity)
            if verification.binding != self._outcome_binding(attempt, outcome):
                raise ResponseForbidden("execution verification does not match the authoritative attempt and outcome")
            if attempt.outcome_code is not None:
                if attempt.outcome_code is outcome:
                    return attempt
                raise ResponseConflict("execution outcome already recorded")
            now = repo.now()
            self._require_live(attempt, now)
            if not verification.checked_at <= now < verification.expires_at:
                raise ResponseForbidden("execution verification is no longer current")
            if attempt.state is not AttemptState.EXECUTING:
                raise ResponseConflict("execution attempt cannot accept a definitive outcome")
            return self._transition(
                repo, action, attempt, target, Actor.AGENT_GATEWAY, "execution_outcome", now,
                verified=True, outcome_code=outcome, completed_at=now,
            )

    @staticmethod
    def _committed_primary(repo, attempt, receipt, event_type):
        identity = attempt.identity
        exact = repo.cursor.execute("""SELECT metadata->>'primary_completion' AS completion
            FROM public.response_audit_logs WHERE action_id=%s AND metadata->>'attempt_id'=%s
            AND event_type=%s AND metadata->>'reason'=%s""",
            (identity.action_id, str(identity.attempt_id), event_type, sha256(receipt).hexdigest())).fetchone()
        if exact is None or exact["completion"] is None:
            raise ResponseConflict("committed primary evidence differs or is unavailable")
        return attempt, exact["completion"].encode("ascii")

    def _commit_primary(self, repo, action, attempt, now, receipt, signing_key, event_type):
        identity = attempt.identity
        digest = sha256(receipt).hexdigest()
        completion = sign_primary_completion(identity, attempt.authorization_digest, digest, signing_key)
        finished = self._transition(repo, action, attempt, ExecutionState.SUCCEEDED, Actor.AGENT_GATEWAY,
            "execution_outcome", now, verified=True, completed_at=now, outcome_code=OutcomeCode.POSTCONDITION_VERIFIED)
        repo.append_audit(replace(action, execution_state=ExecutionState.SUCCEEDED), Actor.AGENT_GATEWAY, None,
                          event_type, ExecutionState.SUCCEEDED, now, attempt_id=identity.attempt_id,
                          reason=digest, primary_completion=completion.decode("ascii"))
        return finished, completion

    def expire_lease(self, action_id: UUID, attempt_id: UUID) -> ExecutionAttempt:
        """Internal reconciliation. UNKNOWN remains unresolved and cannot obtain a new claim."""
        if any(type(value) is not UUID or value.int == 0 for value in (action_id, attempt_id)):
            raise ValueError("execution lease expiry requires typed identifiers")
        with self._transaction() as (_, repo):
            action = self._reviewable_action(repo, action_id)
            attempt = repo.get_attempt(action_id, attempt_id)
            if attempt is None:
                raise ResponseConflict("execution attempt is unavailable")
            if attempt.state not in _LIVE_STATES:
                return attempt
            now = repo.now()
            if now < attempt.lease_expires_at:
                raise ResponseConflict("execution lease is still live")
            if attempt.state is AttemptState.RESERVED:
                updated = repo.save_attempt(replace(
                    attempt, state=AttemptState.ABANDONED, updated_at=now, completed_at=now,
                    outcome_code=OutcomeCode.LEASE_EXPIRED,
                ))
                repo.append_audit(action, Actor.RECONCILER, None, "execution_reservation_expired",
                                  action.execution_state, now, attempt_id=attempt_id)
                return updated
            return self._transition(repo, action, attempt, ExecutionState.UNKNOWN, Actor.RECONCILER,
                                    "execution_lease_uncertain", now, outcome_code=OutcomeCode.LEASE_EXPIRED)
