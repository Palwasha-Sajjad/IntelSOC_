"""Internal issuance of signed authorizations for owned execution reservations."""

from datetime import datetime, timedelta
from hashlib import sha256
from time import monotonic_ns
from uuid import UUID, uuid4

from app.response.action_signing_keys import ActionSigningKey, SigningKeyError
from app.response.agent_service import AgentPrincipal
from app.response.domain import Actor, ExecutionState
from app.response.execution import ResponseExecutionService, _require_identity
from app.response.execution_persistence import AttemptIdentity, AttemptState, PollCursor
from app.response.signed_actions import MAX_LIFETIME, _DispatchAuthorization, _active_dispatch, _sign_action
from app.response.service import ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseStorageError


POLL_CANDIDATE_LIMIT = 12
POLL_LEASE = timedelta(seconds=120)


class CommittedAuthorizationUnavailable(ResponseConflict):
    """Issuance committed, but the signed authorization cannot be returned."""


class InvalidPollCursor(ValueError):
    """The continuation is outside the current database time boundary."""


class DeviceResponseBusy(ResponseConflict):
    """The device already has an unresolved execution attempt."""


class ResponseDispatchService(ResponseExecutionService):
    def __init__(self, *, signing_key: ActionSigningKey | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self._signing_key = signing_key

    def _require_signing_key(self) -> None:
        if type(self._signing_key) is not ActionSigningKey:
            raise SigningKeyError("Ed25519 signing key is required")

    def _poll_device_busy(self, repo, identity, now):
        return repo.device_has_unresolved_attempt(identity.device_id)

    def dispatch(self, identity: AttemptIdentity) -> bytes:
        """Return the exact v1 wire bytes only after their issuance commits."""
        _require_identity(identity)
        self._require_signing_key()
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action, attempt = self._lock_attempt(repo, identity)
            if attempt.state is not AttemptState.RESERVED:
                raise ResponseConflict("execution authorization can only be issued once")
            now = self._eligibility(repo, action, identity, policy)
            self._require_live(attempt, now)
            wire, checked, expiry = self._issue_locked(repo, action, attempt, now)
        self._require_fresh_authorization(checked, expiry)
        return wire

    def poll(self, principal: AgentPrincipal, after: PollCursor | None = None) -> tuple[bytes | None, PollCursor | None]:
        """Scan one ordered page; return one committed authorization or a continuation."""
        if type(principal) is not AgentPrincipal or not principal.is_authenticated():
            raise ResponseForbidden("invalid execution agent identity")
        self._require_signing_key()
        with self._transaction() as (_, repo):
            self._bound_device(repo, principal)
            now = repo.now()
            if after is not None and not after.created_at < after.cutoff <= now:
                raise InvalidPollCursor("invalid poll cursor")
            cutoff = now if after is None else after.cutoff
            if self._poll_device_busy(repo, principal, now):
                return None, None
            candidates = repo.queued_candidates(principal.device_id, cutoff, after, POLL_CANDIDATE_LIMIT)
        for row in candidates:
            try:
                return self._issue_on_poll(principal, row["action_id"]), None
            except CommittedAuthorizationUnavailable:
                raise
            except DeviceResponseBusy:
                return None, None
            except (ResponseForbidden, ResponseConflict, ResponseNotFound):
                continue
        with self._transaction() as (_, repo):
            self._bound_device(repo, principal)
        if len(candidates) == POLL_CANDIDATE_LIMIT:
            last = candidates[-1]
            return None, PollCursor(cutoff, last["created_at"], last["action_id"])
        return None, None

    def _issue_on_poll(self, principal: AgentPrincipal, action_id: UUID) -> bytes:
        identity = AttemptIdentity(action_id, uuid4(), principal.device_id, principal.credential_id, uuid4())
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, action_id)
            # Device lock follows the action lock, as in the existing lifecycle.
            # Another poll can only check unresolved attempts once this one commits.
            now = self._eligibility(repo, action, identity, policy, exclusive_device=True)
            if self._poll_device_busy(repo, identity, now):
                raise DeviceResponseBusy("device already has an unresolved execution attempt")
            attempt = self._reserve_attempt(repo, action, identity, now, POLL_LEASE)
            wire, checked, expiry = self._issue_locked(repo, action, attempt, now)
        self._require_fresh_authorization(checked, expiry, identity=identity)
        return wire

    def _issue_locked(self, repo, action, attempt, now):
        identity = attempt.identity
        expires_at = min(now + MAX_LIFETIME, action.execution_deadline, attempt.lease_expires_at)

        authorization = _DispatchAuthorization(action, attempt, now, expires_at)
        grant = _active_dispatch.set(authorization)
        try:
            wire = _sign_action(
                action, attempt_id=identity.attempt_id, credential_id=identity.credential_id,
                signing_key=self._signing_key, now=now, expires_at=expires_at,
                protected_targets=self._protected_targets, dispatch=authorization,
            )
        finally:
            authorization._revoke()
            _active_dispatch.reset(grant)

        self._transition(
            repo, action, attempt, ExecutionState.DISPATCHED, Actor.AGENT_GATEWAY, "execution_issued", now,
            dispatched_at=now, authorization_digest=sha256(wire).hexdigest(), authorization_expires_at=expires_at,
        )
        checked_before_commit = repo.now()
        if not now <= checked_before_commit < expires_at:
            raise ResponseConflict("execution authorization expired before issuance could complete")
        return wire, checked_before_commit, expires_at

    def _require_fresh_authorization(
        self, previous: datetime, expires_at: datetime, *, identity: AttemptIdentity | None = None,
    ) -> None:
        try:
            with self._transaction() as (_, repo):
                if identity is not None:
                    self._bound_device(repo, identity)
                start = monotonic_ns()
                checked_at = repo.now()
            elapsed_ns = monotonic_ns() - start
            remaining_us = (expires_at - checked_at) // timedelta(microseconds=1)
            if checked_at < previous or elapsed_ns < 0:
                raise ValueError
        except (ResponseForbidden, ResponseStorageError, OSError, TypeError, ValueError, OverflowError):
            raise CommittedAuthorizationUnavailable(
                "execution authorization committed but freshness could not be established",
            ) from None
        # Count the full duration after starting the database clock read so a
        # slow read or read transaction exit cannot extend the signed lifetime.
        if elapsed_ns >= remaining_us * 1_000:
            raise CommittedAuthorizationUnavailable("execution authorization committed but expired before return")
