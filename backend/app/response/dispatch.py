"""Internal issuance of signed authorizations for owned execution reservations."""

from datetime import datetime, timedelta
from hashlib import sha256
from time import monotonic_ns

from app.response.action_signing_keys import ActionSigningKey, SigningKeyError
from app.response.domain import Actor, ExecutionState
from app.response.execution import ResponseExecutionService, _require_identity
from app.response.execution_persistence import AttemptIdentity, AttemptState
from app.response.signed_actions import MAX_LIFETIME, _DispatchAuthorization, _active_dispatch, _sign_action
from app.response.service import ResponseConflict, ResponseStorageError


class CommittedAuthorizationUnavailable(ResponseConflict):
    """Issuance committed, but the signed authorization cannot be returned."""


class ResponseDispatchService(ResponseExecutionService):
    def __init__(self, *, signing_key: ActionSigningKey | None = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self._signing_key = signing_key

    def dispatch(self, identity: AttemptIdentity) -> bytes:
        """Return the exact v1 wire bytes only after their issuance commits."""
        _require_identity(identity)
        if type(self._signing_key) is not ActionSigningKey:
            raise SigningKeyError("Ed25519 signing key is required")

        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action, attempt = self._lock_attempt(repo, identity)
            if attempt.state is not AttemptState.RESERVED:
                raise ResponseConflict("execution authorization can only be issued once")
            now = self._eligibility(repo, action, identity, policy)
            self._require_live(attempt, now)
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

        self._require_fresh_authorization(checked_before_commit, expires_at)
        return wire

    def _require_fresh_authorization(self, previous: datetime, expires_at: datetime) -> None:
        try:
            with self._transaction() as (_, repo):
                start = monotonic_ns()
                checked_at = repo.now()
            elapsed_ns = monotonic_ns() - start
            remaining_us = (expires_at - checked_at) // timedelta(microseconds=1)
            if checked_at < previous or elapsed_ns < 0:
                raise ValueError
        except (ResponseStorageError, OSError, TypeError, ValueError, OverflowError):
            raise CommittedAuthorizationUnavailable(
                "execution authorization committed but freshness could not be established",
            ) from None
        # Count the full duration after starting the database clock read so a
        # slow read or read transaction exit cannot extend the signed lifetime.
        if elapsed_ns >= remaining_us * 1_000:
            raise CommittedAuthorizationUnavailable("execution authorization committed but expired before return")
