"""Internal issuance of signed authorizations for owned execution reservations."""

from datetime import datetime, timedelta
from hashlib import sha256
from time import monotonic_ns
from uuid import UUID, uuid4

from app.response.action_signing_keys import ActionSigningKey, SigningKeyError, TrustedActionKeys
from app.response.agent_service import AgentPrincipal
from app.response.agent_wire import valid_timing_nonce
from app.response.defender_timing import ExecutionAcknowledgement, signed_ip_block_acknowledgement
from app.response.domain import ActionType, Actor, AuthorizationMode, ExecutionState
from app.response.execution import ResponseExecutionService, _require_agent, _require_identity
from app.response.execution_persistence import AttemptIdentity, AttemptState, OutcomeCode, PollCursor
from app.response.ip_block_receipt import verify_ip_block_receipt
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
    def __init__(self, *, signing_key: ActionSigningKey | None = None, ip_block_start: bool = False,
                 ip_block_observers=None, **kwargs) -> None:
        super().__init__(**kwargs)
        if type(ip_block_start) is not bool:
            raise ValueError("invalid IP block start configuration")
        self._signing_key = signing_key
        self.ip_block_start_enabled = ip_block_start
        self._ip_block_observers = dict(ip_block_observers or {})

    def _require_signing_key(self) -> None:
        if type(self._signing_key) is not ActionSigningKey:
            raise SigningKeyError("Ed25519 signing key is required")

    def _poll_device_busy(self, repo, identity, now):
        return repo.device_has_unresolved_attempt(identity.device_id)

    def _require_ip_observer(self, device_id):
        self._require_signing_key()
        observer = self._ip_block_observers.get(device_id)
        if (type(observer) is not tuple or len(observer) != 2 or type(observer[0]) is not TrustedActionKeys
                or type(observer[1]) is not str or observer[1] == self._signing_key.key_id
                or observer[0].get(observer[1]) is None):
            raise ResponseForbidden("independent IP block observer is unavailable")
        return observer

    def _eligibility(self, repo, action, identity, policy, *, exclusive_device=False):
        if self.ip_block_start_enabled:
            if action.action_type is not ActionType.BLOCK_IP:
                raise ResponseForbidden("protected IP execution is unavailable for this action and device")
            self._require_ip_observer(identity.device_id)
        return super()._eligibility(repo, action, identity, policy, exclusive_device=exclusive_device)

    def acknowledge(self, identity: AttemptIdentity, principal: AgentPrincipal):
        if self.ip_block_start_enabled:
            raise ResponseForbidden("protected IP execution requires a signed start permit")
        return super().acknowledge(identity, principal)

    def acknowledge_ip_block(self, identity: AttemptIdentity, principal: AgentPrincipal, nonce: str):
        _require_identity(identity)
        _require_agent(identity, principal)
        if not self.ip_block_start_enabled or not valid_timing_nonce(nonce):
            raise ResponseForbidden("IP block start permit is unavailable")
        self._require_ip_observer(identity.device_id)
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action, attempt = self._lock_attempt(repo, identity)
            device = self._bound_device(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            if (action.action_type is not ActionType.BLOCK_IP
                    or action.authorization_mode not in {AuthorizationMode.MANUAL, AuthorizationMode.APPROVAL_BASED}
                    or attempt.state not in {AttemptState.DISPATCHED, AttemptState.EXECUTING}
                    or attempt.authorization_expires_at is None or now >= attempt.authorization_expires_at):
                raise ResponseForbidden("IP block attempt is outside the permitted start scope")
            approval = self._require_execution_approval(repo, action)
            self._validate_execution_authority(repo, action, approval, device, policy)
            self._require_approval_time(action, approval, now)
            if attempt.state is AttemptState.DISPATCHED:
                attempt = self._transition(repo, action, attempt, ExecutionState.EXECUTING, Actor.AGENT_GATEWAY,
                                           "execution_acknowledged", now, acknowledged_at=now)
            binding = self._outcome_binding(attempt, OutcomeCode.POSTCONDITION_VERIFIED)
            proof = signed_ip_block_acknowledgement(ExecutionAcknowledgement(
                identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id,
                binding.authorization_digest, binding.dispatched_at, binding.authorization_expires_at,
                binding.acknowledged_at, now, nonce, self._signing_key.key_id,
            ), self._signing_key)
        self._require_fresh_authorization(now, min(binding.authorization_expires_at, attempt.lease_expires_at),
                                          identity=identity)
        return attempt, proof

    def finalize_ip_block(self, identity: AttemptIdentity, principal: AgentPrincipal, receipt: bytes, *,
                          confirmation_only: bool = False):
        _require_identity(identity)
        _require_agent(identity, principal)
        observer = self._ip_block_observers.get(identity.device_id)
        if not self.ip_block_start_enabled or observer is None:
            raise ResponseForbidden("independent IP block observer is unavailable")
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            if action.action_type is not ActionType.BLOCK_IP or action.authorization_mode is AuthorizationMode.AUTOMATIC:
                raise ResponseForbidden("IP block outcome is outside the permitted scope")
            if attempt.state is AttemptState.SUCCEEDED:
                return self._committed_primary(repo, attempt, receipt, "execution_ip_block_verified")
            if confirmation_only:
                raise ResponseConflict("no committed IP block confirmation")
            trust, observer_key = self._require_ip_observer(identity.device_id)
            now = repo.now()
            self._require_live(attempt, now)
            if attempt.state is not AttemptState.EXECUTING:
                raise ResponseConflict("IP block attempt has not started")
            try:
                verify_ip_block_receipt(receipt, attempt, trust, observer_key, now)
            except ValueError:
                raise ResponseForbidden("independent IP block receipt rejected") from None
            return self._commit_primary(repo, action, attempt, now, receipt, self._signing_key,
                                        "execution_ip_block_verified")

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
