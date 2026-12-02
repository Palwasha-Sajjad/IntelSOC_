"""Opt-in, authenticated delivery and completion for scoped reversal actions."""

from dataclasses import dataclass, replace
from datetime import timedelta
from hashlib import sha256
from uuid import UUID, uuid4, uuid5

from app.services.auth_session_service import SESSION_IDLE_SECONDS

from .action_protocol import MAX_LIFETIME, TrustedActionKeys, _is_digest
from .action_signing_keys import ActionSigningKey
from .agent_service import AgentPrincipal
from .agent_state import availability
from .domain import ActionType, Actor, AuthorizationMode, ExecutionState, ROLLBACK_TYPES, validate_action, validate_rollback
from .execution import _require_agent
from .execution_persistence import AttemptIdentity, AttemptState, OutcomeCode
from .persistence import ActionInsert
from .reversal_protocol import (
    ReversalBinding, read_reversal_authorization, require_linked_reversal_grant, sign_reversal_binding,
    sign_reversal_completion, sign_reversal_offer, verify_reversal_observation, verify_reversal_ownership,
)
from .reversal_service import ResponseReversalService, _AUDIT_SCOPE, _require_native_reversal
from .service import ResponseAttemptNotFound, ResponseConflict, ResponseForbidden, _reason


@dataclass(frozen=True)
class OperatorReversalScope:
    """Candidate ownership identity from trusted deployment configuration or a protected provider."""

    credential_id: UUID
    journal_id: UUID
    owned_effect_digest: str


class ReversalExchangeService(ResponseReversalService):
    """Compose only with explicit keys and an independent ownership provider."""

    def __init__(self, *, device_id: UUID, authorization_trust: TrustedActionKeys, observer_trust: TrustedActionKeys,
                 observer_key_id: str, operator_scope_reader=None,
                 operator_actions: frozenset[ActionType] = frozenset(), **kwargs):
        super().__init__(**kwargs)
        if (type(device_id) is not UUID or not device_id.int
                or type(self._signing_key) is not ActionSigningKey or not callable(self._ownership_verifier)
                or type(authorization_trust) is not TrustedActionKeys or type(observer_trust) is not TrustedActionKeys
                or authorization_trust.get(self._signing_key.key_id) is None or not _is_digest(observer_key_id)
                or observer_trust.get(observer_key_id) is None or authorization_trust.get(observer_key_id) is not None):
            raise ValueError("invalid reversal exchange verifier configuration")
        self._device_id = device_id
        self._authorization_trust = authorization_trust
        self._observer_trust = observer_trust
        self._observer_key_id = observer_key_id
        if (type(operator_actions) is not frozenset
                or any(type(action) is not ActionType or action not in ROLLBACK_TYPES.values() for action in operator_actions)
                or (operator_scope_reader is None and operator_actions)
                or (operator_scope_reader is not None and (not callable(operator_scope_reader) or not operator_actions))):
            raise ValueError("invalid operator reversal deployment scope")
        self._operator_scope_reader = operator_scope_reader
        self._operator_actions = operator_actions

    @property
    def operator_submission_enabled(self) -> bool:
        return self._operator_scope_reader is not None

    def prepare_operator_delivery(self, original_id: UUID, attempt_id: UUID, principal, *, reason: str) -> ReversalBinding:
        """Derive a reversal from the recorded mitigation. The browser supplies no ownership data."""
        if not self.operator_submission_enabled:
            raise ResponseForbidden("operator reversal submission is unavailable")
        reason = _reason(reason)
        with self._transaction() as (_, repo):
            self._require_admin_session(repo, principal)
            original = self._reviewable_action(repo, original_id)
            if original.device_id != self._device_id:
                raise ResponseForbidden("reversal observer is scoped to a different device")
            action_type = ROLLBACK_TYPES.get(original.action_type)
            if action_type not in self._operator_actions:
                raise ResponseForbidden("the reversal action is unavailable on this deployment")
            _require_native_reversal(action_type)
            attempt = repo.get_attempt(original_id, attempt_id)
            if attempt is None:
                raise ResponseAttemptNotFound("original reversal attempt was not found")
            if (original.execution_state is not ExecutionState.SUCCEEDED or attempt.state is not AttemptState.SUCCEEDED
                    or attempt.outcome_code is not OutcomeCode.POSTCONDITION_VERIFIED or attempt.completed_at is None
                    or not _is_digest(attempt.authorization_digest)):
                raise ResponseConflict("a verified original mitigation is required")
            now = repo.now()
            action = validate_action(original.device_id, action_type, AuthorizationMode.MANUAL, original.parameters)

        try:
            scope = self._operator_scope_reader(original, attempt)
            if (type(scope) is not OperatorReversalScope or not _is_digest(scope.owned_effect_digest)
                    or any(type(item) is not UUID or not item.int for item in (scope.credential_id, scope.journal_id))):
                raise ValueError
        except (OSError, ValueError, TypeError):
            raise ResponseForbidden("reversal ownership scope is unavailable") from None
        deadline = now + MAX_LIFETIME
        requested = ReversalBinding(original_id, attempt_id, uuid4(), uuid4(), scope.credential_id, scope.journal_id,
            uuid4(), attempt.authorization_digest, scope.owned_effect_digest, action, now, now, deadline, deadline, deadline)
        # The candidate scope grants nothing. The existing exchange independently verifies
        # ownership and rechecks the current session, policy and records before committing.
        offer = self.prepare_delivery(requested, principal, reason=reason)
        return read_reversal_authorization(offer, self._authorization_trust, offer=True)

    def _observe_ownership(self, binding):
        try:
            wire = self._ownership_verifier(binding)
            return verify_reversal_ownership(wire, self._observer_trust, binding=binding,
                                             observer_key_id=self._observer_key_id)
        except (OSError, ValueError, TypeError):
            raise ResponseForbidden("independent reversal ownership was not verified") from None

    @staticmethod
    def _require_original(repo, original, binding, checked_at, now):
        old = repo.get_attempt(original.action_id, binding.original_attempt_id)
        if (original.execution_state is not ExecutionState.SUCCEEDED or old is None
                or old.state is not AttemptState.SUCCEEDED or old.outcome_code is not OutcomeCode.POSTCONDITION_VERIFIED
                or old.authorization_digest != binding.original_authorization_digest
                or old.completed_at is None or not old.completed_at <= checked_at <= now
                or now - checked_at > timedelta(seconds=30) or original.device_id != binding.action.device_id):
            raise ResponseForbidden("original reversal ownership is unavailable or stale")
        try:
            spec = validate_action(original.device_id, original.action_type, original.authorization_mode,
                                   original.parameters, duration_seconds=original.mitigation_duration_seconds)
            validate_rollback(spec, binding.action)
            if original.target_key != spec.target_key:
                raise ValueError
        except ValueError:
            raise ResponseForbidden("reversal target differs from the original mitigation") from None

    @staticmethod
    def _require_policy(policy, binding, device):
        if ("administrator" not in policy.settings.rollback_roles(binding.action.action_type)
                or device.criticality not in policy.settings.allowed_device_criticalities):
            raise ResponseForbidden("reversal is denied by the current policy")

    @staticmethod
    def _require_online(repo, identity, now):
        ready = repo.execution_readiness(identity.device_id, identity.credential_id)
        if (ready is None or ready["last_heartbeat_at"] is None or ready["last_heartbeat_at"] > now
                or availability("active", "active", ready["last_heartbeat_at"], now) != "online"):
            raise ResponseConflict("reversal endpoint has no current authenticated heartbeat")

    def prepare_delivery(self, requested: ReversalBinding, principal, *, reason: str) -> bytes:
        """Direct administrator approval and reservation, available only to trusted composition."""
        if type(requested) is not ReversalBinding:
            raise ValueError("invalid reversal request")
        _require_native_reversal(requested.action.action_type)
        requested.payload(self._signing_key.key_id)
        if requested.action.device_id != self._device_id:
            raise ResponseForbidden("reversal observer is scoped to a different device")
        note = _reason(reason)
        with self._transaction() as (_, repo):
            actor = self._require_admin_session(repo, principal)
        checked = self._observe_ownership(requested)
        with self._transaction() as (_, repo):
            if actor != self._require_admin_session(repo, principal):
                raise ResponseForbidden("reversal approver changed")
            policy = self._current_policy(repo)
            original = self._reviewable_action(repo, requested.original_action_id)
            identity = AttemptIdentity(requested.reversal_action_id, requested.reversal_attempt_id,
                                       requested.action.device_id, requested.credential_id, uuid4())
            device = self._bound_device(repo, identity, exclusive=True)
            now = repo.now()
            self._require_original(repo, original, requested, checked, now)
            self._require_policy(policy, requested, device)
            self._require_online(repo, identity, now)
            if (repo.device_has_unresolved_attempt(identity.device_id) or repo.cursor.execute(
                    "SELECT 1 FROM public.response_reversal_exchanges WHERE original_action_id=%s",
                    (original.action_id,)).fetchone()):
                raise ResponseConflict("reversal scope has unresolved work or an existing delivery")
            lease = min(requested.lease_expires_at, now + timedelta(seconds=120))
            expiry = min(requested.expires_at, requested.execution_deadline, lease, now + MAX_LIFETIME)
            if expiry <= now:
                raise ResponseConflict("reversal delivery window has elapsed")
            offer = replace(requested, acknowledged_at=now, issued_at=now, expires_at=expiry, lease_expires_at=lease)
            wire = sign_reversal_offer(offer, self._signing_key)
            action = repo.insert_action(ActionInsert(offer.action, actor, None, None, ExecutionState.APPROVED, note,
                False, f"reversal:{original.action_id}", str(offer.reversal_action_id), sha256(wire).hexdigest(),
                now, offer.execution_deadline, {}, policy.snapshot(), offer.reversal_action_id, original.action_id))
            repo.insert_decision(action.action_id, True, actor, note, now, actor=Actor.ADMINISTRATOR,
                                 policy_revision=policy.revision, approval_id=offer.approval_id)
            repo.append_audit(action, Actor.ADMINISTRATOR, actor, "approved", None, now, policy_revision=policy.revision)
            action = repo.update_state(action, ExecutionState.QUEUED, now)
            repo.append_audit(action, Actor.SERVICE, None, "queued", ExecutionState.APPROVED, now)
            attempt = self._reserve_attempt(repo, action, identity, now, lease - now)
            self._transition(repo, action, attempt, ExecutionState.DISPATCHED, Actor.AGENT_GATEWAY,
                             "execution_reversal_offered", now, dispatched_at=now, authorization_expires_at=expiry,
                             authorization_digest=sha256(wire).hexdigest())
            repo.cursor.execute("""INSERT INTO public.response_reversal_exchanges
                (attempt_id, action_id, original_action_id, original_attempt_id, original_authorization_digest,
                 device_id, credential_id, journal_id, approver_id, session_id, offer)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (identity.attempt_id, action.action_id, original.action_id, offer.original_attempt_id,
                 offer.original_authorization_digest, identity.device_id, identity.credential_id, offer.journal_id,
                 actor, principal.session_id, wire))
        return wire

    def poll_delivery(self, principal: AgentPrincipal, journal_id: UUID) -> bytes | None:
        if (type(principal) is not AgentPrincipal or not principal.is_authenticated()
                or principal.device_id != self._device_id):
            raise ResponseForbidden("invalid reversal agent identity")
        with self._transaction() as (_, repo):
            self._bound_device(repo, principal)
            self._require_online(repo, principal, repo.now())
            row = repo.cursor.execute("""SELECT exchange.offer FROM public.response_reversal_exchanges exchange
                JOIN public.response_execution_attempts attempt USING (attempt_id)
                WHERE exchange.device_id=%s AND exchange.credential_id=%s AND exchange.journal_id=%s
                  AND attempt.state='DISPATCHED' AND attempt.authorization_expires_at > clock_timestamp()
                ORDER BY attempt.created_at, attempt.attempt_id LIMIT 1""",
                (principal.device_id, principal.credential_id, journal_id)).fetchone()
        return bytes(row["offer"]) if row is not None else None

    @staticmethod
    def _exchange(repo, identity):
        row = repo.cursor.execute("""SELECT * FROM public.response_reversal_exchanges
            WHERE attempt_id=%s AND action_id=%s AND device_id=%s AND credential_id=%s FOR UPDATE""",
            (identity.attempt_id, identity.action_id, identity.device_id, identity.credential_id)).fetchone()
        if row is None:
            raise ResponseForbidden("reversal delivery is unavailable")
        return row

    def _offer(self, exchange, attempt):
        wire = bytes(exchange["offer"])
        offer = read_reversal_authorization(wire, self._authorization_trust, offer=True)
        identity = attempt.identity
        if (sha256(wire).hexdigest() != attempt.authorization_digest
                or (offer.reversal_action_id, offer.reversal_attempt_id, offer.action.device_id, offer.credential_id)
                != (identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id)
                or (offer.original_action_id, offer.original_attempt_id, offer.journal_id,
                    offer.original_authorization_digest)
                != (exchange["original_action_id"], exchange["original_attempt_id"], exchange["journal_id"],
                    exchange["original_authorization_digest"])
                or offer.expires_at != attempt.authorization_expires_at or offer.issued_at != attempt.dispatched_at
                or offer.lease_expires_at != attempt.lease_expires_at):
            raise ResponseConflict("signed reversal offer differs from authoritative attempt")
        return offer

    def acknowledge_delivery(self, identity: AttemptIdentity, principal: AgentPrincipal, offer_digest: str) -> bytes:
        _require_agent(identity, principal)
        if identity.device_id != self._device_id:
            raise ResponseForbidden("reversal observer is scoped to a different device")
        with self._transaction() as (_, repo):
            _, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            delivery = self._exchange(repo, identity)
            offer = self._offer(delivery, attempt)
            _require_native_reversal(offer.action.action_type)
            if offer_digest != attempt.authorization_digest:
                raise ResponseConflict("reversal acknowledgement does not match the delivered offer")
        checked = self._observe_ownership(offer)
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            locked = {key: self._reviewable_action(repo, key) for key in sorted((offer.original_action_id, identity.action_id))}
            action, original = locked[identity.action_id], locked[offer.original_action_id]
            _, attempt = self._lock_attempt(repo, identity)
            device = self._bound_device(repo, identity, exclusive=True)
            delivery = self._exchange(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            self._require_policy(policy, offer, device)
            self._require_original(repo, original, offer, checked, now)
            self._require_online(repo, identity, now)
            if (self._offer(delivery, attempt) != offer or now >= offer.expires_at
                    or action.original_action_id != original.action_id or action.target_key != offer.action.target_key
                    or action.execution_deadline != offer.execution_deadline
                    or action.device_id != offer.action.device_id or action.action_type is not offer.action.action_type
                    or action.authorization_mode is not offer.action.mode or action.parameters != offer.action.parameters.model_dump()):
                raise ResponseConflict("approved reversal no longer matches the offered scope")
            approved = repo.cursor.execute("""SELECT 1 FROM public.response_approvals WHERE approval_id=%s AND action_id=%s
                AND actor_user_id=%s AND actor_type='administrator' AND decision='approved' FOR SHARE""",
                (offer.approval_id, identity.action_id, delivery["approver_id"])).fetchone()
            if (approved is None or repo.operator(delivery["approver_id"]) != ("administrator", "active")
                    or not repo.active_operator_session(delivery["approver_id"], delivery["session_id"], SESSION_IDLE_SECONDS)):
                raise ResponseForbidden("reversal approval is no longer current")
            if delivery["claim_authorization"] is not None:
                wire = bytes(delivery["claim_authorization"])
                grant = read_reversal_authorization(wire, self._authorization_trust)
                require_linked_reversal_grant(offer, grant)
                if attempt.state is not AttemptState.EXECUTING or attempt.acknowledged_at != grant.acknowledged_at:
                    raise ResponseConflict("reversal grant differs from the acknowledged attempt")
                return wire
            if attempt.state is not AttemptState.DISPATCHED:
                raise ResponseConflict("reversal attempt is not awaiting acknowledgement")
            acknowledged = self._transition(repo, action, attempt, ExecutionState.EXECUTING, Actor.AGENT_GATEWAY,
                                            "execution_acknowledged", now, acknowledged_at=now)
            grant = replace(offer, acknowledged_at=now, issued_at=now)
            wire = sign_reversal_binding(grant, self._signing_key)
            repo.cursor.execute("UPDATE public.response_reversal_exchanges SET claim_authorization=%s WHERE attempt_id=%s",
                                (wire, identity.attempt_id))
            repo.append_audit(replace(action, execution_state=ExecutionState.EXECUTING), Actor.ADMINISTRATOR,
                              delivery["approver_id"], "execution_reversal_claim_authorized", ExecutionState.EXECUTING,
                              now, reason=sha256(wire).hexdigest(), policy_revision=policy.revision,
                              attempt_id=acknowledged.identity.attempt_id, audit_id=uuid5(_AUDIT_SCOPE, str(original.action_id)))
        return wire

    def finalize_delivery(self, identity: AttemptIdentity, principal: AgentPrincipal, receipt: bytes, *,
                          expected_outcome: OutcomeCode, confirmation_only: bool = False):
        _require_agent(identity, principal)
        if identity.device_id != self._device_id:
            raise ResponseForbidden("reversal observer is scoped to a different device")
        if type(receipt) is not bytes or not 0 < len(receipt) <= 1500:
            raise ValueError("invalid reversal receipt size")
        digest = sha256(receipt).hexdigest()
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            delivery = self._exchange(repo, identity)
            if delivery["receipt_digest"] is not None:
                if (digest == delivery["receipt_digest"] and attempt.outcome_code is expected_outcome
                        and attempt.state in {AttemptState.SUCCEEDED, AttemptState.NO_OP}):
                    return attempt, bytes(delivery["completion"])
                raise ResponseConflict("reversal outcome is already recorded")
            if confirmation_only:
                raise ResponseConflict("reversal completion has not been committed")
            now = repo.now()
            self._require_live(attempt, now)
            if delivery["claim_authorization"] is None or attempt.state is not AttemptState.EXECUTING:
                raise ResponseConflict("reversal has no committed claim grant")
            wire = bytes(delivery["claim_authorization"])
            try:
                grant = read_reversal_authorization(wire, self._authorization_trust)
                require_linked_reversal_grant(self._offer(delivery, attempt), grant)
                if action.original_action_id != grant.original_action_id:
                    raise ValueError
                observed = verify_reversal_observation(receipt, wire, grant, authorization_trust=self._authorization_trust,
                    observer_trust=self._observer_trust, observer_key_id=self._observer_key_id,
                    acknowledged_at=attempt.acknowledged_at, now=now)
            except ValueError:
                raise ResponseForbidden("independent reversal outcome was not verified") from None
            outcome = OutcomeCode.POSTCONDITION_VERIFIED if observed.outcome == "restored" else OutcomeCode.ALREADY_SATISFIED
            if outcome is not expected_outcome:
                raise ResponseConflict("reversal report disagrees with independent outcome")
            saved = self._transition(repo, action, attempt, self._result_state(outcome), Actor.AGENT_GATEWAY,
                "execution_outcome", now, verified=True, outcome_code=outcome, completed_at=now)
            completion = sign_reversal_completion(grant, sha256(wire).hexdigest(), digest,
                                                   observed.outcome, self._signing_key)
            repo.cursor.execute("""UPDATE public.response_reversal_exchanges SET receipt_digest=%s, completion=%s
                WHERE attempt_id=%s""", (digest, completion, identity.attempt_id))
            return saved, completion
