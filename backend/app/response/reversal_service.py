"""Issue a scoped reversal grant from committed acknowledgement and current ownership."""

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID, uuid5

from app.services.auth_session_service import SESSION_IDLE_SECONDS

from .action_protocol import MAX_LIFETIME, _utc
from .action_signing_keys import ActionSigningKey
from .domain import ActionType, Actor, AuthorizationMode, ExecutionState, validate_action, validate_rollback
from .execution import ResponseExecutionService
from .execution_persistence import AttemptState, OutcomeCode
from .reversal_protocol import ReversalBinding, sign_reversal_binding
from .service import ResponseConflict, ResponseForbidden


_AUDIT_SCOPE = UUID("cf94efaf-9350-44a0-8746-e5ebc2166f2c")


def _require_native_reversal(action_type: ActionType) -> None:
    if action_type is ActionType.UNISOLATE_HOST:
        raise ResponseForbidden("host restoration has no accepted native recovery path")


@dataclass(frozen=True)
class VerifiedReversalOwnership:
    binding: ReversalBinding
    checked_at: datetime


class ResponseReversalService(ResponseExecutionService):
    """Unwired by default. The ownership provider must authenticate a separate native observer."""

    def __init__(self, *, ownership_verifier=None, signing_key=None, **kwargs):
        super().__init__(**kwargs)
        self._ownership_verifier = ownership_verifier
        self._signing_key = signing_key

    def _require_admin_session(self, repo, principal):
        actor_id = self._administrator(repo, principal)
        session = getattr(principal, "session_id", None)
        if type(session) is not UUID or not repo.active_operator_session(actor_id, session, SESSION_IDLE_SECONDS):
            raise ResponseForbidden("an active administrator session is required")
        return actor_id

    def issue_claim_grant(self, binding: ReversalBinding, principal) -> tuple[bytes, ReversalBinding]:
        if type(binding) is not ReversalBinding or type(self._signing_key) is not ActionSigningKey:
            raise ResponseForbidden("reversal signing is unavailable")
        _require_native_reversal(binding.action.action_type)
        if not callable(self._ownership_verifier):
            raise ResponseForbidden("reversal ownership verification is unavailable")
        binding.payload(self._signing_key.key_id)
        with self._transaction() as (_, repo):
            self._require_admin_session(repo, principal)
        try:
            evidence = self._ownership_verifier(binding)
            if type(evidence) is not VerifiedReversalOwnership or evidence.binding != binding:
                raise ValueError
            checked_at = _utc(evidence.checked_at)
        except Exception:
            raise ResponseForbidden("reversal ownership was not verified") from None

        with self._transaction() as (_, repo):
            actor_id = self._require_admin_session(repo, principal)
            policy = self._current_policy(repo)
            actions = {key: self._reviewable_action(repo, key)
                       for key in sorted((binding.original_action_id, binding.reversal_action_id))}
            original, reversal = actions[binding.original_action_id], actions[binding.reversal_action_id]
            old = repo.get_attempt(original.action_id, binding.original_attempt_id)
            attempt = repo.get_attempt(reversal.action_id, binding.reversal_attempt_id)
            if (old is None or attempt is None or original.execution_state is not ExecutionState.SUCCEEDED
                    or reversal.execution_state is not ExecutionState.EXECUTING or old.state is not AttemptState.SUCCEEDED
                    or old.outcome_code is not OutcomeCode.POSTCONDITION_VERIFIED or old.completed_at is None
                    or old.authorization_digest != binding.original_authorization_digest
                    or attempt.state is not AttemptState.EXECUTING or attempt.acknowledged_at is None
                    or attempt.authorization_expires_at is None or attempt.authorization_digest is None
                    or reversal.original_action_id != original.action_id or reversal.authorization_mode is not AuthorizationMode.MANUAL
                    or not (original.device_id == reversal.device_id == binding.action.device_id
                            == attempt.identity.device_id == old.identity.device_id)
                    or attempt.identity.credential_id != binding.credential_id):
                raise ResponseConflict("reversal does not match a verified original and acknowledged attempt")

            approval = repo.cursor.execute("""SELECT approval_id, actor_user_id, decided_at
                FROM public.response_approvals WHERE action_id=%s AND decision='approved'
                    AND actor_type='administrator' FOR SHARE""", (reversal.action_id,)).fetchone()
            device = self._bound_device(repo, attempt.identity, exclusive=True)
            if (approval is None or approval["approval_id"] != binding.approval_id or approval["actor_user_id"] != actor_id
                    or not reversal.created_at <= approval["decided_at"] <= attempt.acknowledged_at
                    or "administrator" not in policy.settings.rollback_roles(reversal.action_type)
                    or device.criticality not in policy.settings.allowed_device_criticalities):
                raise ResponseForbidden("reversal approval or policy is unavailable")
            try:
                before = validate_action(original.device_id, original.action_type, original.authorization_mode,
                                         original.parameters, duration_seconds=original.mitigation_duration_seconds)
                after = validate_action(reversal.device_id, reversal.action_type, reversal.authorization_mode, reversal.parameters)
                validate_rollback(before, after)
                if after != binding.action or reversal.target_key != after.target_key or original.target_key != before.target_key:
                    raise ValueError
            except ValueError:
                raise ResponseForbidden("reversal scope does not match persisted target") from None
            now = repo.now()
            self._require_live(attempt, now)
            if not old.completed_at <= checked_at <= now or now - checked_at > timedelta(seconds=30):
                raise ResponseForbidden("reversal ownership evidence is stale")
            expiry = min(attempt.authorization_expires_at, attempt.lease_expires_at, reversal.execution_deadline, now + MAX_LIFETIME)
            if expiry <= now:
                raise ResponseConflict("reversal attempt has expired")
            grant = replace(binding, acknowledged_at=attempt.acknowledged_at, issued_at=now, expires_at=expiry,
                            lease_expires_at=attempt.lease_expires_at, execution_deadline=reversal.execution_deadline)
            audit_id = uuid5(_AUDIT_SCOPE, str(original.action_id))
            if repo.cursor.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s", (audit_id,)).fetchone():
                raise ResponseConflict("the original mitigation already has a reversal grant")
            wire = sign_reversal_binding(grant, self._signing_key)
            repo.append_audit(reversal, Actor.ADMINISTRATOR, actor_id, "execution_reversal_claim_authorized",
                              reversal.execution_state, now, reason=sha256(wire).hexdigest(), policy_revision=policy.revision,
                              attempt_id=attempt.identity.attempt_id, audit_id=audit_id)
        return wire, grant
