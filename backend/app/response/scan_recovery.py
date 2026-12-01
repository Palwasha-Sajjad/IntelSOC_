"""Audited successor authorization for an expired, read-only pilot scan.

This preserves the historical action and attempt states. A release is an
authorization for one successor, never evidence of the previous outcome.
"""

from dataclasses import replace
from hashlib import sha256
from uuid import UUID, uuid5

from .action_protocol import _canonical_json, _encode_base64url, _utc, _wire_time
from .action_signing_keys import ActionSigningKey
from .domain import ActionType, Actor, AuthorizationMode, ExecutionState
from .execution import ResponseExecutionService
from .execution_persistence import AttemptState, OutcomeCode
from .scan_recovery_protocol import (
    ScanReleaseScope as ScanReleaseScope, VerifiedQuiescence as VerifiedQuiescence,
    verify_scan_release as verify_scan_release, _DOMAIN, QUIESCENCE_MAX_AGE,
    ScanChainReconciliation, read_scan_release, sign_scan_reconciliation, verify_quiescence,
    verify_scan_reconciliation,
)
from .service import ResponseConflict, ResponseForbidden
from app.services.auth_session_service import SESSION_IDLE_SECONDS


_AUDIT_NAMESPACE = UUID("82ffd045-6c12-4c58-bd50-42f776d1d5a2")
_CHAIN_NAMESPACE = UUID("4c2d5d4c-e108-49c1-a6ef-289c2d363e24")
_CHAIN_EVENT = "execution_scan_chain_reconciled"


class ScanRecoveryService(ResponseExecutionService):
    """Requires an explicitly composed, trusted source of quiescence evidence."""

    def __init__(self, *, quiescence_verifier=None, **kwargs):
        super().__init__(**kwargs)
        self._quiescence_verifier = quiescence_verifier

    def _active_administrator(self, repo, principal):
        reviewer = self._administrator(repo, principal)
        session = getattr(principal, "session_id", None)
        if type(session) is not UUID or not repo.active_operator_session(reviewer, session, SESSION_IDLE_SECONDS):
            raise ResponseForbidden("an active administrator session is required")
        return reviewer

    @staticmethod
    def _check_scope(repo, scope, reviewer, reference, action, successor, attempt, now):
        for item in (action, successor):
            if (item.device_id != scope.device_id or item.action_type is not ActionType.SCAN_ENDPOINT
                    or item.authorization_mode is not AuthorizationMode.MANUAL
                    or item.parameters != {"profile": "pilot-file"}):
                raise ResponseForbidden("release applies only to the manual pilot scan")
        if (action.execution_state is not ExecutionState.UNKNOWN or attempt is None
                or attempt.state is not AttemptState.UNKNOWN or attempt.outcome_code is not OutcomeCode.LEASE_EXPIRED
                or attempt.completed_at is not None or attempt.acknowledged_at is None
                or attempt.identity.device_id != scope.device_id or attempt.identity.credential_id != scope.credential_id
                or attempt.authorization_digest != scope.authorization_digest or attempt.authorization_expires_at is None
                or not attempt.authorization_expires_at <= attempt.lease_expires_at <= now):
            raise ResponseConflict("release requires the exact expired UNKNOWN attempt")
        approval = repo.execution_approval(successor.action_id)
        if (successor.execution_state is not ExecutionState.APPROVED or now >= successor.execution_deadline
                or not approval or approval["decision"] != "approved" or approval["actor_type"] != "administrator"
                or approval["actor_user_id"] is None or not successor.created_at <= approval["decided_at"] <= now):
            raise ResponseConflict("a fresh administrator-approved scan is required")
        review = repo.cursor.execute(
            "SELECT 1 FROM public.response_evidence_reviews WHERE review_id=%s AND action_id=%s "
            "AND attempt_id=%s AND reviewer_user_id=%s AND disposition='recorded' AND evidence_reference=%s",
            (scope.review_id, scope.action_id, scope.attempt_id, reviewer, reference),
        ).fetchone()
        if review is None:
            raise ResponseForbidden("record a matching administrator evidence review first")

    def authorize_successor(self, scope: ScanReleaseScope, principal, *, signing_key: ActionSigningKey) -> bytes:
        """Authorize one successor after independent quiescence review and record it atomically."""
        if type(scope) is not ScanReleaseScope or type(signing_key) is not ActionSigningKey:
            raise ValueError("invalid scan release authorization")
        verifier = self._quiescence_verifier
        if verifier is None:
            raise ResponseForbidden("independent quiescence verification is not configured")
        with self._transaction() as (_, repo):
            reviewer = self._active_administrator(repo, principal)
        try:
            verified = verifier(scope)
        except Exception:
            raise ResponseForbidden("independent quiescence could not be verified") from None
        if type(verified) is not VerifiedQuiescence or verified.scope != scope:
            raise ResponseForbidden("independent quiescence does not match the release scope")
        with self._transaction() as (_, repo):
            if self._active_administrator(repo, principal) != reviewer:
                raise ResponseForbidden("administrator identity changed during verification")
            self._current_policy(repo)
            actions = {key: self._reviewable_action(repo, key) for key in sorted((scope.action_id, scope.successor_id))}
            action, successor = actions[scope.action_id], actions[scope.successor_id]
            attempt = repo.get_attempt(scope.action_id, scope.attempt_id)
            now = repo.now()
            self._check_scope(repo, scope, reviewer, verified.evidence_reference, action, successor, attempt, now)
            try:
                checked = _utc(verified.checked_at)
                timely = attempt.lease_expires_at <= checked <= now and now - checked <= QUIESCENCE_MAX_AGE
            except (AttributeError, TypeError, ValueError, OverflowError):
                timely = False
            if not timely:
                raise ResponseForbidden("quiescence observation is stale or outside the historical lease boundary")
            self._bound_device(repo, attempt.identity, exclusive=True)
            audit_id = uuid5(_AUDIT_NAMESPACE, str(scope.attempt_id))
            if repo.cursor.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s", (audit_id,)).fetchone():
                raise ResponseConflict("the historical attempt already has a successor authorization")
            body = scope.document() | {"key_id": signing_key.key_id,
                                      "issued_at": _wire_time(now), "expires_at": _wire_time(successor.execution_deadline)}
            signed = _encode_base64url(signing_key._private_key.sign(_DOMAIN + _canonical_json(body)))
            wire = _canonical_json({"release": body, "signature": signed})
            repo.append_audit(action, Actor.ADMINISTRATOR, reviewer, "execution_scan_release_authorized",
                              ExecutionState.UNKNOWN, now, attempt_id=scope.attempt_id, audit_id=audit_id,
                              reason=release_audit_reason(scope, wire))
        return wire

    def reconcile_completed_successor(self, scope, principal, *, archived_release, successor_attempt, next_action,
                                      quiescence_wire, signing_key, signing_trust,
                                      observer_trust, observer_key_id):
        """Audit one bounded eligibility decision without changing either historical result."""
        with self._transaction() as (_, repo):
            reviewer = self._active_administrator(repo, principal)
        try:
            if (type(signing_key) is not ActionSigningKey or type(scope) is not ScanReleaseScope
                    or any(type(value) is not UUID or not value.int for value in (successor_attempt, next_action))
                    or signing_trust.get(observer_key_id) is not None):
                raise ValueError
            historical, issued, expired = read_scan_release(archived_release, signing_trust, key_id=signing_key.key_id)
            if replace(scope, review_id=historical.review_id, evidence_digest=historical.evidence_digest) != historical:
                raise ValueError
            evidence = verify_quiescence(quiescence_wire, observer_trust, observer_key_id, scope)
        except (AttributeError, TypeError, ValueError):
            raise ResponseForbidden("completed scan chain evidence did not verify") from None
        with self._transaction() as (_, repo):
            if self._active_administrator(repo, principal) != reviewer:
                raise ResponseForbidden("administrator identity changed during verification")
            self._current_policy(repo)
            ids = (scope.action_id, scope.successor_id, next_action)
            if len(set(ids)) != 3:
                raise ResponseConflict("reconciliation requires a distinct next action")
            actions = {identifier: self._reviewable_action(repo, identifier) for identifier in sorted(ids)}
            old, successor, fresh = (actions[identifier] for identifier in ids)
            attempt = repo.get_attempt(scope.action_id, scope.attempt_id)
            completed = repo.get_attempt(scope.successor_id, successor_attempt)
            now = repo.now()
            if (attempt is None or completed is None or not issued <= now
                    or not attempt.lease_expires_at <= evidence.checked_at <= now
                    or now - evidence.checked_at >= QUIESCENCE_MAX_AGE
                    or admitted_predecessor(repo, archived_release, signing_trust, device_id=scope.device_id,
                        credential_id=scope.credential_id, successor_id=scope.successor_id, now=issued,
                        key_id=signing_key.key_id) != scope.attempt_id
                    or successor.execution_state is not ExecutionState.SUCCEEDED
                    or completed.state is not AttemptState.SUCCEEDED or completed.outcome_code is not OutcomeCode.POSTCONDITION_VERIFIED
                    or (completed.identity.action_id, completed.identity.attempt_id, completed.identity.device_id,
                        completed.identity.credential_id) != (scope.successor_id, successor_attempt, scope.device_id, scope.credential_id)
                    or completed.dispatched_at is None or not issued <= completed.dispatched_at < expired
                    or completed.completed_at is None or not completed.dispatched_at <= completed.completed_at <= evidence.checked_at
                    or fresh.execution_state is not ExecutionState.QUEUED or fresh.execution_deadline <= now):
                raise ResponseConflict("scan chain is incomplete or outside its authorized scope")
            if any(action.device_id != scope.device_id or action.action_type is not ActionType.SCAN_ENDPOINT
                   or action.authorization_mode is not AuthorizationMode.MANUAL or action.parameters != {"profile": "pilot-file"}
                   for action in (old, successor, fresh)):
                raise ResponseForbidden("reconciliation is limited to the manual protected-file scan")
            # Legacy live receipts are not retained. The trusted gateway's committed outcome
            # and exact transition audit are the durable verification record, not an agent claim.
            if not repo.cursor.execute("SELECT 1 FROM public.response_audit_logs WHERE action_id=%s "
                "AND metadata->>'attempt_id'=%s AND event_type='execution_outcome' AND actor_type='agent_gateway' "
                "AND from_state='EXECUTING' AND to_state='SUCCEEDED' AND created_at=%s",
                (scope.successor_id, str(successor_attempt), completed.completed_at)).fetchone():
                raise ResponseForbidden("the verified successor outcome audit is missing")
            self._bound_device(repo, attempt.identity, exclusive=True)
            approval = self._require_execution_approval(repo, fresh)
            if approval["actor_type"] != "administrator":
                raise ResponseForbidden("the next scan requires separate administrator approval")
            self._require_approval_time(fresh, approval, now)
            if repo.device_has_unresolved_except(scope.device_id, scope.attempt_id):
                raise ResponseConflict("another execution attempt remains unresolved")
            if not repo.cursor.execute("SELECT 1 FROM public.response_evidence_reviews WHERE review_id=%s AND action_id=%s "
                "AND attempt_id=%s AND reviewer_user_id=%s AND disposition='recorded' AND evidence_reference=%s",
                (scope.review_id, scope.action_id, scope.attempt_id, reviewer, evidence.evidence_reference)).fetchone():
                raise ResponseForbidden("record the new independent evidence review first")
            audit_id = uuid5(_CHAIN_NAMESPACE, str(scope.attempt_id))
            if repo.cursor.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s", (audit_id,)).fetchone():
                raise ResponseConflict("the completed scan chain already has a reconciliation decision")
            binding = ScanChainReconciliation(scope, successor_attempt, completed.authorization_digest,
                next_action, now, min(fresh.execution_deadline, evidence.checked_at + QUIESCENCE_MAX_AGE))
            wire = sign_scan_reconciliation(binding, signing_key)
            repo.append_audit(old, Actor.ADMINISTRATOR, reviewer, _CHAIN_EVENT, ExecutionState.UNKNOWN, now,
                attempt_id=scope.attempt_id, audit_id=audit_id,
                reason=_reconciliation_audit_reason(binding, signing_key.key_id, wire))
        return wire


def _reconciliation_audit_reason(binding, key_id, wire):
    return _canonical_json(binding.payload(key_id) | {"decision_sha256": sha256(wire).hexdigest()}).decode("ascii")


def admitted_reconciled_predecessor(repo, wire, trusted, *, device_id, credential_id, next_action, now, key_id):
    try:
        binding = verify_scan_reconciliation(wire, trusted, now=now, key_id=key_id)
    except ValueError:
        return None
    scope = binding.scope
    if (scope.device_id, scope.credential_id, binding.next_action) != (device_id, credential_id, next_action):
        return None
    row = repo.cursor.execute("SELECT 1 FROM public.response_execution_attempts old "
        "JOIN public.response_audit_logs a ON a.action_id=old.action_id "
        "JOIN public.response_execution_attempts done ON done.device_id=old.device_id AND done.credential_id=old.credential_id "
        "JOIN public.response_audit_logs accepted ON accepted.action_id=done.action_id "
        "WHERE old.attempt_id=%s AND old.action_id=%s AND old.device_id=%s AND old.credential_id=%s "
        "AND old.state='UNKNOWN' AND old.outcome_code='lease_expired' AND old.authorization_digest=%s "
        "AND done.attempt_id=%s AND done.action_id=%s AND done.authorization_digest=%s "
        "AND done.state='SUCCEEDED' AND done.outcome_code='postcondition_verified' "
        "AND accepted.metadata->>'attempt_id'=done.attempt_id::text AND accepted.event_type='execution_outcome' "
        "AND accepted.actor_type='agent_gateway' AND accepted.from_state='EXECUTING' AND accepted.to_state='SUCCEEDED' "
        "AND accepted.created_at=done.completed_at "
        "AND a.audit_id=%s AND a.event_type=%s AND a.actor_type='administrator' AND a.from_state='UNKNOWN' "
        "AND a.to_state='UNKNOWN' AND a.metadata->>'reason'=%s",
        (scope.attempt_id, scope.action_id, device_id, credential_id, scope.authorization_digest,
         binding.successor_attempt, scope.successor_id, binding.successor_digest, uuid5(_CHAIN_NAMESPACE, str(scope.attempt_id)),
         _CHAIN_EVENT, _reconciliation_audit_reason(binding, key_id, wire))).fetchone()
    return scope.attempt_id if row else None


def release_audit_reason(scope: ScanReleaseScope, wire: bytes) -> str:
    return _canonical_json(scope.document() | {"grant_sha256": sha256(wire).hexdigest()}).decode("ascii")


def admitted_predecessor(repo, wire, trusted, *, device_id, credential_id, successor_id, now, key_id):
    """Return only the historical UNKNOWN row exempted for this one successor."""
    try:
        scope = verify_scan_release(wire, trusted, now=now, key_id=key_id)
    except ValueError:
        return None
    if (scope.device_id, scope.credential_id, scope.successor_id) != (device_id, credential_id, successor_id):
        return None
    row = repo.cursor.execute(
        "SELECT 1 FROM public.response_execution_attempts a "
        "JOIN public.response_actions old ON old.action_id=a.action_id "
        "JOIN public.response_audit_logs x ON x.action_id=a.action_id AND x.audit_id=%s "
        "JOIN public.response_evidence_reviews r ON r.review_id=%s AND r.attempt_id=a.attempt_id "
        "AND r.action_id=a.action_id AND r.reviewer_user_id=x.actor_user_id "
        "WHERE a.attempt_id=%s AND a.action_id=%s AND a.device_id=%s AND a.credential_id=%s "
        "AND a.state='UNKNOWN' AND a.outcome_code='lease_expired' AND a.completed_at IS NULL "
        "AND a.acknowledged_at IS NOT NULL AND a.lease_expires_at<=%s AND a.authorization_digest=%s "
        "AND old.execution_state='UNKNOWN' AND old.action_type='scan_endpoint' AND old.authorization_mode='manual' "
        "AND old.parameters=jsonb_build_object('profile','pilot-file') "
        "AND x.event_type='execution_scan_release_authorized' AND x.actor_type='administrator' "
        "AND x.from_state='UNKNOWN' AND x.to_state='UNKNOWN' AND x.metadata->>'reason'=%s",
        (uuid5(_AUDIT_NAMESPACE, str(scope.attempt_id)), scope.review_id, scope.attempt_id, scope.action_id,
         scope.device_id, scope.credential_id, now, scope.authorization_digest, release_audit_reason(scope, wire)),
    ).fetchone()
    return scope.attempt_id if row else None
