"""Audited successor authorization for an expired, read-only pilot scan.

This preserves the historical action and attempt states. A release is an
authorization for one successor, never evidence of the previous outcome.
"""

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
)
from .service import ResponseConflict, ResponseForbidden
from app.services.auth_session_service import SESSION_IDLE_SECONDS


_AUDIT_NAMESPACE = UUID("82ffd045-6c12-4c58-bd50-42f776d1d5a2")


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
