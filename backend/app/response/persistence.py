"""Response persistence primitives. The caller owns the transaction."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from psycopg import Cursor
from psycopg.types.json import Jsonb

from app.response.domain import ActionSpec, ActionType, Actor, AuthorizationMode, EvidenceDisposition, ExecutionState
from app.response.policy import ResponsePolicy


@dataclass(frozen=True)
class ResponseAction:
    action_id: UUID
    device_id: UUID
    incident_id: UUID | None
    alert_id: UUID | None
    action_type: ActionType
    authorization_mode: AuthorizationMode
    execution_state: ExecutionState
    target_key: str
    parameters: dict[str, Any]
    requested_by: UUID | None
    reason: str
    is_recommendation: bool
    created_at: datetime
    updated_at: datetime
    execution_deadline: datetime
    mitigation_duration_seconds: int | None
    evidence_snapshot: dict[str, Any]
    policy_snapshot: dict[str, Any]
    original_action_id: UUID | None

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> "ResponseAction":
        fields = {name: row[name] for name in cls.__dataclass_fields__}
        fields["action_type"] = ActionType(fields["action_type"])
        fields["authorization_mode"] = AuthorizationMode(fields["authorization_mode"])
        fields["execution_state"] = ExecutionState(fields["execution_state"])
        return cls(**fields)


@dataclass(frozen=True)
class RegisteredDevice:
    platform: str
    status: str
    criticality: str


@dataclass(frozen=True)
class ActionInsert:
    spec: ActionSpec
    requester: UUID
    incident_id: UUID | None
    alert_id: UUID | None
    state: ExecutionState
    reason: str
    recommendation: bool
    scope: str
    key: str
    digest: str
    now: datetime
    deadline: datetime
    evidence: dict[str, Any]
    policy: dict[str, Any]
    action_id: UUID | None = None
    original_action_id: UUID | None = None


class ResponseRepository:
    def __init__(self, cursor: Cursor[dict[str, Any]]) -> None:
        self.cursor = cursor

    def _one(self, query: str, params: tuple = ()) -> dict[str, Any] | None:
        return self.cursor.execute(query, params).fetchone()

    def now(self) -> datetime:
        return self.cursor.execute("SELECT clock_timestamp() AS now").fetchone()["now"]

    def operator(self, user_id: UUID) -> tuple[str, str] | None:
        row = self._one(
            "SELECT role, status FROM public.users WHERE user_id = %s FOR SHARE", (user_id,),
        )
        return (row["role"], row["status"]) if row else None

    def device(self, device_id: UUID, *, exclusive: bool = False) -> RegisteredDevice | None:
        lock = "FOR UPDATE" if exclusive else "FOR SHARE"
        row = self._one(
            "SELECT platform, status, criticality FROM public.registered_devices WHERE device_id = %s " + lock,
            (device_id,),
        )
        return RegisteredDevice(**row) if row else None

    def policy(self, *, write: bool = False) -> dict[str, Any] | None:
        query = "SELECT revision, settings FROM public.response_policies WHERE singleton"
        return self._one(query + (" FOR UPDATE" if write else " FOR SHARE"))

    def update_policy(
        self, policy: ResponsePolicy, previous_revision: int, actor_id: UUID, reason: str, now: datetime,
    ) -> None:
        snapshot = policy.snapshot()
        row = self._one(
            """
            UPDATE public.response_policies
            SET revision = %s, settings = %s, updated_by = %s, updated_at = %s
            WHERE singleton AND revision = %s RETURNING revision
            """,
            (policy.revision, Jsonb(snapshot["settings"]), actor_id, now, previous_revision),
        )
        if row is None:
            raise RuntimeError("locked response policy changed unexpectedly")
        self.cursor.execute(
            """
            INSERT INTO public.auth_audit_logs
                (audit_id, actor_user_id, event_type, outcome, details, created_at)
            VALUES (%s, %s, 'response_policy_updated', 'success', %s, %s)
            """,
            (uuid4(), actor_id, Jsonb({
                **snapshot, "previous_revision": previous_revision, "reason": reason,
            }), now),
        )

    def action_audit(self, action_id: UUID | None, limit: int, offset: int) -> list[dict[str, Any]]:
        where = "WHERE audit.action_id = %s" if action_id is not None else ""
        values = (action_id, limit, offset) if action_id is not None else (limit, offset)
        return self.cursor.execute(
            f"""
            SELECT audit.*, approval.reason AS decision_reason
            FROM public.response_audit_logs AS audit
            LEFT JOIN public.response_approvals AS approval
              ON approval.action_id = audit.action_id
             AND audit.event_type IN ('approved', 'rejected', 'direct_authorization')
            {where}
            ORDER BY audit.created_at, audit.audit_id LIMIT %s OFFSET %s
            """,
            values,
        ).fetchall()

    def action_exists(self, action_id: UUID) -> bool:
        return self._one("SELECT 1 FROM public.response_actions WHERE action_id = %s", (action_id,)) is not None

    def scan_findings(self, action_id: UUID) -> dict | None:
        row = self._one("""
            SELECT metadata->'scan_findings' AS findings FROM public.response_audit_logs
            WHERE action_id=%s AND event_type IN ('ssh_execution_postcondition_verified', 'ssh_execution_execution_failed')
              AND metadata ? 'scan_findings'
            ORDER BY created_at DESC, audit_id DESC LIMIT 1
            """, (action_id,))
        return row["findings"] if row else None

    def active_operator_session(self, user_id: UUID, session_id: UUID, idle_seconds: int) -> bool:
        return self._one(
            """
            SELECT 1 FROM public.auth_sessions
            WHERE session_id=%s AND user_id=%s AND revoked_at IS NULL
              AND expires_at > clock_timestamp()
              AND last_seen_at > clock_timestamp() - (%s * INTERVAL '1 second')
            FOR SHARE
            """,
            (session_id, user_id, idle_seconds),
        ) is not None

    def attempt_history(
        self, action_id: UUID, limit: int, offset: int, *, include_adjudication: bool = False,
    ) -> list[dict[str, Any]]:
        projection = """
            , CASE WHEN decision.adjudication_id IS NOT NULL THEN jsonb_build_object(
                'adjudication_id', decision.adjudication_id, 'reviewer_user_id', decision.reviewer_user_id,
                'conclusion', decision.conclusion, 'source', 'independently_verified',
                'source_id', decision.source_id, 'verifier_version', decision.verifier_version,
                'policy_version', decision.policy_version, 'observed_from', decision.observed_from,
                'observed_to', decision.observed_to, 'verified_at', decision.verified_at,
                'decided_at', decision.decided_at,
                'verified_dispute', CASE WHEN dispute.dispute_id IS NOT NULL THEN jsonb_build_object(
                    'dispute_id', dispute.dispute_id, 'reviewer_user_id', dispute.reviewer_user_id,
                    'conclusion', dispute.conclusion, 'source', 'independently_verified',
                    'source_id', dispute.source_id, 'verifier_version', dispute.verifier_version,
                    'policy_version', dispute.policy_version, 'observed_from', dispute.observed_from,
                    'observed_to', dispute.observed_to, 'verified_at', dispute.verified_at,
                    'decided_at', dispute.decided_at
                ) END
            ) END AS historical_adjudication
        """ if include_adjudication else ""
        join = """
            LEFT JOIN public.response_historical_adjudications AS decision
            ON (decision.action_id, decision.attempt_id, decision.device_id) =
               (attempt.action_id, attempt.attempt_id, attempt.device_id)
            LEFT JOIN public.response_historical_adjudication_disputes AS dispute
            ON dispute.adjudication_id = decision.adjudication_id
        """ if include_adjudication else ""
        return self.cursor.execute(
            f"""
            SELECT attempt.action_id, attempt.attempt_id, attempt.device_id, attempt.state,
                   CASE WHEN attempt.state = 'UNKNOWN' THEN attempt.outcome_code END AS uncertainty_reason,
                   attempt.created_at, attempt.updated_at, attempt.lease_started_at, attempt.lease_expires_at,
                   attempt.dispatched_at, attempt.authorization_expires_at, attempt.acknowledged_at, attempt.completed_at
                   {projection}
            FROM public.response_execution_attempts AS attempt
            {join}
            WHERE attempt.action_id = %s
            ORDER BY attempt.created_at DESC, attempt.attempt_id DESC LIMIT %s OFFSET %s
            """,
            (action_id, limit, offset),
        ).fetchall()

    def attempt_exists(self, action_id: UUID, attempt_id: UUID) -> bool:
        return self._one(
            "SELECT 1 FROM public.response_execution_attempts WHERE action_id = %s AND attempt_id = %s",
            (action_id, attempt_id),
        ) is not None

    def locked_attempt_state(self, action_id: UUID, attempt_id: UUID) -> str | None:
        row = self._one(
            "SELECT state FROM public.response_execution_attempts WHERE action_id = %s AND attempt_id = %s FOR UPDATE",
            (action_id, attempt_id),
        )
        return row["state"] if row is not None else None

    def evidence_reviews(self, attempt_id: UUID, limit: int, offset: int) -> list[dict[str, Any]]:
        return self.cursor.execute(
            """
            SELECT review_id, attempt_id, reviewer_user_id, reviewed_at, disposition, evidence_reference
            FROM public.response_evidence_reviews WHERE attempt_id = %s
            ORDER BY reviewed_at DESC, review_id DESC LIMIT %s OFFSET %s
            """,
            (attempt_id, limit, offset),
        ).fetchall()

    def evidence_review_by_request(self, attempt_id: UUID, reviewer: UUID, request_id: UUID) -> dict | None:
        return self._one(
            """
            SELECT review_id, attempt_id, reviewer_user_id, reviewed_at, disposition, evidence_reference
            FROM public.response_evidence_reviews
            WHERE attempt_id = %s AND reviewer_user_id = %s AND request_id = %s
            """,
            (attempt_id, reviewer, request_id),
        )

    def insert_evidence_review(
        self, review_id: UUID, attempt_id: UUID, reviewer: UUID, request_id: UUID,
        reviewed_at: datetime, disposition: EvidenceDisposition, evidence_reference: UUID,
    ) -> dict[str, Any]:
        return self._one(
            """
            INSERT INTO public.response_evidence_reviews
                (review_id, attempt_id, reviewer_user_id, request_id, reviewed_at, disposition, evidence_reference)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            RETURNING review_id, attempt_id, reviewer_user_id, reviewed_at, disposition, evidence_reference
            """,
            (review_id, attempt_id, reviewer, request_id, reviewed_at, disposition.value, evidence_reference),
        )

    def attempt_audit(self, action_id: UUID, attempt_id: UUID, limit: int, offset: int) -> list[dict[str, Any]]:
        return self.cursor.execute(
            """
            SELECT audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, created_at
            FROM public.response_audit_logs
            WHERE action_id = %s AND metadata ->> 'attempt_id' = %s
            ORDER BY created_at, audit_id LIMIT %s OFFSET %s
            """,
            (action_id, str(attempt_id), limit, offset),
        ).fetchall()

    def policy_audit(self, limit: int, offset: int) -> list[dict[str, Any]]:
        return self.cursor.execute(
            """
            SELECT audit_id, actor_user_id, event_type, created_at,
                   details -> 'revision' AS policy_revision,
                   details -> 'previous_revision' AS previous_revision
            FROM public.auth_audit_logs
            WHERE event_type = 'response_policy_updated' AND outcome = 'success'
            ORDER BY created_at, audit_id LIMIT %s OFFSET %s
            """,
            (limit, offset),
        ).fetchall()

    def evidence_matches(
        self, device_id: UUID, incident_id: UUID | None, alert_id: UUID | None,
    ) -> bool:
        # Lock in incident -> alert -> association order. A mixed or unbound record
        # cannot supply device-specific evidence.
        if incident_id is not None:
            row = self._one(
                "SELECT device_id FROM public.incidents WHERE incident_id = %s FOR SHARE",
                (incident_id,),
            )
            if row is None or row["device_id"] != device_id:
                return False
        if alert_id is not None:
            row = self._one(
                "SELECT device_id FROM public.security_alerts WHERE alert_id = %s FOR SHARE",
                (alert_id,),
            )
            if row is None or row["device_id"] != device_id:
                return False
        if incident_id is not None and alert_id is not None:
            return self._one(
                """
                SELECT alert_id FROM public.incident_alerts
                WHERE incident_id = %s AND alert_id = %s FOR KEY SHARE
                """,
                (incident_id, alert_id),
            ) is not None
        return True

    def alert_source_evidence(self, device_id: UUID, alert_id: UUID) -> dict[str, Any] | None:
        # The rule-derived source on the detection is copied into the alert.
        # Read and lock both records, scoped to the device and the exact alert.
        record = self._one(
            """
            SELECT d.detection_id, a.rule_id, a.source_ip AS alert_source_ip,
                   d.source_ip AS detection_source_ip
            FROM public.security_alerts AS a
            JOIN public.detections AS d ON d.detection_id = a.detection_id
            WHERE a.alert_id = %s AND a.device_id = %s AND d.device_id = %s
              AND a.rule_id = d.rule_id
            FOR SHARE OF a, d
            """,
            (alert_id, device_id, device_id),
        )
        if record is None:
            return None
        event = self._one(
            """
            SELECT e.event_id
            FROM public.detection_events AS de
            JOIN public.security_events AS e ON e.event_id = de.event_id
            WHERE de.detection_id = %s AND e.device_id = %s
            ORDER BY de.event_id LIMIT 1 FOR SHARE OF de, e
            """,
            (record["detection_id"], device_id),
        )
        return record if event else None

    def find_by_key(self, scope: str, key: str) -> tuple[str, ResponseAction] | None:
        row = self._one(
            "SELECT * FROM public.response_actions WHERE idempotency_scope = %s AND idempotency_key = %s",
            (scope, key),
        )
        return (row["request_digest"], ResponseAction.from_row(row)) if row else None

    def insert_action(self, entry: ActionInsert) -> ResponseAction:
        spec = entry.spec
        row = self._one(
            """
            INSERT INTO public.response_actions (
                action_id, device_id, incident_id, alert_id, action_type, authorization_mode,
                execution_state, target_key, parameters, requested_by, reason, is_recommendation,
                idempotency_scope, idempotency_key, request_digest, created_at, updated_at,
                execution_deadline, mitigation_duration_seconds, evidence_snapshot, policy_snapshot, original_action_id
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s, %s
            ) RETURNING *
            """,
            (
                entry.action_id if entry.action_id is not None else uuid4(), spec.device_id, entry.incident_id, entry.alert_id, spec.action_type.value,
                spec.mode.value, entry.state.value, spec.target_key, Jsonb(spec.parameters.model_dump()),
                entry.requester, entry.reason, entry.recommendation, entry.scope, entry.key,
                entry.digest, entry.now, entry.now, entry.deadline, spec.duration_seconds,
                Jsonb(entry.evidence), Jsonb(entry.policy), entry.original_action_id,
            ),
        )
        return ResponseAction.from_row(row)

    def get(
        self, action_id: UUID, *, lock: bool = False, require_open_deadline: bool = False,
    ) -> ResponseAction | None:
        query = "SELECT * FROM public.response_actions WHERE action_id = %s"
        if require_open_deadline:
            query += " AND execution_deadline > clock_timestamp()"
        if lock:
            query += " FOR UPDATE"
        row = self._one(query, (action_id,))
        return ResponseAction.from_row(row) if row else None

    def list(
        self, limit: int, offset: int, *, state: str | None = None, device_id: UUID | None = None,
        action_type: str | None = None,
    ) -> list[ResponseAction]:
        predicates, values = [], []
        for column, value in (("execution_state", state), ("device_id", device_id), ("action_type", action_type)):
            if value is not None:
                predicates.append(f"{column} = %s")
                values.append(value)
        where = "WHERE " + " AND ".join(predicates) if predicates else ""
        rows = self.cursor.execute(
            f"""
            SELECT * FROM public.response_actions {where}
            ORDER BY created_at DESC, action_id DESC LIMIT %s OFFSET %s
            """,
            (*values, limit, offset),
        ).fetchall()
        return [ResponseAction.from_row(row) for row in rows]

    def lock_due(self, cutoff: datetime, limit: int) -> list[ResponseAction]:
        rows = self.cursor.execute(
            """
            SELECT * FROM public.response_actions
            WHERE execution_state IN ('PENDING_APPROVAL', 'APPROVED', 'QUEUED')
              AND execution_deadline <= %s
            ORDER BY execution_deadline, action_id LIMIT %s FOR UPDATE SKIP LOCKED
            """,
            (cutoff, limit),
        ).fetchall()
        return [ResponseAction.from_row(row) for row in rows]

    def update_state(
        self, action: ResponseAction, target: ExecutionState, now: datetime,
    ) -> ResponseAction:
        row = self._one(
            """
            UPDATE public.response_actions SET execution_state = %s, updated_at = %s
            WHERE action_id = %s AND execution_state = %s RETURNING *
            """,
            (target.value, now, action.action_id, action.execution_state.value),
        )
        if row is None:
            raise RuntimeError("locked response state changed unexpectedly")
        return ResponseAction.from_row(row)

    def execution_approval(self, action_id: UUID):
        return self._one(
            """
            SELECT decision, actor_type, actor_user_id, decided_at, authorization_policy_revision
            FROM public.response_approvals WHERE action_id=%s FOR SHARE
            """, (action_id,),
        )

    def insert_decision(
        self, action_id: UUID, approved: bool, actor_id: UUID, reason: str, now: datetime, *,
        actor: Actor, policy_revision: int, approval_id: UUID | None = None,
    ) -> None:
        self.cursor.execute(
            """
            INSERT INTO public.response_approvals
                (approval_id, action_id, decision, actor_type, actor_user_id, reason, decided_at,
                 authorization_policy_revision)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (approval_id if approval_id is not None else uuid4(), action_id, "approved" if approved else "rejected", actor.value,
             actor_id, reason, now, policy_revision),
        )

    def abandon_reservation(self, action_id: UUID, now: datetime, code: str) -> UUID | None:
        row = self._one(
            """
            UPDATE public.response_execution_attempts
            SET state='ABANDONED', updated_at=%s, completed_at=%s, outcome_code=%s
            WHERE action_id=%s AND state='RESERVED' RETURNING attempt_id
            """, (now, now, code, action_id),
        )
        return row["attempt_id"] if row else None

    def append_audit(
        self, action: ResponseAction, actor: Actor, actor_id: UUID | None, event: str,
        previous: ExecutionState | None, now: datetime, *, reason: str | None = None,
        policy_revision: int | None = None, attempt_id: UUID | None = None, audit_id: UUID | None = None,
        primary_completion: str | None = None, scan_findings: dict | None = None,
        scan_quiescence_method: str | None = None,
    ) -> None:
        metadata = {}
        if attempt_id is not None:
            metadata["attempt_id"] = str(attempt_id)
        if reason is not None:
            metadata["reason"] = reason
        if policy_revision is not None:
            metadata["policy_revision"] = policy_revision
        if primary_completion is not None:
            metadata["primary_completion"] = primary_completion
        if scan_findings is not None:
            metadata["scan_findings"] = scan_findings
        if scan_quiescence_method is not None:
            metadata["scan_quiescence_method"] = scan_quiescence_method
        self.cursor.execute(
            """
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state,
                 to_state, reason_code, metadata, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                audit_id if audit_id is not None else uuid4(), action.action_id, actor.value, actor_id, event,
                previous.value if previous else None, action.execution_state.value, event,
                Jsonb(metadata), now,
            ),
        )
