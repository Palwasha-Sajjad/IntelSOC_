"""Response persistence primitives. The caller owns the transaction."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from psycopg import Cursor
from psycopg.types.json import Jsonb

from app.response.domain import ActionSpec, ActionType, Actor, AuthorizationMode, ExecutionState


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

    def device(self, device_id: UUID) -> tuple[str, str] | None:
        row = self._one(
            "SELECT platform, status FROM public.registered_devices WHERE device_id = %s FOR SHARE",
            (device_id,),
        )
        return (row["platform"], row["status"]) if row else None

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
                execution_deadline, mitigation_duration_seconds, evidence_snapshot, policy_snapshot
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s
            ) RETURNING *
            """,
            (
                uuid4(), spec.device_id, entry.incident_id, entry.alert_id, spec.action_type.value,
                spec.mode.value, entry.state.value, spec.target_key, Jsonb(spec.parameters.model_dump()),
                entry.requester, entry.reason, entry.recommendation, entry.scope, entry.key,
                entry.digest, entry.now, entry.now, entry.deadline, spec.duration_seconds,
                Jsonb(entry.evidence), Jsonb(entry.policy),
            ),
        )
        return ResponseAction.from_row(row)

    def get(self, action_id: UUID, *, lock: bool = False) -> ResponseAction | None:
        query = (
            "SELECT * FROM public.response_actions WHERE action_id = %s FOR UPDATE"
            if lock else "SELECT * FROM public.response_actions WHERE action_id = %s"
        )
        row = self._one(query, (action_id,))
        return ResponseAction.from_row(row) if row else None

    def list(self, limit: int, offset: int) -> list[ResponseAction]:
        rows = self.cursor.execute(
            """
            SELECT * FROM public.response_actions
            ORDER BY created_at DESC, action_id DESC LIMIT %s OFFSET %s
            """,
            (limit, offset),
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

    def insert_decision(
        self, action_id: UUID, approved: bool, actor_id: UUID, reason: str, now: datetime,
    ) -> None:
        self.cursor.execute(
            """
            INSERT INTO public.response_approvals
                (approval_id, action_id, decision, actor_type, actor_user_id, reason, decided_at)
            VALUES (%s, %s, %s, 'administrator', %s, %s, %s)
            """,
            (uuid4(), action_id, "approved" if approved else "rejected", actor_id, reason, now),
        )

    def append_audit(
        self, action: ResponseAction, actor: Actor, actor_id: UUID | None, event: str,
        previous: ExecutionState | None, now: datetime, *, reason: str | None = None,
    ) -> None:
        self.cursor.execute(
            """
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state,
                 to_state, reason_code, metadata, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                uuid4(), action.action_id, actor.value, actor_id, event,
                previous.value if previous else None, action.execution_state.value, event,
                Jsonb({"reason": reason} if reason is not None else {}), now,
            ),
        )
