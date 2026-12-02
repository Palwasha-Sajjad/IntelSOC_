"""Durable execution attempt rows. The caller owns the action row lock."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from app.response.agent_persistence import AgentRepository
from app.response.agent_wire import PollCursor as PollCursor


class AttemptState(StrEnum):
    RESERVED = "RESERVED"
    ABANDONED = "ABANDONED"
    DISPATCHED = "DISPATCHED"
    EXECUTING = "EXECUTING"
    UNKNOWN = "UNKNOWN"
    SUCCEEDED = "SUCCEEDED"
    NO_OP = "NO_OP"
    FAILED = "FAILED"


class OutcomeCode(StrEnum):
    POSTCONDITION_VERIFIED = "postcondition_verified"
    ALREADY_SATISFIED = "already_satisfied"
    EXECUTION_FAILED = "execution_failed"
    INCONCLUSIVE = "inconclusive"
    LEASE_EXPIRED = "lease_expired"
    ACTION_CANCELLED = "action_cancelled"
    ACTION_EXPIRED = "action_expired"


@dataclass(frozen=True)
class AttemptIdentity:
    action_id: UUID
    attempt_id: UUID
    device_id: UUID
    credential_id: UUID
    owner_id: UUID

    def __post_init__(self) -> None:
        for value in (self.action_id, self.attempt_id, self.device_id, self.credential_id, self.owner_id):
            if type(value) is not UUID or value.int == 0:
                raise ValueError("execution identity requires nonzero UUIDs")


@dataclass(frozen=True)
class ExecutionAttempt:
    identity: AttemptIdentity
    state: AttemptState
    created_at: datetime
    updated_at: datetime
    lease_started_at: datetime
    lease_expires_at: datetime
    dispatched_at: datetime | None
    authorization_expires_at: datetime | None
    authorization_digest: str | None
    acknowledged_at: datetime | None
    completed_at: datetime | None
    outcome_code: OutcomeCode | None

    @classmethod
    def from_row(cls, row: dict) -> "ExecutionAttempt":
        identity = AttemptIdentity(*(row[name] for name in AttemptIdentity.__dataclass_fields__))
        fields = {name: row[name] for name in cls.__dataclass_fields__ if name != "identity"}
        fields["state"] = AttemptState(fields["state"])
        if fields["outcome_code"] is not None:
            fields["outcome_code"] = OutcomeCode(fields["outcome_code"])
        return cls(identity, **fields)


class ExecutionRepository(AgentRepository):
    def execution_readiness(self, device_id: UUID, credential_id: UUID):
        return self._one(
            """
            SELECT last_heartbeat_at, reported_capabilities FROM public.response_agent_state
            WHERE device_id=%s AND credential_id=%s FOR SHARE
            """, (device_id, credential_id),
        )

    def get_attempt(self, action_id: UUID, attempt_id: UUID) -> ExecutionAttempt | None:
        row = self._one(
            """
            SELECT * FROM public.response_execution_attempts
            WHERE action_id=%s AND attempt_id=%s FOR UPDATE
            """, (action_id, attempt_id),
        )
        return ExecutionAttempt.from_row(row) if row else None

    def queued_candidates(self, device_id: UUID, cutoff: datetime, after: PollCursor | None, limit: int):
        query = """
            SELECT created_at, action_id FROM public.response_actions
            WHERE device_id=%s AND execution_state='QUEUED' AND execution_deadline > clock_timestamp()
              AND created_at < %s
            AND NOT EXISTS (
                SELECT 1 FROM public.response_ssh_jobs AS job WHERE job.action_id=response_actions.action_id
            )
            AND NOT EXISTS (
                SELECT 1 FROM public.response_execution_attempts AS a
                WHERE a.action_id=response_actions.action_id
                  AND a.state IN ('RESERVED', 'DISPATCHED', 'EXECUTING', 'UNKNOWN')
            )
        """
        parameters = (device_id, cutoff)
        if after is not None:
            query += " AND (created_at, action_id) > (%s, %s)"
            parameters += (after.created_at, after.action_id)
        return self.cursor.execute(
            query + " ORDER BY created_at, action_id LIMIT %s", (*parameters, limit),
        ).fetchall()

    def ssh_blocks_legacy_execution(self, action_id: UUID, device_id: UUID) -> bool:
        # The action lock protects the assignment and the device lock serializes
        # the unresolved-work check against a concurrent SSH worker claim.
        return self._one("""
            SELECT EXISTS (
                SELECT 1 FROM public.response_ssh_jobs
                WHERE action_id=%s OR (device_id=%s AND
                    (state='CLAIMED' OR (state='UNKNOWN' AND reconciled_at IS NULL)))
            ) AS busy
        """, (action_id, device_id))["busy"]

    def device_has_unresolved_attempt(self, device_id: UUID) -> bool:
        # Caller holds the device row exclusively for on-demand issuance.
        return self._one("""
            SELECT EXISTS (
                SELECT 1 FROM public.response_execution_attempts
                WHERE device_id=%s AND state IN ('RESERVED', 'DISPATCHED', 'EXECUTING', 'UNKNOWN')
                UNION ALL
                SELECT 1 FROM public.response_ssh_jobs WHERE device_id=%s
                  AND (state='CLAIMED' OR (state='UNKNOWN' AND reconciled_at IS NULL))
            ) AS busy
        """, (device_id, device_id))["busy"]

    def device_has_unresolved_except(self, device_id: UUID, reviewed_attempt: UUID) -> bool:
        """For a successor that has already passed admission for one expired UNKNOWN row."""
        return self._one("""
            SELECT EXISTS (
                SELECT 1 FROM public.response_execution_attempts
                WHERE device_id=%s AND state IN ('RESERVED', 'DISPATCHED', 'EXECUTING', 'UNKNOWN')
                  AND NOT (attempt_id=%s AND state='UNKNOWN' AND outcome_code='lease_expired')
                UNION ALL
                SELECT 1 FROM public.response_ssh_jobs WHERE device_id=%s
                  AND (state='CLAIMED' OR (state='UNKNOWN' AND reconciled_at IS NULL))
            ) AS busy
        """, (device_id, reviewed_attempt, device_id))["busy"]

    def agent_attempt_identity(
        self, action_id: UUID, attempt_id: UUID, device_id: UUID, credential_id: UUID,
    ) -> AttemptIdentity | None:
        row = self._one("""
            SELECT owner_id FROM public.response_execution_attempts
            WHERE action_id=%s AND attempt_id=%s AND device_id=%s AND credential_id=%s
        """, (action_id, attempt_id, device_id, credential_id))
        return AttemptIdentity(action_id, attempt_id, device_id, credential_id, row["owner_id"]) if row else None

    def insert_attempt(self, identity: AttemptIdentity, now: datetime, expiry: datetime) -> ExecutionAttempt | None:
        row = self._one(
            """
            INSERT INTO public.response_execution_attempts
                (attempt_id, action_id, device_id, credential_id, owner_id,
                 created_at, updated_at, lease_started_at, lease_expires_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT DO NOTHING RETURNING *
            """,
            (identity.attempt_id, identity.action_id, identity.device_id, identity.credential_id, identity.owner_id,
             now, now, now, expiry),
        )
        return ExecutionAttempt.from_row(row) if row else None

    def save_attempt(self, attempt: ExecutionAttempt) -> ExecutionAttempt:
        row = self._one(
            """
            UPDATE public.response_execution_attempts SET
                state=%s, updated_at=%s, lease_started_at=%s, lease_expires_at=%s,
                dispatched_at=%s, authorization_expires_at=%s, authorization_digest=%s,
                acknowledged_at=%s, completed_at=%s, outcome_code=%s
            WHERE attempt_id=%s AND action_id=%s RETURNING *
            """,
            (attempt.state.value, attempt.updated_at, attempt.lease_started_at, attempt.lease_expires_at,
             attempt.dispatched_at, attempt.authorization_expires_at, attempt.authorization_digest,
             attempt.acknowledged_at, attempt.completed_at, attempt.outcome_code,
             attempt.identity.attempt_id, attempt.identity.action_id),
        )
        if row is None:
            raise RuntimeError("locked execution attempt disappeared")
        return ExecutionAttempt.from_row(row)
