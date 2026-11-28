"""Persistence for historical adjudication. Callers own the transaction."""

from typing import Any
from uuid import UUID

from app.response.execution_persistence import ExecutionRepository


class AdjudicationRepository(ExecutionRepository):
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

    def evidence_review_count(self, attempt_id: UUID) -> int:
        return self._one(
            "SELECT count(*) AS count FROM public.response_evidence_reviews WHERE attempt_id=%s", (attempt_id,),
        )["count"]

    def adjudication(self, attempt_id: UUID) -> dict[str, Any] | None:
        return self._one(
            "SELECT * FROM public.response_historical_adjudications WHERE attempt_id=%s", (attempt_id,),
        )

    def insert_adjudication(self, record: dict[str, Any]) -> dict[str, Any]:
        return self._one(
            """
            INSERT INTO public.response_historical_adjudications
                (adjudication_id, action_id, attempt_id, device_id, reviewer_user_id, request_id, conclusion,
                 authorization_digest, evidence_digest, source_id, verifier_version, policy_version,
                 observed_from, observed_to, verified_at, decided_at, evidence_review_count)
            VALUES (%(adjudication_id)s, %(action_id)s, %(attempt_id)s, %(device_id)s, %(reviewer_user_id)s,
                    %(request_id)s, %(conclusion)s, %(authorization_digest)s, %(evidence_digest)s, %(source_id)s,
                    %(verifier_version)s, %(policy_version)s, %(observed_from)s, %(observed_to)s, %(verified_at)s,
                    %(decided_at)s, %(evidence_review_count)s)
            RETURNING *
            """,
            record,
        )
