"""Internal historical adjudication. The application does not configure a verifier."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Any
from uuid import UUID, uuid4

from app.response.adjudication_persistence import AdjudicationRepository
from app.response.authorization import OperatorPrincipal
from app.response.domain import Actor, ExecutionState
from app.response.execution_persistence import AttemptState, ExecutionAttempt, OutcomeCode
from app.response.service import (
    IdempotencyConflict, ResponseAttemptNotFound, ResponseConflict, ResponseForbidden, ResponseService,
    response_transaction,
)
from app.services.auth_session_service import SESSION_IDLE_SECONDS


_MAX_VERIFICATION_AGE = timedelta(seconds=60)
_DEFINITIVE_OUTCOMES = frozenset({
    OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.ALREADY_SATISFIED, OutcomeCode.EXECUTION_FAILED,
})
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True)
class HistoricalBinding:
    attempt: ExecutionAttempt
    evidence_digest: str
    evidence_review_count: int


@dataclass(frozen=True)
class HistoricalDisputeBinding(HistoricalBinding):
    adjudication_id: UUID
    original_conclusion: OutcomeCode
    original_evidence_digest: str


@dataclass(frozen=True)
class VerifierIdentity:
    source_id: UUID
    verifier_version: int
    policy_version: int

    def __post_init__(self) -> None:
        if type(self.source_id) is not UUID or not self.source_id.int or any(
            type(version) is not int or not 1 <= version <= 2**31 - 1
            for version in (self.verifier_version, self.policy_version)
        ):
            raise ValueError("invalid historical verifier identity")


@dataclass(frozen=True)
class HistoricalEvidence:
    binding: HistoricalBinding
    verifier: VerifierIdentity
    conclusions: tuple[OutcomeCode, ...]
    observed_from: datetime
    observed_to: datetime
    verified_at: datetime


HistoricalVerifier = Callable[[HistoricalBinding], HistoricalEvidence | None]


class HistoricalAdjudicationService(ResponseService):
    def __init__(
        self, *, verifier: HistoricalVerifier | None = None, verifier_identity: VerifierIdentity | None = None, **kwargs,
    ) -> None:
        super().__init__(**kwargs)
        if (verifier is not None or verifier_identity is not None) and (
            not callable(verifier) or type(verifier_identity) is not VerifierIdentity
        ):
            raise ValueError("historical verification requires an explicitly trusted verifier and source")
        self._verifier = verifier
        self._verifier_identity = verifier_identity

    @contextmanager
    def _transaction(self):
        with response_transaction(self._connect, AdjudicationRepository) as (connection, repo):
            repo.cursor.execute("SET LOCAL lock_timeout = '5s'")
            repo.cursor.execute("SET LOCAL statement_timeout = '10s'")
            yield connection, repo

    def _authorize(self, repo: AdjudicationRepository, principal: OperatorPrincipal) -> UUID:
        reviewer = self._administrator(repo, principal)
        if type(principal.session_id) is not UUID or not repo.active_operator_session(
            reviewer, principal.session_id, SESSION_IDLE_SECONDS,
        ):
            raise ResponseForbidden("an active administrator session is required")
        return reviewer

    def _snapshot(self, repo, action_id, attempt_id, evidence_digest):
        action = self._reviewable_action(repo, action_id)
        attempt = repo.get_attempt(action_id, attempt_id)
        if attempt is None:
            raise ResponseAttemptNotFound("response execution attempt not found")
        if (action.device_id != attempt.identity.device_id or action.execution_state is not ExecutionState.UNKNOWN
                or attempt.state is not AttemptState.UNKNOWN or attempt.dispatched_at is None
                or attempt.authorization_digest is None):
            raise ResponseConflict("historical adjudication requires an issued unresolved attempt")
        return action, HistoricalBinding(attempt, evidence_digest, repo.evidence_review_count(attempt_id))

    @staticmethod
    def _matching_replay(record, reviewer, request_id, evidence_digest, conflict_message):
        if record is not None:
            if (record["reviewer_user_id"], record["request_id"]) != (reviewer, request_id):
                raise ResponseConflict(conflict_message)
            if record["evidence_digest"] != evidence_digest:
                raise IdempotencyConflict("the idempotency key already identifies different evidence")
        return record

    def _validate_evidence(self, evidence, binding, started_at, now) -> OutcomeCode:
        if (type(evidence) is not HistoricalEvidence or type(evidence.binding) is not type(binding)
                or evidence.binding != binding or type(evidence.verifier) is not VerifierIdentity
                or evidence.verifier != self._verifier_identity or type(evidence.conclusions) is not tuple
                or len(evidence.conclusions) != 1 or type(evidence.conclusions[0]) is not OutcomeCode
                or evidence.conclusions[0] not in _DEFINITIVE_OUTCOMES):
            raise ResponseForbidden("independent historical evidence is missing, inconclusive or mismatched")
        times = (evidence.observed_from, evidence.observed_to, evidence.verified_at)
        if (any(type(value) is not datetime or value.utcoffset() is None for value in times)
                or not binding.attempt.dispatched_at <= evidence.observed_from <= evidence.observed_to
                or not evidence.observed_to < binding.attempt.lease_expires_at
                or not evidence.observed_to <= evidence.verified_at <= now
                or not timedelta(0) <= now - started_at < _MAX_VERIFICATION_AGE
                or now - evidence.verified_at >= _MAX_VERIFICATION_AGE):
            raise ResponseForbidden("independent historical evidence has invalid timing")
        return evidence.conclusions[0]

    def _verify(self, binding: HistoricalBinding) -> HistoricalEvidence | None:
        if self._verifier is None:
            raise ResponseForbidden("independent historical verification is unavailable")
        try:
            return self._verifier(binding)
        except Exception:
            raise ResponseForbidden("independent historical verification is unavailable") from None

    @staticmethod
    def _validate_request(request_id: UUID, evidence_digest: str, *identifiers: UUID) -> None:
        if (any(type(value) is not UUID or not value.int for value in (*identifiers, request_id))
                or request_id.version != 4 or type(evidence_digest) is not str or not _DIGEST.fullmatch(evidence_digest)):
            raise ValueError("invalid historical adjudication request")

    def record_adjudication(
        self, action_id: UUID, attempt_id: UUID, principal: OperatorPrincipal, *, request_id: UUID, evidence_digest: str,
    ) -> dict[str, Any]:
        self._validate_request(request_id, evidence_digest, action_id, attempt_id)
        with self._transaction() as (_, repo):
            reviewer = self._authorize(repo, principal)
            _, binding = self._snapshot(repo, action_id, attempt_id, evidence_digest)
            existing = self._matching_replay(
                repo.adjudication(attempt_id), reviewer, request_id, evidence_digest,
                "historical adjudication already recorded",
            )
            if existing is not None:
                return existing
            started_at = repo.now()
        evidence = self._verify(binding)

        with self._transaction() as (_, repo):
            reviewer = self._authorize(repo, principal)
            action, current = self._snapshot(repo, action_id, attempt_id, evidence_digest)
            existing = self._matching_replay(
                repo.adjudication(attempt_id), reviewer, request_id, evidence_digest,
                "historical adjudication already recorded",
            )
            if existing is not None:
                return existing
            if current != binding:
                raise ResponseConflict("historical attempt or evidence reviews changed during verification")
            now = repo.now()
            conclusion = self._validate_evidence(evidence, current, started_at, now)
            adjudication_id = uuid4()
            record = repo.insert_adjudication({
                "adjudication_id": adjudication_id, "action_id": action_id, "attempt_id": attempt_id,
                "device_id": binding.attempt.identity.device_id, "reviewer_user_id": reviewer, "request_id": request_id,
                "conclusion": conclusion.value, "authorization_digest": binding.attempt.authorization_digest,
                "evidence_digest": evidence_digest, "source_id": evidence.verifier.source_id,
                "verifier_version": evidence.verifier.verifier_version, "policy_version": evidence.verifier.policy_version,
                "observed_from": evidence.observed_from, "observed_to": evidence.observed_to,
                "verified_at": evidence.verified_at, "decided_at": now, "evidence_review_count": binding.evidence_review_count,
            })
            repo.append_audit(
                action, Actor.ADMINISTRATOR, reviewer, "historical_adjudication_recorded", ExecutionState.UNKNOWN, now,
                attempt_id=attempt_id, audit_id=adjudication_id,
            )
            return record

    def _dispute_snapshot(self, repo, action_id, attempt_id, adjudication_id, evidence_digest):
        action, snapshot = self._snapshot(repo, action_id, attempt_id, evidence_digest)
        original = repo.adjudication(attempt_id)
        if original is None or (original["adjudication_id"], original["action_id"], original["device_id"]) != (
            adjudication_id, action_id, snapshot.attempt.identity.device_id,
        ):
            raise ResponseConflict("historical adjudication does not match the requested attempt")
        if original["evidence_digest"] == evidence_digest:
            raise ResponseConflict("a verified dispute requires distinct evidence")
        return action, HistoricalDisputeBinding(
            snapshot.attempt, evidence_digest, snapshot.evidence_review_count, adjudication_id,
            OutcomeCode(original["conclusion"]), original["evidence_digest"],
        )

    def record_dispute(
        self, action_id: UUID, attempt_id: UUID, adjudication_id: UUID, principal: OperatorPrincipal, *,
        request_id: UUID, evidence_digest: str,
    ) -> dict[str, Any]:
        self._validate_request(request_id, evidence_digest, action_id, attempt_id, adjudication_id)
        with self._transaction() as (_, repo):
            reviewer = self._authorize(repo, principal)
            _, binding = self._dispute_snapshot(repo, action_id, attempt_id, adjudication_id, evidence_digest)
            existing = self._matching_replay(
                repo.dispute(adjudication_id), reviewer, request_id, evidence_digest, "verified dispute already recorded",
            )
            if existing is not None:
                return existing
            started_at = repo.now()
        evidence = self._verify(binding)

        with self._transaction() as (_, repo):
            reviewer = self._authorize(repo, principal)
            action, current = self._dispute_snapshot(repo, action_id, attempt_id, adjudication_id, evidence_digest)
            existing = self._matching_replay(
                repo.dispute(adjudication_id), reviewer, request_id, evidence_digest, "verified dispute already recorded",
            )
            if existing is not None:
                return existing
            if current != binding:
                raise ResponseConflict("historical attempt or evidence reviews changed during verification")
            now = repo.now()
            conclusion = self._validate_evidence(evidence, current, started_at, now)
            if conclusion is current.original_conclusion:
                raise ResponseForbidden("independent historical evidence does not contradict the adjudication")
            dispute_id = uuid4()
            record = repo.insert_dispute({
                "dispute_id": dispute_id, "adjudication_id": adjudication_id, "reviewer_user_id": reviewer,
                "request_id": request_id, "conclusion": conclusion.value, "evidence_digest": evidence_digest,
                "source_id": evidence.verifier.source_id, "verifier_version": evidence.verifier.verifier_version,
                "policy_version": evidence.verifier.policy_version, "observed_from": evidence.observed_from,
                "observed_to": evidence.observed_to, "verified_at": evidence.verified_at, "decided_at": now,
            })
            repo.append_audit(
                action, Actor.ADMINISTRATOR, reviewer, "historical_adjudication_disputed", ExecutionState.UNKNOWN, now,
                attempt_id=attempt_id, audit_id=dispute_id,
            )
            return record
