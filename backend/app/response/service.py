"""Transactional response actions. This module is an internal service boundary.

Human principals originate from the server-side response session dependency.
The service reloads role and status and locks the current policy for decisions.
Recommendation creation, queueing and expiry are internal operations.
"""

from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import re
from typing import Any
from uuid import UUID, uuid4

import psycopg
from psycopg import Connection, IsolationLevel, errors
from psycopg.rows import dict_row

from app.core.config import get_postgres_config
from app.response.agent_secrets import contains_agent_secret
from app.response.authorization import (
    OperatorPrincipal, RecommendationProducer, TRUSTED_RECOMMENDATION_PRODUCER,
)
from app.response.domain import (
    ActionSpec, ActionType, Actor, AuthorizationMode, EvidenceDisposition, ExecutionState, InvalidTransition,
    ProcessParameters, ProtectedTargets, ROLLBACK_TYPES, canonical_ip, executable_identity,
    initial_execution_state, normalize_device_id, transition_execution, validate_action,
)
from app.response.persistence import ActionInsert, RegisteredDevice, ResponseAction, ResponseRepository
from app.response.policy import PolicySettings, ResponsePolicy
from app.services.auth_session_service import SESSION_IDLE_SECONDS


class ResponseForbidden(PermissionError):
    pass


class ResponseNotFound(LookupError):
    pass


class ResponseAttemptNotFound(ResponseNotFound):
    pass


class ResponseConflict(ValueError):
    pass


class IdempotencyConflict(ResponseConflict):
    pass


class RecommendationConflict(ResponseConflict):
    pass


class ResponseStorageError(RuntimeError):
    pass


@dataclass(frozen=True)
class ActionRequest:
    device_id: UUID | str
    action_type: ActionType | str
    parameters: Mapping[str, object]
    reason: str
    deadline: datetime
    idempotency_key: str
    incident_id: UUID | str | None = None
    alert_id: UUID | str | None = None
    duration_seconds: int | None = None


def _connect() -> Connection:
    return psycopg.connect(**get_postgres_config(), connect_timeout=5)


# Recognize labels first, then allow only a complete redacted value on the
# diagnostic line and its more deeply indented continuation lines.
_REASON_CREDENTIAL_LABEL = re.compile(
    r"""
    (?:
        (?<![\w-])
        (?P<label_quote>["']?)
        (?:
            (?P<authorization>(?:proxy-)?authorization)
            |
            x-intelsoc-(?:key|admin-key|enrollment-token)
            | (?:__host-)?intelsoc_session
            | (?:[a-z0-9]+[_-])*
              (?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|
                 refresh[_-]?token|private[_-]?key|enrollment[_-]?token|session[_-]?token)
        )
        (?P=label_quote)[ \t]*(?P<separator>[:=])[ \t]*
        |
        ^[ \t]*(?:-[ \t]+)?(?P<collector_quote>["']?)(?:header[ \t]+)?
        x-intelsoc-(?:key|admin-key|enrollment-token)(?:[ \t]+|$)
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)
_REDACTION_MARKER = r"(?:\[redacted\]|<redacted>|\*{3,})"
_REASON_REDACTION = re.compile(_REDACTION_MARKER, re.IGNORECASE)
_AUTHORIZATION_REDACTION = re.compile(
    rf"""(?:(?:bearer|basic)[ \t]+)?(?:{_REDACTION_MARKER}|"{_REDACTION_MARKER}"|'{_REDACTION_MARKER}')""",
    re.IGNORECASE,
)


def _is_redacted_reason_value(label: re.Match[str], value: str) -> bool:
    collector_quote = label["collector_quote"]
    if collector_quote:
        # Fluent Bit quotes the entire header entry, not just its value.
        return value.endswith(collector_quote) and bool(_REASON_REDACTION.fullmatch(value[:-1]))
    if label["label_quote"] == '"' and label["separator"] == ":":
        # A JSON field may end with punctuation after its complete string value.
        try:
            value_text, end = json.JSONDecoder().raw_decode(value)
        except json.JSONDecodeError:
            return False
        if not isinstance(value_text, str) or value[end:].strip() not in {"", ",", "}", "},"}:
            return False
        value = value_text
    elif value.startswith(('"', "'")):
        if len(value) < 2 or value[-1] != value[0]:
            return False
        value = value[1:-1]
        if value.startswith(('"', "'")) or value.endswith(('"', "'")):
            return False

    redaction = _AUTHORIZATION_REDACTION if label["authorization"] else _REASON_REDACTION
    return bool(redaction.fullmatch(value))


def _has_reason_credential(reason: str) -> bool:
    lines = reason.splitlines()
    indents = [len(line) - len(line.lstrip(" ")) for line in map(str.expandtabs, lines)]
    for index, line in enumerate(lines):
        for label in _REASON_CREDENTIAL_LABEL.finditer(line):
            value = [line[label.end():].strip()]
            # Attach continuations only to the label's own line. A collector
            # entry therefore remains detectable under an indented config heading.
            for continuation in range(index + 1, len(lines)):
                part = lines[continuation].strip()
                if not part or indents[continuation] <= indents[index]:
                    break
                value.append(part)
            if not _is_redacted_reason_value(label, " ".join(value).strip()):
                return True
    return False


def _reason(value: str) -> str:
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("a meaningful reason of at most 4000 characters is required")
    content = value.lstrip()
    reason = content.rstrip()
    if not reason or len(reason) > 4000:
        raise ValueError("a meaningful reason of at most 4000 characters is required")
    # Retain the first physical line's indentation for detection even when
    # the stored reason has its surrounding whitespace trimmed.
    start = len(value) - len(content)
    line_start = max(value.rfind("\n", 0, start), value.rfind("\r", 0, start)) + 1
    if contains_agent_secret(reason) or _has_reason_credential(value[line_start:start] + reason):
        raise ValueError("the reason must not contain authentication credentials")
    return reason


def _json(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("response snapshots must contain valid JSON") from error


def _page(limit: int, offset: int = 0) -> None:
    if type(limit) is not int or not 1 <= limit <= 100 or type(offset) is not int or not 0 <= offset <= 100_000:
        raise ValueError("limit must be 1 to 100 and offset must be 0 to 100000")


@contextmanager
def response_transaction(connect, repository=ResponseRepository):
    try:
        with connect() as connection:
            # Observe the winning concurrent insert after a uniqueness wait.
            connection.isolation_level = IsolationLevel.READ_COMMITTED
            with connection.transaction(), connection.cursor(row_factory=dict_row) as cursor:
                yield connection, repository(cursor)
    except psycopg.Error as error:
        # Keep database messages, statements, parameters and connection details out
        # of both logs and client responses. SQLSTATE is enough to diagnose common
        # deployment failures without exposing the contents of the database.
        state = error.sqlstate
        safe_state = state if isinstance(state, str) and re.fullmatch(r"[0-9A-Z]{5}", state) else "unavailable"
        logging.getLogger(__name__).warning("response storage operation failed (sqlstate=%s)", safe_state)
        raise ResponseStorageError("response storage operation failed") from None


class ResponseService:
    def __init__(
        self, *, protected_targets: ProtectedTargets = ProtectedTargets(),
        trusted_non_destructive_scan_profiles: frozenset[str] = frozenset(),
        connect: Callable[[], Connection] = _connect,
    ) -> None:
        self._protected_targets = protected_targets
        self._non_destructive_scan_profiles = frozenset(trusted_non_destructive_scan_profiles)
        self._connect = connect

    def _transaction(self):
        return response_transaction(self._connect)

    @staticmethod
    def _operator(repo: ResponseRepository, principal: OperatorPrincipal) -> tuple[UUID, Actor]:
        if type(principal) is not OperatorPrincipal or not principal.is_authenticated():
            raise ResponseForbidden("an authenticated response operator is required")
        return principal.user_id, ResponseService._active_operator(repo, principal.user_id)

    @staticmethod
    def _active_operator(repo: ResponseRepository, user_id: UUID) -> Actor:
        account = repo.operator(user_id)
        if account is None or account[1] != "active" or account[0] not in {"analyst", "administrator"}:
            raise ResponseForbidden("an active response operator is required")
        return Actor(account[0])

    @staticmethod
    def _reviewable_action(repo: ResponseRepository, action_id: UUID | str) -> ResponseAction:
        action = repo.get(normalize_device_id(action_id), lock=True)
        if action is None:
            raise ResponseNotFound("response action not found")
        return action

    @staticmethod
    def _administrator(repo: ResponseRepository, principal: OperatorPrincipal) -> UUID:
        user_id, actor = ResponseService._operator(repo, principal)
        if actor is not Actor.ADMINISTRATOR:
            raise ResponseForbidden("administrator authorization is required")
        return user_id

    @staticmethod
    def _current_policy(repo: ResponseRepository, *, write: bool = False) -> ResponsePolicy:
        record = repo.policy(write=write)
        revision = ResponseService._policy_revision(record)
        settings = ResponseService._policy_settings(record)
        if settings is None:
            raise ResponseStorageError("a valid current response policy is required")
        return ResponsePolicy(revision, settings)

    @staticmethod
    def _policy_settings(record: dict[str, Any]) -> PolicySettings | None:
        try:
            return PolicySettings.from_document(record["settings"])
        except (KeyError, ValueError, TypeError, RecursionError):
            return None

    @staticmethod
    def _policy_revision(record: dict[str, Any] | None) -> int:
        revision = record.get("revision") if record is not None else None
        if type(revision) is not int or revision <= 0:
            raise ResponseStorageError("a valid current response policy is required")
        return revision

    def get_policy(self, principal: OperatorPrincipal) -> ResponsePolicy:
        with self._transaction() as (_, repo):
            self._administrator(repo, principal)
            return self._current_policy(repo)

    def get_policy_status(self, principal: OperatorPrincipal) -> tuple[int, PolicySettings | None]:
        """Allow an administrator to recover the revision of a malformed policy."""
        with self._transaction() as (_, repo):
            self._administrator(repo, principal)
            record = repo.policy()
            return self._policy_revision(record), self._policy_settings(record)

    def update_policy(
        self, principal: OperatorPrincipal, settings: PolicySettings, *,
        expected_revision: int, reason: str,
    ) -> ResponsePolicy:
        reason = _reason(reason)
        with self._transaction() as (_, repo):
            user_id = self._administrator(repo, principal)
            current_revision = self._policy_revision(repo.policy(write=True))
            if type(expected_revision) is not int or expected_revision != current_revision:
                raise ResponseConflict("the response policy revision has changed")
            if type(settings) is not PolicySettings:
                raise ValueError("invalid response policy settings")
            try:
                validated = PolicySettings.from_document(settings.model_dump(mode="json", warnings="error"))
            except (ValueError, TypeError):
                raise ValueError("invalid response policy settings") from None
            policy = ResponsePolicy(current_revision + 1, validated)
            repo.update_policy(policy, current_revision, user_id, reason, repo.now())
            return policy

    @staticmethod
    def _active_device(repo: ResponseRepository, device_id: UUID) -> RegisteredDevice:
        device = repo.device(device_id)
        if device is None or device.status != "active" or device.platform not in {"linux", "windows"}:
            raise ValueError("an active registered endpoint is required")
        return device

    def _validated_spec(self, policy: ResponsePolicy, spec: ActionSpec, device: RegisteredDevice) -> ActionSpec:
        spec = policy.validate_primary(spec, device.criticality, self._protected_targets)
        if isinstance(spec.parameters, ProcessParameters) and (
            executable_identity(spec.parameters.executable)[0] != device.platform
        ):
            raise ValueError("the executable path does not match the device platform")
        if spec.action_type is ActionType.LOCK_USER:
            is_linux_account = spec.parameters.account_id.startswith("uid:")
            if is_linux_account != (device.platform == "linux"):
                raise ValueError("the account identity does not match the device platform")
        return spec

    def create_manual(
        self, request: ActionRequest, principal: OperatorPrincipal, *, directly_authorized: bool = False,
    ) -> ResponseAction:
        return self._create(request, principal, directly_authorized=directly_authorized)

    def create_recommendation(
        self, request: ActionRequest, producer: RecommendationProducer, *, attributed_operator_id: UUID,
    ) -> ResponseAction:
        """Create a pending recommendation from persisted, device-linked evidence."""
        if producer is not TRUSTED_RECOMMENDATION_PRODUCER:
            raise ResponseForbidden("a trusted recommendation producer is required")
        return self._create(request, producer, attributed_operator_id=attributed_operator_id)

    @staticmethod
    def _source_evidence(
        repo: ResponseRepository, spec: ActionSpec, alert_id: UUID,
    ) -> tuple[dict[str, Any], str | None]:
        record = repo.alert_source_evidence(spec.device_id, alert_id)
        if record is None:
            raise ValueError("the alert and detection must belong to the target device")
        alert_ip, detection_ip = record["alert_source_ip"], record["detection_source_ip"]
        if alert_ip is None and detection_ip is None:
            return record, None
        if not isinstance(alert_ip, str) or not isinstance(detection_ip, str):
            raise ValueError("alert source IP evidence is incomplete")
        try:
            reported = canonical_ip(alert_ip)
            detected = canonical_ip(detection_ip)
        except ValueError:
            raise ValueError("alert source IP evidence is invalid") from None
        if reported != detected:
            raise ValueError("alert source IP evidence is inconsistent")
        return record, str(detected)

    def _create(
        self, request: ActionRequest, principal: OperatorPrincipal | RecommendationProducer, *,
        attributed_operator_id: UUID | None = None, directly_authorized: bool = False,
    ) -> ResponseAction:
        recommendation = principal is TRUSTED_RECOMMENDATION_PRODUCER
        reason = _reason(request.reason)
        try:
            if not isinstance(request.deadline, datetime) or request.deadline.utcoffset() is None:
                raise ValueError
            deadline = request.deadline.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            raise ValueError("a timezone-aware execution deadline is required") from None
        key = request.idempotency_key
        if type(key) is not str or not re.fullmatch(r"[\x21-\x7e]{1,128}", key):
            raise ValueError("an idempotency key of 1 to 128 visible ASCII characters is required")
        incident_id = normalize_device_id(request.incident_id) if request.incident_id is not None else None
        alert_id = normalize_device_id(request.alert_id) if request.alert_id is not None else None
        if recommendation and (incident_id is None or alert_id is None):
            raise ValueError("a recommendation requires incident and alert evidence")
        mode = AuthorizationMode.APPROVAL_BASED if recommendation else AuthorizationMode.MANUAL
        spec = validate_action(
            request.device_id, request.action_type, mode, request.parameters,
            duration_seconds=request.duration_seconds,
        )
        if spec.action_type in ROLLBACK_TYPES.values():
            raise ValueError("rollback creation is outside this service")
        # Fingerprint the same validated parameters that will be stored.
        # Executable spelling is significant because lexical folding cannot prove OS identity.
        parameters = spec.parameters.model_dump()
        fingerprint = {
            "device": str(spec.device_id), "incident": str(incident_id) if incident_id else None,
            "alert": str(alert_id) if alert_id else None, "action": spec.action_type.value,
            "parameters": parameters, "duration_seconds": spec.duration_seconds,
            "deadline": deadline.isoformat(), "reason": reason,
            "directly_authorized": directly_authorized,
        }

        with self._transaction() as (connection, repo):
            if recommendation:
                if type(attributed_operator_id) is not UUID:
                    raise ResponseForbidden("an active response operator must be attributed")
                user_id = attributed_operator_id
                actor = self._active_operator(repo, user_id)
            else:
                user_id, actor = self._operator(repo, principal)
            initiator = Actor.SERVICE if recommendation else actor
            try:
                state = initial_execution_state(
                    mode, initiator, action_type=spec.action_type, directly_authorized=directly_authorized,
                )
            except InvalidTransition:
                raise ResponseForbidden("response creation is not authorized") from None
            scope = f"response:create:{mode.value}:{user_id}"
            retry = self._retry(repo, scope, key, fingerprint)
            if retry is not None:
                return retry

            policy = self._current_policy(repo)
            device = self._active_device(repo, spec.device_id)
            spec = self._validated_spec(policy, spec, device)
            if not repo.evidence_matches(spec.device_id, incident_id, alert_id):
                raise ValueError("incident and alert evidence must belong to the target device")
            evidence = {}
            if recommendation:
                record, source_ip = self._source_evidence(repo, spec, alert_id)
                if spec.action_type is ActionType.BLOCK_IP and source_ip != spec.parameters.ip:
                    raise ValueError("alert source IP evidence must match the response target")
                evidence = {
                    "incident_id": str(incident_id), "alert_id": str(alert_id),
                    "detection_id": str(record["detection_id"]), "rule_id": record["rule_id"],
                    "source_ip": source_ip,
                }
            digest = self._request_digest(fingerprint, evidence)
            now = repo.now()
            if deadline <= now:
                raise ResponseConflict("the execution deadline has elapsed")
            entry = ActionInsert(
                spec, user_id, incident_id, alert_id, state, reason, recommendation,
                scope, key, digest, now, deadline, evidence, policy.snapshot(),
            )
            try:
                with connection.transaction():
                    action = repo.insert_action(entry)
            except errors.UniqueViolation as error:
                if error.diag.constraint_name not in {
                    "response_actions_idempotency_scope_idempotency_key_key",
                    "idx_response_actions_recommendation",
                }:
                    raise
                retry = self._retry(repo, scope, key, fingerprint)
                if retry is not None:
                    return retry
                raise RecommendationConflict("an unresolved matching recommendation exists") from None
            # The insert can wait for a unique-index contender before succeeding.
            decision_time = repo.now()
            if deadline <= decision_time:
                raise ResponseConflict("the execution deadline has elapsed")
            repo.append_audit(
                action, initiator, None if recommendation else user_id,
                "created", None, now,
            )
            if state is ExecutionState.APPROVED:
                repo.insert_decision(
                    action.action_id, True, user_id, reason, decision_time,
                    actor=actor, policy_revision=policy.revision,
                )
                repo.append_audit(
                    action, actor, user_id, "direct_authorization", None, decision_time,
                    policy_revision=policy.revision,
                )
            return action

    @staticmethod
    def _request_digest(fingerprint: dict[str, Any], evidence: dict[str, Any]) -> str:
        return sha256(_json({**fingerprint, "evidence": evidence}).encode()).hexdigest()

    @staticmethod
    def _retry(
        repo: ResponseRepository, scope: str, key: str, fingerprint: dict[str, Any],
    ) -> ResponseAction | None:
        found = repo.find_by_key(scope, key)
        if found is None:
            return None
        existing_digest, action = found
        # A replay returns the original record without reinterpreting its
        # evidence. Approval never uses the snapshot as authorization proof.
        evidence = action.evidence_snapshot if action.is_recommendation else {}
        if existing_digest != ResponseService._request_digest(fingerprint, evidence):
            raise IdempotencyConflict("the idempotency key already identifies a different request")
        return action

    def get_action(self, action_id: UUID | str, principal: OperatorPrincipal) -> ResponseAction:
        with self._transaction() as (_, repo):
            return self._operator_action(repo, action_id, principal)

    def get_action_detail(self, action_id: UUID, principal: OperatorPrincipal) -> tuple[ResponseAction, dict | None]:
        with self._transaction() as (_, repo):
            action = self._operator_action(repo, action_id, principal)
            findings = repo.scan_findings(action_id) if action.action_type is ActionType.SCAN_ENDPOINT else None
            return action, findings

    def _operator_action(self, repo, action_id, principal):
        self._operator(repo, principal)
        action = repo.get(normalize_device_id(action_id))
        if action is None:
            raise ResponseNotFound("response action not found")
        return action

    def list_actions(
        self, principal: OperatorPrincipal, *, limit: int = 50, offset: int = 0,
        state: ExecutionState | None = None, device_id: UUID | None = None,
        action_type: ActionType | None = None,
    ) -> list[ResponseAction]:
        _page(limit, offset)
        filters = {
            name: value for name, value in (
                ("state", ExecutionState(state).value if state is not None else None),
                ("device_id", normalize_device_id(device_id) if device_id is not None else None),
                ("action_type", ActionType(action_type).value if action_type is not None else None),
            ) if value is not None
        }
        with self._transaction() as (_, repo):
            self._operator(repo, principal)
            return repo.list(limit, offset, **filters)

    def list_attempts(
        self, action_id: UUID, principal: OperatorPrincipal, *, limit: int = 50, offset: int = 0,
        include_adjudication: bool = False, include_reversal: bool = False,
    ) -> list[dict[str, Any]]:
        _page(limit, offset)
        with self._transaction() as (_, repo):
            reviewer = self._administrator(repo, principal)
            if (include_adjudication or include_reversal) and (type(principal.session_id) is not UUID or not repo.active_operator_session(
                reviewer, principal.session_id, SESSION_IDLE_SECONDS,
            )):
                raise ResponseForbidden("an active administrator session is required")
            original_action_id = None
            if include_reversal:
                action = repo.get(action_id)
                if action is None:
                    raise ResponseNotFound("response action not found")
                original_action_id = action.original_action_id
            elif not repo.action_exists(action_id):
                raise ResponseNotFound("response action not found")
            rows = repo.attempt_history(action_id, limit, offset, include_adjudication=include_adjudication)
            if original_action_id is not None:
                return [row | {"original_action_id": original_action_id} for row in rows]
            return rows

    def list_evidence_reviews(
        self, action_id: UUID, attempt_id: UUID, principal: OperatorPrincipal, *, limit: int = 50, offset: int = 0,
    ) -> list[dict[str, Any]]:
        _page(limit, offset)
        with self._transaction() as (_, repo):
            self._administrator(repo, principal)
            if not repo.action_exists(action_id):
                raise ResponseNotFound("response action not found")
            if not repo.attempt_exists(action_id, attempt_id):
                raise ResponseAttemptNotFound("response execution attempt not found")
            return repo.evidence_reviews(attempt_id, limit, offset)

    def record_evidence_review(
        self, action_id: UUID, attempt_id: UUID, principal: OperatorPrincipal, *, request_id: UUID,
        disposition: EvidenceDisposition, evidence_reference: UUID,
    ) -> dict[str, Any]:
        if (type(disposition) is not EvidenceDisposition
                or any(type(value) is not UUID or value.version != 4 for value in (request_id, evidence_reference))):
            raise ValueError("invalid execution evidence review")
        with self._transaction() as (_, repo):
            reviewer = self._administrator(repo, principal)
            action = self._reviewable_action(repo, action_id)
            attempt_state = repo.locked_attempt_state(action_id, attempt_id)
            if attempt_state is None:
                raise ResponseAttemptNotFound("response execution attempt not found")
            existing = repo.evidence_review_by_request(attempt_id, reviewer, request_id)
            if existing is not None:
                if (existing["disposition"], existing["evidence_reference"]) != (disposition.value, evidence_reference):
                    raise IdempotencyConflict("the idempotency key already identifies a different evidence review")
                return existing
            if action.execution_state is not ExecutionState.UNKNOWN or attempt_state != ExecutionState.UNKNOWN.value:
                raise ResponseConflict("evidence reviews require an unresolved execution attempt")
            now = repo.now()
            review_id = uuid4()
            review = repo.insert_evidence_review(
                review_id, attempt_id, reviewer, request_id, now, disposition, evidence_reference,
            )
            repo.append_audit(
                action, Actor.ADMINISTRATOR, reviewer, "execution_review_recorded", action.execution_state, now,
                attempt_id=attempt_id, audit_id=review_id,
            )
            return review

    def get_action_audit(
        self, action_id: UUID | str | None, principal: OperatorPrincipal, *, limit: int = 50, offset: int = 0,
        attempt_id: UUID | None = None,
    ) -> list[dict[str, Any]]:
        _page(limit, offset)
        with self._transaction() as (_, repo):
            self._administrator(repo, principal)
            identifier = normalize_device_id(action_id) if action_id is not None else None
            if identifier is not None and not repo.action_exists(identifier):
                raise ResponseNotFound("response action not found")
            if attempt_id is not None:
                if identifier is None:
                    raise ValueError("attempt audit requires an action identifier")
                if not repo.attempt_exists(identifier, attempt_id):
                    raise ResponseAttemptNotFound("response execution attempt not found")
                return repo.attempt_audit(identifier, attempt_id, limit, offset)
            return repo.action_audit(identifier, limit, offset)

    def get_policy_audit(
        self, principal: OperatorPrincipal, *, limit: int = 50, offset: int = 0,
    ) -> list[dict[str, Any]]:
        _page(limit, offset)
        with self._transaction() as (_, repo):
            self._administrator(repo, principal)
            return repo.policy_audit(limit, offset)

    def approve(self, action_id: UUID | str, principal: OperatorPrincipal, *, reason: str) -> ResponseAction:
        return self._review(action_id, principal, reason, ExecutionState.APPROVED)

    def reject(self, action_id: UUID | str, principal: OperatorPrincipal, *, reason: str) -> ResponseAction:
        return self._review(action_id, principal, reason, ExecutionState.REJECTED)

    def cancel(self, action_id: UUID | str, principal: OperatorPrincipal, *, reason: str) -> ResponseAction:
        return self._review(action_id, principal, reason, ExecutionState.CANCELLED)

    def _review(
        self, action_id: UUID | str, principal: OperatorPrincipal, reason: str, target: ExecutionState,
    ) -> ResponseAction:
        reason = _reason(reason)
        with self._transaction() as (_, repo):
            user_id, actor = self._operator(repo, principal)
            decision = target in {ExecutionState.APPROVED, ExecutionState.REJECTED}
            # Acquire operator -> policy -> action -> device -> evidence locks.
            # Policy updates take an exclusive lock on the same policy row.
            policy = self._current_policy(repo) if decision else None
            identifier = normalize_device_id(action_id)
            # Avoid locking an already overdue row that the expiry batch
            # needs to claim with SKIP LOCKED.
            action = repo.get(identifier, lock=True, require_open_deadline=True)
            if action is None:
                if repo.get(identifier) is None:
                    raise ResponseNotFound("response action not found")
                raise ResponseConflict("the execution deadline has elapsed")
            own_request = action.requested_by == user_id
            if actor is Actor.ANALYST and not decision and not own_request:
                raise ResponseForbidden("analysts may cancel only their own requests")
            if decision:
                self._authorize_review(repo, action, policy, target, actor, user_id)
            now = repo.now()
            if actor is Actor.ANALYST and decision:
                self._require_current_deadline(action, target, now)
            else:
                self._validate_transition(action, target, actor, now, own_request=own_request)
            if not decision:
                return self._stop_undelivered(repo, action, target, actor, user_id, now, reason=reason)
            result = repo.update_state(action, target, now)
            repo.insert_decision(
                action.action_id, target is ExecutionState.APPROVED, user_id, reason, now,
                actor=actor, policy_revision=policy.revision,
            )
            repo.append_audit(
                result, actor, user_id, target.value.lower(), action.execution_state, now,
                reason=None, policy_revision=policy.revision,
            )
            return result

    def _authorize_review(
        self, repo: ResponseRepository, action: ResponseAction, policy: ResponsePolicy,
        target: ExecutionState, actor: Actor, user_id: UUID,
    ) -> None:
        if action.execution_state is not ExecutionState.PENDING_APPROVAL:
            raise ResponseConflict("response action is not eligible for this transition")
        if actor is Actor.ADMINISTRATOR and target is ExecutionState.REJECTED:
            return
        if actor is Actor.ANALYST and action.requested_by == user_id:
            raise ResponseForbidden("analysts cannot review their own requests")
        try:
            device = self._active_device(repo, action.device_id)
            spec = validate_action(
                action.device_id, action.action_type, action.authorization_mode,
                action.parameters, duration_seconds=action.mitigation_duration_seconds,
            )
            spec = self._validated_spec(policy, spec, device)
            if spec.target_key != action.target_key or (
                action.is_recommendation and (action.incident_id is None or action.alert_id is None)
            ):
                raise ValueError
        except ValueError:
            raise ResponseForbidden("response action does not satisfy the current safety policy") from None
        if actor is Actor.ANALYST and not policy.permits_analyst_review(
            spec, device.criticality, action.execution_state, target, user_id, action.requested_by,
            incident_id=action.incident_id, alert_id=action.alert_id,
            trusted_non_destructive_scan_profiles=self._non_destructive_scan_profiles,
        ):
            raise ResponseForbidden("response action is outside delegated analyst scope")
        if not repo.evidence_matches(action.device_id, action.incident_id, action.alert_id):
            raise ResponseForbidden("response evidence does not match the target device")
        if actor is Actor.ANALYST and spec.action_type is ActionType.BLOCK_IP:
            try:
                _, source_ip = self._source_evidence(repo, spec, action.alert_id)
            except ValueError:
                raise ResponseForbidden("response evidence does not establish the target IP") from None
            if source_ip != spec.parameters.ip:
                raise ResponseForbidden("response evidence does not establish the target IP")

    @staticmethod
    def _require_current_deadline(
        action: ResponseAction, target: ExecutionState, now: datetime,
    ) -> None:
        if target is not ExecutionState.EXPIRED and now >= action.execution_deadline:
            raise ResponseConflict("the execution deadline has elapsed")

    @staticmethod
    def _validate_transition(
        action: ResponseAction, target: ExecutionState, actor: Actor, now: datetime,
        *, own_request: bool = False,
    ) -> None:
        ResponseService._require_current_deadline(action, target, now)
        try:
            transition_execution(action.execution_state, target, actor, own_request=own_request)
        except InvalidTransition:
            raise ResponseConflict("response action is not eligible for this transition") from None

    @staticmethod
    def _require_execution_approval(repo, action: ResponseAction) -> dict:
        approval = repo.execution_approval(action.action_id)
        if (approval is None or approval["decision"] != "approved"
                or approval["actor_type"] not in {"administrator", "analyst"}
                or approval["actor_user_id"] is None):
            raise ResponseForbidden("persisted operator approval is required")

        return approval

    @staticmethod
    def _require_approval_time(action: ResponseAction, approval: dict, now: datetime) -> None:
        if not action.created_at <= approval["decided_at"] <= now:
            raise ResponseForbidden("persisted operator approval time is invalid")

    def _validate_execution_authority(
        self, repo, action: ResponseAction, approval: dict, device: RegisteredDevice, policy: ResponsePolicy,
    ) -> ActionSpec:
        try:
            spec = validate_action(action.device_id, action.action_type, action.authorization_mode,
                                   action.parameters, duration_seconds=action.mitigation_duration_seconds)
            self._validated_spec(policy, spec, device)
            if spec.target_key != action.target_key or spec.parameters.model_dump() != action.parameters:
                raise ValueError
        except ValueError:
            raise ResponseForbidden("response action violates the current execution policy") from None
        if not repo.evidence_matches(action.device_id, action.incident_id, action.alert_id):
            raise ResponseForbidden("response evidence does not match the target device")
        analyst = approval["actor_type"] == "analyst"
        if analyst and (
            approval["authorization_policy_revision"] != policy.revision
            or not policy.permits_analyst_review(
                spec, device.criticality, ExecutionState.PENDING_APPROVAL, ExecutionState.APPROVED,
                approval["actor_user_id"], action.requested_by, incident_id=action.incident_id,
                alert_id=action.alert_id,
                trusted_non_destructive_scan_profiles=self._non_destructive_scan_profiles,
            )
        ):
            raise ResponseForbidden("delegated approval is outside the current execution policy")
        if spec.action_type is ActionType.BLOCK_IP and (analyst or action.is_recommendation):
            try:
                _, source_ip = self._source_evidence(repo, spec, action.alert_id)
                if source_ip != spec.parameters.ip:
                    raise ValueError
            except ValueError:
                raise ResponseForbidden("response evidence does not establish the target IP") from None
        return spec

    def queue(self, action_id: UUID | str) -> ResponseAction:
        with self._transaction() as (_, repo):
            # Same order as reservation and dispatch for the locks shared with queueing.
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, action_id)
            self._validate_transition(action, ExecutionState.QUEUED, Actor.SERVICE, repo.now())
            approval = self._require_execution_approval(repo, action)
            try:
                device = self._active_device(repo, action.device_id)
            except ValueError:
                raise ResponseForbidden("execution device is unavailable") from None
            self._validate_execution_authority(repo, action, approval, device, policy)
            now = repo.now()
            self._require_current_deadline(action, ExecutionState.QUEUED, now)
            self._require_approval_time(action, approval, now)
            result = repo.update_state(action, ExecutionState.QUEUED, now)
            repo.append_audit(result, Actor.SERVICE, None, "queued", action.execution_state, now)
            return result

    @staticmethod
    def _stop_undelivered(repo, action, target, actor, actor_id, now, *, reason=None):
        result = repo.update_state(action, target, now)
        event = target.value.lower()
        metadata = {"reason": reason} if reason is not None else {}
        if action.execution_state is ExecutionState.QUEUED:
            attempt_id = repo.abandon_reservation(action.action_id, now, f"action_{event}")
            if attempt_id is not None:
                metadata["attempt_id"] = attempt_id
        repo.append_audit(result, actor, actor_id, event, action.execution_state, now, **metadata)
        return result

    def expire_due(self, *, limit: int = 50) -> list[ResponseAction]:
        _page(limit)
        with self._transaction() as (_, repo):
            cutoff = repo.now()
            expired = []
            for action in repo.lock_due(cutoff, limit):
                expired.append(self._expire_undelivered(repo, action, cutoff))
            return expired

    def expire_action(self, action_id: UUID | str) -> ResponseAction:
        """Expire one locked action so worker records can commit independently."""
        with self._transaction() as (_, repo):
            action = self._reviewable_action(repo, action_id)
            return self._expire_undelivered(repo, action, repo.now())

    def _expire_undelivered(self, repo, action: ResponseAction, now: datetime) -> ResponseAction:
        if now < action.execution_deadline:
            raise ResponseConflict("the execution deadline has not elapsed")
        self._validate_transition(action, ExecutionState.EXPIRED, Actor.RECONCILER, now)
        return self._stop_undelivered(repo, action, ExecutionState.EXPIRED, Actor.RECONCILER, None, now)
