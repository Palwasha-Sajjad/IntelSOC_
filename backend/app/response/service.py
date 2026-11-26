"""Transactional response actions. This module is an internal service boundary.

RE-008 must construct OperatorPrincipal from the authenticated session, never
from a request body. The service reloads role and status from PostgreSQL.
Only trusted backend producers may submit recommendations or snapshots, and
only server configuration may construct a service with protected targets.
Queueing and expiry are internal operations.
"""

from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from typing import Any, Iterator
from uuid import UUID

import psycopg
from psycopg import Connection, IsolationLevel, errors
from psycopg.rows import dict_row

from app.core.config import get_postgres_config
from app.response.domain import (
    ActionType, Actor, AuthorizationMode, ExecutionState, InvalidTransition,
    ProcessParameters, ProtectedTargets, ROLLBACK_TYPES, executable_identity,
    initial_execution_state, normalize_device_id, transition_execution, validate_action,
)
from app.response.persistence import ActionInsert, ResponseAction, ResponseRepository


class ResponseForbidden(PermissionError):
    pass


class ResponseNotFound(LookupError):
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
class OperatorPrincipal:
    user_id: UUID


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
    if _has_reason_credential(value[line_start:start] + reason):
        raise ValueError("the reason must not contain authentication credentials")
    return reason


def _json(value: object) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as error:
        raise ValueError("response snapshots must contain valid JSON") from error


def _snapshot(value: Mapping[str, Any] | None) -> dict[str, Any]:
    serialized = _json(dict(value) if value is not None else {})
    if len(serialized) > 16384 or r"\u0000" in serialized:
        raise ValueError("response snapshot is too large or contains a null character")
    return json.loads(serialized)


def _page(limit: int, offset: int = 0) -> None:
    if type(limit) is not int or not 1 <= limit <= 100 or type(offset) is not int or not 0 <= offset <= 100_000:
        raise ValueError("limit must be 1 to 100 and offset must be 0 to 100000")


class ResponseService:
    def __init__(
        self, *, protected_targets: ProtectedTargets,
        policy_snapshot: Mapping[str, Any] | None = None,
        connect: Callable[[], Connection] = _connect,
    ) -> None:
        self._protected_targets = protected_targets
        self._policy = _snapshot(policy_snapshot)
        self._connect = connect

    @contextmanager
    def _transaction(self) -> Iterator[tuple[Connection, ResponseRepository]]:
        try:
            with self._connect() as connection:
                # A new statement must see the winning insert after a uniqueness wait.
                connection.isolation_level = IsolationLevel.READ_COMMITTED
                with connection.transaction(), connection.cursor(row_factory=dict_row) as cursor:
                    yield connection, ResponseRepository(cursor)
        except psycopg.Error:
            raise ResponseStorageError("response storage operation failed") from None

    @staticmethod
    def _operator(repo: ResponseRepository, principal: OperatorPrincipal) -> tuple[UUID, Actor]:
        if not isinstance(principal, OperatorPrincipal):
            raise ResponseForbidden("an authenticated response operator is required")
        user_id = normalize_device_id(principal.user_id)
        account = repo.operator(user_id)
        if account is None or account[1] != "active" or account[0] not in {"analyst", "administrator"}:
            raise ResponseForbidden("an active response operator is required")
        return user_id, Actor(account[0])

    @staticmethod
    def _reviewable_action(repo: ResponseRepository, action_id: UUID | str) -> ResponseAction:
        action = repo.get(normalize_device_id(action_id), lock=True)
        if action is None:
            raise ResponseNotFound("response action not found")
        return action

    def create_manual(
        self, request: ActionRequest, principal: OperatorPrincipal, *, directly_authorized: bool = False,
    ) -> ResponseAction:
        return self._create(request, principal, False, directly_authorized, {})

    def create_recommendation(
        self, request: ActionRequest, principal: OperatorPrincipal, *, evidence: Mapping[str, Any],
    ) -> ResponseAction:
        """Persist evidence from a trusted producer, attributed to an active operator."""
        return self._create(request, principal, True, False, _snapshot(evidence))

    def _create(
        self, request: ActionRequest, principal: OperatorPrincipal,
        recommendation: bool, directly_authorized: bool, evidence: dict[str, Any],
    ) -> ResponseAction:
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
        digest = sha256(_json({
            "device": str(spec.device_id), "incident": str(incident_id) if incident_id else None,
            "alert": str(alert_id) if alert_id else None, "action": spec.action_type.value,
            "parameters": parameters, "duration_seconds": spec.duration_seconds,
            "deadline": deadline.isoformat(), "reason": reason, "evidence": evidence,
            "directly_authorized": directly_authorized,
        }).encode()).hexdigest()

        with self._transaction() as (connection, repo):
            user_id, actor = self._operator(repo, principal)
            initiator = Actor.SERVICE if recommendation else actor
            try:
                state = initial_execution_state(
                    mode, initiator, action_type=spec.action_type, directly_authorized=directly_authorized,
                )
            except InvalidTransition:
                raise ResponseForbidden("response creation is not authorized") from None
            scope = f"response:create:{mode.value}:{user_id}"
            retry = self._retry(repo, scope, key, digest)
            if retry is not None:
                return retry

            device = repo.device(spec.device_id)
            if device is None or device[1] != "active" or device[0] not in {"linux", "windows"}:
                raise ValueError("an active registered endpoint is required")
            spec = validate_action(
                spec.device_id, spec.action_type, mode, spec.parameters.model_dump(),
                duration_seconds=spec.duration_seconds, protected=self._protected_targets,
            )
            if isinstance(spec.parameters, ProcessParameters) and (
                executable_identity(spec.parameters.executable)[0] != device[0]
            ):
                raise ValueError("the executable path does not match the device platform")
            if spec.action_type is ActionType.LOCK_USER:
                is_linux_account = spec.parameters.account_id.startswith("uid:")
                if is_linux_account != (device[0] == "linux"):
                    raise ValueError("the account identity does not match the device platform")
            if not repo.evidence_matches(spec.device_id, incident_id, alert_id):
                raise ValueError("incident and alert evidence must belong to the target device")
            now = repo.now()
            if deadline <= now:
                raise ResponseConflict("the execution deadline has elapsed")
            entry = ActionInsert(
                spec, user_id, incident_id, alert_id, state, reason, recommendation,
                scope, key, digest, now, deadline, evidence, self._policy,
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
                retry = self._retry(repo, scope, key, digest)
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
                repo.insert_decision(action.action_id, True, user_id, reason, decision_time)
                repo.append_audit(action, actor, user_id, "direct_authorization", None, decision_time)
            return action

    @staticmethod
    def _retry(repo: ResponseRepository, scope: str, key: str, digest: str) -> ResponseAction | None:
        found = repo.find_by_key(scope, key)
        if found is None:
            return None
        existing_digest, action = found
        if existing_digest != digest:
            raise IdempotencyConflict("the idempotency key already identifies a different request")
        return action

    def get_action(self, action_id: UUID | str) -> ResponseAction:
        with self._transaction() as (_, repo):
            action = repo.get(normalize_device_id(action_id))
            if action is None:
                raise ResponseNotFound("response action not found")
            return action

    def list_actions(self, *, limit: int = 50, offset: int = 0) -> list[ResponseAction]:
        _page(limit, offset)
        with self._transaction() as (_, repo):
            return repo.list(limit, offset)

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
            if target is not ExecutionState.CANCELLED and actor is not Actor.ADMINISTRATOR:
                raise ResponseForbidden("administrator authorization is required")
            action = self._reviewable_action(repo, action_id)
            if actor is Actor.ANALYST and action.requested_by != user_id:
                raise ResponseForbidden("analysts may cancel only their own requests")
            now = repo.now()
            self._validate_transition(action, target, actor, now, own_request=action.requested_by == user_id)
            result = repo.update_state(action, target, now)
            if target is not ExecutionState.CANCELLED:
                repo.insert_decision(action.action_id, target is ExecutionState.APPROVED, user_id, reason, now)
            repo.append_audit(
                result, actor, user_id, target.value.lower(), action.execution_state, now,
                reason=reason if target is ExecutionState.CANCELLED else None,
            )
            return result

    @staticmethod
    def _validate_transition(
        action: ResponseAction, target: ExecutionState, actor: Actor, now: datetime,
        *, own_request: bool = False,
    ) -> None:
        if target is not ExecutionState.EXPIRED and now >= action.execution_deadline:
            raise ResponseConflict("the execution deadline has elapsed")
        try:
            transition_execution(action.execution_state, target, actor, own_request=own_request)
        except InvalidTransition:
            raise ResponseConflict("response action is not eligible for this transition") from None

    def queue(self, action_id: UUID | str) -> ResponseAction:
        with self._transaction() as (_, repo):
            action = self._reviewable_action(repo, action_id)
            now = repo.now()
            self._validate_transition(action, ExecutionState.QUEUED, Actor.SERVICE, now)
            result = repo.update_state(action, ExecutionState.QUEUED, now)
            repo.append_audit(result, Actor.SERVICE, None, "queued", action.execution_state, now)
            return result

    def expire_due(self, *, limit: int = 50) -> list[ResponseAction]:
        _page(limit)
        with self._transaction() as (_, repo):
            cutoff = repo.now()
            expired = []
            for action in repo.lock_due(cutoff, limit):
                self._validate_transition(action, ExecutionState.EXPIRED, Actor.RECONCILER, cutoff)
                result = repo.update_state(action, ExecutionState.EXPIRED, cutoff)
                repo.append_audit(result, Actor.RECONCILER, None, "expired", action.execution_state, cutoff)
                expired.append(result)
            return expired
