"""Server-side persistence and authorization for approved, single-use SSH jobs."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from hmac import compare_digest
from pathlib import Path
import re
from time import monotonic
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from app.response.domain import (
    ROLLBACK_TYPES, ActionSpec, ActionType, Actor, AuthorizationMode, ExecutionState,
    normalize_device_id, transition_execution,
)
from app.response.persistence import ResponseAction, ResponseRepository
from app.response.service import (
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseService, _reason, response_transaction,
)
from app.response.ssh_transport import WindowsSSHTarget, decode_public_key, public_key_fingerprint
from app.services.auth_session_service import SESSION_IDLE_SECONDS


CLAIM_LIMIT = timedelta(seconds=120)
DEFINITIVE_OUTCOMES = {
    ExecutionState.SUCCEEDED: "postcondition_verified",
    ExecutionState.NO_OP: "already_satisfied",
    ExecutionState.FAILED: "execution_failed",
}


@dataclass(frozen=True)
class SSHConfiguration:
    host: str
    port: int
    username: str
    expected_hostname: str
    expected_sid: str
    host_public_key: str
    host_fingerprint: str
    identity_ref: str
    enabled: bool = False

    def __post_init__(self) -> None:
        if (type(self.enabled) is not bool
                or type(self.identity_ref) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,47}", self.identity_ref)
                or type(self.expected_sid) is not str
                or not re.fullmatch(r"S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}", self.expected_sid)):
            raise ValueError("invalid SSH device configuration")
        if any(int(part) > 2**32 - 1 for part in self.expected_sid.split("-")[4:]):
            raise ValueError("invalid Windows account SID")
        if type(self.host_public_key) is not str or len(self.host_public_key) != 80 or not self.host_public_key.isascii():
            raise ValueError("a canonical Ed25519 public host key is required")
        self.target(Path("."))
        key, raw = decode_public_key(self.host_public_key.encode("ascii"))
        if key.decode("ascii") != self.host_public_key or not compare_digest(
            self.host_fingerprint, public_key_fingerprint(raw),
        ):
            raise ValueError("SSH public host key does not match its pin")

    def target(self, identity_public_key: Path) -> WindowsSSHTarget:
        return WindowsSSHTarget(
            self.host, self.port, self.username, self.expected_hostname,
            self.host_public_key.encode("ascii"), self.host_fingerprint, identity_public_key,
        )


@dataclass(frozen=True)
class SSHDevice:
    device_id: UUID
    configuration: SSHConfiguration
    revision: int


@dataclass(frozen=True)
class SSHJob:
    job_id: UUID
    action_id: UUID
    device_id: UUID
    config_revision: int
    state: str
    owner_id: UUID | None
    claimed_at: datetime | None
    claim_expires_at: datetime | None
    outcome_code: str | None
    evidence_id: UUID | None
    reconciled_at: datetime | None
    execution_scope_digest: str | None

    @classmethod
    def from_row(cls, row: dict) -> "SSHJob":
        return cls(**{name: row[name] for name in cls.__dataclass_fields__})


@dataclass(frozen=True)
class SSHClaim:
    job: SSHJob
    device: SSHDevice
    spec: ActionSpec


class SSHRepository(ResponseRepository):
    def configuration(self, device_id: UUID) -> SSHDevice | None:
        row = self._one("SELECT * FROM public.response_ssh_devices WHERE device_id=%s", (device_id,))
        if row is None:
            return None
        config = SSHConfiguration(**{name: row[name] for name in SSHConfiguration.__dataclass_fields__})
        return SSHDevice(device_id, config, row["revision"])

    def save_configuration(self, device: SSHDevice, actor: UUID, now: datetime) -> None:
        config = device.configuration
        self.cursor.execute("""
            INSERT INTO public.response_ssh_devices
                (device_id, host, port, username, expected_hostname, expected_sid, host_public_key,
                 host_fingerprint, identity_ref, enabled, revision, updated_by, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON CONFLICT (device_id) DO UPDATE SET
                host=EXCLUDED.host, port=EXCLUDED.port, username=EXCLUDED.username,
                expected_hostname=EXCLUDED.expected_hostname, expected_sid=EXCLUDED.expected_sid,
                host_public_key=EXCLUDED.host_public_key, host_fingerprint=EXCLUDED.host_fingerprint,
                identity_ref=EXCLUDED.identity_ref, enabled=EXCLUDED.enabled, revision=EXCLUDED.revision,
                updated_by=EXCLUDED.updated_by, updated_at=EXCLUDED.updated_at
            """, (
            device.device_id, config.host, config.port, config.username, config.expected_hostname, config.expected_sid,
            config.host_public_key, config.host_fingerprint, config.identity_ref, config.enabled, device.revision, actor, now,
        ))
        self.cursor.execute("""
            INSERT INTO public.auth_audit_logs
                (audit_id, actor_user_id, event_type, outcome, details, created_at)
            VALUES (%s,%s,'response_ssh_configuration_updated','success',%s,%s)
            """, (uuid4(), actor, Jsonb({
            "device_id": str(device.device_id), "revision": device.revision, "enabled": config.enabled,
        }), now))

    def ssh_job(self, action_id: UUID) -> SSHJob | None:
        row = self._one("SELECT * FROM public.response_ssh_jobs WHERE action_id=%s", (action_id,))
        return SSHJob.from_row(row) if row is not None else None

    def has_legacy_history(self, action_id: UUID) -> bool:
        return self._one("""
            SELECT 1 FROM public.response_execution_attempts WHERE action_id=%s LIMIT 1
            """, (action_id,)) is not None

    def has_unresolved_device_work(self, device_id: UUID) -> bool:
        return self._one("""
            SELECT EXISTS (
                SELECT 1 FROM public.response_execution_attempts WHERE device_id=%s
                  AND state IN ('RESERVED','DISPATCHED','EXECUTING','UNKNOWN')
                UNION ALL
                SELECT 1 FROM public.response_ssh_jobs WHERE device_id=%s
                  AND (state='CLAIMED' OR (state='UNKNOWN' AND reconciled_at IS NULL))
            ) AS busy
            """, (device_id, device_id))["busy"]

    def enqueue(self, action_id: UUID, device: SSHDevice, actor: UUID, now: datetime, scope_digest: str | None) -> SSHJob:
        return SSHJob.from_row(self._one("""
            INSERT INTO public.response_ssh_jobs
                (job_id, action_id, device_id, config_revision, queued_by, queued_at, execution_scope_digest)
            VALUES (%s,%s,%s,%s,%s,%s,%s) RETURNING *
            """, (uuid4(), action_id, device.device_id, device.revision, actor, now, scope_digest)))

    def claim(self, job: SSHJob, owner: UUID, now: datetime, expires_at: datetime) -> SSHJob:
        return SSHJob.from_row(self._one("""
            UPDATE public.response_ssh_jobs SET state='CLAIMED', owner_id=%s, claimed_at=%s, claim_expires_at=%s
            WHERE job_id=%s AND state='QUEUED' RETURNING *
            """, (owner, now, expires_at, job.job_id)))

    def finish(self, job: SSHJob, state: str, outcome: str, now: datetime, evidence_id: UUID | None) -> SSHJob:
        return SSHJob.from_row(self._one("""
            UPDATE public.response_ssh_jobs SET state=%s, finished_at=%s, outcome_code=%s, evidence_id=%s
            WHERE job_id=%s AND state=%s AND owner_id IS NOT DISTINCT FROM %s RETURNING *
            """, (state, now, outcome, evidence_id, job.job_id, job.state, job.owner_id)))


class SSHExecutionService(ResponseService):
    @contextmanager
    def _transaction(self):
        with response_transaction(self._connect, SSHRepository) as (connection, repo):
            repo.cursor.execute("SET LOCAL lock_timeout = '5s'")
            repo.cursor.execute("SET LOCAL statement_timeout = '10s'")
            yield connection, repo

    def configure(self, principal, device_id: UUID, configuration: SSHConfiguration, *, expected_revision: int) -> SSHDevice:
        identifier = normalize_device_id(device_id)
        with self._transaction() as (_, repo):
            actor = self._administrator(repo, principal)
            self._windows_device(repo, identifier, exclusive=True)
            current = repo.configuration(identifier)
            if type(expected_revision) is not int or expected_revision != (current.revision if current else 0):
                raise ResponseConflict("the SSH device configuration revision has changed")
            if type(configuration) is not SSHConfiguration:
                raise ValueError("invalid SSH device configuration")
            if repo._one("""
                SELECT 1 FROM public.response_ssh_jobs WHERE device_id=%s
                  AND (state='CLAIMED' OR (state='UNKNOWN' AND reconciled_at IS NULL))
                """, (identifier,)) is not None:
                raise ResponseConflict("unresolved SSH work pins the current configuration")
            updated = SSHDevice(identifier, configuration, expected_revision + 1)
            repo.save_configuration(updated, actor, repo.now())
            return updated

    @staticmethod
    def _windows_device(repo, identifier, *, exclusive: bool):
        device = repo.device(identifier, exclusive=exclusive)
        if device is None:
            raise ResponseNotFound("registered SSH device not found")
        if device.platform != "windows" or device.status != "active":
            raise ResponseForbidden("an active Windows device is required")
        return device

    def probe_configuration(self, device_id: UUID) -> SSHDevice:
        identifier = normalize_device_id(device_id)
        with self._transaction() as (_, repo):
            self._windows_device(repo, identifier, exclusive=False)
            device = repo.configuration(identifier)
            if device is None:
                raise ResponseNotFound("SSH configuration not found")
            return device

    def _authority(self, repo, action, device, policy, expected_state):
        if (action.execution_state is not expected_state or action.authorization_mode is AuthorizationMode.AUTOMATIC
                or action.action_type in ROLLBACK_TYPES.values() or action.action_type is ActionType.ISOLATE_HOST):
            raise ResponseForbidden("the action is not eligible for the SSH execution path")
        approval = self._require_execution_approval(repo, action)
        spec = self._validate_execution_authority(repo, action, approval, device, policy)
        now = repo.now()
        self._require_current_deadline(action, ExecutionState.EXECUTING, now)
        self._require_approval_time(action, approval, now)
        return spec, now

    def _enqueue(self, principal, action_id: UUID, supported: frozenset[ActionType], *, scope=None) -> SSHJob:
        with self._transaction() as (_, repo):
            actor = self._administrator(repo, principal)
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, action_id)
            if action.action_type not in supported:
                raise ResponseForbidden("SSH action handler and independent verifier are unavailable")
            device = self._windows_device(repo, action.device_id, exclusive=True)
            configured = repo.configuration(action.device_id)
            if configured is None or not configured.configuration.enabled:
                raise ResponseForbidden("SSH execution is not enabled for the device")
            spec, now = self._authority(repo, action, device, policy, ExecutionState.QUEUED)
            if scope is not None:
                scope.require_action(spec)
            if repo.has_legacy_history(action.action_id) or repo.ssh_job(action.action_id) is not None:
                raise ResponseConflict("the action already has an execution assignment or history")
            job = repo.enqueue(action.action_id, configured, actor, now, scope.digest if scope else None)
            repo.append_audit(action, Actor.ADMINISTRATOR, actor, "ssh_execution_queued", action.execution_state,
                              now, attempt_id=job.job_id)
            return job

    def _claim(self, supported: frozenset[ActionType], owner: UUID, *, action_id=None, scope=None) -> SSHClaim | None:
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            row = repo._one("""
                SELECT a.* FROM public.response_ssh_jobs AS job
                JOIN public.response_actions AS a ON a.action_id=job.action_id
                WHERE job.state='QUEUED' AND a.action_type=ANY(%s)
                  AND (%s::uuid IS NULL OR a.action_id=%s::uuid)
                  AND (%s::uuid IS NULL OR a.device_id=%s::uuid)
                  AND NOT EXISTS (SELECT 1 FROM public.response_ssh_jobs AS busy
                                  WHERE busy.device_id=job.device_id AND (busy.state='CLAIMED'
                                    OR (busy.state='UNKNOWN' AND busy.reconciled_at IS NULL)))
                  AND NOT EXISTS (SELECT 1 FROM public.response_execution_attempts AS busy
                                  WHERE busy.device_id=job.device_id
                                    AND busy.state IN ('RESERVED','DISPATCHED','EXECUTING','UNKNOWN'))
                ORDER BY job.queued_at, job.job_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
                """, ([action.value for action in supported], action_id, action_id,
                      scope.device_id if scope else None, scope.device_id if scope else None))
            if row is None:
                return None
            action = ResponseAction.from_row(row)
            job = repo.ssh_job(action.action_id)
            if job.state != "QUEUED":
                return None
            try:
                device = self._windows_device(repo, action.device_id, exclusive=True)
                configured = repo.configuration(action.device_id)
                if (configured is None or not configured.configuration.enabled
                        or job.execution_scope_digest != (scope.digest if scope else None)
                        or configured.revision != job.config_revision or repo.has_legacy_history(action.action_id)):
                    raise ResponseConflict("the SSH assignment is no longer eligible")
                spec, now = self._authority(repo, action, device, policy, ExecutionState.QUEUED)
                if scope is not None:
                    scope.require_action(spec)
            except (ResponseConflict, ResponseForbidden, ResponseNotFound, ValueError):
                now = repo.now()
                repo.finish(job, "DENIED", "ineligible", now, None)
                repo.append_audit(action, Actor.SERVICE, None, "ssh_execution_ineligible", action.execution_state,
                                  now, attempt_id=job.job_id)
                return None
            if repo.has_unresolved_device_work(action.device_id):
                return None
            expires_at = min(action.execution_deadline, now + CLAIM_LIMIT)
            job = repo.claim(job, owner, now, expires_at)
            self._transition(repo, action, job, ExecutionState.EXECUTING, "ssh_execution_claimed", now)
            return SSHClaim(job, configured, spec)

    @staticmethod
    def _transition(repo, action, job, target, event, now):
        actor = Actor.RECONCILER if target is ExecutionState.UNKNOWN else Actor.SERVICE
        transition_execution(action.execution_state, target, actor, verified=target in DEFINITIVE_OUTCOMES)
        updated = repo.update_state(action, target, now)
        repo.append_audit(updated, actor, None, event, action.execution_state, now, attempt_id=job.job_id)

    def _may_start(self, claim: SSHClaim) -> bool:
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, claim.job.action_id)
            if repo.ssh_job(action.action_id) != claim.job:
                return False
            try:
                device = self._windows_device(repo, action.device_id, exclusive=False)
                _, now = self._authority(repo, action, device, policy, ExecutionState.EXECUTING)
            except (ResponseConflict, ResponseForbidden, ResponseNotFound):
                return False
            return claim.job.claimed_at <= now < claim.job.claim_expires_at

    def _finish(self, claim: SSHClaim, state: ExecutionState, code: str, evidence_id: UUID | None = None) -> SSHJob:
        with self._transaction() as (_, repo):
            action = self._reviewable_action(repo, claim.job.action_id)
            job = repo.ssh_job(action.action_id)
            if job != claim.job:
                if job is not None and job.job_id == claim.job.job_id and job.state == "UNKNOWN":
                    return job
                raise ResponseConflict("SSH execution claim no longer matches")
            now = repo.now()
            if now < job.claimed_at or now >= job.claim_expires_at:
                state, code, evidence_id = ExecutionState.UNKNOWN, "claim_expired", None
            stored = "DENIED" if code in {"preflight_denied", "identity_mismatch"} else state.value
            return self._finish_locked(repo, action, job, state, stored, code, max(now, job.claimed_at), evidence_id)

    def _finish_locked(self, repo, action, job, state, stored, code, now, evidence_id):
        result = repo.finish(job, stored, code, now, evidence_id)
        self._transition(repo, action, job, state, "ssh_execution_" + code, now)
        return result

    def reconcile_expired(self, *, action_id=None) -> SSHJob | None:
        with self._transaction() as (_, repo):
            row = repo._one("""
                SELECT a.* FROM public.response_ssh_jobs AS job
                JOIN public.response_actions AS a ON a.action_id=job.action_id
                WHERE job.state='CLAIMED' AND job.claim_expires_at<=clock_timestamp()
                  AND (%s::uuid IS NULL OR a.action_id=%s::uuid)
                ORDER BY job.claim_expires_at, job.job_id LIMIT 1 FOR UPDATE OF a SKIP LOCKED
                """, (action_id, action_id))
            if row is None:
                return None
            action = ResponseAction.from_row(row)
            job = repo.ssh_job(action.action_id)
            now = repo.now()
            if job.state != "CLAIMED" or now < job.claim_expires_at:
                return None
            return self._finish_locked(repo, action, job, ExecutionState.UNKNOWN, "UNKNOWN", "claim_expired", now, None)

    def reconcile_quiescent_process(self, principal, action_id: UUID, job_id: UUID, reason: str, scope, observe) -> SSHJob:
        note = _reason(reason)
        with self._transaction() as (_, repo):
            reviewer = self._require_reviewer(repo, principal)
            _, claim = self._reconciliation_claim(repo, action_id, job_id, scope)
        try:
            observed = observe(claim)
        except (OSError, ValueError, TimeoutError):
            raise ResponseConflict("independent SSH quiescence evidence is unavailable") from None
        checked = monotonic()
        if observed is not True:
            raise ResponseConflict("independent SSH quiescence evidence was not established")
        with self._transaction() as (_, repo):
            if self._require_reviewer(repo, principal) != reviewer:
                raise ResponseForbidden("SSH reconciliation requires an active administrator session")
            action, current = self._reconciliation_claim(repo, action_id, job_id, scope)
            now = repo.now()
            if current != claim or monotonic() - checked >= 15:
                raise ResponseConflict("SSH reconciliation evidence expired or changed")
            row = repo._one("""
                UPDATE public.response_ssh_jobs
                SET reconciled_at=%s, reconciled_by=%s, reconciliation_observation='claim_quiescent_target_absent'
                WHERE job_id=%s AND state='UNKNOWN' AND reconciled_at IS NULL RETURNING *
                """, (now, reviewer, job_id))
            repo.append_audit(action, Actor.ADMINISTRATOR, reviewer, "ssh_execution_quiescence_reviewed",
                              action.execution_state, now, reason=note, attempt_id=job_id)
            return SSHJob.from_row(row)

    def _require_reviewer(self, repo, principal):
        reviewer = self._administrator(repo, principal)
        if principal.session_id is None or not repo.active_operator_session(
            reviewer, principal.session_id, SESSION_IDLE_SECONDS,
        ):
            raise ResponseForbidden("SSH reconciliation requires an active administrator session")
        return reviewer

    def _reconciliation_claim(self, repo, action_id, job_id, scope):
        action = self._reviewable_action(repo, action_id)
        self._windows_device(repo, action.device_id, exclusive=True)
        job = repo.ssh_job(action.action_id)
        device = repo.configuration(action.device_id)
        if (job is None or job.job_id != job_id or job.state != "UNKNOWN" or job.reconciled_at is not None
                or action.execution_state is not ExecutionState.UNKNOWN or job.execution_scope_digest != scope.digest
                or device is None or device.revision != job.config_revision or repo.now() < job.claim_expires_at):
            raise ResponseConflict("the SSH job is not eligible for quiescence review")
        from app.response.domain import validate_action

        spec = validate_action(action.device_id, action.action_type, action.authorization_mode, action.parameters)
        if spec.target_key != action.target_key:
            raise ResponseConflict("the stored process identity does not match")
        scope.require_action(spec)
        return action, SSHClaim(job, device, spec)
