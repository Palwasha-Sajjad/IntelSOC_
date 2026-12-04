"""Server-side persistence and authorization for approved, single-use SSH jobs."""

from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_network
import logging
from pathlib import Path
import re
from time import monotonic
from uuid import UUID, uuid4

from psycopg.types.json import Jsonb

from app.response.domain import (
    ROLLBACK_TYPES, ActionSpec, ActionType, Actor, AuthorizationMode, ExecutionState, ProtectedTargets,
    canonical_ip, normalize_device_id, transition_execution, validate_action,
)
from app.response.persistence import ActionInsert, ResponseAction, ResponseRepository
from app.response.scan_findings import ScanFindings
from app.response.service import (
    ResponseConflict, ResponseForbidden, ResponseNotFound, ResponseService, _reason, response_transaction,
)
from app.response.ssh_transport import WindowsSSHTarget, decode_public_key, public_key_fingerprint
from app.response.ssh_windows_mitigation import (
    ACCOUNT_ACTIONS, DOMAIN_ACTIONS, IP_ACTIONS, MITIGATION_SCOPES, WindowsAccountAcceptance,
    WindowsDomainAcceptance, WindowsIPAcceptance, WindowsMitigationPlan,
)
from app.response.ssh_windows_scan import WindowsDefenderAcceptance
from app.services.auth_session_service import SESSION_IDLE_SECONDS


CLAIM_LIMIT = timedelta(seconds=120)
# These ranges identify the management transport. They are not mitigation target exclusions.
_TAILSCALE_NETWORKS = tuple(ip_network(value) for value in ("100.64.0.0/10", "fd7a:115c:a1e0::/48"))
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
    plan: WindowsMitigationPlan | None = None
    original_job_id: UUID | None = None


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

    @staticmethod
    def _require_ip_management_path(repo, configured, policy, spec, scope, approval):
        endpoints = (policy.settings.protected_management_endpoints, policy.settings.protected_recovery_endpoints)
        host = configured.configuration.host
        names = (host, *(name for endpoint in endpoints for name in endpoint.domains))
        networks = tuple(ip_network(value) for endpoint in endpoints for value in endpoint.networks)
        try:
            networks += (ip_network(canonical_ip(host)),)
        except ValueError:
            pass  # A configured DNS name is checked below.
        portable = (any(name.lower().rstrip(".").endswith(".ts.net") for name in names)
                    or any(network.version == overlay.version and network.subnet_of(overlay)
                           for network in networks for overlay in _TAILSCALE_NETWORKS))
        if not portable:
            return
        if (type(scope) is WindowsIPAcceptance and spec.mode is AuthorizationMode.MANUAL
                and approval["actor_type"] == "administrator"):
            info = repo.cursor.connection.info
            if (info.host == info.hostaddr == "127.0.0.1" and info.port == 25433
                    and info.dbname == "intelsoc_response_acceptance"):
                scope.require_action(spec)
                return
        # Portable full blocks rely on the isolated operator verifying a disposable
        # peer outside the current path. A route snapshot cannot cover future changes.
        logging.getLogger(__name__).warning("SSH block_ip device=%s reason=portable_acceptance_required",
                                           configured.device_id)
        raise ResponseForbidden("portable IP blocking requires isolated manual administrator acceptance")

    def _authority(self, repo, action, device, policy, expected_state, scope=None, *, configured):
        if (action.execution_state is not expected_state or action.authorization_mode is AuthorizationMode.AUTOMATIC
                or (action.action_type in ROLLBACK_TYPES.values() and (
                    (action.action_type, type(scope)) not in {
                        (ActionType.UNBLOCK_IP, WindowsIPAcceptance),
                        (ActionType.UNSINKHOLE_DOMAIN, WindowsDomainAcceptance),
                        (ActionType.UNLOCK_USER, WindowsAccountAcceptance),
                    }
                )) or action.action_type is ActionType.ISOLATE_HOST):
            raise ResponseForbidden("the action is not eligible for the SSH execution path")
        approval = self._require_execution_approval(repo, action)
        if action.action_type in {ActionType.UNBLOCK_IP, ActionType.UNSINKHOLE_DOMAIN, ActionType.UNLOCK_USER}:
            if (approval["actor_type"] != "administrator"
                    or "administrator" not in policy.settings.rollback_roles(action.action_type)
                    or device.criticality not in policy.settings.allowed_device_criticalities):
                raise ResponseForbidden("SSH reversal approval is unavailable")
            spec = validate_action(action.device_id, action.action_type, action.authorization_mode, action.parameters)
            if spec.target_key != action.target_key:
                raise ResponseForbidden("SSH reversal target changed")
        else:
            spec = self._validate_execution_authority(repo, action, approval, device, policy)
        if spec.action_type is ActionType.BLOCK_IP:
            self._require_ip_management_path(repo, configured, policy, spec, scope, approval)
        now = repo.now()
        self._require_current_deadline(action, ExecutionState.EXECUTING, now)
        self._require_approval_time(action, approval, now)
        return spec, now

    def _mitigation_plan(self, repo, action, spec, policy, configured, scope):
        if type(scope) not in MITIGATION_SCOPES:
            return None, None
        scope.require_action(spec)
        if type(scope) is WindowsAccountAcceptance:
            ssh_sid = configured.configuration.expected_sid
            if scope.sid == ssh_sid or scope.sid.rsplit("-", 1)[0] != ssh_sid.rsplit("-", 1)[0]:
                raise ResponseForbidden("SSH account SID is protected or nonlocal")
        endpoints = policy.settings.protected_management_endpoints
        recovery = policy.settings.protected_recovery_endpoints
        management = ProtectedTargets(networks=tuple(ip_network(entry) for entry in endpoints.networks + recovery.networks),
                                      domains=frozenset(endpoints.domains + recovery.domains))
        protected = policy.settings.protected_targets(self._protected_targets)
        if spec.action_type in {ActionType.BLOCK_IP, ActionType.SINKHOLE_DOMAIN, ActionType.LOCK_USER}:
            return WindowsMitigationPlan(action.action_id, spec, spec, protected, management), None
        original = action if action.action_type in ROLLBACK_TYPES else repo.get(action.original_action_id)
        if original is None or original.device_id != action.device_id or original.execution_state is not ExecutionState.SUCCEEDED:
            raise ResponseForbidden("verified SSH original action is unavailable")
        job = repo.ssh_job(original.action_id)
        if (job is None or job.state != "SUCCEEDED" or job.evidence_id is None
                or job.outcome_code != "postcondition_verified" or job.execution_scope_digest != scope.digest
                or job.config_revision != configured.revision):
            raise ResponseForbidden("verified SSH original job is unavailable")
        prior = validate_action(original.device_id, original.action_type, original.authorization_mode, original.parameters,
                                duration_seconds=original.mitigation_duration_seconds)
        if prior.target_key != original.target_key:
            raise ResponseForbidden("original SSH target changed")
        return WindowsMitigationPlan(original.action_id, prior, spec, protected, management), job.job_id

    def prepare_ip_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str, scope, observe=None) -> SSHJob:
        return self._prepare_reversal(principal, original_id, job_id, reason, scope, ActionType.BLOCK_IP, observe)

    def prepare_domain_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str, scope, observe=None) -> SSHJob:
        return self._prepare_reversal(principal, original_id, job_id, reason, scope, ActionType.SINKHOLE_DOMAIN, observe)

    def prepare_account_reversal(self, principal, original_id: UUID, job_id: UUID, reason: str, scope, observe=None) -> SSHJob:
        return self._prepare_reversal(principal, original_id, job_id, reason, scope, ActionType.LOCK_USER, observe)

    def _reversal_context(self, repo, principal, original_id, job_id, scope, primary):
        actor = self._require_reviewer(repo, principal)
        policy = self._current_policy(repo)
        original = self._reviewable_action(repo, original_id)
        device = self._windows_device(repo, original.device_id, exclusive=True)
        config = repo.configuration(original.device_id)
        reversal_type = ROLLBACK_TYPES[primary]
        if (original.action_type is not primary or config is None or not config.configuration.enabled
                or "administrator" not in policy.settings.rollback_roles(reversal_type)
                or device.criticality not in policy.settings.allowed_device_criticalities):
            raise ResponseForbidden("SSH reversal is denied")
        reversal = validate_action(original.device_id, reversal_type, AuthorizationMode.MANUAL, original.parameters)
        plan, owner = self._mitigation_plan(repo, original, reversal, policy, config, scope)
        if owner != job_id:
            raise ResponseForbidden("SSH reversal does not match the verified job")
        if repo.has_unresolved_device_work(original.device_id):
            raise ResponseConflict("SSH device work is unresolved")
        rows = repo.cursor.execute("""
            SELECT a.execution_state AS action_state, a.action_type, a.authorization_mode, a.target_key,
                   NOT EXISTS (SELECT 1 FROM public.response_execution_attempts WHERE action_id=a.action_id) AS ssh_only,
                   j.*
            FROM public.response_actions a LEFT JOIN public.response_ssh_jobs j USING (action_id)
            WHERE a.original_action_id=%s
            ORDER BY j.claimed_at, j.job_id
            """, (original_id,)).fetchall()
        now = repo.now()
        prior = []
        for row in rows:
            if (row["action_state"] != ExecutionState.FAILED.value or row["action_type"] != reversal_type.value
                    or row["authorization_mode"] != AuthorizationMode.MANUAL.value or row["target_key"] != reversal.target_key
                    or not row["ssh_only"] or row["device_id"] != original.device_id
                    or row["state"] != "DENIED" or row["outcome_code"] != "preflight_denied"
                    or row["evidence_id"] is not None or row["config_revision"] != config.revision
                    or row["execution_scope_digest"] != scope.digest or row["claim_expires_at"] is None
                    or row["claim_expires_at"] > now):
                raise ResponseConflict("Existing SSH reversal is not eligible for recovery")
            prior.append(SSHJob.from_row(row))
        claim = SSHClaim(repo.ssh_job(original_id), config, plan.original, replace(plan, requested=plan.original))
        return actor, policy, reversal, claim, tuple(prior)

    def _prepare_reversal(self, principal, original_id, job_id, reason, scope, primary, observe) -> SSHJob:
        expected_scope = {
            ActionType.BLOCK_IP: WindowsIPAcceptance,
            ActionType.SINKHOLE_DOMAIN: WindowsDomainAcceptance,
            ActionType.LOCK_USER: WindowsAccountAcceptance,
        }[primary]
        if type(scope) is not expected_scope:
            raise ResponseForbidden("SSH reversal is unavailable")
        note = _reason(reason)
        with self._transaction() as (_, repo):
            context = self._reversal_context(repo, principal, original_id, job_id, scope, primary)
            _, _, _, claim, prior = context
            if not prior:
                return self._queue_reversal(repo, context, original_id, note)
        # Earlier attempts already passed the same marker check before the next one was queued.
        # The expired cutoff and the native writer lock exclude a delayed write by the latest attempt.
        if observe is None:
            raise ResponseConflict("Independent SSH reversal recovery evidence is unavailable")
        try:
            verified = observe(claim, prior[-1].job_id)
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            verified = False
        checked = monotonic()
        if verified is not True:
            raise ResponseConflict("Independent SSH reversal recovery evidence is unavailable")
        with self._transaction() as (_, repo):
            current = self._reversal_context(repo, principal, original_id, job_id, scope, primary)
            if current != context or monotonic() - checked >= 15:
                raise ResponseConflict("SSH reversal recovery evidence expired or changed")
            return self._queue_reversal(repo, current, original_id, note)

    @staticmethod
    def _queue_reversal(repo, context, original_id, note):
        actor, policy, reversal, claim, prior = context
        previous_job = prior[-1].job_id if prior else None
        key = previous_job or claim.job.job_id
        now = repo.now()
        digest = sha256(f"{original_id}:{key}".encode("ascii")).hexdigest()
        action = repo.insert_action(ActionInsert(reversal, actor, None, None, ExecutionState.APPROVED, note, False,
            f"ssh-reversal:{original_id}", str(key), digest, now, now + timedelta(minutes=5), {},
            policy.snapshot(), original_action_id=original_id))
        repo.insert_decision(action.action_id, True, actor, note, now, actor=Actor.ADMINISTRATOR,
                             policy_revision=policy.revision)
        repo.append_audit(action, Actor.ADMINISTRATOR, actor, "approved", None, now, policy_revision=policy.revision)
        if previous_job is not None:
            repo.append_audit(action, Actor.ADMINISTRATOR, actor, "ssh_reversal_recovery_approved", None, now,
                              policy_revision=policy.revision, attempt_id=previous_job, reason=note)
        queued = repo.update_state(action, ExecutionState.QUEUED, now)
        job = repo.enqueue(queued.action_id, claim.device, actor, now, claim.job.execution_scope_digest)
        repo.append_audit(queued, Actor.ADMINISTRATOR, actor, "ssh_execution_queued", action.execution_state,
                          now, attempt_id=job.job_id)
        return job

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
            spec, now = self._authority(repo, action, device, policy, ExecutionState.QUEUED, scope,
                                        configured=configured)
            if scope is not None:
                scope.require_action(spec)
            self._mitigation_plan(repo, action, spec, policy, configured, scope)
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
                spec, now = self._authority(repo, action, device, policy, ExecutionState.QUEUED, scope,
                                            configured=configured)
                if scope is not None:
                    scope.require_action(spec)
                plan, original_job = self._mitigation_plan(repo, action, spec, policy, configured, scope)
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
            return SSHClaim(job, configured, spec, plan, original_job)

    @staticmethod
    def _transition(repo, action, job, target, event, now, **metadata):
        actor = Actor.RECONCILER if target is ExecutionState.UNKNOWN else Actor.SERVICE
        transition_execution(action.execution_state, target, actor, verified=target in DEFINITIVE_OUTCOMES)
        updated = repo.update_state(action, target, now)
        repo.append_audit(updated, actor, None, event, action.execution_state, now, attempt_id=job.job_id, **metadata)

    def _may_start(self, claim: SSHClaim, scope=None) -> bool:
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action = self._reviewable_action(repo, claim.job.action_id)
            if repo.ssh_job(action.action_id) != claim.job:
                return False
            try:
                device = self._windows_device(repo, action.device_id, exclusive=False)
                if claim.spec.action_type is ActionType.BLOCK_IP and repo.configuration(action.device_id) != claim.device:
                    return False
                spec, now = self._authority(repo, action, device, policy, ExecutionState.EXECUTING, scope,
                                            configured=claim.device)
                if spec.action_type is ActionType.SCAN_ENDPOINT and scope is not None:
                    scope.require_action(spec)
                    if spec != claim.spec or claim.job.execution_scope_digest != scope.digest:
                        return False
                if self._mitigation_plan(repo, action, spec, policy, claim.device, scope) != (claim.plan, claim.original_job_id):
                    return False
            except (ResponseConflict, ResponseForbidden, ResponseNotFound, ValueError):
                return False
            return claim.job.claimed_at <= now < claim.job.claim_expires_at

    def _finish(self, claim: SSHClaim, state: ExecutionState, code: str, evidence_id: UUID | None = None, *,
                scan_findings: ScanFindings | None = None) -> SSHJob:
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
            metadata = {}
            if (scan_findings is not None and action.action_type is ActionType.SCAN_ENDPOINT
                    and state in {ExecutionState.SUCCEEDED, ExecutionState.FAILED} and evidence_id is not None):
                metadata["scan_findings"] = scan_findings.model_dump(mode="json")
            return self._finish_locked(repo, action, job, state, stored, code, max(now, job.claimed_at),
                                       evidence_id, **metadata)

    def _finish_locked(self, repo, action, job, state, stored, code, now, evidence_id, **metadata):
        result = repo.finish(job, stored, code, now, evidence_id)
        self._transition(repo, action, job, state, "ssh_execution_" + code, now, **metadata)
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
        is_scan = type(scope) is WindowsDefenderAcceptance
        with self._transaction() as (_, repo):
            reviewer = self._require_reviewer(repo, principal)
            _, claim = self._reconciliation_claim(repo, action_id, job_id, scope)
            sampled_at = repo.now() if is_scan else None
        try:
            observed = observe(claim, sampled_at) if is_scan else observe(claim)
        except (OSError, ValueError, TimeoutError):
            raise ResponseConflict("independent SSH quiescence evidence is unavailable") from None
        checked = monotonic()
        if (is_scan and observed not in ("defender_terminal_event", "security_terminal_event", "verified_restart")) or (
            not is_scan and observed is not True
        ):
            raise ResponseConflict("independent SSH quiescence evidence was not established")
        with self._transaction() as (_, repo):
            if self._require_reviewer(repo, principal) != reviewer:
                raise ResponseForbidden("SSH reconciliation requires an active administrator session")
            action, current = self._reconciliation_claim(repo, action_id, job_id, scope)
            now = repo.now()
            if current != claim or monotonic() - checked >= 15:
                logging.getLogger(__name__).warning("SSH quiescence job=%s stage=commit reason=%s", job_id,
                                                   "claim_changed" if current != claim else "evidence_expired")
                raise ResponseConflict("SSH reconciliation evidence expired or changed")
            row = repo._one("""
                UPDATE public.response_ssh_jobs
                SET reconciled_at=%s, reconciled_by=%s, reconciliation_observation='claim_quiescent_target_absent'
                WHERE job_id=%s AND state='UNKNOWN' AND reconciled_at IS NULL RETURNING *
                """, (now, reviewer, job_id))
            repo.append_audit(action, Actor.ADMINISTRATOR, reviewer, "ssh_execution_quiescence_reviewed",
                              action.execution_state, now, reason=note, attempt_id=job_id,
                              **({"scan_quiescence_method": observed} if is_scan else {}))
            return SSHJob.from_row(row)

    def _require_reviewer(self, repo, principal):
        reviewer = self._administrator(repo, principal)
        if principal.session_id is None or not repo.active_operator_session(
            reviewer, principal.session_id, SESSION_IDLE_SECONDS,
        ):
            raise ResponseForbidden("SSH reconciliation requires an active administrator session")
        return reviewer

    def _reconciliation_claim(self, repo, action_id, job_id, scope):
        policy = self._current_policy(repo) if type(scope) in MITIGATION_SCOPES else None
        action = self._reviewable_action(repo, action_id)
        self._windows_device(repo, action.device_id, exclusive=True)
        job = repo.ssh_job(action.action_id)
        device = repo.configuration(action.device_id)
        reason = None
        if job is None or job.job_id != job_id:
            reason = "job_mismatch"
        elif job.state != "UNKNOWN" or action.execution_state is not ExecutionState.UNKNOWN:
            reason = "state_mismatch"
        elif job.reconciled_at is not None:
            reason = "already_reconciled"
        elif job.execution_scope_digest != scope.digest:
            reason = "scope_mismatch"
        elif device is None or device.revision != job.config_revision:
            reason = "configuration_revision_changed"
        elif repo.now() < job.claim_expires_at:
            reason = "claim_deadline_pending"
        if reason:
            logging.getLogger(__name__).warning("SSH quiescence job=%s stage=eligibility reason=%s", job_id, reason)
            raise ResponseConflict("the SSH job is not eligible for quiescence review")
        spec = validate_action(action.device_id, action.action_type, action.authorization_mode, action.parameters,
                               duration_seconds=action.mitigation_duration_seconds)
        if spec.target_key != action.target_key:
            logging.getLogger(__name__).warning("SSH quiescence job=%s stage=eligibility reason=target_mismatch", job_id)
            raise ResponseConflict("the stored process identity does not match")
        try:
            scope.require_action(spec)
            if action.action_type in IP_ACTIONS | DOMAIN_ACTIONS | ACCOUNT_ACTIONS:
                plan, original_job = self._mitigation_plan(repo, action, spec, policy, device, scope)
                return action, SSHClaim(job, device, spec, plan, original_job)
        except (ValueError, ResponseForbidden):
            logging.getLogger(__name__).warning("SSH quiescence job=%s stage=eligibility reason=scope_rejected", job_id)
            raise
        return action, SSHClaim(job, device, spec)
