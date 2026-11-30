"""Issue and verify credentials for registered Response Agent devices."""

from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID

from psycopg import Connection

from app.response.agent_persistence import AgentRepository
from app.response.agent_secrets import (
    CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, credential_identifier, generate_agent_secret, matches_verifier,
)
from app.response.agent_state import HeartbeatReport, availability
from app.response.authorization import OperatorPrincipal
from app.response.service import (
    ResponseConflict, ResponseNotFound, ResponseService, _connect, _page, response_transaction,
)
from app.services.auth_rate_limit_service import (
    enforce_response_agent_enrollment_identifier_limit, enforce_response_agent_heartbeat_credential_limit,
    enforce_response_agent_communication_credential_limit, enforce_response_agent_verification_limit,
)
from app.services.auth_security_service import hash_token


ENROLLMENT_TTL = timedelta(minutes=10)
_AGENT_PROVENANCE = object()


class AgentAuthenticationFailed(PermissionError):
    """Generic denial for invalid, revoked or incorrectly bound credentials."""


@dataclass(frozen=True)
class AgentPrincipal:
    device_id: UUID
    credential_id: UUID
    _provenance: object | None = field(default=None, init=False, repr=False, compare=False)

    def is_authenticated(self) -> bool:
        return self._provenance is _AGENT_PROVENANCE


@dataclass(frozen=True)
class EnrollmentAuthorization:
    device_id: UUID
    enrollment_id: UUID
    expires_at: datetime
    enrollment_token: str = field(repr=False)


@dataclass(frozen=True)
class EnrolledAgent:
    device_id: UUID
    credential_id: UUID
    issued_at: datetime
    credential: str = field(repr=False)


class ResponseAgentService:
    def __init__(self, *, connect: Callable[[], Connection] = _connect) -> None:
        self._connect = connect

    @contextmanager
    def _transaction(self):
        with response_transaction(self._connect, AgentRepository) as (connection, repo):
            repo.cursor.execute("SET LOCAL lock_timeout = '5s'")
            repo.cursor.execute("SET LOCAL statement_timeout = '10s'")
            yield connection, repo

    @staticmethod
    def _device(repo: AgentRepository, device: UUID, *, active: bool, write: bool) -> None:
        status = repo.device_status(device, write=write)
        if status is None:
            raise ResponseNotFound("registered device not found")
        if active and status != "active":
            raise ResponseConflict("response agents require an active registered device")

    def authorize_enrollment(
        self, device: UUID, principal: OperatorPrincipal, *, replaces: UUID | None = None,
    ) -> EnrollmentAuthorization:
        # Admin mutations lock the operator before the device, then the device
        # serializes enrollment issuance, exchange, replacement and revocation.
        with self._transaction() as (_, repo):
            operator = ResponseService._administrator(repo, principal)
            self._device(repo, device, active=True, write=True)
            active = repo.active_credential(device)
            if active != replaces:
                raise ResponseConflict("the expected active response credential does not match")
            now = repo.now()
            pending = repo.pending_enrollment(device)
            if pending:
                if pending["expires_at"] > now:
                    raise ResponseConflict("an unused enrollment authorization already exists")
                self._revoke_token(repo, device, pending["enrollment_id"], operator, now)
            identifier, token = generate_agent_secret(ENROLLMENT_PREFIX)
            expires = now + ENROLLMENT_TTL
            repo.issue_enrollment(device, identifier, hash_token(token), operator, replaces, now, expires)
            event = "response_agent_replacement_authorized" if replaces else "response_agent_enrollment_authorized"
            repo.agent_audit(event, device, now, operator=operator, enrollment=identifier, credential=replaces)
            return EnrollmentAuthorization(device, identifier, expires, token)

    @staticmethod
    def _verified_enrollment(repo: AgentRepository, device: UUID, identifier: UUID, token: str, *, lock: bool):
        record = repo.enrollment(device, identifier, lock=lock)
        if not matches_verifier(token, record["verifier"] if record else None):
            raise AgentAuthenticationFailed
        if record["status"] != "pending":
            raise AgentAuthenticationFailed
        now = repo.now()
        if record["expires_at"] <= now:
            raise AgentAuthenticationFailed
        return record, now

    def enroll(self, device: UUID, token: str) -> EnrolledAgent:
        identifier = credential_identifier(token, ENROLLMENT_PREFIX)
        if identifier is None:
            raise AgentAuthenticationFailed
        enforce_response_agent_enrollment_identifier_limit(identifier)
        with self._transaction() as (_, repo):
            self._verified_enrollment(repo, device, identifier, token, lock=False)
            if repo.device_status(device, write=True) != "active":
                raise AgentAuthenticationFailed
            # READ COMMITTED re-reads the authoritative token after the device lock.
            record, now = self._verified_enrollment(repo, device, identifier, token, lock=True)
            replaces = record["replaces_credential_id"]
            if repo.active_credential(device) != replaces:
                raise AgentAuthenticationFailed
            authorizer = record["authorized_by"]
            if replaces is not None:
                if not repo.end_credential(device, replaces, None, now):
                    raise AgentAuthenticationFailed
                repo.agent_audit(
                    "response_agent_credential_superseded", device, now, enrollment=identifier,
                    credential=replaces, authorized_by=authorizer,
                )
            credential_id, credential = generate_agent_secret(CREDENTIAL_PREFIX)
            repo.consume_enrollment(device, identifier, now)
            repo.issue_credential(device, credential_id, identifier, hash_token(credential), now)
            for event in ("response_agent_enrollment_consumed", "response_agent_credential_issued"):
                repo.agent_audit(event, device, now, enrollment=identifier,
                                 credential=credential_id, authorized_by=authorizer)
            return EnrolledAgent(device, credential_id, now, credential)

    def authenticate(
        self, credential: str | None, *, source_ip: str | None, device: UUID | None = None,
    ) -> AgentPrincipal:
        identifier = credential_identifier(credential, CREDENTIAL_PREFIX)
        enforce_response_agent_verification_limit(identifier, source_ip)
        return self._verify_credential(credential, identifier, device)

    def authenticate_heartbeat(self, credential: str | None) -> AgentPrincipal:
        identifier = credential_identifier(credential, CREDENTIAL_PREFIX)
        principal = self._verify_credential(credential, identifier, None)
        enforce_response_agent_heartbeat_credential_limit(principal.credential_id)
        return principal

    def authenticate_communication(self, credential: str | None, operation: str) -> AgentPrincipal:
        identifier = credential_identifier(credential, CREDENTIAL_PREFIX)
        principal = self._verify_credential(credential, identifier, None)
        enforce_response_agent_communication_credential_limit(operation, principal.credential_id)
        return principal

    def _verify_credential(
        self, credential: str | None, identifier: UUID | None, device: UUID | None,
    ) -> AgentPrincipal:
        if identifier is None:
            raise AgentAuthenticationFailed
        with self._transaction() as (_, repo):
            bound_device = repo.credential_device(identifier)
            # Read the immutable binding before locking. Validation under the
            # device lock orders this check against rotation and revocation.
            active = bound_device is not None and repo.device_status(bound_device, write=False) == "active"
            record = repo.credential(bound_device, identifier) if active else None
            valid = matches_verifier(credential, record["verifier"] if record else None)
            if not valid or record["status"] != "active" or (device is not None and device != bound_device):
                raise AgentAuthenticationFailed
            principal = AgentPrincipal(bound_device, identifier)
            object.__setattr__(principal, "_provenance", _AGENT_PROVENANCE)
            return principal

    def heartbeat(self, principal: AgentPrincipal, report: HeartbeatReport) -> datetime:
        recorded, _ = self.heartbeat_with_time(principal, report)
        return recorded

    def heartbeat_with_time(self, principal: AgentPrincipal, report: HeartbeatReport) -> tuple[datetime, datetime]:
        """Return the persisted heartbeat and the fresh database sample for this request."""
        if type(principal) is not AgentPrincipal or not principal.is_authenticated():
            raise AgentAuthenticationFailed
        with self._transaction() as (_, repo):
            # The device share lock orders updates against lifecycle mutations.
            device = repo.device(principal.device_id)
            if device is None or device.status != "active":
                raise AgentAuthenticationFailed
            credential = repo.credential(principal.device_id, principal.credential_id)
            if credential is None or credential["status"] != "active":
                raise AgentAuthenticationFailed
            if report.platform != device.platform:
                raise ValueError("reported platform does not match registered device")
            sampled = repo.now()
            return repo.record_heartbeat(principal.device_id, principal.credential_id, report, sampled), sampled

    def history(self, device: UUID, principal: OperatorPrincipal, *, limit: int, offset: int):
        _page(limit, offset)
        with self._transaction() as (_, repo):
            ResponseService._administrator(repo, principal)
            self._device(repo, device, active=False, write=False)
            row = repo.availability_metadata(device)
            state = availability(row["device_status"], row["credential_status"], row["last_heartbeat_at"], row["now"])
            return {
                **repo.history(device, limit, offset),
                "agent_status": {**row, "availability": state},
            }

    @staticmethod
    def _revoke_token(repo: AgentRepository, device: UUID, token: UUID, operator: UUID, now: datetime) -> None:
        row = repo.revoke_enrollment(device, token, operator, now)
        if row is None:
            raise ResponseConflict("enrollment authorization is not unused for this device")
        repo.agent_audit("response_agent_enrollment_revoked", device, now, operator=operator,
                         enrollment=token, authorized_by=row["authorized_by"])

    def revoke_enrollment(self, device: UUID, token: UUID, principal: OperatorPrincipal) -> None:
        with self._transaction() as (_, repo):
            operator = ResponseService._administrator(repo, principal)
            self._device(repo, device, active=False, write=True)
            self._revoke_token(repo, device, token, operator, repo.now())

    def revoke_credential(self, device: UUID, credential: UUID, principal: OperatorPrincipal) -> None:
        with self._transaction() as (_, repo):
            operator = ResponseService._administrator(repo, principal)
            self._device(repo, device, active=False, write=True)
            now = repo.now()
            row = repo.end_credential(device, credential, operator, now)
            if row is None:
                raise ResponseConflict("credential is not active for this device")
            pending = repo.pending_enrollment(device)
            if pending and pending["replaces_credential_id"] == credential:
                self._revoke_token(repo, device, pending["enrollment_id"], operator, now)
            repo.agent_audit("response_agent_credential_revoked", device, now, operator=operator,
                             enrollment=row["enrollment_id"], credential=credential)
