"""Endpoint enrollment, heartbeat and synthetic polling protocol."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
from math import ceil

from app.response.action_protocol import (
    MAX_ENVELOPE_BYTES, MAX_FUTURE_SKEW, ActionAuthorizationError, VerifiedActionAuthorization,
    _canonical_json, _reject_number, _unique_object, verify_action_envelope,
)
from app.response.agent_state import HEARTBEAT_INTERVAL, HeartbeatReport
from app.response.agent_wire import (
    ENROLLMENT_PREFIX, POLL_CURSOR_HEADER, TIMING_NONCE_HEADER, TIMING_TIME_HEADER, TimingHealth, agent_uuid,
    parse_poll_cursor,
)
from .config import (
    AgentConfig, AgentCredential, AgentError, ConfigurationError, SecureCredentialStore,
    detect_platform, secret_identifier, validate_action_platform,
)
from .transport import (
    ENROLL, HEARTBEAT, MAX_METADATA_BYTES, MAX_REQUEST_BYTES, POLL, AgentReply, AgentTransport,
    HttpsTransport, ProtocolError,
)
from .timing import TimingChallenge, TimingTracker


class CredentialRejected(AgentError):
    pass


class EnrollmentUncertain(AgentError):
    """The exchange must be reconciled by an administrator before another enrollment."""


class ReconciliationRequired(AgentError):
    """A poll committed an authorization whose delivery must be reconciled."""


class RetryLater(AgentError):
    def __init__(self, retry_after: int | None = None):
        super().__init__("response agent service is temporarily unavailable")
        self.retry_after = retry_after


class RateLimited(RetryLater):
    pass


def _json_response(response: AgentReply) -> dict:
    if response.header("Content-Type") not in {"application/json", "application/json; charset=utf-8"}:
        raise ProtocolError("unexpected response agent media type")
    try:
        value = json.loads(response.body.decode("utf-8"), object_pairs_hook=_unique_object,
                           parse_float=_reject_number, parse_constant=_reject_number)
        if type(value) is not dict:
            raise ValueError
        return value
    except (TypeError, ValueError, RecursionError):
        raise ProtocolError("malformed response agent JSON") from None


def _check_poll_unavailability(response: AgentReply) -> None:
    body = _json_response(response)
    detail = body.get("detail")
    if (body.keys() != {"detail"} or type(detail) is not dict
            or detail.keys() != {"code", "message"} or type(detail["message"]) is not str):
        raise ProtocolError("invalid poll unavailability response")
    code = detail["code"]
    if code == "authorization_committed_unavailable":
        raise ReconciliationRequired("response authorization delivery requires reconciliation")
    if code not in ("unavailable", "signing_unavailable"):
        raise ProtocolError("unknown poll unavailability response")


def _timestamp(value) -> datetime:
    if type(value) is not str or len(value) > 40 or "T" not in value:
        raise ValueError
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError
    return parsed


def _retry_after(value: str | None, limit: float, now: datetime) -> int | None:
    if not value or len(value) > 64 or not value.isascii():
        return None
    try:
        if value.isdigit():
            seconds = int(value)
        else:
            target = parsedate_to_datetime(value)
            if target.utcoffset() is None:
                return None
            seconds = max(0, ceil((target - now).total_seconds()))
    except (TypeError, ValueError, OverflowError):
        return None
    return seconds if seconds <= limit else None


@dataclass(frozen=True)
class PolledAuthorization:
    """Exact response bytes paired with the typed result of verifying those bytes."""

    wire: bytes = field(repr=False)
    authorization: VerifiedActionAuthorization = field(repr=False)


class AgentClient:
    def __init__(self, config: AgentConfig, transport: AgentTransport):
        if type(config) is not AgentConfig:
            raise ConfigurationError("validated response agent configuration is required")
        self._config = config
        self._profile = config.connection_profile
        self.__transport = transport
        self._require_binding(transport)
        self._platform = detect_platform()
        self._poll_credential: AgentCredential | None = None
        self._cursor: str | None = None

    @property
    def config(self) -> AgentConfig:
        return self._config

    @property
    def _transport(self) -> AgentTransport:
        return self.__transport

    def _require_binding(self, transport: AgentTransport) -> None:
        if (self.config.connection_profile != self._profile
                or isinstance(transport, HttpsTransport) and transport.profile != self._profile):
            raise ConfigurationError("response agent connection profile mismatch")

    async def _post(self, path, body, *, credential=None, response_limit=MAX_METADATA_BYTES,
                    timing: TimingChallenge | None = None):
        transport = self._transport
        self._require_binding(transport)
        if credential is not None and type(credential) is not AgentCredential:
            raise ConfigurationError("validated response agent credential is required")
        request = _canonical_json(body)
        if len(request) > MAX_REQUEST_BYTES:
            raise ProtocolError("response agent request is too large")
        if timing is None:
            response = await transport.post(
                path, request, bearer=None if credential is None else credential.value, response_limit=response_limit,
            )
        else:
            if path != HEARTBEAT or credential is None or response_limit != MAX_METADATA_BYTES:
                raise ProtocolError("invalid response timing operation")
            timed_post = getattr(transport, "timed_heartbeat", None)
            if not callable(timed_post):
                raise ConfigurationError("response agent timing transport unavailable")
            response = await timed_post(request, bearer=credential.value, nonce=timing.nonce, health=timing.health)
        if type(response) is not AgentReply or type(response.status) is not int or not 100 <= response.status <= 599:
            raise ProtocolError("invalid response agent response")
        if response.status in (401, 403):
            raise CredentialRejected("response agent authentication rejected")
        if type(response.body) is not bytes or len(response.body) > response_limit:
            raise ProtocolError("invalid response agent response")
        if response.header("Content-Encoding") not in (None, "identity"):
            raise ProtocolError("unsupported response agent content encoding")
        if path == POLL and response.status == 503:
            _check_poll_unavailability(response)
        if response.status == 429 or response.status >= 500:
            error = RateLimited if response.status == 429 else RetryLater
            raise error(_retry_after(response.header("Retry-After"), self.config.max_backoff, datetime.now(timezone.utc)))
        return response

    async def enroll(self, token: str, *, storage: SecureCredentialStore | None = None) -> None:
        self._require_binding(self._transport)
        if storage is None:
            raise ConfigurationError("enrollment requires secure credential storage")
        try:
            if storage.load(self.config.device_id) is not None:
                raise ValueError
            secret_identifier(token, ENROLLMENT_PREFIX)
        except Exception:
            raise ConfigurationError("invalid enrollment configuration or existing credential") from None

        try:
            response = await self._post(ENROLL, {"device_id": str(self.config.device_id), "enrollment_token": token})
            if response.status != 201:
                raise ProtocolError("unexpected enrollment response")
            data = _json_response(response)
            if data.keys() != {"device_id", "credential_id", "issued_at", "credential"}:
                raise ValueError
            _timestamp(data["issued_at"])
            credential = AgentCredential(data["credential"])
            if (agent_uuid(data["device_id"]) != self.config.device_id
                    or agent_uuid(data["credential_id"]) != credential.identifier):
                raise ValueError
            if storage.store_initial(self.config.device_id, credential) is not True:
                raise ValueError
        except (CredentialRejected, RateLimited):
            raise
        except Exception:
            raise EnrollmentUncertain("enrollment did not complete locally; administrator reconciliation is required") from None

    async def heartbeat(self, credential: AgentCredential, *, timing: TimingTracker | None = None) -> datetime:
        return await self._heartbeat_report(credential, timing=timing, capabilities=())

    async def _heartbeat_report(self, credential: AgentCredential, *, timing: TimingTracker | None,
                                capabilities: tuple) -> datetime:
        if type(credential) is not AgentCredential:
            raise ConfigurationError("validated response agent credential is required")
        report = HeartbeatReport(
            agent_version=self.config.agent_version, protocol_version=self.config.protocol_version,
            platform=self._platform, reported_capabilities=capabilities,
        )
        challenge = timing.begin(credential.identifier) if timing is not None else None
        try:
            response = await self._post(HEARTBEAT, report.model_dump(mode="json"), credential=credential, timing=challenge)
            if response.status != 200:
                raise ProtocolError("unexpected heartbeat response")
            data = _json_response(response)
            try:
                if (data.keys() != {"last_heartbeat_at", "heartbeat_interval_seconds"}
                        or type(data["heartbeat_interval_seconds"]) is not int
                        or data["heartbeat_interval_seconds"] != HEARTBEAT_INTERVAL):
                    raise ValueError
                accepted = _timestamp(data["last_heartbeat_at"])
            except (ValueError, OverflowError):
                raise ProtocolError("invalid heartbeat response") from None
        except BaseException:
            if challenge is not None:
                timing.fail(challenge)
            raise
        if challenge is not None:
            try:
                timing.receive(challenge, response.header(TIMING_NONCE_HEADER), response.header(TIMING_TIME_HEADER))
            except ProtocolError:
                timing.fail(challenge, TimingHealth.INVALID_RESPONSE)
        return accepted

    async def poll(self, credential: AgentCredential, *, now: datetime | None = None) -> VerifiedActionAuthorization | None:
        """Return the verified action for existing synthetic poll callers."""
        delivery = await self.poll_delivery(credential, now=now)
        return delivery.authorization if delivery is not None else None

    async def poll_delivery(self, credential: AgentCredential, *, now: datetime | None = None) -> PolledAuthorization | None:
        """Exercise the synthetic poll contract and preserve the original signed envelope."""
        if type(credential) is not AgentCredential:
            raise ConfigurationError("validated response agent credential is required")
        if credential != self._poll_credential:
            self._cursor = None
            self._poll_credential = credential
        after = self._cursor
        try:
            response = await self._post(POLL, {"cursor": after} if after else {}, credential=credential,
                                        response_limit=MAX_ENVELOPE_BYTES)
            checked = datetime.now(timezone.utc) if now is None else now
            if response.status == 204 and not response.body:
                self._cursor = self._next_cursor(response.header(POLL_CURSOR_HEADER), after, checked)
                return None
            if response.status != 200 or response.header("Content-Type") != "application/json":
                raise ProtocolError("unexpected response agent poll response")
            if response.header(POLL_CURSOR_HEADER) is not None:
                raise ProtocolError("unexpected continuation on an authorization")
            self._cursor = None
            verified = verify_action_envelope(
                response.body, trusted_keys=self.config.trusted_keys,
                expected_device_id=self.config.device_id, expected_credential_id=credential.identifier,
                now=checked, protected_targets=self.config.protected_targets,
            )
            try:
                validate_action_platform(verified.action, self._platform)
            except ValueError:
                raise ActionAuthorizationError("invalid signed action platform") from None
            return PolledAuthorization(response.body, verified)
        except (CredentialRejected, ProtocolError, ActionAuthorizationError):
            self._cursor = None
            raise

    @staticmethod
    def _next_cursor(value: str | None, after: str | None, now: datetime) -> str | None:
        if value is None:
            return None
        try:
            cursor = parse_poll_cursor(value)
            if cursor.cutoff - now > MAX_FUTURE_SKEW:
                raise ValueError
            if after is not None:
                previous = parse_poll_cursor(after)
                if (cursor.cutoff != previous.cutoff
                        or (cursor.created_at, cursor.action_id) <= (previous.created_at, previous.action_id)):
                    raise ValueError
            return value
        except (TypeError, ValueError, OverflowError):
            raise ProtocolError("invalid response agent poll continuation") from None
