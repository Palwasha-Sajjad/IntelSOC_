"""Explicit one-shot scan runtime for the isolated heartbeat lab."""

from asyncio import Lock, sleep
from datetime import datetime, timezone
from enum import StrEnum
from hashlib import sha256
import logging
from time import monotonic
from uuid import UUID

from app.response.action_protocol import MAX_ENVELOPE_BYTES, ActionAuthorizationError
from app.response.agent_wire import agent_uuid
from app.response.agent_state import HeartbeatReport
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT

from .client import AgentClient, CredentialRejected, RateLimited, ReconciliationRequired, RetryLater, _json_response, _timestamp
from .config import AgentConfig, AgentCredential, AgentError, ConfigurationError
from .journal import ExecutionJournal, JournalError, JournalState, LocalObservation
from .lab_scan_observer import ObserverReadinessError, PILOT_CREDENTIAL, PILOT_DEVICE, request_receipt, require_observer_ready
from .native_scan import NativeScanAdapter, ScanUnavailable, _is_pilot_scan, run_journal_scan
from .transport import AGENT_ROOT, HEARTBEAT, MAX_METADATA_BYTES, POLL, AgentReply, HttpsTransport, NetworkError, ProtocolError


LAB_ORIGIN = "https://intelsoc-heartbeat.lab.test:9445"
_ACTION_ROOT = AGENT_ROOT + "/actions/"
_FAILURES = (ActionAuthorizationError, AgentError, ScanUnavailable)
_MAX_CLOCK_OFFSET = 1.0
_MAX_SAMPLE_DRIFT = 0.1
_CLOCK_MARGIN = 0.05
log = logging.getLogger(__name__)


class ScanStep(StrEnum):
    NO_DELIVERY = "no_delivery"
    DUPLICATE = "duplicate"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    BUSY = "busy"
    OBSERVATION_RECORDED = "observation_recorded"
    VERIFIED_REPORTED = "verified_reported"
    INCONCLUSIVE_REPORTED = "inconclusive_reported"
    RECONCILIATION_REQUIRED = "reconciliation_required"
    DELIVERY_PROBE_PASSED = "delivery_probe_passed"


class PilotClockError(AgentError):
    """The observer clock cannot safely be compared to the lab database clock."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _clock_delays(before: datetime, server: datetime, after: datetime, elapsed: float) -> tuple[float, float]:
    """Bound server-minus-agent offset using an authenticated heartbeat sample."""
    try:
        if any(value.utcoffset() is None for value in (before, server, after)) or not before <= after:
            raise ValueError
        if not 0 <= elapsed <= 2 * _MAX_CLOCK_OFFSET:
            raise ValueError
        if abs((after - before).total_seconds() - elapsed) > _MAX_SAMPLE_DRIFT:
            raise ValueError
        lower, upper = (server - after).total_seconds(), (server - before).total_seconds()
        if not -_MAX_CLOCK_OFFSET <= lower <= upper <= _MAX_CLOCK_OFFSET:
            raise ValueError
        return max(0.0, upper) + _CLOCK_MARGIN, max(0.0, -lower) + _CLOCK_MARGIN
    except (AttributeError, OverflowError, TypeError, ValueError):
        raise PilotClockError("VM and lab clocks cannot be compared safely") from None


def _failure_code(error: Exception) -> str:
    if isinstance(error, ObserverReadinessError):
        return error.code
    for cls, code in (
        (PilotClockError, "clock_not_aligned"),
        (CredentialRejected, "credential_rejected"), (RateLimited, "rate_limited"),
        (ReconciliationRequired, "delivery_uncertain"), (RetryLater, "service_unavailable"),
        (NetworkError, "https_failed"), (ProtocolError, "protocol_rejected"),
        (ActionAuthorizationError, "signature_or_binding_rejected"),
        (JournalError, "journal_rejected"), (ScanUnavailable, "observer_or_scanner_unavailable"),
        (ConfigurationError, "configuration_rejected"),
    ):
        if isinstance(error, cls):
            return code
    return "operation_rejected"


class _PilotHeartbeatTransport(HttpsTransport):
    def __init__(self, config: AgentConfig, status):
        super().__init__(config)
        object.__setattr__(self, "_status", status)

    async def post(self, path, body, *, bearer, response_limit):
        reply = await super().post(path, body, bearer=bearer, response_limit=response_limit)
        self._status(reply.status)
        return reply


class LabScanTransport(HttpsTransport):
    """Use the existing TLS checks with a lab-only action route allowlist."""

    def __init__(self, config: AgentConfig, status=None):
        super().__init__(config)
        if self.profile.origin != LAB_ORIGIN:
            raise ConfigurationError("scan transport requires the isolated lab origin")
        object.__setattr__(self, "_status", status)

    async def post(self, path: str, body: bytes, *, bearer: str | None, response_limit: int) -> AgentReply:
        if path == POLL:
            expected_limit = MAX_ENVELOPE_BYTES
        else:
            action, separator, operation = path.removeprefix(_ACTION_ROOT).partition("/")
            try:
                if not path.startswith(_ACTION_ROOT) or not separator or operation not in {"ack", "result"}:
                    raise ValueError
                agent_uuid(action)
            except ValueError:
                raise ProtocolError("unsupported lab scan operation") from None
            expected_limit = MAX_METADATA_BYTES
        if bearer is None or response_limit != expected_limit:
            raise ProtocolError("invalid lab scan request")
        reply = await self._send(path, body, bearer=bearer, response_limit=response_limit)
        if self._status is not None:
            self._status(reply.status)
        return reply


class LabScanClient(AgentClient):
    def __init__(self, config: AgentConfig, status=None):
        super().__init__(config, LabScanTransport(config, status))

    async def probe_poll_route(self, credential: AgentCredential) -> None:
        # An empty cursor is rejected by this pilot's request schema before the
        # poll handler runs. This deliberately cannot issue an authorization.
        reply = await self._post(POLL, {"cursor": ""}, credential=credential, response_limit=MAX_ENVELOPE_BYTES)
        if reply.status != 422 or _json_response(reply) != {
            "detail": {"code": "invalid_request", "message": "Invalid response request"},
        }:
            raise ProtocolError("pilot poll route probe did not return its expected validation rejection")

    async def acknowledge_scan(self, action: UUID, attempt: UUID, credential: AgentCredential) -> None:
        reply = await self._post(f"{_ACTION_ROOT}{action}/ack", {"attempt_id": str(attempt)}, credential=credential)
        if reply.status != 200 or _json_response(reply) != {"attempt_id": str(attempt), "state": "EXECUTING"}:
            raise ProtocolError("lab scan acknowledgement does not match the attempt")

    async def report_inconclusive(self, action: UUID, attempt: UUID, credential: AgentCredential) -> None:
        reply = await self._post(f"{_ACTION_ROOT}{action}/result",
                                 {"attempt_id": str(attempt), "outcome": "inconclusive"}, credential=credential)
        if reply.status != 200:
            raise ProtocolError("unexpected lab scan result response")
        data = _json_response(reply)
        if (data.keys() != {"attempt_id", "state", "outcome_verified"} or data["attempt_id"] != str(attempt)
                or data["state"] != "UNKNOWN" or data["outcome_verified"] is not False):
            raise ProtocolError("lab scan result does not match the unresolved attempt")

    async def report_observed(self, action: UUID, attempt: UUID, credential: AgentCredential, receipt: bytes) -> None:
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_LIVE_RECEIPT or not receipt.isascii():
            raise ProtocolError("invalid independent pilot receipt")
        reply = await self._post(f"{_ACTION_ROOT}{action}/result", {
            "attempt_id": str(attempt), "outcome": "postcondition_verified", "observer_receipt": receipt.decode("ascii"),
        }, credential=credential)
        if (reply.status != 200 or _json_response(reply)
                != {"attempt_id": str(attempt), "state": "SUCCEEDED", "outcome_verified": True}):
            raise ProtocolError("independent result requires reconciliation")


class LabScanRuntime:
    """Process at most one manual scan delivery per explicit invocation."""

    def __init__(self, config: AgentConfig, journal: ExecutionJournal, adapter: NativeScanAdapter, *,
                 observer_uid: int | None = None, approved_action: UUID | None = None):
        if observer_uid is not None:
            if (type(observer_uid) is not int or observer_uid <= 0 or type(approved_action) is not UUID
                    or not approved_action.int or config.device_id != PILOT_DEVICE):
                raise ConfigurationError("invalid independent pilot configuration")
        elif approved_action is not None:
            raise ConfigurationError("approved pilot requires an independent observer")
        self._client = LabScanClient(config, self._observed_status)
        self._journal = journal
        self._adapter = adapter
        self._lock = Lock()
        self._observer_uid = observer_uid
        self._approved_action = approved_action
        self._stage = "idle"
        self._http_status = None

    def _observed_status(self, status: int) -> None:
        self._http_status = status if type(status) is int and 100 <= status <= 599 else None

    def _set_stage(self, stage: str) -> None:
        self._stage = stage
        self._http_status = None

    def _failed(self, error: Exception) -> None:
        log.warning("pilot_scan stage=%s reason=%s http_status=%s", self._stage, _failure_code(error), self._http_status)

    def _probe_ok(self) -> None:
        log.warning("pilot_scan stage=%s status=ok http_status=%s", self._stage, self._http_status)

    async def run_once(self, credential: AgentCredential, *, probe: bool = False) -> ScanStep:
        if probe and self._observer_uid is None:
            raise ConfigurationError("delivery probe requires the independently observed pilot")
        if self._lock.locked():
            return ScanStep.BUSY
        async with self._lock:
            self._set_stage("scanner_preflight")
            try:
                self._adapter.command()
            except ScanUnavailable as error:
                self._failed(error)
                return ScanStep.UNAVAILABLE
            try:
                if self._observer_uid is None:
                    return await self._run_once(credential)
                if credential.identifier != PILOT_CREDENTIAL:
                    return ScanStep.UNAVAILABLE
                self._set_stage("observer_readiness")
                require_observer_ready(self._approved_action, self._observer_uid)
                if probe:
                    self._probe_ok()
                self._set_stage("heartbeat_transport")
                heartbeat = AgentClient(self._client.config, _PilotHeartbeatTransport(self._client.config, self._observed_status))
                return await self._run_with_capability(heartbeat, credential, probe=probe)
            except _FAILURES as error:
                # An interrupted acknowledgement or report can already have committed.
                self._failed(error)
                return ScanStep.RECONCILIATION_REQUIRED

    async def _run_with_capability(self, heartbeat: AgentClient, credential: AgentCredential, *, probe: bool) -> ScanStep:
        self._set_stage("heartbeat")
        before = _now()
        start = monotonic()
        server_time = await heartbeat.heartbeat(credential)
        elapsed = monotonic() - start
        after = _now()
        if probe:
            self._probe_ok()
        self._set_stage("clock_alignment")
        start_delay, report_delay = _clock_delays(before, server_time, after, elapsed)
        if probe:
            self._probe_ok()
        result = ScanStep.RECONCILIATION_REQUIRED
        try:
            self._set_stage("capability_advertisement")
            await self._advertise(heartbeat, credential)
            if probe:
                self._probe_ok()
                self._set_stage("poll_route_probe")
                await self._client.probe_poll_route(credential)
                self._probe_ok()
                result = ScanStep.DELIVERY_PROBE_PASSED
            else:
                result = await self._run_once(credential, start_delay=start_delay, report_delay=report_delay)
        except _FAILURES as error:
            self._failed(error)
        finally:
            self._set_stage("capability_cleanup")
            try:
                await heartbeat.heartbeat(credential)
            except _FAILURES as error:
                self._failed(error)
                if result is ScanStep.DELIVERY_PROBE_PASSED:
                    result = ScanStep.RECONCILIATION_REQUIRED
            else:
                if probe:
                    self._probe_ok()
        return result

    @staticmethod
    async def _advertise(heartbeat: AgentClient, credential: AgentCredential) -> None:
        config = heartbeat.config
        report = HeartbeatReport(agent_version=config.agent_version, protocol_version=config.protocol_version,
                                 platform="linux", reported_capabilities=("scan_endpoint",))
        reply = await heartbeat._post(HEARTBEAT, report.model_dump(mode="json"), credential=credential)
        if reply.status != 200:
            raise ProtocolError("scan capability was not accepted")
        data = _json_response(reply)
        try:
            if set(data) != {"last_heartbeat_at", "heartbeat_interval_seconds"}:
                raise ValueError
            _timestamp(data["last_heartbeat_at"])
        except (TypeError, ValueError, OverflowError):
            raise ProtocolError("invalid scan capability acknowledgement") from None

    async def _run_once(self, credential: AgentCredential, *, start_delay: float = 0, report_delay: float = 0) -> ScanStep:
        if self._observer_uid is not None and credential.identifier != PILOT_CREDENTIAL:
            return ScanStep.UNAVAILABLE
        self._set_stage("poll_delivery")
        delivery = await self._client.poll_delivery(credential)
        if delivery is None:
            return ScanStep.NO_DELIVERY
        authorization = delivery.authorization
        if not _is_pilot_scan(authorization.action):
            return ScanStep.UNSUPPORTED
        if self._observer_uid is not None and authorization.action_id != self._approved_action:
            return ScanStep.RECONCILIATION_REQUIRED
        journal = self._journal
        ids = authorization.action_id, authorization.attempt_id
        digest = sha256(delivery.wire).hexdigest()
        self._set_stage("journal_receive")
        if not journal.receive(delivery.wire):
            return ScanStep.DUPLICATE
        entry = journal.get(ids[0])
        if (entry is None or entry.state is not JournalState.RECEIVED
                or entry.authorization != authorization or entry.digest != digest):
            return ScanStep.RECONCILIATION_REQUIRED
        if not journal.begin_acknowledgement(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
        self._set_stage("acknowledgement")
        await self._client.acknowledge_scan(*ids, credential)
        if not journal.confirm_acknowledgement(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
        if self._observer_uid is not None:
            # Use real elapsed time to cross the proven acknowledgement bound.
            # The observer and verifier retain all original timestamp checks.
            await sleep(start_delay)
            self._set_stage("journal_claim")
            if journal.claim_instruction(*ids, expected_digest=digest) is None:
                return ScanStep.RECONCILIATION_REQUIRED
            self._set_stage("observer_receipt")
            receipt = request_receipt(ids[0], delivery.wire, observer_uid=self._observer_uid)
            if not journal.record_outcome(*ids, LocalObservation.EFFECT_UNVERIFIED):
                return ScanStep.RECONCILIATION_REQUIRED
            await sleep(report_delay)
            self._set_stage("result_delivery")
            await self._client.report_observed(*ids, credential, receipt)
            if not journal.mark_reported(*ids):
                return ScanStep.RECONCILIATION_REQUIRED
            return ScanStep.VERIFIED_REPORTED
        observation = run_journal_scan(journal, self._adapter, *ids, expected_digest=digest)
        if observation is LocalObservation.EFFECT_UNVERIFIED:
            # Preserve the original live attempt for an independently verified outcome.
            return ScanStep.OBSERVATION_RECORDED
        if observation is not LocalObservation.HANDLER_ERROR:
            return ScanStep.RECONCILIATION_REQUIRED
        await self._client.report_inconclusive(*ids, credential)
        if not journal.mark_reported(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
        return ScanStep.INCONCLUSIVE_REPORTED
