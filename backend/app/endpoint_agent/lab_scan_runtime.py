"""Explicit one-shot scan runtime for the isolated heartbeat lab."""

from asyncio import Lock, sleep
from datetime import datetime, timedelta, timezone
from enum import StrEnum
import logging
import json
from time import monotonic
from uuid import UUID

from app.response.action_protocol import MAX_ENVELOPE_BYTES, ActionAuthorizationError, _parse_time
from app.response.agent_wire import agent_uuid
from app.response.agent_state import HeartbeatReport
from app.response.domain import ActionType
from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE
from app.response.defender_timing import TIMED_ACK_HEADER, parse_signed_acknowledgement
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT
from app.response.lab_scan_receipt import DISPOSABLE_SCAN_DENIED_DEVICES
from app.response.primary_completion import MAX_PRIMARY_COMPLETION, MAX_PRIMARY_OBSERVATION, PRIMARY_COMPLETION_HEADER

from .client import AgentClient, CredentialRejected, RateLimited, ReconciliationRequired, RetryLater, _json_response, _timestamp
from .config import AgentConfig, AgentCredential, AgentError, ConfigurationError
from .journal import ExecutionJournal, JournalError, LocalObservation
from .lab_defender_pipe import DefenderObserverPipe, DefenderPipeError
from .lab_scan_observer import ObserverReadinessError, PILOT_CREDENTIAL, PILOT_DEVICE, request_receipt, require_observer_ready
from .native_scan import DefenderScan, NativeScanAdapter, ScanUnavailable, _is_pilot_scan, run_journal_scan
from .timing import TimingTracker
from .transport import AGENT_ROOT, HEARTBEAT, MAX_METADATA_BYTES, POLL, AgentReply, HttpsTransport, NetworkError, ProtocolError


LAB_ORIGIN = "https://intelsoc-heartbeat.lab.test:9445"
_ACTION_ROOT = AGENT_ROOT + "/actions/"
_FAILURES = (ActionAuthorizationError, AgentError, ScanUnavailable)
_MAX_CLOCK_OFFSET = 1.0
_MAX_SAMPLE_DRIFT = 0.1
_CLOCK_MARGIN = 0.05
log = logging.getLogger(__name__)


class ScanStep(StrEnum):
    STOPPED = "stopped"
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
    if isinstance(error, (ObserverReadinessError, DefenderPipeError)):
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

    def __init__(self, config: AgentConfig, status=None, *, lab_origin: str = LAB_ORIGIN):
        super().__init__(config)
        if self.profile.origin != lab_origin:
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
    def __init__(self, config: AgentConfig, status=None, *, lab_origin: str = LAB_ORIGIN):
        super().__init__(config, LabScanTransport(config, status, lab_origin=lab_origin))

    async def probe_poll_route(self, credential: AgentCredential) -> None:
        # An empty cursor is rejected by this pilot's request schema before the
        # poll handler runs. This deliberately cannot issue an authorization.
        reply = await self._post(POLL, {"cursor": ""}, credential=credential, response_limit=MAX_ENVELOPE_BYTES)
        if reply.status != 422 or _json_response(reply) != {
            "detail": {"code": "invalid_request", "message": "Invalid response request"},
        }:
            raise ProtocolError("pilot poll route probe did not return its expected validation rejection")

    async def acknowledge_scan(self, action: UUID, attempt: UUID, credential: AgentCredential, *, timing_nonce=None):
        body = {"attempt_id": str(attempt)}
        if timing_nonce is not None:
            body["observer_timing_nonce"] = timing_nonce
        reply = await self._post(f"{_ACTION_ROOT}{action}/ack", body, credential=credential)
        if reply.status != 200 or _json_response(reply) != {"attempt_id": str(attempt), "state": "EXECUTING"}:
            raise ProtocolError("lab scan acknowledgement does not match the attempt")
        if timing_nonce is not None:
            return reply.header(TIMED_ACK_HEADER)

    async def report_inconclusive(self, action: UUID, attempt: UUID, credential: AgentCredential) -> None:
        reply = await self._post(f"{_ACTION_ROOT}{action}/result",
                                 {"attempt_id": str(attempt), "outcome": "inconclusive"}, credential=credential)
        if reply.status != 200:
            raise ProtocolError("unexpected lab scan result response")
        data = _json_response(reply)
        if (data.keys() != {"attempt_id", "state", "outcome_verified"} or data["attempt_id"] != str(attempt)
                or data["state"] != "UNKNOWN" or data["outcome_verified"] is not False):
            raise ProtocolError("lab scan result does not match the unresolved attempt")

    async def report_observed(self, action: UUID, attempt: UUID, credential: AgentCredential, receipt: bytes, *,
                              signed_completion: bool = False, confirmation_only: bool = False) -> bytes | None:
        maximum = MAX_PRIMARY_OBSERVATION if signed_completion else MAX_LIVE_RECEIPT
        if (type(receipt) is not bytes or not 0 < len(receipt) <= maximum or not receipt.isascii()
                or confirmation_only and not signed_completion):
            raise ProtocolError("invalid independent pilot receipt")
        payload = {
            "attempt_id": str(attempt), "outcome": "postcondition_verified", "observer_receipt": receipt.decode("ascii"),
        }
        if confirmation_only:
            payload["observer_confirmation_only"] = True
        reply = await self._post(f"{_ACTION_ROOT}{action}/result", payload, credential=credential)
        if (reply.status != 200 or _json_response(reply)
                != {"attempt_id": str(attempt), "state": "SUCCEEDED", "outcome_verified": True}):
            raise ProtocolError("independent result requires reconciliation")
        if not signed_completion:
            return None
        completion = reply.header(PRIMARY_COMPLETION_HEADER)
        if type(completion) is not str or not 0 < len(completion) <= MAX_PRIMARY_COMPLETION or not completion.isascii():
            raise ProtocolError("signed primary completion is unavailable")
        return completion.encode("ascii")

    async def report_durable_primary(self, journal, credential, action, attempt, receipt) -> bool:
        """Relay readback for an existing primary claim, closing it only with signed confirmation."""
        if type(journal) is not ExecutionJournal or journal._config is not self.config or type(credential) is not AgentCredential:
            return False
        entry = journal.get(action)
        if entry is None or entry.authorization.credential_id != credential.identifier:
            return False
        journal.record_primary_observation(action, attempt, receipt)
        completion = await self.report_observed(action, attempt, credential, receipt, signed_completion=True)
        return journal.mark_primary_completed(action, attempt, completion)

    async def confirm_durable_primary(self, journal, credential, *, approved_action, action_type) -> bool:
        """Retrieve exact committed closure without polling or starting native work."""
        if (type(journal) is not ExecutionJournal or journal._config is not self.config
                or type(approved_action) is not UUID or type(credential) is not AgentCredential
                or type(action_type) is not ActionType):
            return False
        pending = journal.pending_primary_confirmation(action_type=action_type)
        if pending is None or pending[0] != approved_action:
            return False
        action, attempt, receipt = pending
        entry = journal.get(action)
        if entry is None or entry.authorization.credential_id != credential.identifier:
            return False
        completion = await self.report_observed(action, attempt, credential, receipt, signed_completion=True,
                                                confirmation_only=True)
        return journal.mark_primary_completed(action, attempt, completion)


class LabScanRuntime:
    """Process at most one manual scan delivery per explicit invocation."""

    def __init__(self, config: AgentConfig, journal: ExecutionJournal, adapter: NativeScanAdapter, *,
                 observer_uid: int | None = None, approved_action: UUID | None = None,
                 defender_observer: DefenderObserverPipe | None = None, defender_credential_id: UUID | None = None,
                 timing: TimingTracker | None = None, linux_credential_id: UUID | None = None,
                 lab_origin: str = LAB_ORIGIN, disposable_windows: bool = False):
        if type(disposable_windows) is not bool or disposable_windows and (
            defender_observer is None or timing is None or config.device_id in DISPOSABLE_SCAN_DENIED_DEVICES
            or config.server_url != lab_origin or lab_origin == LAB_ORIGIN
        ):
            raise ConfigurationError("fresh Windows scan requires isolated provisioning and authenticated timing")
        if linux_credential_id is not None and (
            observer_uid is None or defender_observer is not None or type(linux_credential_id) is not UUID
            or not linux_credential_id.int or linux_credential_id == PILOT_CREDENTIAL
            or config.device_id in {PILOT_DEVICE, WINDOWS_PILOT_DEVICE}
            or type(journal) is not ExecutionJournal or journal._config is not config
        ):
            raise ConfigurationError("alternate Linux pilot requires a dedicated observer and credential")
        if lab_origin != LAB_ORIGIN and linux_credential_id is None and not disposable_windows:
            raise ConfigurationError("alternate lab origin requires explicit pilot provisioning")
        if timing is not None and (type(timing) is not TimingTracker or defender_observer is None
                                   or type(journal) is not ExecutionJournal or journal._timing != timing.bounds):
            raise ConfigurationError("authenticated timing requires the independent Windows observer")
        if defender_observer is not None:
            if (type(defender_observer) is not DefenderObserverPipe or observer_uid is not None
                    or (not disposable_windows and config.device_id != WINDOWS_PILOT_DEVICE) or type(adapter) is not DefenderScan
                    or defender_observer.action_id != approved_action
                    or type(defender_credential_id) is not UUID or not defender_credential_id.int):
                raise ConfigurationError("invalid Windows pilot observer configuration")
        elif defender_credential_id is not None:
            raise ConfigurationError("Windows pilot credential requires its independent observer")
        elif observer_uid is not None:
            if (type(observer_uid) is not int or observer_uid <= 0 or type(approved_action) is not UUID
                    or not approved_action.int or (linux_credential_id is None and config.device_id != PILOT_DEVICE)):
                raise ConfigurationError("invalid independent pilot configuration")
        elif approved_action is not None or config.device_id == WINDOWS_PILOT_DEVICE:
            raise ConfigurationError("approved pilot requires an independent observer")
        self._client = LabScanClient(config, self._observed_status, lab_origin=lab_origin)
        self._journal = journal
        self._adapter = adapter
        self._lock = Lock()
        self._observer_uid = observer_uid
        self._defender_observer = defender_observer
        self._timing = timing
        self._pilot_credential = defender_credential_id if defender_observer is not None else (linux_credential_id or PILOT_CREDENTIAL)
        self._pilot_platform = "windows" if defender_observer is not None else "linux"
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

    async def run_once(self, credential: AgentCredential, *, probe: bool = False, stop=None) -> ScanStep:
        if probe and self._approved_action is None:
            raise ConfigurationError("delivery probe requires the independently observed pilot")
        if stop is not None and stop.is_set():
            return ScanStep.STOPPED
        if self._lock.locked():
            return ScanStep.BUSY
        async with self._lock:
            self._set_stage("scanner_preflight")
            try:
                if self._defender_observer is None:
                    self._adapter.command()
            except ScanUnavailable as error:
                self._failed(error)
                return ScanStep.UNAVAILABLE
            try:
                if self._approved_action is None:
                    return await self._run_once(credential, stop=stop)
                if credential.identifier != self._pilot_credential:
                    return ScanStep.UNAVAILABLE
                self._set_stage("observer_readiness")
                if self._defender_observer is None:
                    require_observer_ready(self._approved_action, self._observer_uid)
                else:
                    self._defender_observer.ready(authenticated_timing=self._timing is not None)
                if probe:
                    self._probe_ok()
                self._set_stage("heartbeat_transport")
                heartbeat = AgentClient(self._client.config, _PilotHeartbeatTransport(self._client.config, self._observed_status))
                return await self._run_with_capability(heartbeat, credential, probe=probe, stop=stop)
            except _FAILURES as error:
                # An interrupted acknowledgement or report can already have committed.
                self._failed(error)
                return ScanStep.RECONCILIATION_REQUIRED

    async def _run_with_capability(self, heartbeat: AgentClient, credential: AgentCredential, *, probe: bool, stop=None) -> ScanStep:
        self._set_stage("heartbeat")
        before = _now()
        start = monotonic()
        if self._timing is None:
            server_time = await heartbeat.heartbeat(credential)
        else:
            await heartbeat.heartbeat(credential, timing=self._timing)
        elapsed = monotonic() - start
        after = _now()
        if probe:
            self._probe_ok()
        self._set_stage("clock_alignment")
        if self._timing is None:
            start_delay, report_delay = _clock_delays(before, server_time, after, elapsed)
        else:
            if self._timing.bounds() is None:
                raise PilotClockError("authenticated server timing is unavailable")
            start_delay = report_delay = 0
        if probe:
            self._probe_ok()
        if stop is not None and stop.is_set():
            return ScanStep.STOPPED
        result = ScanStep.RECONCILIATION_REQUIRED
        try:
            self._set_stage("capability_advertisement")
            await self._advertise(heartbeat, credential)
            if stop is not None and stop.is_set():
                result = ScanStep.STOPPED
            elif probe:
                self._probe_ok()
                self._set_stage("poll_route_probe")
                await self._client.probe_poll_route(credential)
                self._probe_ok()
                result = ScanStep.DELIVERY_PROBE_PASSED
            else:
                result = await self._run_once(credential, start_delay=start_delay, report_delay=report_delay, stop=stop)
        except _FAILURES as error:
            self._failed(error)
        finally:
            self._set_stage("capability_cleanup")
            try:
                await heartbeat.heartbeat(credential)
            except _FAILURES as error:
                self._failed(error)
                # A failed withdrawal can leave stale readiness at the server.
                # Stop managed polling even if no instruction was delivered.
                if result in {ScanStep.DELIVERY_PROBE_PASSED, ScanStep.NO_DELIVERY}:
                    result = ScanStep.RECONCILIATION_REQUIRED
            else:
                if probe:
                    self._probe_ok()
        return result

    async def _advertise(self, heartbeat: AgentClient, credential: AgentCredential) -> None:
        config = heartbeat.config
        report = HeartbeatReport(agent_version=config.agent_version, protocol_version=config.protocol_version,
                                 platform=self._pilot_platform, reported_capabilities=("scan_endpoint",))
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

    async def _wait_for_timed_window(self, earliest: datetime, expiry: datetime) -> None:
        bounds = self._timing.bounds()
        if bounds is None:
            raise PilotClockError("authenticated execution timing is unavailable")
        if bounds.earliest < earliest:
            wait = earliest - bounds.earliest + timedelta(seconds=_CLOCK_MARGIN)
            if bounds.latest + wait >= expiry:
                raise PilotClockError("authenticated execution window is unproven")
            await sleep(wait.total_seconds())
            bounds = self._timing.bounds()
        if bounds is None or not bounds.fits_window(earliest, expiry):
            raise PilotClockError("authenticated execution window expired or is unproven")

    async def _run_once(self, credential: AgentCredential, *, start_delay: float = 0, report_delay: float = 0,
                        stop=None) -> ScanStep:
        if self._approved_action is not None and credential.identifier != self._pilot_credential:
            return ScanStep.UNAVAILABLE
        self._set_stage("poll_delivery")
        if self._timing is None:
            delivery = await self._client.poll_delivery(credential)
        else:
            bounds = self._timing.bounds()
            if bounds is None:
                raise PilotClockError("authenticated execution timing is unavailable")
            delivery = await self._client.poll_delivery(credential, now=bounds.latest)
        if delivery is None:
            return ScanStep.NO_DELIVERY
        authorization = delivery.authorization
        if not _is_pilot_scan(authorization.action):
            return ScanStep.UNSUPPORTED
        if self._approved_action is not None and authorization.action_id != self._approved_action:
            return ScanStep.RECONCILIATION_REQUIRED
        journal = self._journal
        ids = authorization.action_id, authorization.attempt_id
        self._set_stage("journal_receive")
        if self._timing is not None:
            await self._wait_for_timed_window(authorization.issued_at, authorization.expires_at)
        if stop is not None and stop.is_set():
            journal.receive(delivery.wire)
            return ScanStep.STOPPED
        digest = journal.begin_delivered_acknowledgement(delivery.wire, authorization)
        if digest is None:
            return ScanStep.DUPLICATE
        self._set_stage("acknowledgement")
        proof = None
        if self._timing is None:
            await self._client.acknowledge_scan(*ids, credential)
        else:
            nonce = self._defender_observer.timing_nonce()
            proof = await self._client.acknowledge_scan(*ids, credential, timing_nonce=nonce)
            try:
                ack, _ = parse_signed_acknowledgement(proof, self._client.config.trusted_keys)
                if ack.nonce != nonce or not ack.matches(authorization, delivery.wire):
                    raise ValueError
            except ValueError:
                raise ProtocolError("invalid attempt-bound timing acknowledgement") from None
        if not journal.confirm_acknowledgement(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
        if stop is not None and stop.is_set():
            return ScanStep.STOPPED
        if self._approved_action is not None:
            # Use real elapsed time to cross the proven acknowledgement bound.
            # The observer and verifier retain all original timestamp checks.
            await sleep(start_delay)
            if stop is not None and stop.is_set():
                return ScanStep.STOPPED
            self._set_stage("journal_claim")
            if journal.claim_instruction(*ids, expected_digest=digest) is None:
                return ScanStep.RECONCILIATION_REQUIRED
            self._set_stage("observer_receipt")
            if self._defender_observer is None:
                receipt = request_receipt(ids[0], delivery.wire, observer_uid=self._observer_uid)
            elif proof is not None:
                receipt = self._defender_observer.receipt(delivery.wire, timing_proof=proof)
            else:
                receipt = self._defender_observer.receipt(delivery.wire)
            if not journal.record_outcome(*ids, LocalObservation.EFFECT_UNVERIFIED):
                return ScanStep.RECONCILIATION_REQUIRED
            if self._timing is not None:
                try:
                    latest_completion = _parse_time(json.loads(receipt)["observation"]["completed_at"])
                except (KeyError, ValueError, TypeError, OverflowError, RecursionError):
                    raise PilotClockError("independent timing receipt cannot be reported safely") from None
                await self._wait_for_timed_window(max(authorization.issued_at, latest_completion), authorization.expires_at)
            else:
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
