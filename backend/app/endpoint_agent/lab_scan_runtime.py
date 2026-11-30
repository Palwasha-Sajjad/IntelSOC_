"""Explicit one-shot scan runtime for the isolated heartbeat lab."""

from asyncio import Lock
from enum import StrEnum
from hashlib import sha256
from uuid import UUID

from app.response.action_protocol import MAX_ENVELOPE_BYTES, ActionAuthorizationError
from app.response.agent_wire import agent_uuid

from .client import AgentClient, _json_response
from .config import AgentConfig, AgentCredential, AgentError, ConfigurationError
from .journal import ExecutionJournal, JournalError, JournalState, LocalObservation
from .native_scan import NativeScanAdapter, ScanUnavailable, _is_pilot_scan, run_journal_scan
from .transport import AGENT_ROOT, MAX_METADATA_BYTES, POLL, AgentReply, HttpsTransport, ProtocolError


LAB_ORIGIN = "https://intelsoc-heartbeat.lab.test:9445"
_ACTION_ROOT = AGENT_ROOT + "/actions/"


class ScanStep(StrEnum):
    NO_DELIVERY = "no_delivery"
    DUPLICATE = "duplicate"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    BUSY = "busy"
    OBSERVATION_RECORDED = "observation_recorded"
    INCONCLUSIVE_REPORTED = "inconclusive_reported"
    RECONCILIATION_REQUIRED = "reconciliation_required"


class LabScanTransport(HttpsTransport):
    """Use the existing TLS checks with a lab-only action route allowlist."""

    def __init__(self, config: AgentConfig):
        super().__init__(config)
        if self.profile.origin != LAB_ORIGIN:
            raise ConfigurationError("scan transport requires the isolated lab origin")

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
        return await self._send(path, body, bearer=bearer, response_limit=response_limit)


class LabScanClient(AgentClient):
    def __init__(self, config: AgentConfig):
        super().__init__(config, LabScanTransport(config))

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


class LabScanRuntime:
    """Process at most one manual scan delivery per explicit invocation."""

    def __init__(self, config: AgentConfig, journal: ExecutionJournal, adapter: NativeScanAdapter):
        self._client = LabScanClient(config)
        self._journal = journal
        self._adapter = adapter
        self._lock = Lock()

    async def run_once(self, credential: AgentCredential) -> ScanStep:
        if self._lock.locked():
            return ScanStep.BUSY
        async with self._lock:
            try:
                self._adapter.command()
            except ScanUnavailable:
                return ScanStep.UNAVAILABLE
            try:
                return await self._run_once(credential)
            except (ActionAuthorizationError, AgentError, JournalError, ScanUnavailable):
                # An interrupted acknowledgement or report can already have committed.
                return ScanStep.RECONCILIATION_REQUIRED

    async def _run_once(self, credential: AgentCredential) -> ScanStep:
        delivery = await self._client.poll_delivery(credential)
        if delivery is None:
            return ScanStep.NO_DELIVERY
        authorization = delivery.authorization
        if not _is_pilot_scan(authorization.action):
            return ScanStep.UNSUPPORTED
        journal = self._journal
        ids = authorization.action_id, authorization.attempt_id
        digest = sha256(delivery.wire).hexdigest()
        if not journal.receive(delivery.wire):
            return ScanStep.DUPLICATE
        entry = journal.get(ids[0])
        if (entry is None or entry.state is not JournalState.RECEIVED
                or entry.authorization != authorization or entry.digest != digest):
            return ScanStep.RECONCILIATION_REQUIRED
        if not journal.begin_acknowledgement(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
        await self._client.acknowledge_scan(*ids, credential)
        if not journal.confirm_acknowledgement(*ids):
            return ScanStep.RECONCILIATION_REQUIRED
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
