"""Managed primary IP action wired to the shared signed dispatch and reversal lifecycle."""

from asyncio import sleep, wait_for
from hashlib import sha256
import logging

from app.response.defender_timing import IP_BLOCK_ACK_HEADER, parse_signed_ip_block_acknowledgement
from app.response.domain import ActionType, AuthorizationMode
from app.response.ip_block_receipt import MAX_IP_BLOCK_RECEIPT

from .client import AgentClient, _json_response
from .config import AgentCredential, AgentError, ConfigurationError
from .ip_block_actuator import NativeIPChangeError
from .journal import ExecutionJournal, LocalObservation
from .reversal_runtime import ManagedReversalRuntime
from .runtime import AgentRuntime
from .timing import TimingTracker, execution_window_wait
from .transport import AGENT_ROOT, ManagedExecutionTransport, ProtocolError


log = logging.getLogger(__name__)


class ManagedIPClient(AgentClient):
    def __init__(self, config):
        super().__init__(config, ManagedExecutionTransport(config))

    async def acknowledge_block(self, credential, action, attempt, nonce):
        reply = await self._post(f"{AGENT_ROOT}/actions/{action}/ack", {
            "attempt_id": str(attempt), "ip_block_nonce": nonce,
        }, credential=credential)
        permit = reply.header(IP_BLOCK_ACK_HEADER)
        if reply.status != 200 or permit is None or _json_response(reply) != {
            "attempt_id": str(attempt), "state": "EXECUTING",
        }:
            raise ProtocolError("IP block acknowledgement requires reconciliation")
        return permit

    async def report_block(self, credential, action, attempt, receipt):
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_IP_BLOCK_RECEIPT or not receipt.isascii():
            raise ProtocolError("invalid independent IP block receipt")
        reply = await self._post(f"{AGENT_ROOT}/actions/{action}/result", {
            "attempt_id": str(attempt), "outcome": "postcondition_verified", "ip_block_receipt": receipt.decode("ascii"),
        }, credential=credential)
        if reply.status != 200 or _json_response(reply) != {
            "attempt_id": str(attempt), "state": "SUCCEEDED", "outcome_verified": True,
        }:
            raise ProtocolError("IP block result requires reconciliation")


class ManagedIPRuntime:
    """Coordinate protected components without elevating the enrolled endpoint agent."""

    def __init__(self, client: ManagedIPClient, heartbeat: AgentRuntime, journal: ExecutionJournal,
                 credential: AgentCredential, timing: TimingTracker, *, preflight, begin, execute, observe,
                 reversals: ManagedReversalRuntime | None = None, enabled: bool = False):
        if (type(client) is not ManagedIPClient or type(heartbeat) is not AgentRuntime
                or type(journal) is not ExecutionJournal or type(credential) is not AgentCredential
                or type(timing) is not TimingTracker or journal._timing != timing.bounds
                or client.config is not heartbeat._client.config or client.config is not journal._config
                or credential != heartbeat._credential or type(enabled) is not bool
                or (reversals is not None and (type(reversals) is not ManagedReversalRuntime
                    or reversals._journal is not journal or reversals._credential != credential))
                or not all(callable(provider) for provider in (preflight, begin, execute, observe))):
            raise ConfigurationError("invalid managed IP execution configuration")
        self._client, self._heartbeat, self._journal = client, heartbeat, journal
        self._credential, self._timing, self._reversals = credential, timing, reversals
        self._preflight, self._begin, self._execute, self._observe = preflight, begin, execute, observe
        self._enabled = enabled
        self._advertised = False

    async def _once(self, stop) -> bool:
        if self._timing.bounds() is None:
            await self._client.heartbeat(self._credential, timing=self._timing)
        if self._timing.bounds() is None or stop.is_set():
            return False
        self._advertised = True  # A lost reply can still leave the capability registered.
        await self._client._heartbeat_report(self._credential, timing=self._timing, capabilities=("block_ip",))
        bounds = self._timing.bounds()
        if bounds is None:
            raise ProtocolError("authenticated IP execution timing unavailable")
        if stop.is_set():
            return False
        delivery = await self._client.poll_delivery(self._credential, now=bounds.latest)
        if delivery is None:
            return False
        signed = delivery.authorization
        if (signed.action.action_type is not ActionType.BLOCK_IP or signed.action.mode is AuthorizationMode.AUTOMATIC):
            raise ProtocolError("managed IP delivery has an invalid action scope")
        scope = signed.action_id, signed.attempt_id
        delay = execution_window_wait(self._timing.bounds(), signed.issued_at, signed.expires_at)
        if delay:
            await sleep(delay)
        if stop.is_set():
            return False
        if not self._journal.receive(delivery.wire) or not self._journal.begin_acknowledgement(*scope):
            raise ProtocolError("managed IP delivery conflicts with existing work")
        nonce = await self._begin()
        if stop.is_set():
            return False
        permit = await self._client.acknowledge_block(self._credential, *scope, nonce)
        ack = parse_signed_ip_block_acknowledgement(permit, self._client.config.trusted_keys)
        if not ack.matches(signed, delivery.wire) or ack.nonce != nonce:
            raise ProtocolError("IP block start permit differs from delivery")
        if stop.is_set():
            return False
        if not self._journal.confirm_acknowledgement(*scope):
            raise ProtocolError("managed IP acknowledgement conflicts with existing work")
        claim = self._journal.claim_instruction(*scope, expected_digest=sha256(delivery.wire).hexdigest())
        if claim is None:
            raise ProtocolError("IP block was already claimed")
        if stop.is_set():
            return False
        await self._execute(claim, delivery.wire, permit)
        receipt = await self._observe(delivery.wire, permit)
        self._journal.record_outcome(*scope, LocalObservation.EFFECT_UNVERIFIED)
        await self._client.report_block(self._credential, *scope, receipt)
        self._journal.mark_reported(*scope)
        return True

    async def _withdraw(self) -> None:
        if not self._advertised:
            return
        self._advertised = False
        try:
            await self._client.heartbeat(self._credential)
        except (AgentError, OSError):
            log.warning("Managed IP capability withdrawal was not confirmed")

    async def _run_enabled(self, stop) -> bool:
        while not stop.is_set():
            try:
                unresolved = self._journal.has_unresolved_work()
                if not unresolved and await self._preflight() is not True:
                    break
                if unresolved or await self._once(stop):
                    if self._reversals is not None and not stop.is_set():
                        await self._withdraw()
                        await self._reversals.run(stop)
                        return True
                    break
            except NativeIPChangeError as error:
                log.warning("Managed IP execution paused stage=%s exit_code=%s", error.stage, error.exit_code)
                break
            except (AgentError, OSError, ValueError):
                log.warning("Managed IP execution paused for reconciliation")
                break
            if not stop.is_set():
                try:
                    await wait_for(stop.wait(), timeout=self._client.config.poll_interval)
                except TimeoutError:
                    continue
        return False

    async def run(self, stop):
        try:
            handled = await self._run_enabled(stop) if self._enabled else False
        finally:
            await self._withdraw()
        if not handled and not stop.is_set():
            await self._heartbeat.run(stop)
