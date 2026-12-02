"""Managed primary IP action wired to the shared signed dispatch and reversal lifecycle."""

from asyncio import get_running_loop, sleep, wait_for
from functools import partial
import logging
from random import uniform
from typing import Protocol
from uuid import UUID

from app.response.defender_timing import (
    IP_BLOCK_ACK_HEADER, RESTRICTION_ACK_HEADER, parse_signed_ip_block_acknowledgement, parse_signed_restriction_acknowledgement,
)
from app.response.domain import ActionType, AuthorizationMode
from app.response.ip_block_receipt import MAX_IP_BLOCK_RECEIPT
from app.response.primary_completion import MAX_PRIMARY_COMPLETION, MAX_PRIMARY_OBSERVATION, PRIMARY_COMPLETION_HEADER
from app.response.restriction_evidence import RESTRICTION_PRIMARIES

from .client import AgentClient, CredentialRejected, RetryLater, _json_response
from .config import AgentCredential, AgentError, ConfigurationError
from .ip_block_actuator import NativeIPChangeError
from .journal import ClaimedInstruction, ExecutionJournal, JournalError
from .restriction_peers import RestrictionPeerAdapter
from .reversal_runtime import ManagedReversalRuntime
from .runtime import AgentRuntime, RetrySchedule
from .timing import TimingTracker, execution_window_wait
from .transport import AGENT_ROOT, ManagedExecutionTransport, NetworkError, ProtocolError


log = logging.getLogger(__name__)
_CONFIRMATION_STAGES = {"pending_confirmation", "reversal_confirmation"}


class ManagedPrimaryAdapter(Protocol):
    """Action adapter boundary. Readiness can check both protected peers."""

    @property
    def journal_id(self) -> UUID: ...
    async def ready(self) -> bool: ...
    async def begin(self) -> str: ...
    async def execute(self, claim: ClaimedInstruction, wire: bytes, permit: str) -> None: ...
    async def observe(self, wire: bytes, permit: str) -> bytes: ...


class ManagedIPClient(AgentClient):
    def __init__(self, config):
        super().__init__(config, ManagedExecutionTransport(config))

    async def acknowledge_block(self, credential, action, attempt, nonce, *, restriction=False):
        nonce_key, header = ("restriction_nonce", RESTRICTION_ACK_HEADER) if restriction else ("ip_block_nonce", IP_BLOCK_ACK_HEADER)
        reply = await self._post(f"{AGENT_ROOT}/actions/{action}/ack", {
            "attempt_id": str(attempt), nonce_key: nonce,
        }, credential=credential)
        permit = reply.header(header)
        if reply.status != 200 or permit is None or _json_response(reply) != {
            "attempt_id": str(attempt), "state": "EXECUTING",
        }:
            raise ProtocolError("protected primary acknowledgement requires reconciliation")
        return permit

    async def report_block(self, credential, action, attempt, receipt, *, confirmation_only=False, restriction=False):
        limit = MAX_PRIMARY_OBSERVATION if restriction else MAX_IP_BLOCK_RECEIPT
        receipt_key, recover_key = (("observer_receipt", "observer_confirmation_only") if restriction
                                    else ("ip_block_receipt", "ip_block_confirmation_only"))
        if type(receipt) is not bytes or not 0 < len(receipt) <= limit or not receipt.isascii():
            raise ProtocolError("invalid independent primary receipt")
        body = {
            "attempt_id": str(attempt), "outcome": "postcondition_verified", receipt_key: receipt.decode("ascii"),
        }
        if confirmation_only:
            body[recover_key] = True
        reply = await self._post(f"{AGENT_ROOT}/actions/{action}/result", body, credential=credential)
        if reply.status != 200 or _json_response(reply) != {
            "attempt_id": str(attempt), "state": "SUCCEEDED", "outcome_verified": True,
        }:
            raise ProtocolError("protected primary result requires reconciliation")
        completion = reply.header(PRIMARY_COMPLETION_HEADER)
        if type(completion) is not str or not 0 < len(completion) <= MAX_PRIMARY_COMPLETION or not completion.isascii():
            raise ProtocolError("signed primary completion is unavailable")
        return completion.encode("ascii")


class ManagedIPRuntime:
    """Coordinate protected components without elevating the enrolled endpoint agent."""

    def __init__(self, client: ManagedIPClient, heartbeat: AgentRuntime, journal: ExecutionJournal,
                 credential: AgentCredential, timing: TimingTracker, *, preflight=None, begin=None, execute=None,
                 observe=None, adapter: ManagedPrimaryAdapter | RestrictionPeerAdapter | None = None,
                 reversals: ManagedReversalRuntime | None = None, enabled: bool = False,
                 primary_action: ActionType = ActionType.BLOCK_IP):
        restriction = type(adapter) is RestrictionPeerAdapter
        if (type(primary_action) is not ActionType or restriction and primary_action not in RESTRICTION_PRIMARIES
                or not restriction and primary_action is not ActionType.BLOCK_IP):
            raise ConfigurationError("managed action does not match its protected adapter")
        if adapter is not None:
            if (type(journal) is not ExecutionJournal or adapter.journal_id != journal.instance_id
                    or any(provider is not None for provider in (preflight, begin, execute, observe))):
                raise ConfigurationError("managed execution adapter does not match its journal")
            preflight, begin, execute, observe = adapter.ready, adapter.begin, adapter.execute, adapter.observe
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
        self._restriction = adapter if restriction else None
        self._primary_action = primary_action
        self._ack = partial(client.acknowledge_block, restriction=True) if restriction else client.acknowledge_block
        self._report = partial(client.report_block, restriction=True) if restriction else client.report_block
        self._enabled = enabled
        self._advertised = False
        self._stage = "startup"

    async def _once(self, stop) -> bool:
        self._stage = "primary_poll"
        bounds = self._timing.bounds()
        if bounds is None:
            raise ProtocolError("authenticated IP execution timing unavailable")
        if stop.is_set():
            return False
        delivery = await self._client.poll_delivery(self._credential, now=bounds.latest)
        if delivery is None:
            return False
        signed = delivery.authorization
        if (signed.action.action_type is not self._primary_action or signed.action.mode is AuthorizationMode.AUTOMATIC
                or self._restriction is not None and signed.action.mode is not AuthorizationMode.MANUAL):
            raise ProtocolError("managed delivery has an invalid action scope")
        scope = signed.action_id, signed.attempt_id
        delay = execution_window_wait(self._timing.bounds(), signed.issued_at, signed.expires_at)
        if delay:
            await sleep(delay)
        if stop.is_set():
            return False
        self._stage = "primary_receive"
        digest = self._journal.begin_delivered_acknowledgement(delivery.wire, signed)
        if digest is None:
            raise ProtocolError("managed IP delivery conflicts with existing work")
        baseline = ()
        if self._restriction is not None:
            self._stage = "independent_baseline"
            baseline = (await self._restriction.baseline(delivery.wire),)
        self._stage = "actuator_start"
        nonce = await self._begin()
        if stop.is_set():
            return False
        self._stage = "primary_acknowledgement"
        permit = await self._ack(self._credential, *scope, nonce)
        parse = parse_signed_restriction_acknowledgement if self._restriction is not None else parse_signed_ip_block_acknowledgement
        ack = parse(permit, self._client.config.trusted_keys)
        if not ack.matches(signed, delivery.wire) or ack.nonce != nonce:
            raise ProtocolError("IP block start permit differs from delivery")
        if stop.is_set():
            return False
        self._stage = "primary_claim"
        if not self._journal.confirm_acknowledgement(*scope):
            raise ProtocolError("managed IP acknowledgement conflicts with existing work")
        claim = self._journal.claim_instruction(*scope, expected_digest=digest)
        if claim is None:
            raise ProtocolError("IP block was already claimed")
        if stop.is_set():
            return False
        self._stage = "native_primary"
        await self._execute(claim, delivery.wire, permit, *baseline)
        self._stage = "independent_observation"
        receipt = await self._observe(delivery.wire, permit, *baseline)
        self._journal.record_primary_observation(*scope, receipt)
        self._stage = "primary_result"
        completion = await self._report(self._credential, *scope, receipt)
        self._stage = "primary_completion"
        self._journal.mark_primary_completed(*scope, completion)
        return True

    async def _withdraw(self) -> bool:
        if not self._advertised:
            return True
        try:
            await self._client.heartbeat(self._credential)
        except (AgentError, OSError):
            log.warning("Managed IP capability withdrawal was not confirmed")
            return False
        self._advertised = False
        return True

    async def _recover_committed(self, stop) -> bool:
        """Retrieve only committed confirmation, even if new execution is ineligible."""
        self._stage = "pending_confirmation"
        pending = self._journal.pending_primary_confirmation(action_type=self._primary_action)
        if pending is not None:
            action, attempt, receipt = pending
            completion = await self._report(self._credential, action, attempt, receipt, confirmation_only=True)
            self._journal.mark_primary_completed(action, attempt, completion)
            return True
        if self._reversals is not None and self._journal.has_unresolved_work():
            self._stage = "reversal_confirmation"
            return await self._reversals.process_once(stop, confirmation_only=True)
        return False

    async def _run_enabled(self, stop) -> None:
        if not self._journal.primary_completion_enabled():
            log.warning("Managed response paused stage=journal_readiness reason=upgrade_required")
            await self._heartbeat.run(stop)
            return
        config = self._client.config
        heartbeat = RetrySchedule(config.heartbeat_interval, config.max_backoff)
        polling = RetrySchedule(config.poll_interval, config.max_backoff)
        clock = get_running_loop().time
        next_heartbeat = next_poll = clock()
        ready = False
        paused = False
        confirmation_rejected = False
        while not stop.is_set():
            if clock() >= next_heartbeat:
                ready = False
                reason = "reconciliation_required" if paused else "dependency_unavailable"
                if not paused:
                    try:
                        ready = not self._journal.has_unresolved_work() and await self._preflight() is True
                    except (AgentError, OSError, ValueError):
                        log.warning("Managed response readiness failed stage=preflight")
                if self._timing.bounds() is None:
                    ready, reason = False, "timing_unavailable"
                self._advertised |= ready  # The backend may commit even if the heartbeat response is lost.
                try:
                    await self._client._heartbeat_report(self._credential, timing=self._timing,
                                                         capabilities=(self._primary_action.value,) if ready else ())
                    self._advertised = ready
                    delay = heartbeat.success()
                    log.info("Managed response readiness status=%s timing=%s",
                             "ready" if ready else reason, self._timing.health.value)
                except CredentialRejected:
                    self._advertised = False
                    return
                except RetryLater as error:
                    ready = False
                    delay = heartbeat.failure(error.retry_after)
                    log.warning("Managed response deferred stage=heartbeat")
                except (AgentError, OSError):
                    ready = False
                    delay = heartbeat.failure()
                    log.warning("Managed response failed stage=heartbeat")
                next_heartbeat = clock() + min(heartbeat.maximum, delay + uniform(0, 1))
                if stop.is_set():
                    return
            if clock() >= next_poll:
                delay = polling.interval
                if not confirmation_rejected:
                    try:
                        recovered = await self._recover_committed(stop)
                        if self._timing.bounds() is None:
                            ready = False
                        if not recovered and not paused and ready and not self._journal.has_unresolved_work():
                            self._stage = "preflight"
                            ready = await self._preflight() is True
                            if ready and not stop.is_set():
                                self._stage = "reversal"
                                if self._reversals is None or not await self._reversals.process_once(stop):
                                    await self._once(stop)
                        delay = polling.success()
                        if self._journal.has_unresolved_work():
                            ready = False
                    except CredentialRejected:
                        self._advertised = False
                        return
                    except (RetryLater, NetworkError) as error:
                        if self._stage not in _CONFIRMATION_STAGES | {"primary_poll", "primary_result"}:
                            paused = True
                        delay = polling.failure(error.retry_after if isinstance(error, RetryLater) else None)
                        ready = False
                        log.warning("Managed response deferred stage=%s", self._stage)
                    except NativeIPChangeError as error:
                        paused = True
                        log.warning("Managed response paused stage=%s reason=%s exit_code=%s",
                                    self._stage, error.stage, error.exit_code)
                    except (AgentError, OSError, ValueError) as error:
                        # A failed result response may be recovered only by reading committed confirmation.
                        confirmation_rejected = self._stage in _CONFIRMATION_STAGES
                        paused |= self._stage not in {"primary_result", "primary_completion"}
                        reason = "journal_rejected" if isinstance(error, JournalError) else "operation_unconfirmed"
                        log.warning("Managed response deferred stage=%s reason=%s", self._stage, reason)
                        ready = False
                    if paused or not ready:
                        ready = False
                        if not await self._withdraw():
                            paused = True
                elif ready:
                    ready = False
                    if not await self._withdraw():
                        paused = True
                next_poll = clock() + min(polling.maximum, delay + uniform(0, 0.5))
            try:
                await wait_for(stop.wait(), timeout=max(0, min(next_heartbeat, next_poll) - clock()))
            except TimeoutError:
                continue

    async def run(self, stop):
        if not self._enabled:
            await self._heartbeat.run(stop)
            return
        try:
            await self._run_enabled(stop)
        finally:
            await self._withdraw()
