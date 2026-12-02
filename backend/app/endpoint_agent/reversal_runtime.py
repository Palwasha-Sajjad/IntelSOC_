"""Opt-in lab reversal delivery, durable claim, and independent result reporting."""

from asyncio import sleep, wait_for
from datetime import timedelta
from hashlib import sha256
import logging

from app.response.action_protocol import MAX_ENVELOPE_BYTES, TrustedActionKeys
from app.response.agent_wire import POLL_CURSOR_HEADER, REVERSAL_COMPLETION_HEADER
from app.response.domain import ActionType, ROLLBACK_TYPES
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT
from app.response.reversal_protocol import (
    read_reversal_authorization, require_linked_reversal_grant, verify_reversal_ownership,
)

from .client import AgentClient, _json_response
from .config import AgentCredential, AgentError, ConfigurationError, validate_action_platform
from .ip_block_actuator import NativeIPChangeError
from .journal import ExecutionJournal, JournalError
from .restriction_peers import RestrictionPeerAdapter
from .runtime import AgentRuntime
from .timing import TimingTracker
from .transport import AGENT_ROOT, ManagedExecutionTransport, POLL, ProtocolError


log = logging.getLogger(__name__)
_ACTION_ROOT = AGENT_ROOT + "/actions/"


class ReversalClient(AgentClient):
    def __init__(self, config):
        super().__init__(config, ManagedExecutionTransport(config))

    def _authorization(self, reply, *, offer):
        if reply.status != 200 or reply.header("Content-Type") != "application/json":
            raise ProtocolError("unexpected reversal authorization response")
        try:
            return read_reversal_authorization(reply.body, self.config.trusted_keys, offer=offer), reply.body
        except ValueError:
            raise ProtocolError("invalid reversal authorization signature or scope") from None

    async def poll_reversal(self, credential, journal_id):
        reply = await self._post(POLL, {"reversal_journal_id": str(journal_id)}, credential=credential,
                                 response_limit=MAX_ENVELOPE_BYTES)
        if reply.status == 204 and not reply.body and reply.header(POLL_CURSOR_HEADER) is None:
            return None
        binding, wire = self._authorization(reply, offer=True)
        if (binding.action.device_id, binding.credential_id, binding.journal_id) != (
                self.config.device_id, credential.identifier, journal_id):
            raise ProtocolError("reversal offer is addressed to a different endpoint")
        try:
            validate_action_platform(binding.action, self._platform)
        except ValueError:
            raise ProtocolError("reversal offer does not match the endpoint platform") from None
        return binding, wire

    async def acknowledge_reversal(self, credential, offered, original):
        path = f"{_ACTION_ROOT}{offered.reversal_action_id}/ack"
        reply = await self._post(path, {"attempt_id": str(offered.reversal_attempt_id),
            "reversal_offer_digest": sha256(original).hexdigest()}, credential=credential)
        grant, wire = self._authorization(reply, offer=False)
        try:
            require_linked_reversal_grant(offered, grant)
        except ValueError:
            raise ProtocolError("reversal grant differs from the delivered offer") from None
        return grant, wire

    async def report_reversal(self, credential, grant, receipt, observed, *, confirmation_only=False):
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_LIVE_RECEIPT or not receipt.isascii():
            raise ProtocolError("invalid independent reversal receipt")
        restored = observed.outcome == "restored"
        attempt = str(grant.reversal_attempt_id)
        body = {
            "attempt_id": attempt, "outcome": "postcondition_verified" if restored else "already_satisfied",
            "reversal_receipt": receipt.decode("ascii"),
        }
        if confirmation_only:
            body["reversal_confirmation_only"] = True
        reply = await self._post(f"{_ACTION_ROOT}{grant.reversal_action_id}/result", body, credential=credential)
        if reply.status != 200 or _json_response(reply) != {
            "attempt_id": attempt, "state": "SUCCEEDED" if restored else "NO_OP", "outcome_verified": True,
        }:
            raise ProtocolError("reversal result requires reconciliation")
        completion = reply.header(REVERSAL_COMPLETION_HEADER)
        if type(completion) is not str or not 0 < len(completion) <= 2000 or not completion.isascii():
            raise ProtocolError("signed reversal completion is unavailable")
        return completion.encode("ascii")


class ManagedReversalRuntime:
    """Run a reversal only after fresh independent ownership and a new durable journal claim."""

    def __init__(self, client: ReversalClient, heartbeat: AgentRuntime, journal: ExecutionJournal,
                 credential: AgentCredential, timing: TimingTracker, *, inspect_ownership=None, execute=None, observe_outcome=None,
                 observer_trust: TrustedActionKeys, observer_key_id: str,
                 accepted_actions: frozenset[ActionType] = frozenset({ActionType.UNBLOCK_IP}), enabled=False,
                 restriction_peer: RestrictionPeerAdapter | None = None):
        if restriction_peer is not None:
            if (type(restriction_peer) is not RestrictionPeerAdapter or type(journal) is not ExecutionJournal
                    or restriction_peer.journal_id != journal.instance_id
                    or any(fn is not None for fn in (inspect_ownership, execute, observe_outcome))
                    or type(accepted_actions) is not frozenset
                    or not accepted_actions <= {ActionType.UNLOCK_USER, ActionType.UNSINKHOLE_DOMAIN}):
                raise ConfigurationError("restriction reversal peer does not match its scope")
            inspect_ownership = restriction_peer.inspect_ownership
            execute, observe_outcome = restriction_peer.restore, restriction_peer.observe_restoration
        if (type(client) is not ReversalClient or type(heartbeat) is not AgentRuntime or type(journal) is not ExecutionJournal
                or type(credential) is not AgentCredential or type(timing) is not TimingTracker or journal._timing != timing.bounds
                or client.config is not heartbeat._client.config or client.config is not journal._config
                or credential != heartbeat._credential or type(enabled) is not bool
                or type(observer_trust) is not TrustedActionKeys or observer_trust.get(observer_key_id) is None
                or client.config.trusted_keys.get(observer_key_id) is not None
                or type(accepted_actions) is not frozenset or not accepted_actions
                or ActionType.UNISOLATE_HOST in accepted_actions
                or any(type(action) is not ActionType or action not in ROLLBACK_TYPES.values()
                       for action in accepted_actions)
                or not all(callable(fn) for fn in (inspect_ownership, execute, observe_outcome))):
            raise ConfigurationError("invalid isolated reversal runtime configuration")
        self._client, self._heartbeat, self._journal = client, heartbeat, journal
        self._credential, self._timing = credential, timing
        self._inspect_ownership, self._execute, self._observe_outcome = inspect_ownership, execute, observe_outcome
        self._observer_trust, self._observer_key_id, self._enabled = observer_trust, observer_key_id, enabled
        self._accepted_actions = accepted_actions
        self._restriction_peer = restriction_peer

    async def _wait_window(self, binding):
        bounds = self._timing.bounds()
        if bounds is None or bounds.latest >= binding.expires_at:
            raise ProtocolError("authenticated reversal timing is unavailable or expired")
        if bounds.earliest < binding.issued_at:
            delay = binding.issued_at - bounds.earliest
            if bounds.latest + delay >= binding.expires_at:
                raise ProtocolError("authenticated reversal timing is ambiguous")
            await sleep(delay.total_seconds() + 0.005)
            bounds = self._timing.bounds()
        if bounds is None or not bounds.fits_window(binding.issued_at, binding.expires_at):
            raise ProtocolError("authenticated reversal timing is ambiguous")
        return bounds.latest

    async def process_once(self, stop, *, confirmation_only=False) -> bool:
        """Run one shared scheduler step without emitting another heartbeat."""
        if not self._enabled or stop.is_set():
            return False
        pending = self._journal.pending_reversal_confirmation(observer_trust=self._observer_trust,
                                                               observer_key_id=self._observer_key_id)
        if pending is not None:
            grant, receipt, observed = pending
            completion = await self._client.report_reversal(self._credential, grant, receipt, observed,
                                                           confirmation_only=True)
            self._journal.mark_reversal_completed(grant.reversal_attempt_id, completion)
            return True
        if confirmation_only:
            return False
        if self._timing.bounds() is None:
            raise ProtocolError("authenticated reversal timing is unavailable")
        delivery = await self._client.poll_reversal(self._credential, self._journal.instance_id)
        if delivery is None:
            return False
        offer, wire = delivery
        if offer.action.action_type not in self._accepted_actions:
            raise ProtocolError("reversal offer has no configured native handler")
        await self._wait_window(offer)
        ownership_wire = await self._inspect_ownership(offer, wire) if self._restriction_peer else await self._inspect_ownership(offer)
        checked_at = verify_reversal_ownership(ownership_wire, self._observer_trust, binding=offer,
                                               observer_key_id=self._observer_key_id)
        latest = await self._wait_window(offer)
        if not max(offer.issued_at, latest - timedelta(seconds=30)) <= checked_at <= latest:
            raise ProtocolError("independently observed ownership is stale")
        self._journal.check_reversal_offer(wire, offer, observed_effect_digest=offer.owned_effect_digest)
        if stop.is_set():
            return True
        grant, authorization = await self._client.acknowledge_reversal(self._credential, offer, wire)
        await self._wait_window(grant)
        if stop.is_set():
            return True
        claim = self._journal.claim_reversal(authorization, grant, observed_effect_digest=offer.owned_effect_digest)
        if claim is None:
            raise ProtocolError("reversal claim already exists")
        preparation = await self._execute(claim, grant, authorization)
        receipt = (await self._observe_outcome(grant, authorization, preparation) if self._restriction_peer
                   else await self._observe_outcome(grant, authorization))
        await self._wait_window(grant)
        observed = self._journal.record_reversal_observation(grant.reversal_attempt_id, receipt,
            observer_trust=self._observer_trust, observer_key_id=self._observer_key_id)
        completion = await self._client.report_reversal(self._credential, grant, receipt, observed)
        self._journal.mark_reversal_completed(grant.reversal_attempt_id, completion)
        return True

    async def run(self, stop):
        if self._enabled and not self._journal.reversal_completion_enabled():
            log.warning("Managed reversal paused stage=journal_readiness reason=upgrade_required")
            await self._heartbeat.run(stop)
            return
        while self._enabled and not stop.is_set():
            stage = "pending_confirmation"
            try:
                if await self.process_once(stop, confirmation_only=True):
                    break
                stage = "timing_heartbeat"
                await self._heartbeat._client.heartbeat(self._credential, timing=self._timing)
                stage = "reversal"
                if await self.process_once(stop):
                    break
            except NativeIPChangeError as error:
                log.warning("Managed reversal paused stage=%s reason=%s exit_code=%s",
                            stage, error.stage, error.exit_code)
                break
            except (AgentError, OSError, ValueError) as error:
                if isinstance(error, JournalError):
                    reason = "journal_rejected"
                elif isinstance(error, ProtocolError):
                    reason = "protocol_rejected"
                elif isinstance(error, TimeoutError):
                    reason = "deadline_elapsed"
                elif isinstance(error, OSError):
                    reason = "dependency_unavailable"
                elif isinstance(error, ValueError):
                    reason = "evidence_rejected"
                else:
                    reason = "agent_unavailable"
                log.warning("Managed reversal paused stage=%s reason=%s", stage, reason)
                break
            try:
                await wait_for(stop.wait(), timeout=self._client.config.poll_interval)
            except TimeoutError:
                continue
        if not stop.is_set():
            await self._heartbeat.run(stop)
