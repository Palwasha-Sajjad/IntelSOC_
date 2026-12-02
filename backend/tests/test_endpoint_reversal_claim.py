"""Exercise durable reversal claims with real SQLite and separately signed input."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import sqlite3
from uuid import uuid4

import pytest

from app.endpoint_agent.journal import JournalAuthorizationError, JournalConflict, LocalObservation
from app.endpoint_agent.timing import TimeBounds
from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.reversal_protocol import ReversalBinding, sign_reversal_binding
from test_endpoint_journal import persisted, profile, credential, setup, signing


@pytest.fixture
def reversal(persisted):
    saved = persisted
    device = saved.config.device_id
    params = {"ip": "10.8.0.21"}
    spec = validate_action(device, ActionType.BLOCK_IP, AuthorizationMode.MANUAL, params, duration_seconds=60)
    action = replace(saved.signing.action, action_type=spec.action_type, target_key=spec.target_key,
                     parameters=params, mitigation_duration_seconds=60)
    original_wire = saved.wire(candidate=action)
    action_id, attempt_id = saved.ids
    journal = saved.journal
    assert journal.receive(original_wire)
    assert journal.begin_acknowledgement(*saved.ids)
    assert journal.confirm_acknowledgement(*saved.ids)
    assert journal.claim_execution(*saved.ids)
    assert journal.record_outcome(*saved.ids, LocalObservation.EFFECT_UNVERIFIED)
    assert journal.mark_reported(*saved.ids)
    saved.at += timedelta(seconds=2)
    now = saved.at
    rollback = validate_action(device, ActionType.UNBLOCK_IP, AuthorizationMode.MANUAL, params)
    binding = ReversalBinding(action_id, attempt_id, uuid4(), uuid4(), saved.credentials.current.identifier,
                              journal.instance_id, uuid4(), sha256(original_wire).hexdigest(), "b" * 64, rollback,
                              now, now, now + timedelta(seconds=20), now + timedelta(seconds=25),
                              now + timedelta(seconds=30))
    return saved, binding, original_wire


def test_opt_in_upgrade_preserves_history_and_reversal_claim_survives_concurrent_replay(reversal):
    saved, binding, original_wire = reversal
    before = saved.journal.get(binding.original_action_id)
    timing = lambda: TimeBounds(saved.at, saved.at + timedelta(milliseconds=10))
    grant = sign_reversal_binding(binding, saved.signing.key)
    with pytest.raises(JournalConflict, match="disabled"):
        saved.reopen(timing=timing).claim_reversal(grant, binding, observed_effect_digest=binding.owned_effect_digest)
    saved.journal.enable_reversal_claims()
    saved.journal.enable_reversal_claims()

    def claim(_):
        return saved.reopen(timing=timing).claim_reversal(grant, binding, observed_effect_digest=binding.owned_effect_digest)

    with ThreadPoolExecutor(max_workers=2) as pool:
        claims = list(pool.map(claim, range(2)))
    winner, = [result for result in claims if result is not None]
    assert winner.action == binding.action and winner.digest == sha256(grant).hexdigest()
    assert claim(None) is None
    assert saved.reopen().has_unresolved_work()
    assert saved.reopen().get(binding.original_action_id) == before
    assert before._wire == original_wire
    db = sqlite3.connect(saved.path)
    try:
        assert db.execute("PRAGMA user_version").fetchone() == (3,)
        assert db.execute("SELECT action_id, attempt_id, digest, envelope FROM reversal_claims").fetchall() == [
            (str(binding.reversal_action_id), str(binding.reversal_attempt_id), winner.digest, grant),
        ]
    finally:
        db.close()


@pytest.mark.parametrize("change", ["ownership", "credential", "prior_attempt", "journal", "expired", "tampered"])
def test_reversal_rejects_invalid_binding_without_writing(reversal, change):
    saved, binding, _ = reversal
    saved.journal.enable_reversal_claims()
    altered = {"credential": {"credential_id": uuid4()}, "prior_attempt": {"original_attempt_id": uuid4()},
               "journal": {"journal_id": uuid4()}}.get(change, {})
    binding = replace(binding, **altered)
    grant = sign_reversal_binding(binding, saved.signing.key)
    if change == "tampered":
        grant += b" "
    effect = "c" * 64 if change == "ownership" else binding.owned_effect_digest
    latest = binding.expires_at if change == "expired" else saved.at + timedelta(milliseconds=10)
    journal = saved.reopen(timing=lambda: TimeBounds(saved.at, latest))
    before = saved.path.read_bytes()
    with pytest.raises(JournalAuthorizationError):
        journal.claim_reversal(grant, binding, observed_effect_digest=effect)
    assert saved.path.read_bytes() == before


def test_reversal_offer_is_read_only_and_cannot_authorize_execution(reversal):
    from app.response.reversal_protocol import read_reversal_authorization, require_linked_reversal_grant, sign_reversal_offer

    saved, binding, _ = reversal
    saved.journal.enable_reversal_claims()
    journal = saved.reopen(timing=lambda: TimeBounds(saved.at, saved.at + timedelta(milliseconds=10)))
    offer_wire = sign_reversal_offer(binding, saved.signing.key)
    before = saved.path.read_bytes()
    journal.check_reversal_offer(offer_wire, binding, observed_effect_digest=binding.owned_effect_digest)
    with pytest.raises(JournalAuthorizationError):
        journal.claim_reversal(offer_wire, binding, observed_effect_digest=binding.owned_effect_digest)
    assert saved.path.read_bytes() == before
    offer = read_reversal_authorization(offer_wire, saved.config.trusted_keys, offer=True)
    changed = replace(binding, owned_effect_digest="a"*64)
    grant_wire = sign_reversal_binding(changed, saved.signing.key)
    with pytest.raises(ValueError, match="offered scope"):
        require_linked_reversal_grant(offer, read_reversal_authorization(grant_wire, saved.config.trusted_keys))


@pytest.mark.parametrize("failure", [None, "lost_completion", "managed_timing_lost", "forged_completion", "observer_failed", "journal_upgrade",
                                     "forged_ownership", "stale_ownership", "unconfigured_action"])
def test_managed_reversal_enforces_durable_claim_and_signed_completion(reversal, monkeypatch, failure):
    import asyncio
    import json
    from unittest.mock import AsyncMock

    from app.endpoint_agent.client import AgentClient
    from app.endpoint_agent.ip_block_runtime import ManagedIPClient, ManagedIPRuntime
    from app.endpoint_agent.reversal_runtime import ManagedReversalRuntime, ReversalClient
    from app.endpoint_agent.runtime import AgentRuntime
    from app.endpoint_agent.timing import TimingTracker
    from app.endpoint_agent.transport import AgentReply, POLL
    from app.response.action_protocol import _canonical_json, _encode_base64url, _wire_time
    from app.response.agent_wire import REVERSAL_COMPLETION_HEADER
    from app.response.reversal_protocol import (
        _OBSERVATION_DOMAIN, sign_reversal_completion, sign_reversal_offer, sign_reversal_ownership,
    )
    from test_response_execution import ephemeral_dispatch_key

    saved, binding, _ = reversal
    before = saved.journal.get(binding.original_action_id)
    saved.journal.enable_reversal_claims()
    if failure != "journal_upgrade":
        saved.journal.enable_reversal_completion()
    observer, observer_trust = ephemeral_dispatch_key()
    credential = saved.credentials.current
    timing = TimingTracker()
    timing_ready = True
    monkeypatch.setattr(TimingTracker, "bounds", lambda self: (
        TimeBounds(saved.at, saved.at + timedelta(milliseconds=1)) if timing_ready else None))
    journal = saved.reopen(timing=timing.bounds)
    offer = sign_reversal_offer(binding, saved.signing.key)
    grant = sign_reversal_binding(binding, saved.signing.key)
    receipt_fields = {"authorization_digest": sha256(grant).hexdigest(), "key_id": observer.key_id,
                      "outcome": "restored", "evidence_digest": "c"*64,
                      "acknowledged_at": _wire_time(binding.acknowledged_at), "checked_at": _wire_time(saved.at)}
    signature = observer._private_key.sign(_OBSERVATION_DOMAIN + _canonical_json(receipt_fields))
    receipt = _canonical_json({"payload": receipt_fields, "signature": _encode_base64url(signature)})
    completion = sign_reversal_completion(binding, sha256(grant).hexdigest(), sha256(receipt).hexdigest(),
                                          "restored", observer if failure == "forged_completion" else saved.signing.key)
    seen = []
    api = f"/api/v1/response/agent/actions/{binding.reversal_action_id}"

    class Transport:
        async def post(self, path, body, *, bearer, response_limit):
            assert bearer == credential.value
            seen.append(path)
            request = json.loads(body)
            headers = (("Content-Type", "application/json"),)
            if path == POLL:
                assert request == {"reversal_journal_id": str(journal.instance_id)}
                return AgentReply(200, headers, offer)
            if path == api + "/ack":
                assert request == {"attempt_id": str(binding.reversal_attempt_id),
                                   "reversal_offer_digest": sha256(offer).hexdigest()}
                return AgentReply(200, headers, grant)
            assert path == api + "/result" and request["reversal_receipt"] == receipt.decode("ascii")
            assert request.get("reversal_confirmation_only", False) == (saved.at > binding.expires_at)
            if failure not in {"lost_completion", "managed_timing_lost"}:
                headers += ((REVERSAL_COMPLETION_HEADER, completion.decode("ascii")),)
            return AgentReply(200, headers, _canonical_json({"attempt_id": str(binding.reversal_attempt_id),
                                                           "state": "SUCCEEDED", "outcome_verified": True}))

    async def native_effect(claim, received, authorization):
        assert received == binding and claim.digest == sha256(grant).hexdigest()
        assert authorization == grant
        with sqlite3.connect(saved.path) as db:
            assert db.execute("SELECT envelope FROM reversal_claims").fetchone() == (grant,)

    actor = ReversalClient.__new__(ReversalClient)
    AgentClient.__init__(actor, saved.config, Transport())
    heartbeat = AgentRuntime(actor, credential)
    monkeypatch.setattr(actor, "heartbeat", AsyncMock())
    monkeypatch.setattr(heartbeat, "run", AsyncMock())
    native = AsyncMock(side_effect=native_effect)
    observer_call = AsyncMock(return_value=b"invalid receipt" if failure == "observer_failed" else receipt)
    checked_at = saved.at - timedelta(seconds=1) if failure == "stale_ownership" else saved.at
    signer = saved.signing.key if failure == "forged_ownership" else observer
    ownership = sign_reversal_ownership(binding, checked_at, signer)
    inspect = AsyncMock(return_value=ownership)
    runtime = ManagedReversalRuntime(actor, heartbeat, journal, credential, timing, enabled=True,
        accepted_actions=frozenset({ActionType.UNLOCK_USER if failure == "unconfigured_action" else ActionType.UNBLOCK_IP}),
        inspect_ownership=inspect, execute=native,
        observe_outcome=observer_call, observer_trust=observer_trust, observer_key_id=observer.key_id)

    async def run():
        await runtime.run(asyncio.Event())

    asyncio.run(run())
    heartbeat.run.assert_awaited_once()
    assert saved.reopen().get(binding.original_action_id) == before
    if failure in {"journal_upgrade", "forged_ownership", "stale_ownership", "unconfigured_action"}:
        native.assert_not_awaited()
        assert seen == ([] if failure == "journal_upgrade" else [POLL])
        if failure == "unconfigured_action":
            inspect.assert_not_awaited()
        return
    native.assert_awaited_once()
    observer_call.assert_awaited_once()
    assert seen == [POLL, api + "/ack"] + ([] if failure == "observer_failed" else [api + "/result"])
    with sqlite3.connect(saved.path) as db:
        persisted_completion = db.execute("SELECT completion FROM reversal_completions").fetchall()
        persisted_observation = db.execute("SELECT receipt FROM reversal_observations").fetchall()
    assert persisted_observation == ([] if failure == "observer_failed" else [(receipt,)])
    if failure is None:
        assert persisted_completion == [(completion,)]
        assert not journal.mark_reversal_completed(binding.reversal_attempt_id, completion)
    else:
        assert persisted_completion == []
    assert journal.has_unresolved_work()  # The original observation is still historical.

    if failure in {"lost_completion", "managed_timing_lost"}:
        coordinated = failure == "managed_timing_lost"
        saved.at = binding.expires_at + timedelta(minutes=1)
        failure = None
        seen.clear()
        if coordinated:
            timing_ready = False
            journal.enable_primary_completion()
            stop = asyncio.Event()
            managed_client = ManagedIPClient.__new__(ManagedIPClient)
            AgentClient.__init__(managed_client, saved.config, Transport())
            managed_client._heartbeat_report = AsyncMock()
            preflight = AsyncMock(return_value=True)

            async def end_iteration(waiter, *, timeout):
                stop.set()
                await waiter

            monkeypatch.setattr("app.endpoint_agent.ip_block_runtime.wait_for", end_iteration)
            managed = ManagedIPRuntime(managed_client, AgentRuntime(managed_client, credential), journal,
                credential, timing, enabled=True, preflight=preflight, begin=AsyncMock(), execute=native,
                observe=observer_call, reversals=runtime)
            asyncio.run(managed.run(stop))
            managed_client._heartbeat_report.assert_awaited_once_with(credential, timing=timing, capabilities=())
            preflight.assert_not_awaited()
            assert journal.has_unresolved_work()  # The unrelated original journal barrier still applies.
        else:
            asyncio.run(run())
        assert seen == [api + "/result"]
        native.assert_awaited_once()
        observer_call.assert_awaited_once()
        with sqlite3.connect(saved.path) as db:
            assert db.execute("SELECT completion FROM reversal_completions").fetchall() == [(completion,)]
    if failure == "observer_failed":
        seen.clear()
        asyncio.run(run())
        assert not seen
        native.assert_awaited_once()
