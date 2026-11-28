"""Synthetic orchestration against real disposable SQLite journals."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import sqlite3
from threading import Event
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.endpoint_agent.client import AgentClient
from app.endpoint_agent.config import AgentCredential
from app.endpoint_agent.journal import ClaimedInstruction, JournalError, JournalState, LocalObservation
from app.endpoint_agent.synthetic_lifecycle import (
    LifecycleResult, SyntheticAcknowledgement, SyntheticDelivery, SyntheticInstruction, SyntheticLifecycle,
)
from app.response.agent_secrets import CREDENTIAL_PREFIX, generate_agent_secret
from app.response.domain import ActionType
from test_endpoint_agent import SyntheticTransport, credential, profile, run, signing, wire_reply
from test_endpoint_journal import persisted
from test_response_service import NOW, setup


def delivery(persisted):
    return SyntheticDelivery(*persisted.ids, persisted.wire())


def adapters(persisted, observation=LocalObservation.EFFECT_UNVERIFIED):
    ack = Mock()
    ack.acknowledge.side_effect = SyntheticAcknowledgement
    handler = Mock()
    handler.observe.return_value = observation
    return SyntheticLifecycle(persisted.journal, ack, {ActionType.SCAN_ENDPOINT: handler}), ack, handler


def history(persisted):
    return persisted.reopen().get(persisted.ids[0])


@pytest.mark.parametrize("observation", list(LocalObservation))
def test_synthetic_lifecycle_records_only_local_observation(persisted, observation, caplog):
    lifecycle, ack, handler = adapters(persisted, observation)
    incoming = delivery(persisted)

    def acknowledge(*ids):
        assert history(persisted).state is JournalState.ACK_PENDING
        return SyntheticAcknowledgement(*ids)

    def observe(instruction):
        assert history(persisted).state is JournalState.EXECUTING
        assert type(instruction) is SyntheticInstruction
        assert (instruction.action_id, instruction.attempt_id) == persisted.ids
        assert instruction.action.parameters.model_dump() == persisted.signing.action.parameters
        return observation

    ack.acknowledge.side_effect = acknowledge
    handler.observe.side_effect = observe
    assert lifecycle.process(incoming) is LifecycleResult.OBSERVATION_RECORDED
    ack.acknowledge.assert_called_once_with(*persisted.ids)
    handler.observe.assert_called_once()
    saved = history(persisted)
    assert [event.state for event in saved.history] == [
        JournalState.RECEIVED, JournalState.ACK_PENDING, JournalState.ACKNOWLEDGED,
        JournalState.EXECUTING, JournalState.OUTCOME_RECORDED,
    ]
    assert saved.history[-1].code == observation.value
    assert not caplog.records
    assert "wire=" not in repr(incoming)
    assert "parameters" not in repr(handler.observe.call_args.args[0])


def test_duplicate_and_conflict_never_invoke_adapters_after_restart(persisted):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    assert lifecycle.process(incoming) is LifecycleResult.OBSERVATION_RECORDED
    saved = history(persisted)
    restarted = SyntheticLifecycle(persisted.reopen(), ack, {ActionType.SCAN_ENDPOINT: handler})
    assert restarted.process(incoming) is LifecycleResult.DUPLICATE
    new_attempt = uuid4()
    conflict = SyntheticDelivery(incoming.action_id, new_attempt, persisted.wire(attempt_id=new_attempt))
    assert restarted.process(conflict) is LifecycleResult.CONFLICT
    assert history(persisted) == saved
    ack.acknowledge.assert_called_once()
    handler.observe.assert_called_once()


@pytest.mark.parametrize("reason", ["tampered", "wrong_credential", "wrong_device", "expired"])
def test_invalid_authorizations_are_refused_before_adapters(persisted, reason):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    if reason == "tampered":
        incoming = replace(incoming, wire=incoming.wire.replace(b'"version":1', b'"version":2'))
    elif reason == "wrong_credential":
        incoming = replace(incoming, wire=persisted.wire(credential_id=uuid4()))
    elif reason == "wrong_device":
        candidate = replace(persisted.signing.action, device_id=uuid4())
        incoming = replace(incoming, wire=persisted.wire(candidate=candidate))
    else:
        persisted.at = persisted.signing.opts["expires_at"]
    assert lifecycle.process(incoming) is LifecycleResult.AUTHORIZATION_REJECTED
    assert history(persisted) is None
    ack.acknowledge.assert_not_called()
    handler.observe.assert_not_called()


@pytest.mark.parametrize("field", ["action_id", "attempt_id", "wire"])
def test_untrusted_fixture_correlation_cannot_select_another_action(persisted, field):
    lifecycle, ack, handler = adapters(persisted)
    incoming = replace(delivery(persisted), **{field: True if field == "wire" else uuid4()})
    assert lifecycle.process(incoming) is LifecycleResult.CORRELATION_REJECTED
    expected = history(persisted)
    if field == "wire":
        assert expected is None
    else:
        assert expected.state is JournalState.RECEIVED
    ack.acknowledge.assert_not_called()
    handler.observe.assert_not_called()


def test_valid_but_unregistered_action_stays_unacknowledged(persisted):
    ack = Mock()
    lifecycle = SyntheticLifecycle(persisted.journal, ack, {})
    assert lifecycle.process(delivery(persisted)) is LifecycleResult.UNSUPPORTED_ACTION
    assert history(persisted).state is JournalState.RECEIVED
    ack.acknowledge.assert_not_called()


@pytest.mark.parametrize("bad_handler_type", ["scan_endpoint", ActionType.UNBLOCK_IP])
def test_handler_registry_rejects_untyped_and_rollback_dispatch(persisted, bad_handler_type):
    with pytest.raises(ValueError, match="synthetic lifecycle handler registry"):
        SyntheticLifecycle(persisted.journal, Mock(), {bad_handler_type: Mock()})
    assert history(persisted) is None


@pytest.mark.parametrize("mode", ["unconfirmed", "mismatched", "boolean", "exception"])
def test_unconfirmed_acknowledgement_remains_uncertain_without_retry(persisted, mode, caplog):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    ack.acknowledge.side_effect = None
    if mode == "exception":
        ack.acknowledge.side_effect = RuntimeError("synthetic sensitive adapter detail")
    else:
        ack.acknowledge.return_value = {
            "unconfirmed": None, "mismatched": SyntheticAcknowledgement(incoming.action_id, uuid4()), "boolean": True,
        }[mode]
    assert lifecycle.process(incoming) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is JournalState.ACK_PENDING
    assert lifecycle.process(incoming) is LifecycleResult.DUPLICATE
    assert persisted.reopen().recover() == 1
    assert history(persisted).history[-1].code == "ACK_UNCERTAIN"
    ack.acknowledge.assert_called_once()
    handler.observe.assert_not_called()
    assert not caplog.records


@pytest.mark.parametrize("observation", [True, {"code": "EFFECT_UNVERIFIED"}, "x" * 4096, RuntimeError("adapter failure")])
def test_unbounded_or_ambiguous_handler_output_leaves_claim_for_recovery(persisted, observation, caplog):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    if isinstance(observation, Exception):
        handler.observe.side_effect = observation
    else:
        handler.observe.return_value = observation
    assert lifecycle.process(incoming) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is JournalState.EXECUTING
    assert lifecycle.process(incoming) is LifecycleResult.DUPLICATE
    assert persisted.reopen().recover() == 1
    assert history(persisted).history[-1].code == "EXECUTION_INTERRUPTED"
    ack.acknowledge.assert_called_once()
    handler.observe.assert_called_once()
    assert not caplog.records


@pytest.mark.parametrize("method, state, ack_count, handler_count", [
    ("receive", JournalState.RECEIVED, 0, 0),
    ("begin_acknowledgement", JournalState.ACK_PENDING, 0, 0),
    ("confirm_acknowledgement", JournalState.ACKNOWLEDGED, 1, 0),
    ("claim_instruction", JournalState.EXECUTING, 1, 0),
    ("record_outcome", JournalState.OUTCOME_RECORDED, 1, 1),
])
def test_error_after_persisting_never_advances_to_next_step(
    persisted, monkeypatch, method, state, ack_count, handler_count,
):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    original = getattr(persisted.journal, method)

    def fail_after_commit(*args, **kwargs):
        result = original(*args, **kwargs)
        if method == "claim_instruction":
            assert type(result) is ClaimedInstruction
        else:
            assert result is True
        raise JournalError("synthetic failure after commit")

    with monkeypatch.context() as patches:
        patches.setattr(persisted.journal, method, fail_after_commit)
        assert lifecycle.process(incoming) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is state
    assert lifecycle.process(incoming) is LifecycleResult.DUPLICATE
    assert ack.acknowledge.call_count == ack_count
    assert handler.observe.call_count == handler_count


def test_actual_sqlite_rollback_during_claim_never_invokes_handler(persisted, monkeypatch):
    lifecycle, ack, handler = adapters(persisted)
    original = persisted.journal._advance

    def fail(*args, **kwargs):
        changed_at = original(*args, **kwargs)
        if args[2] is JournalState.EXECUTING:
            raise sqlite3.OperationalError("synthetic fault before claim commit")
        return changed_at

    monkeypatch.setattr(persisted.journal, "_advance", fail)
    assert lifecycle.process(delivery(persisted)) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is JournalState.ACKNOWLEDGED
    assert persisted.reopen().recover() == 1
    assert history(persisted).history[-1].code == "ACKNOWLEDGED_UNSTARTED"
    ack.acknowledge.assert_called_once()
    handler.observe.assert_not_called()


@pytest.mark.parametrize("reason", ["expired", "rotated"])
def test_authorization_change_during_synthetic_ack_prevents_handler(persisted, reason):
    lifecycle, ack, handler = adapters(persisted)

    def change_and_ack(*ids):
        if reason == "expired":
            persisted.at = persisted.signing.opts["expires_at"]
        else:
            persisted.credentials.current = AgentCredential(generate_agent_secret(CREDENTIAL_PREFIX)[1])
        return SyntheticAcknowledgement(*ids)

    ack.acknowledge.side_effect = change_and_ack
    assert lifecycle.process(delivery(persisted)) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is JournalState.ACK_PENDING
    handler.observe.assert_not_called()
    assert persisted.reopen().recover() == 1


def test_expiry_after_claim_commit_does_not_invoke_handler(persisted, monkeypatch):
    lifecycle, ack, handler = adapters(persisted)
    original = persisted.journal._transaction
    armed = False

    def acknowledge(*ids):
        nonlocal armed
        armed = True
        return SyntheticAcknowledgement(*ids)

    @contextmanager
    def check_commit(**kwargs):
        with original(**kwargs) as db:
            yield db
        if armed and history(persisted).state is JournalState.EXECUTING:
            persisted.at = persisted.signing.opts["expires_at"]

    ack.acknowledge.side_effect = acknowledge
    monkeypatch.setattr(persisted.journal, "_transaction", check_commit)
    assert lifecycle.process(delivery(persisted)) is LifecycleResult.RECONCILIATION_REQUIRED
    assert history(persisted).state is JournalState.EXECUTING
    handler.observe.assert_not_called()


def test_interrupted_handler_stays_unresolved_after_restart(persisted):
    lifecycle, ack, handler = adapters(persisted)
    incoming = delivery(persisted)
    handler.observe.side_effect = KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        lifecycle.process(incoming)
    assert history(persisted).state is JournalState.EXECUTING
    restarted = persisted.reopen()
    assert restarted.recover() == 1
    assert restarted.recover() == 0
    assert history(persisted).state is JournalState.RECOVERY_REQUIRED
    assert lifecycle.process(incoming) is LifecycleResult.DUPLICATE
    ack.acknowledge.assert_called_once()
    handler.observe.assert_called_once()


def test_single_coordinator_and_independent_journal_block_competing_processing(persisted):
    lifecycle, ack, handler = adapters(persisted)
    entered, release = Event(), Event()

    def pause(*ids):
        entered.set()
        assert release.wait(timeout=5)
        return SyntheticAcknowledgement(*ids)

    ack.acknowledge.side_effect = pause
    incoming = delivery(persisted)
    separate_action = replace(persisted.signing.action, action_id=uuid4())
    attempt = uuid4()
    competing = SyntheticDelivery(separate_action.action_id, attempt,
                                 persisted.wire(candidate=separate_action, attempt_id=attempt))
    peer_ack, peer_handler = Mock(), Mock()
    peer = SyntheticLifecycle(persisted.reopen(), peer_ack, {ActionType.SCAN_ENDPOINT: peer_handler})
    with ThreadPoolExecutor(1) as pool:
        work = pool.submit(lifecycle.process, incoming)
        try:
            assert entered.wait(timeout=5)
            assert lifecycle.process(competing) is LifecycleResult.BUSY
            assert peer.process(incoming) is LifecycleResult.DUPLICATE
            assert peer.process(competing) is LifecycleResult.RECONCILIATION_REQUIRED
        finally:
            release.set()
        assert work.result(timeout=5) is LifecycleResult.OBSERVATION_RECORDED
    assert persisted.reopen().get(separate_action.action_id).state is JournalState.RECEIVED
    peer_ack.acknowledge.assert_not_called()
    peer_handler.observe.assert_not_called()
    ack.acknowledge.assert_called_once()
    handler.observe.assert_called_once()

def test_exact_poll_delivery_becomes_matching_durable_receipt_and_typed_claim(persisted, monkeypatch):
    wire = persisted.wire()
    transport = SyntheticTransport(wire_reply(wire))
    client = AgentClient(persisted.config, transport)
    delivery = run(client.poll_delivery(persisted.credentials.current, now=NOW))
    coordinator, ack, handler = adapters(persisted)
    verified = delivery.authorization
    claim = Mock(wraps=persisted.journal.claim_instruction)
    monkeypatch.setattr(persisted.journal, "claim_instruction", claim)
    result = coordinator.process(SyntheticDelivery(verified.action_id, verified.attempt_id, delivery.wire))
    assert result is LifecycleResult.OBSERVATION_RECORDED
    digest = sha256(wire).hexdigest()
    claim.assert_called_once_with(*persisted.ids, expected_digest=digest)
    instruction, = handler.observe.call_args.args
    assert instruction.action == verified.action
    assert (instruction.action_id, instruction.attempt_id) == persisted.ids
    assert history(persisted).digest == digest
    with closing(sqlite3.connect(persisted.path)) as db:
        assert db.execute("SELECT envelope, digest FROM receipts").fetchone() == (wire, digest)
    ack.acknowledge.assert_called_once_with(*persisted.ids)
