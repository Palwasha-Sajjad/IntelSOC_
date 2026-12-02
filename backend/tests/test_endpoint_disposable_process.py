"""Opt-in native check using one inert process created by the test itself."""

from dataclasses import replace
from asyncio import run
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import os
from unittest.mock import AsyncMock

import pytest

from app.endpoint_agent.journal import JournalAuthorizationError, JournalState, LocalObservation
from app.endpoint_agent import native_process
from app.endpoint_agent.client import PolledAuthorization
from app.endpoint_agent.lab_scan_runtime import LabScanClient
from app.endpoint_agent.native_process import DisposableProcess, run_journal_process
from app.endpoint_agent.transport import ProtocolError
from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.execution import OutcomeBinding
from app.response.execution_persistence import AttemptIdentity, OutcomeCode
from app.response.process_verification import ProcessExitObservation, verify_process_exit
from test_endpoint_journal import persisted, profile, credential, setup, signing
from uuid import uuid4


@pytest.mark.parametrize("mode", ["accepted", "missing", "rejected"])
def test_process_result_relay_preserves_unresolved_delivery(persisted, monkeypatch, mode):
    saved = persisted
    assert saved.journal.receive(saved.wire())
    assert saved.journal.begin_acknowledgement(*saved.ids)
    assert saved.journal.confirm_acknowledgement(*saved.ids)
    entry = saved.journal.get(saved.ids[0])
    credential = saved.credentials.current
    client = object.__new__(LabScanClient)
    client._config = saved.config
    receipt = b"synthetic observer receipt"
    read_receipt = AsyncMock(return_value=None if mode == "missing" else receipt)
    send = AsyncMock(side_effect=ProtocolError("independent result requires reconciliation") if mode == "rejected" else None)
    monkeypatch.setattr(LabScanClient, "report_observed", send)

    def execute(journal, action_id, attempt_id, *, expected_digest, target):
        if not journal.claim_instruction(action_id, attempt_id, expected_digest=expected_digest):
            return None
        assert journal.record_outcome(action_id, attempt_id, LocalObservation.EFFECT_UNVERIFIED)
        return LocalObservation.EFFECT_UNVERIFIED

    monkeypatch.setattr(native_process, "run_journal_process", execute)

    def relay():
        return run(native_process.report_disposable_process(saved.journal, client, credential, *saved.ids,
            expected_digest=entry.digest, target=object(), read_observer_receipt=read_receipt))

    if mode == "rejected":
        with pytest.raises(ProtocolError):
            relay()
    else:
        assert relay() is (mode == "accepted")
    if mode == "missing":
        send.assert_not_awaited()
    else:
        send.assert_awaited_once_with(*saved.ids, credential, receipt)
    assert saved.journal.get(saved.ids[0]).state is (
        JournalState.REPORTED if mode == "accepted" else JournalState.OUTCOME_RECORDED)
    assert relay() is False
    read_receipt.assert_awaited_once_with(saved.ids[1])


@pytest.mark.parametrize("fault", [None, "wrong_action", "wrong_fixture", "wrong_envelope", "lost_ack"])
def test_managed_process_intake_requires_exact_pilot_scope_and_ack(persisted, monkeypatch, fault):
    saved = persisted
    spec = validate_action(saved.config.device_id, ActionType.KILL_PROCESS, AuthorizationMode.MANUAL,
            {"pid": 1234, "executable": r"C:\Lab\test.exe" if os.name == "nt" else "/opt/lab/test",
             "started_at": (saved.at - timedelta(seconds=2)).isoformat()})
    action = replace(saved.signing.action, action_type=spec.action_type, target_key=spec.target_key,
                     parameters=spec.parameters.model_dump())
    wire = saved.wire(candidate=action)
    credential = saved.credentials.current
    verified = saved.signing.verify(wire, now=saved.at, expected_credential_id=credential.identifier)
    if fault == "wrong_envelope":
        verified = replace(verified, expires_at=verified.expires_at + timedelta(seconds=1))
    client = object.__new__(LabScanClient)
    client._config = saved.config
    monkeypatch.setattr(native_process, "_now", saved.clock)
    monkeypatch.setattr(native_process, "_matches_fixture", lambda signed, target: fault != "wrong_fixture")

    async def acknowledge(*args):
        assert args == (*saved.ids, credential)
        assert saved.journal.get(saved.ids[0]).state is JournalState.ACK_PENDING
        if fault == "lost_ack":
            raise ProtocolError("unconfirmed acknowledgement")

    async def relay(*args, **kwargs):
        assert saved.journal.get(saved.ids[0]).state is JournalState.ACKNOWLEDGED
        assert kwargs["expected_digest"] == sha256(wire).hexdigest()
        return True

    send = AsyncMock(side_effect=acknowledge)
    report = AsyncMock(side_effect=relay)
    monkeypatch.setattr(client, "acknowledge_scan", send)
    monkeypatch.setattr(native_process, "report_disposable_process", report)

    def accept():
        return run(native_process.accept_disposable_process_delivery(saved.journal, client, credential,
            PolledAuthorization(wire, verified), approved_action=uuid4() if fault == "wrong_action" else saved.ids[0],
            target=object(), read_observer_receipt=AsyncMock()))

    if fault == "wrong_envelope":
        with pytest.raises(JournalAuthorizationError):
            accept()
        assert saved.journal.get(saved.ids[0]) is None
    elif fault == "lost_ack":
        with pytest.raises(ProtocolError):
            accept()
    else:
        assert accept() is (fault is None)
    if fault != "wrong_envelope":
        assert accept() is False
    assert send.await_count == int(fault in {None, "lost_ack"})
    assert report.await_count == int(fault is None)


@pytest.mark.parametrize("mode", ["verified", "lost_result", "forged_confirmation"])
def test_process_closure_requires_signed_confirmation_and_never_reexecutes(persisted, monkeypatch, mode):
    from types import SimpleNamespace

    from app.endpoint_agent.transport import AgentReply
    from app.response.action_protocol import _canonical_json
    from app.response.primary_completion import PRIMARY_COMPLETION_HEADER, sign_primary_completion
    from test_response_execution import ephemeral_dispatch_key

    saved = persisted
    spec = validate_action(saved.config.device_id, ActionType.KILL_PROCESS, AuthorizationMode.MANUAL,
        {"pid": 1234, "started_at": (saved.at - timedelta(seconds=2)).isoformat(),
         "executable": r"C:\Lab\fixture.exe" if os.name == "nt" else "/opt/lab/fixture"})
    wire = saved.wire(candidate=replace(saved.signing.action, action_type=spec.action_type,
                                      parameters=spec.parameters.model_dump(), target_key=spec.target_key))
    action, attempt = saved.ids
    credential = saved.credentials.current
    journal = saved.journal
    journal.enable_primary_completion()
    assert journal.receive(wire)
    assert journal.begin_acknowledgement(action, attempt) and journal.confirm_acknowledgement(action, attempt)
    digest = sha256(wire).hexdigest()
    receipt = b"independent fixture observation"
    calls = []

    def intercept(*args, **kwargs):
        calls.append("claimed")
        assert journal.claim_instruction(action, attempt, expected_digest=digest)
        assert journal.record_outcome(action, attempt, LocalObservation.EFFECT_UNVERIFIED)
        return LocalObservation.EFFECT_UNVERIFIED

    monkeypatch.setattr(native_process, "run_journal_process", intercept)
    signer = ephemeral_dispatch_key()[0] if mode == "forged_confirmation" else saved.signing.key
    identity = SimpleNamespace(action_id=action, attempt_id=attempt, device_id=saved.config.device_id,
                               credential_id=credential.identifier)
    confirmation = sign_primary_completion(identity, digest, sha256(receipt).hexdigest(), signer)
    client = object.__new__(LabScanClient)
    client._config = saved.config

    async def post(path, payload, **kwargs):
        assert path.endswith(f"/{action}/result") and kwargs["credential"] == credential
        assert journal.pending_primary_confirmation(action_type=ActionType.BLOCK_IP) is None
        assert journal.pending_primary_confirmation(action_type=ActionType.KILL_PROCESS) == (action, attempt, receipt)
        assert payload["observer_receipt"] == receipt.decode("ascii")
        recovered = payload.get("observer_confirmation_only", False)
        calls.append("confirmation_only" if recovered else "result")
        headers = [("Content-Type", "application/json")]
        if mode != "lost_result" or recovered:
            headers.append((PRIMARY_COMPLETION_HEADER, confirmation.decode("ascii")))
        return AgentReply(200, tuple(headers), _canonical_json({"attempt_id": str(attempt), "state": "SUCCEEDED",
                                                                "outcome_verified": True}))

    monkeypatch.setattr(client, "_post", post)
    def report():
        return run(native_process.report_disposable_process(journal, client, credential, action, attempt,
            expected_digest=digest, target=object(), read_observer_receipt=AsyncMock(return_value=receipt)))

    if mode == "verified":
        assert report()
    elif mode == "forged_confirmation":
        with pytest.raises(JournalAuthorizationError):
            report()
        assert journal.has_unresolved_work()
    else:
        with pytest.raises(ProtocolError):
            report()
        assert journal.has_unresolved_work()
        assert not run(native_process.confirm_disposable_process(saved.reopen(), client, credential, approved_action=uuid4()))
        assert run(native_process.confirm_disposable_process(saved.reopen(), client, credential, approved_action=action))
    assert calls == ["claimed", "result"] + (["confirmation_only"] if mode == "lost_result" else [])
    assert journal.has_unresolved_work() is (mode == "forged_confirmation")


@pytest.mark.skipif(os.getenv("INTELSOC_DISPOSABLE_PROCESS_TEST") != "1", reason="native child requires explicit opt-in")
def test_signed_native_disposable_process_exits_once(persisted):
    saved = persisted
    with DisposableProcess() as target:
        saved.at = datetime.now(timezone.utc)
        spec = validate_action(saved.config.device_id, ActionType.KILL_PROCESS, AuthorizationMode.MANUAL,
            {"pid": target.pid, "started_at": target.started_at.isoformat(), "executable": target.executable})
        action = replace(saved.signing.action, action_type=spec.action_type, target_key=spec.target_key,
                         parameters=spec.parameters.model_dump(), created_at=saved.at, updated_at=saved.at,
                         execution_deadline=saved.at + timedelta(minutes=1))
        issued = saved.at
        expires = issued + timedelta(seconds=30)
        wire = saved.wire(candidate=action, now=issued, expires_at=expires)
        digest = sha256(wire).hexdigest()
        assert saved.journal.receive(wire)
        assert saved.journal.begin_acknowledgement(*saved.ids)
        assert saved.journal.confirm_acknowledgement(*saved.ids)
        assert run_journal_process(saved.journal, *saved.ids, expected_digest="f" * 64, target=target) is None
        assert saved.journal.get(action.action_id).state is JournalState.ACKNOWLEDGED
        assert target._process.poll() is None
        assert run_journal_process(saved.journal, *saved.ids, expected_digest=digest, target=target) is LocalObservation.EFFECT_UNVERIFIED
        exited = target.observe_exit(timeout=2)
        assert target._process.poll() is not None
        assert saved.reopen().get(action.action_id).state is JournalState.OUTCOME_RECORDED
        assert run_journal_process(saved.journal, *saved.ids, expected_digest=digest, target=target) is None
        scope = AttemptIdentity(*saved.ids, saved.config.device_id, saved.credentials.current.identifier, uuid4())
        binding = OutcomeBinding(scope, OutcomeCode.POSTCONDITION_VERIFIED, digest, issued, expires, issued)
        observed = ProcessExitObservation(scope.attempt_id, digest, target.pid, target.started_at, target.executable, exited)
        assert verify_process_exit(binding, wire, observed, trust=saved.config.trusted_keys,
                                   now=datetime.now(timezone.utc)) is OutcomeCode.POSTCONDITION_VERIFIED
