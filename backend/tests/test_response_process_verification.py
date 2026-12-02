"""Exercise exact process-exit evidence with signed envelopes and inert observations."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

import pytest

from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.execution import OutcomeBinding
from app.response.execution_persistence import AttemptIdentity, OutcomeCode
from app.response.process_verification import ProcessExitObservation, verify_process_exit
from app.response.process_receipt import sign_process_exit
from test_response_signed_actions import setup, signing


@pytest.mark.parametrize("executable", ["/opt/intelsoc-test/fixture", r"C:\Lab\fixture.exe"])
@pytest.mark.parametrize("fault", [None, "missing", "reused_pid", "wrong_executable", "wrong_attempt",
                                   "wrong_digest", "before_ack", "future", "expired", "naive", "nonmanual"])
def test_process_exit_requires_positive_signed_attempt_bound_evidence(signing, executable, fault):
    issued = signing.opts["now"]
    start = issued - timedelta(minutes=4)
    mode = AuthorizationMode.APPROVAL_BASED if fault == "nonmanual" else AuthorizationMode.MANUAL
    spec = validate_action(signing.action.device_id, ActionType.KILL_PROCESS, mode,
                           {"pid": 1234, "started_at": start.isoformat(), "executable": executable})
    action = replace(signing.action, action_type=spec.action_type, authorization_mode=mode, parameters=spec.parameters.model_dump(),
                     target_key=spec.target_key)
    wire = signing.sign(candidate=action)
    identity = AttemptIdentity(action.action_id, signing.opts["attempt_id"], action.device_id,
                               signing.opts["credential_id"], uuid4())
    acknowledgement = issued + timedelta(seconds=1)
    digest = sha256(wire).hexdigest()
    binding = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, digest, issued, signing.opts["expires_at"],
                             acknowledgement)
    exited = acknowledgement + timedelta(seconds=1)
    now = exited + timedelta(seconds=1)
    item = ProcessExitObservation(identity.attempt_id, digest, 1234, start, executable, exited)
    changes = {
        "reused_pid": {"started_at": start + timedelta(microseconds=1)},
        "wrong_executable": {"executable": executable + ".other"},
        "wrong_attempt": {"attempt_id": uuid4()},
        "wrong_digest": {"authorization_digest": "f" * 64},
        "before_ack": {"exited_at": acknowledgement - timedelta(microseconds=1)},
        "future": {"exited_at": now + timedelta(seconds=1)},
        "naive": {"exited_at": exited.replace(tzinfo=None)},
    }
    if fault == "expired":
        now = binding.authorization_expires_at
    observation = None if fault == "missing" else replace(item, **changes.get(fault, {}))
    result = verify_process_exit(binding, wire, observation, trust=signing.trusted, now=now)
    assert result is (OutcomeCode.POSTCONDITION_VERIFIED if fault is None else None)


@pytest.mark.parametrize("fault", [None, "wrong_key", "tampered", "unavailable", "different_incarnation"])
def test_process_result_service_uses_only_the_pinned_observer(signing, fault):
    from app.response.lab_scan_evidence import LabScanExecutionService
    from test_response_execution import ephemeral_dispatch_key

    issued = signing.opts["now"]
    started = issued - timedelta(minutes=2)
    spec = validate_action(signing.action.device_id, ActionType.KILL_PROCESS, AuthorizationMode.MANUAL,
                           {"pid": 888, "started_at": started.isoformat(), "executable": "/opt/disposable/fixture"})
    action = replace(signing.action, action_type=spec.action_type, target_key=spec.target_key,
                     parameters=spec.parameters.model_dump())
    wire = signing.sign(candidate=action)
    identity = AttemptIdentity(action.action_id, signing.opts["attempt_id"], action.device_id,
                               signing.opts["credential_id"], uuid4())
    exited = issued + timedelta(seconds=2)
    bound = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, sha256(wire).hexdigest(), issued,
                           signing.opts["expires_at"], issued + timedelta(seconds=1))
    key, trust = ephemeral_dispatch_key()
    service = LabScanExecutionService.live_process(scope=(identity.action_id, identity.device_id, identity.credential_id),
        authorization_trust=signing.trusted, observer_trust=trust, observer_key_id=key.key_id, read_envelope=lambda _: wire)
    observation = ProcessExitObservation(identity.attempt_id, bound.authorization_digest, 888,
        started + (timedelta(seconds=1) if fault == "different_incarnation" else timedelta()), "/opt/disposable/fixture", exited)
    receipt = sign_process_exit(observation, signing.key if fault == "wrong_key" else key)
    if fault == "tampered":
        receipt = receipt.replace(b"/fixture", b"/changed")
    token = service._live_receipt.set(None if fault == "unavailable" else receipt)
    try:
        assert service._evaluate_outcome_verifier(service._outcome_verifier, bound, exited) is (
            OutcomeCode.POSTCONDITION_VERIFIED if fault is None else None)
    finally:
        service._live_receipt.reset(token)
