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
from test_response_signed_actions import setup, signing


@pytest.mark.parametrize("executable", ["/opt/intelsoc-test/fixture", r"C:\Lab\fixture.exe"])
@pytest.mark.parametrize("fault", [None, "missing", "reused_pid", "wrong_executable", "wrong_attempt",
                                   "wrong_digest", "before_ack", "future", "expired", "naive"])
def test_process_exit_requires_positive_signed_attempt_bound_evidence(signing, executable, fault):
    issued = signing.opts["now"]
    start = issued - timedelta(minutes=4)
    spec = validate_action(signing.action.device_id, ActionType.KILL_PROCESS, AuthorizationMode.MANUAL,
                           {"pid": 1234, "started_at": start.isoformat(), "executable": executable})
    action = replace(signing.action, action_type=spec.action_type, parameters=spec.parameters.model_dump(),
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
