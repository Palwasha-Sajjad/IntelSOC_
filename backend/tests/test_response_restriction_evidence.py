"""Exercise account and resolver evidence with inert signed observations."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

import pytest

from app.response.domain import ActionType, AuthorizationMode, ROLLBACK_TYPES, validate_action
from app.response.execution import OutcomeBinding
from app.response.execution_persistence import AttemptIdentity, OutcomeCode
from app.response.primary_completion import sign_primary_completion
from app.response.restriction_evidence import (
    RestrictionReadback, observe_restriction_ownership, observe_restriction_restoration,
    sign_restriction_outcome, verify_restriction_outcome,
)
from app.response.reversal_protocol import (
    ReversalBinding, domain_effect_digest, sign_reversal_binding, verify_reversal_observation, verify_reversal_ownership,
)
from test_response_execution import ephemeral_dispatch_key
from test_response_signed_actions import setup, signing


@pytest.fixture(params=["linux_account", "windows_account", "domain"])
def evidence(signing, request):
    domain = request.param == "domain"
    kind = ActionType.SINKHOLE_DOMAIN if domain else ActionType.LOCK_USER
    params = ({"domain": "fixture.test", "profile": "pilot-hosts"} if domain else
              {"account_id": "uid:1550" if request.param == "linux_account" else "S-1-5-21-10-20-30-1550",
               "restriction": "pilot-account"})
    target = validate_action(signing.action.device_id, kind, AuthorizationMode.MANUAL, params, duration_seconds=60)
    candidate = replace(signing.action, action_type=kind, target_key=target.target_key, parameters=target.parameters.model_dump(),
                        mitigation_duration_seconds=60)
    authorization = signing.sign(candidate=candidate)
    signed = signing.verify(authorization)
    start = signing.opts["now"]
    identity = AttemptIdentity(signed.action_id, signed.attempt_id, signed.action.device_id, signed.credential_id, uuid4())
    initial = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, sha256(authorization).hexdigest(),
                             start, signed.expires_at, start + timedelta(seconds=2))
    owned = domain_effect_digest(signed, initial.authorization_digest) if domain else "1" * 64
    before = RestrictionReadback(start + timedelta(seconds=1), target.target_key, False, "a" * 64, "c" * 64,
                                 addresses=("192.0.2.20",) if domain else None)
    after = RestrictionReadback(start + timedelta(seconds=3), target.target_key, True, "b" * 64, "c" * 64, owned,
                                signed.attempt_id, ("127.0.0.1", "::1") if domain else None)
    observer, observer_trust = ephemeral_dispatch_key()
    now = start + timedelta(seconds=4)
    primary = {"authorization_trust": signing.trusted, "observer_key": observer}
    verification = {"authorization_trust": signing.trusted, "observer_trust": observer_trust,
                    "observer_key_id": observer.key_id}
    receipt = sign_restriction_outcome(initial, authorization, before, after, **primary)
    completion = sign_primary_completion(identity, initial.authorization_digest, sha256(receipt).hexdigest(), signing.key)
    rollback = validate_action(target.device_id, ROLLBACK_TYPES[kind], AuthorizationMode.MANUAL, params)
    second = start + timedelta(seconds=10)
    grant = ReversalBinding(signed.action_id, signed.attempt_id, uuid4(), uuid4(), signed.credential_id, uuid4(), uuid4(),
        initial.authorization_digest, owned, rollback, second, second, second + timedelta(seconds=10),
        second + timedelta(seconds=20), second + timedelta(seconds=30))
    from types import SimpleNamespace
    return SimpleNamespace(**locals())


@pytest.mark.parametrize("fault", [None, "wrong_target", "preexisting", "wrong_owner", "changed_controls", "bad_resolver",
                                   "late_baseline", "stale", "forged", "different_authorization"])
def test_restriction_verification_requires_scoped_positive_readback(evidence, fault):
    e = evidence
    changes = {
        "wrong_target": {"target_key": "unrelated-target"}, "wrong_owner": {"owner_attempt_id": uuid4()},
        "changed_controls": {"controls_digest": "d" * 64}, "bad_resolver": {"addresses": ("127.0.0.2",)},
    }
    if fault in changes or fault in {"preexisting", "late_baseline"}:
        before = replace(e.after, captured_at=e.before.captured_at) if fault == "preexisting" else e.before
        if fault == "late_baseline":
            before = replace(before, captured_at=e.initial.acknowledged_at)
        with pytest.raises(ValueError):
            sign_restriction_outcome(e.initial, e.authorization, before, replace(e.after, **changes.get(fault, {})), **e.primary)
        return
    observed = e.receipt
    original = e.initial
    now = e.now
    if fault == "stale":
        now += timedelta(seconds=31)
    elif fault == "forged":
        observed = sign_restriction_outcome(original, e.authorization, e.before, e.after,
                                           **(e.primary | {"observer_key": ephemeral_dispatch_key()[0]}))
    elif fault == "different_authorization":
        original = replace(original, authorization_digest="f" * 64)
    if fault is None:
        assert verify_restriction_outcome(original, e.authorization, observed, now=now, **e.verification) == (e.before, e.after)
    else:
        with pytest.raises(ValueError, match="did not verify"):
            verify_restriction_outcome(original, e.authorization, observed, now=now, **e.verification)


@pytest.mark.parametrize("fault", [None, "replaced_owner", "different_baseline", "changed_controls", "missing_commit", "expired"])
def test_restriction_reversal_requires_exact_committed_ownership_and_baseline(evidence, fault):
    e = evidence
    previous = replace(e.after, captured_at=e.second + timedelta(seconds=1))
    restored = replace(e.before, captured_at=e.second + timedelta(seconds=2))
    assert verify_reversal_ownership(observe_restriction_ownership(e.grant, e.initial, e.authorization, e.receipt,
        e.completion, e.now, previous, observer_trust=e.observer_trust, now=previous.captured_at, **e.primary),
        e.observer_trust, binding=e.grant, observer_key_id=e.observer.key_id) == previous.captured_at
    if fault == "replaced_owner":
        previous = replace(previous, owned_effect_digest="e" * 64)
    elif fault == "different_baseline":
        restored = replace(restored, state_digest="e" * 64)
    elif fault == "changed_controls":
        restored = replace(restored, controls_digest="e" * 64)
    now = e.grant.expires_at if fault == "expired" else restored.captured_at
    completion = b"uncommitted" if fault == "missing_commit" else e.completion
    wire = sign_reversal_binding(e.grant, e.signing.key)

    def observe():
        return observe_restriction_restoration(wire, e.initial, e.authorization, e.receipt, completion, e.now,
            previous, restored, observer_trust=e.observer_trust, now=now, **e.primary)

    if fault is None:
        assert verify_reversal_observation(observe(), wire, e.grant, acknowledged_at=e.grant.acknowledged_at,
                                           now=now, **e.verification).outcome == "restored"
    else:
        with pytest.raises(ValueError):
            observe()
