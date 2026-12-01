"""Verify exact reversal linkage with ephemeral keys and synthetic ownership evidence."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from uuid import uuid4

import pytest

from app.response.action_protocol import ActionAuthorizationError, TrustedActionKeys, _canonical_json, _encode_base64url, _wire_time
from app.response.domain import ActionType, AuthorizationMode, ROLLBACK_TYPES, validate_action
from app.response.reversal_protocol import (
    _OBSERVATION_DOMAIN, ReversalBinding, sign_reversal_binding, verify_reversal_binding, verify_reversal_observation,
)
from test_response_execution import ephemeral_dispatch_key
from test_response_signed_actions import setup, signing


@pytest.fixture(params=[
    (ActionType.BLOCK_IP, {"ip": "10.8.0.21"}),
    (ActionType.LOCK_USER, {"account_id": "uid:1002", "restriction": "disable_login"}),
    (ActionType.ISOLATE_HOST, {"profile": "lab"}),
    (ActionType.SINKHOLE_DOMAIN, {"domain": "fixture.example", "profile": "lab"}),
])
def grant(request, signing):
    kind, parameters = request.param
    action = validate_action(signing.action.device_id, kind, AuthorizationMode.MANUAL, parameters, duration_seconds=120)
    original = signing.sign(candidate=replace(signing.action, action_type=kind, parameters=action.parameters.model_dump(),
                                               target_key=action.target_key, mitigation_duration_seconds=120))
    historical = signing.verify(original)
    reversal = validate_action(historical.action.device_id, ROLLBACK_TYPES[kind], AuthorizationMode.MANUAL, parameters)
    now = historical.expires_at + timedelta(seconds=1)
    binding = ReversalBinding(
        historical.action_id, historical.attempt_id, uuid4(), uuid4(), uuid4(), uuid4(), uuid4(),
        sha256(original).hexdigest(), sha256(b"synthetic owned effect").hexdigest(), reversal,
        now, now, now + timedelta(seconds=30), now + timedelta(seconds=40), now + timedelta(minutes=2),
    )
    return binding, historical, original


def test_four_reversal_types_share_one_separate_signed_contract(grant, signing):
    binding, historical, original = grant
    binding.match_original(historical, original, binding.owned_effect_digest)
    wire = sign_reversal_binding(binding, signing.key)
    verify_reversal_binding(wire, signing.trusted, expected=binding, earliest_at=binding.issued_at, latest_at=binding.issued_at)
    with pytest.raises(ActionAuthorizationError):
        signing.verify(wire, expected_credential_id=binding.credential_id, now=binding.issued_at)
    with pytest.raises(ValueError, match="established effect"):
        binding.match_original(historical, original, "a" * 64)
    with pytest.raises(ValueError, match="established effect"):
        binding.match_original(historical, original + b" ", binding.owned_effect_digest)


def test_reversal_rejects_cross_scope_replay_and_ambiguous_time(grant, signing):
    binding, _, _ = grant
    wire = sign_reversal_binding(binding, signing.key)
    for field in ("original_action_id", "original_attempt_id", "reversal_action_id", "reversal_attempt_id",
                  "credential_id", "journal_id", "approval_id"):
        with pytest.raises(ValueError):
            verify_reversal_binding(wire, signing.trusted, expected=replace(binding, **{field: uuid4()}),
                                    earliest_at=binding.issued_at, latest_at=binding.issued_at)
    for earliest, latest in ((binding.issued_at, binding.expires_at),
                             (binding.issued_at - timedelta(microseconds=1), binding.issued_at),
                             (binding.expires_at - timedelta(seconds=1), binding.issued_at)):
        with pytest.raises(ValueError):
            verify_reversal_binding(wire, signing.trusted, expected=binding, earliest_at=earliest, latest_at=latest)
    tampered = json.loads(wire)
    tampered["payload"]["owned_effect_digest"] = "b" * 64
    for offered, trust, expected in (
        (_canonical_json(tampered), signing.trusted, replace(binding, owned_effect_digest="b" * 64)),
        (wire, TrustedActionKeys({}), binding), (wire + b" ", signing.trusted, binding),
    ):
        with pytest.raises(ValueError):
            verify_reversal_binding(offered, trust, expected=expected, earliest_at=binding.issued_at, latest_at=binding.issued_at)


def test_reversal_observation_requires_separate_pinned_observer_and_exact_grant(grant, signing):
    binding, _, _ = grant
    auth = sign_reversal_binding(binding, signing.key)
    observer, trust = ephemeral_dispatch_key()
    checked = binding.issued_at + timedelta(seconds=1)
    payload = {"authorization_digest": sha256(auth).hexdigest(), "key_id": observer.key_id,
               "outcome": "restored", "evidence_digest": "d" * 64,
               "acknowledged_at": _wire_time(binding.issued_at), "checked_at": _wire_time(checked)}

    def sign(payload, key):
        sig = key._private_key.sign(_OBSERVATION_DOMAIN + _canonical_json(payload))
        return _canonical_json({"payload": payload, "signature": _encode_base64url(sig)})

    def verify(receipt, *, grant=auth, observer_id=observer.key_id, observer_trust=trust, now=checked,
               acknowledged_at=binding.issued_at):
        return verify_reversal_observation(receipt, grant, binding, authorization_trust=signing.trusted,
                                           observer_trust=observer_trust, observer_key_id=observer_id,
                                           acknowledged_at=acknowledged_at, now=now)

    receipt = sign(payload, observer)
    assert verify(receipt).outcome == "restored"
    with pytest.raises(ValueError):
        verify(receipt, now=binding.expires_at)
    with pytest.raises(ValueError):
        verify(receipt, acknowledged_at=checked)
    with pytest.raises(ValueError):
        verify(sign(payload | {"authorization_digest": "a" * 64}, observer))
    with pytest.raises(ValueError):
        verify(sign(payload | {"key_id": signing.key_id}, signing.key),
               observer_id=signing.key_id, observer_trust=signing.trusted)
