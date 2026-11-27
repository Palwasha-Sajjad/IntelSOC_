"""Isolated signed-action protocol tests with ephemeral signing keys."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from dataclasses import replace
from datetime import timedelta, timezone
from hashlib import sha256
import json
import sys
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from nacl import bindings
from nacl.exceptions import UnavailableError

from app.response.action_signing_keys import ActionSigningKey, SigningKeyError, TrustedActionKeys, load_action_signing_key
from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret
from app.response.domain import ActionType, AuthorizationMode, ExecutionState, ProtectedTargets
from app.response.signed_actions import (
    MAX_ENVELOPE_BYTES, ActionAuthorizationError, sign_approved_action, verify_action_envelope,
)
from test_response_service import NOW, setup


EMPTY_PROTECTION = ProtectedTargets()
PROTOCOL = b"IntelSOC:response-action:v1\x00"
FINGERPRINT = b"IntelSOC:response-action-fingerprint:v1\x00"
FINGERPRINT_KEYS = {
    "action_id", "device_id", "action_type", "authorization_mode", "target_key", "parameters",
    "mitigation_duration_seconds", "execution_deadline",
}


def b64(value):
    return urlsafe_b64encode(value).decode("ascii").rstrip("=")


def encoded(document):
    return json.dumps(document, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()


class EphemeralSigningFixture(SimpleNamespace):
    def __repr__(self):
        return "<ephemeral signing fixture>"


@pytest.fixture
def signing(setup):
    setup.repo.operator.return_value = ("administrator", "active")
    action = setup.service.create_manual(setup.request, setup.principal, directly_authorized=True)
    material = Ed25519PrivateKey.generate()
    raw = material.public_key().public_bytes_raw()
    private, public = b64(material.private_bytes_raw()), b64(raw)
    key_id = sha256(raw).hexdigest()
    key = load_action_signing_key({
        "INTELSOC_ACTION_SIGNING_PRIVATE_KEY": private,
        "INTELSOC_ACTION_SIGNING_PUBLIC_KEY": public,
    })
    trusted = TrustedActionKeys({key_id: public})
    opts = {
        "attempt_id": uuid4(), "credential_id": uuid4(), "signing_key": key,
        "now": NOW, "expires_at": NOW + timedelta(seconds=60), "protected_targets": EMPTY_PROTECTION,
    }
    verify_opts = {
        "trusted_keys": trusted, "expected_device_id": action.device_id,
        "expected_credential_id": opts["credential_id"], "now": NOW, "protected_targets": EMPTY_PROTECTION,
    }

    def sign(candidate=action, **changes):
        return sign_approved_action(candidate, **(opts | changes))

    def verify(wire, **changes):
        return verify_action_envelope(wire, **(verify_opts | changes))

    return EphemeralSigningFixture(**locals())


def test_signed_bytes_are_interoperable_and_domain_separated(signing):
    first = signing.sign()
    assert first == signing.sign()
    envelope = json.loads(first)
    payload = envelope["payload"]
    assert set(envelope) == {"payload", "signature"}
    assert first == encoded(envelope)
    assert payload["key_id"] == signing.key_id == signing.key.key_id
    assert payload["issued_at"] == "2026-11-26T00:00:00.000000Z"
    assert payload["expires_at"] == "2026-11-26T00:01:00.000000Z"
    raw_sig = urlsafe_b64decode(envelope["signature"] + "==")
    material = signing.material.public_key()
    material.verify(raw_sig, PROTOCOL + encoded(payload))
    from cryptography.exceptions import InvalidSignature
    with pytest.raises(InvalidSignature):
        material.verify(raw_sig, encoded(payload))
    result = signing.verify(first)
    assert result.action_id == signing.action.action_id
    assert result.attempt_id == signing.opts["attempt_id"]
    assert result.credential_id == signing.opts["credential_id"]
    assert result.action.device_id == signing.action.device_id
    assert result.action.parameters.model_dump() == signing.action.parameters
    assert result.execution_deadline == signing.action.execution_deadline
    assert result.action_fingerprint == sha256(FINGERPRINT + encoded(
        {key: payload[key] for key in FINGERPRINT_KEYS}
    )).hexdigest()
    if signing.private.encode() in first or signing.public.encode() in first:
        pytest.fail("key material appeared in the envelope")


@pytest.mark.parametrize("field", [
    "action_id", "attempt_id", "device_id", "credential_id", "action_type", "authorization_mode", "target_key",
    "parameters", "action_fingerprint", "issued_at", "expires_at", "execution_deadline",
    "mitigation_duration_seconds", "key_id", "version", "algorithm",
])
def test_every_security_field_is_bound_to_signature(signing, field):
    envelope = json.loads(signing.sign())
    replacement_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    replacement_id = sha256(replacement_key).hexdigest()
    values = {
        "action_id": str(uuid4()), "attempt_id": str(uuid4()), "device_id": str(uuid4()), "credential_id": str(uuid4()),
        "action_type": "isolate_host", "authorization_mode": "approval_based", "target_key": "scan:deep",
        "parameters": {"profile": "deep"}, "action_fingerprint": "0" * 64, "mitigation_duration_seconds": 10,
        "issued_at": "2026-11-26T00:00:01.000000Z", "expires_at": "2026-11-26T00:00:59.000000Z",
        "execution_deadline": "2026-11-26T01:00:01.000000Z", "key_id": replacement_id,
        "version": 2, "algorithm": "none",
    }
    envelope["payload"][field] = values[field]
    with pytest.raises(ActionAuthorizationError, match="invalid signed action authorization"):
        signing.verify(encoded(envelope), trusted_keys=TrustedActionKeys({
            signing.key_id: signing.public, replacement_id: b64(replacement_key),
        }))


@pytest.mark.parametrize("date_offset,accepted", [
    (-5.000001, False), (-5, True), (0, True), (59.999999, True), (60, False), (60.000001, False),
])
def test_expiry_and_future_skew_exact_boundaries(signing, date_offset, accepted):
    wire = signing.sign()
    now = NOW + timedelta(seconds=date_offset)
    if accepted:
        assert signing.verify(wire, now=now).expires_at == NOW + timedelta(seconds=60)
    else:
        with pytest.raises(ActionAuthorizationError):
            signing.verify(wire, now=now)


@pytest.mark.parametrize("seconds", [-1, 0, 60.000001])
def test_nonpositive_or_excessive_lifetime_cannot_be_signed(signing, seconds):
    with pytest.raises(ActionAuthorizationError):
        signing.sign(expires_at=NOW + timedelta(seconds=seconds))


def test_action_deadline_bounds_authorization_even_for_temporary_actions(signing, setup):
    setup.repo.operator.return_value = ("administrator", "active")
    candidate = setup.service.create_manual(
        replace(setup.request, action_type="block_ip", parameters={"ip": "8.8.8.8"}, duration_seconds=300,
                deadline=NOW + timedelta(seconds=15)), setup.principal, directly_authorized=True,
    )
    with pytest.raises(ActionAuthorizationError):
        signing.sign(candidate)
    wire = signing.sign(candidate, expires_at=candidate.execution_deadline)
    verified = signing.verify(wire)
    assert verified.action.duration_seconds == 300
    assert verified.execution_deadline == verified.expires_at == NOW + timedelta(seconds=15)


@pytest.mark.parametrize("field", ["expected_device_id", "expected_credential_id"])
def test_intended_device_and_current_credential_are_required(signing, field):
    with pytest.raises(ActionAuthorizationError):
        signing.verify(signing.sign(), **{field: uuid4()})


@pytest.mark.parametrize("field", ["attempt_id", "credential_id"])
def test_signer_requires_nonnil_typed_ids(signing, field):
    for invalid in (UUID(int=0), str(uuid4())):
        with pytest.raises(ActionAuthorizationError):
            signing.sign(**{field: invalid})


@pytest.mark.parametrize("state", [ExecutionState.PENDING_APPROVAL, ExecutionState.QUEUED, ExecutionState.CANCELLED])
def test_only_approved_actions_are_signable(signing, state):
    with pytest.raises(ActionAuthorizationError):
        signing.sign(replace(signing.action, execution_state=state))


def test_automatic_and_reversal_actions_are_outside_signing_scope(signing):
    for invalid in (
        replace(signing.action, action_type=ActionType.UNISOLATE_HOST),
        replace(signing.action, authorization_mode=AuthorizationMode.AUTOMATIC),
        {"command": "unexpected"},
    ):
        with pytest.raises(ActionAuthorizationError):
            signing.sign(invalid)


def test_domain_and_local_protections_apply_at_both_ends(signing):
    local_policy = ProtectedTargets(devices=frozenset({signing.action.device_id}))
    with pytest.raises(ActionAuthorizationError):
        signing.sign(protected_targets=local_policy)
    with pytest.raises(ActionAuthorizationError):
        signing.verify(signing.sign(), protected_targets=local_policy)


@pytest.mark.parametrize("prefix", [CREDENTIAL_PREFIX, ENROLLMENT_PREFIX])
def test_secret_bearing_parameters_are_never_signable(signing, prefix):
    _, secret = generate_agent_secret(prefix)
    candidate = replace(signing.action, action_type=ActionType.KILL_PROCESS,
                        target_key="process:42:2026-11-26T00:00:00+00:00",
                        parameters={"pid": 42, "started_at": NOW.isoformat(),
                                    "executable": rf"C:\Tools\{secret}\tool.exe"})
    with pytest.raises(ActionAuthorizationError) as caught:
        signing.sign(candidate)
    assert secret not in str(caught.value)


def test_executable_spelling_and_unicode_are_preserved_in_binding(signing):
    base = replace(signing.action, action_type=ActionType.KILL_PROCESS,
                   target_key="process:42:2026-11-26T00:00:00+00:00")
    paths = ("C:\\Tools\\App\u00e9.exe", "C:/Tools/App\u00e9.exe")
    wires = [signing.sign(replace(base, parameters={
        "pid": 42, "started_at": NOW.isoformat(), "executable": path,
    })) for path in paths]
    results = [signing.verify(wire) for wire in wires]
    assert [result.action.parameters.executable for result in results] == list(paths)
    assert results[0].action.target_key == results[1].action.target_key
    assert results[0].action_fingerprint != results[1].action_fingerprint
    assert b"\\u00e9" in wires[0]


@pytest.mark.parametrize("parameters", [{"profile": "bad profile"}, {"profile": []}, {"profile": "quick", "cmd": "unexpected"}])
def test_invalid_action_parameters_are_rejected(signing, parameters):
    with pytest.raises(ActionAuthorizationError):
        signing.sign(replace(signing.action, parameters=parameters))


@pytest.mark.parametrize("form", [
    "nested_duplicate", "duplicate_top", "extra_payload", "extra_envelope", "missing_field", "bad_uuid",
    "bad_timestamp", "float", "nan", "noncanonical", "malformed_utf8", "bad_signature",
    "encoded_alias", "oversize", "injected_public_key",
])
def test_untrusted_wire_rejects_invalid_representations(signing, form):
    wire = signing.sign()
    envelope = json.loads(wire)
    raw = None
    if form == "nested_duplicate":
        raw = wire.replace(b'"profile":"quick"', b'"profile":"deep","profile":"quick"')
    elif form == "duplicate_top":
        raw = b'{"signature":"duplicate",' + wire[1:]
    elif form == "extra_payload":
        envelope["payload"]["unexpected"] = True
    elif form == "extra_envelope":
        envelope["unexpected"] = True
    elif form == "missing_field":
        del envelope["payload"]["attempt_id"]
    elif form == "bad_uuid":
        envelope["payload"]["attempt_id"] = "X" * 36
    elif form == "bad_timestamp":
        envelope["payload"]["issued_at"] = "2026-11-26T00:00:00Z"
    elif form == "float":
        envelope["payload"]["version"] = 1.0
    elif form == "nan":
        envelope["payload"]["parameters"]["profile"] = float("nan")
    elif form == "noncanonical":
        raw = wire + b" "
    elif form == "malformed_utf8":
        raw = wire + b"\xff"
    elif form == "bad_signature":
        envelope["signature"] += "="
    elif form == "encoded_alias":
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        signature = envelope["signature"]
        envelope["signature"] = signature[:-1] + alphabet[alphabet.index(signature[-1]) + 1]
    elif form == "oversize":
        raw = b" " * (MAX_ENVELOPE_BYTES + 1)
    else:
        envelope["payload"]["public_key"] = signing.public
    with pytest.raises(ActionAuthorizationError):
        signing.verify(encoded(envelope) if raw is None else raw)


@pytest.mark.parametrize("invalid", [
    {"action_type": "arbitrary_command"}, {"parameters": {"profile": 100.0}}, {"parameters": {"profile": ["quick"]}},
    {"expires_at": "2026-11-26T00:01:01.000000Z"}, {"action_fingerprint": "0" * 64},
])
def test_even_correct_signature_does_not_override_schema_and_expiry(signing, invalid):
    envelope = json.loads(signing.sign())
    payload = envelope["payload"] | invalid
    sig = signing.material.sign(PROTOCOL + encoded(payload))
    with pytest.raises(ActionAuthorizationError):
        signing.verify(encoded({"payload": payload, "signature": b64(sig)}))


def test_wrong_missing_retired_and_unconfigured_keys_fail_closed(signing):
    other = Ed25519PrivateKey.generate()
    raw = other.public_key().public_bytes_raw()
    encoded_other = b64(raw)
    other_id = sha256(raw).hexdigest()
    wrong_signer = ActionSigningKey(b64(other.private_bytes_raw()), encoded_other)
    with pytest.raises(ActionAuthorizationError):
        signing.verify(signing.sign(signing_key=wrong_signer))  # known action, unknown key ID
    with pytest.raises(ActionAuthorizationError):
        signing.verify(signing.sign(), trusted_keys=TrustedActionKeys({other_id: encoded_other}))  # original retired
    forged = json.loads(signing.sign(signing_key=wrong_signer))
    forged["payload"]["key_id"] = signing.key_id
    forged["signature"] = b64(other.sign(PROTOCOL + encoded(forged["payload"])))
    with pytest.raises(ActionAuthorizationError):
        signing.verify(encoded(forged))
    with pytest.raises(SigningKeyError):
        load_action_signing_key({})
    with pytest.raises(SigningKeyError):
        signing.sign(signing_key=None)


def test_key_loading_errors_and_repr_do_not_contain_private_material(signing):
    other = b64(Ed25519PrivateKey.generate().public_key().public_bytes_raw())
    if signing.private in repr(signing.key):
        pytest.fail("private key appeared in signing-key representation")
    for private, public in ((signing.private + "=", signing.public), (signing.private, other), ("bad", signing.public)):
        with pytest.raises(SigningKeyError) as caught:
            ActionSigningKey(private, public)
        if signing.private in str(caught.value) or signing.private in repr(caught.value):
            pytest.fail("private key appeared in a configuration error")
    with pytest.raises(SigningKeyError):
        TrustedActionKeys({signing.key_id: other})
    with pytest.raises(SigningKeyError):
        TrustedActionKeys({signing.key_id: signing.public + "="})


def test_timezone_input_is_serialized_to_same_utc_bytes(signing):
    shift = timezone(timedelta(hours=5))
    alternative = signing.sign(now=NOW.astimezone(shift), expires_at=signing.opts["expires_at"].astimezone(shift))
    assert alternative == signing.sign()
    with pytest.raises(ActionAuthorizationError):
        signing.sign(now=NOW.replace(tzinfo=None))



@pytest.mark.parametrize("point", [
    pytest.param(bytes([255]) * 32, id="original-out-of-range"),
    # libsodium test/default/core_ed25519.c, 1.0.21-RELEASE (including ad3004e).
    pytest.param(b"\xf6" + b"\xff" * 30 + b"\x7f", id="noncanonical"),
    pytest.param(b"\x02" + bytes(31), id="off-curve"),
    pytest.param(b"\x01" + bytes(31), id="identity"),
    pytest.param(bytes(32), id="small-order"),
    pytest.param(b"\x95" + b"\x99" * 31, id="mixed-order"),
    pytest.param(b"\x09" + bytes(31), id="mixed-order-second-vector"),
])
def test_trust_map_rejects_invalid_public_points_with_matching_identifiers(point):
    identifier = sha256(point).hexdigest()
    text = b64(point)
    with pytest.raises(SigningKeyError, match="invalid trusted Ed25519 key configuration") as caught:
        TrustedActionKeys({identifier: text})
    assert text not in str(caught.value) and identifier not in str(caught.value)


def test_valid_ephemeral_key_is_admitted_and_verifies_unchanged_envelope(signing):
    assert signing.trusted.get(signing.key_id).public_bytes_raw() == signing.material.public_key().public_bytes_raw()
    wire = signing.sign()
    assert signing.verify(wire).action_id == signing.action.action_id
    assert json.loads(wire)["payload"]["key_id"] == signing.key_id


def test_trust_map_fails_closed_without_pynacl(signing, monkeypatch):
    monkeypatch.setitem(sys.modules, "nacl.bindings", None)
    with pytest.raises(SigningKeyError, match="strict Ed25519 point validation is unavailable"):
        TrustedActionKeys({signing.key_id: signing.public})


def test_trust_map_fails_closed_without_libsodium_point_api(signing, monkeypatch):
    def unavailable(_point):
        raise UnavailableError("synthetic missing point API")

    monkeypatch.setattr(bindings, "crypto_core_ed25519_is_valid_point", unavailable)
    with pytest.raises(SigningKeyError, match="strict Ed25519 point validation is unavailable") as caught:
        TrustedActionKeys({signing.key_id: signing.public})
    assert "synthetic missing point API" not in str(caught.value)


def test_trust_map_fails_closed_with_unpatched_subgroup_behavior(signing, monkeypatch):
    validate = bindings.crypto_core_ed25519_is_valid_point
    mixed_order = b"\x95" + b"\x99" * 31
    monkeypatch.setattr(bindings, "crypto_core_ed25519_is_valid_point",
                        lambda point: point == mixed_order or validate(point))
    with pytest.raises(SigningKeyError, match="strict Ed25519 point validation is unavailable"):
        TrustedActionKeys({signing.key_id: signing.public})


def test_bad_point_rejects_entire_trust_map(signing):
    invalid = bytes(32)
    with pytest.raises(SigningKeyError, match="invalid trusted Ed25519 key configuration"):
        TrustedActionKeys({signing.key_id: signing.public, sha256(invalid).hexdigest(): b64(invalid)})
