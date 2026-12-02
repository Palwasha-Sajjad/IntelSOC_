"""Independent readback for the disposable account and domain action pairs."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _encode_base64url, _is_digest, _parse_time, _parse_uuid, _utc, _wire_time, _wire_uuid,
    verify_action_envelope,
)
from .action_signing_keys import ActionSigningKey
from .defender_timing import ExecutionAcknowledgement
from .domain import ActionType, AuthorizationMode, ProtectedTargets, ROLLBACK_TYPES
from .primary_completion import MAX_PRIMARY_OBSERVATION, verify_primary_completion
from .reversal_protocol import (
    ReversalObservation, _read_signed, domain_effect_digest, read_reversal_authorization, sign_reversal_observation,
    sign_reversal_ownership,
)


_DOMAIN = b"IntelSOC:restriction-readback:v1\x00"
_BASELINE_DOMAIN = b"IntelSOC:restriction-baseline:v1\x00"
RESTRICTION_PRIMARIES = frozenset({ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN})
PROTECTED_PRIMARIES = RESTRICTION_PRIMARIES | {ActionType.ISOLATE_HOST}
_LOOPBACK = ("127.0.0.1", "::1")
_FRESHNESS = timedelta(seconds=30)


@dataclass(frozen=True)
class RestrictionReadback:
    """Captured under the observer identity. Ownership comes from protected change records."""

    captured_at: datetime
    target_key: str
    restricted: bool
    state_digest: str
    controls_digest: str
    owned_effect_digest: str | None = None
    owner_attempt_id: UUID | None = None
    addresses: tuple[str, ...] | None = None

    def payload(self, action_type):
        if (type(self.target_key) is not str or not 0 < len(self.target_key) <= 280
                or type(self.restricted) is not bool or not _is_digest(self.state_digest)
                or not _is_digest(self.controls_digest)
                or self.restricted != _is_digest(self.owned_effect_digest)
                or self.restricted != (type(self.owner_attempt_id) is UUID and bool(self.owner_attempt_id.int))
                or not self.restricted and (self.owned_effect_digest is not None or self.owner_attempt_id is not None)):
            raise ValueError("invalid restriction readback")
        addresses = self.addresses
        if action_type is ActionType.SINKHOLE_DOMAIN:
            if (type(addresses) is not tuple or not 1 <= len(addresses) <= 4
                    or any(type(value) is not str or not 0 < len(value) <= 39 for value in addresses)):
                raise ValueError("no bounded resolver result")
            ips = tuple(ip_address(value) for value in addresses)
            canonical = tuple(sorted({str(value) for value in ips}))
            if (addresses != canonical or self.restricted and addresses != _LOOPBACK
                    or not self.restricted and any(value.is_loopback or value.is_unspecified or value.is_multicast
                                                   or getattr(value, "ipv4_mapped", None) is not None for value in ips)):
                raise ValueError("unexpected independent resolver result")
        elif action_type not in {ActionType.LOCK_USER, ActionType.ISOLATE_HOST} or addresses is not None:
            raise ValueError("invalid protected restriction readback")
        owner = _wire_uuid(self.owner_attempt_id) if self.restricted else None
        return [_wire_time(self.captured_at), self.target_key, self.restricted, self.state_digest, self.controls_digest,
                self.owned_effect_digest, owner, list(addresses) if addresses is not None else None]


def _readback(value, action_type):
    if type(value) is not list or len(value) != 8 or value[7] is not None and type(value[7]) is not list:
        raise ValueError("invalid signed restriction readback")
    at, target, restricted, state, controls, effect, owner, addresses = value
    record = RestrictionReadback(_parse_time(at), target, restricted, state, controls, effect,
                                 _parse_uuid(owner) if owner is not None else None,
                                 tuple(addresses) if addresses is not None else None)
    if record.payload(action_type) != value:
        raise ValueError("noncanonical restriction readback")
    return record


def _authorization(binding, wire, trust):
    if type(binding) is ExecutionAcknowledgement:
        identity, dispatched, expires = binding, binding.issued_at, binding.expires_at
    else:
        from .execution import OutcomeBinding
        from .execution_persistence import OutcomeCode

        if type(binding) is not OutcomeBinding or binding.outcome is not OutcomeCode.POSTCONDITION_VERIFIED:
            raise ValueError("invalid restriction outcome binding")
        identity, dispatched, expires = binding.identity, binding.dispatched_at, binding.authorization_expires_at
    if type(wire) is not bytes or sha256(wire).hexdigest() != binding.authorization_digest:
        raise ValueError("independent restriction evidence has no exact authorization")
    signed = verify_action_envelope(wire, trusted_keys=trust, expected_device_id=identity.device_id,
        expected_credential_id=identity.credential_id, now=dispatched, protected_targets=ProtectedTargets())
    if ((signed.action_id, signed.attempt_id, signed.issued_at, signed.expires_at) !=
            (identity.action_id, identity.attempt_id, dispatched, expires)
            or signed.action.mode is not AuthorizationMode.MANUAL or signed.action.action_type not in PROTECTED_PRIMARIES):
        raise ValueError("invalid restriction authorization")
    if type(binding) is ExecutionAcknowledgement and not binding.matches(signed, wire):
        raise ValueError("start permit does not match restriction authorization")
    parameters = signed.action.parameters
    if signed.action.action_type is ActionType.LOCK_USER and parameters.restriction != "pilot-account":
        raise ValueError("unsupported account restriction profile")
    if signed.action.action_type is ActionType.SINKHOLE_DOMAIN and (
            parameters.profile != "pilot-hosts" or not parameters.domain.endswith(".test")):
        raise ValueError("unsupported domain restriction profile")
    if signed.action.action_type is ActionType.ISOLATE_HOST and parameters.profile != "pilot-isolation":
        raise ValueError("unsupported host isolation profile")
    return signed


def _baseline_payload(signed, wire, baseline, key_id):
    if (type(baseline) is not RestrictionReadback or baseline.target_key != signed.action.target_key
            or baseline.restricted or not signed.issued_at <= _utc(baseline.captured_at) < signed.expires_at):
        raise ValueError("protected baseline is outside the original restriction scope")
    return {"key_id": key_id, "authorization_digest": sha256(wire).hexdigest(),
            "baseline": baseline.payload(signed.action.action_type)}


def sign_restriction_baseline(signed, wire, baseline, observer_key):
    payload = _baseline_payload(signed, wire, baseline, observer_key.key_id)
    sig = observer_key._private_key.sign(_BASELINE_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(sig)})


def verify_restriction_baseline(receipt, signed, wire, *, observer_trust, observer_key_id):
    try:
        if type(receipt) is not bytes or not 0 < len(receipt) <= MAX_PRIMARY_OBSERVATION:
            raise ValueError
        seen = _read_signed(receipt, observer_trust, _BASELINE_DOMAIN)
        baseline = _readback(seen["baseline"], signed.action.action_type)
        if seen != _baseline_payload(signed, wire, baseline, observer_key_id):
            raise ValueError
        return baseline
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("independent restriction baseline did not verify") from None


def _primary_payload(binding, signed, before, after, key_id):
    if type(before) is not RestrictionReadback or type(after) is not RestrictionReadback:
        raise ValueError("independent snapshots are required")
    if (before.restricted or not after.restricted or before.state_digest == after.state_digest
            or before.controls_digest != after.controls_digest
            or before.target_key != signed.action.target_key or after.target_key != signed.action.target_key
            or after.owner_attempt_id != signed.attempt_id
            or not _utc(signed.issued_at) <= _utc(before.captured_at) < _utc(binding.acknowledged_at)
                <= _utc(after.captured_at) < _utc(signed.expires_at)):
        raise ValueError("positive restriction transition or control continuity is unproven")
    kind = signed.action.action_type
    if kind is ActionType.SINKHOLE_DOMAIN and after.owned_effect_digest != domain_effect_digest(
            signed, binding.authorization_digest):
        raise ValueError("domain mapping does not carry the exact action ownership")
    return {"key_id": key_id, "action_type": kind.value, "authorization_digest": binding.authorization_digest,
            "before": before.payload(kind), "after": after.payload(kind)}


def sign_restriction_outcome(binding, authorization, before, after, *, authorization_trust, observer_key):
    """Use protected observer snapshots, never data supplied by the actuator or agent."""
    signed = _authorization(binding, authorization, authorization_trust)
    if type(observer_key) is not ActionSigningKey or authorization_trust.get(observer_key.key_id) is not None:
        raise ValueError("restriction observer must be independent")
    payload = _primary_payload(binding, signed, before, after, observer_key.key_id)
    sig = observer_key._private_key.sign(_DOMAIN + _canonical_json(payload))
    wire = _canonical_json({"payload": payload, "signature": _encode_base64url(sig)})
    if len(wire) > MAX_PRIMARY_OBSERVATION:
        raise ValueError("restriction evidence exceeds result limit")
    return wire


def verify_restriction_outcome(binding, authorization, receipt, *, authorization_trust, observer_trust,
                               observer_key_id, now):
    """Recover typed baseline and ownership only from exact, separate observer evidence."""
    try:
        if (type(receipt) is not bytes or not 0 < len(receipt) <= MAX_PRIMARY_OBSERVATION
                or authorization_trust.get(observer_key_id) is not None):
            raise ValueError
        signed = _authorization(binding, authorization, authorization_trust)
        seen = _read_signed(receipt, observer_trust, _DOMAIN)
        kind = signed.action.action_type
        before, after = (_readback(seen[field], kind) for field in ("before", "after"))
        checked = _utc(now)
        if (seen != _primary_payload(binding, signed, before, after, observer_key_id)
                or not _utc(after.captured_at) <= checked < _utc(signed.expires_at)
                or checked - _utc(after.captured_at) > _FRESHNESS):
            raise ValueError
        return before, after
    except (AttributeError, InvalidSignature, KeyError, OverflowError, RecursionError, TypeError, ValueError):
        raise ValueError("independent restriction evidence did not verify") from None


class RestrictionVerifier:
    """Read exact envelope bytes from the configured protected source."""

    def __init__(self, *, scope, authorization_trust, observer_trust, observer_key_id, read_envelope, read_receipt):
        if (type(scope) is not tuple or len(scope) != 3 or any(type(value) is not UUID or not value.int for value in scope)
                or type(authorization_trust) is not TrustedActionKeys or type(observer_trust) is not TrustedActionKeys
                or not _is_digest(observer_key_id) or observer_trust.get(observer_key_id) is None
                or authorization_trust.get(observer_key_id) is not None or not callable(read_envelope)
                or not callable(read_receipt)):
            raise ValueError("invalid restriction observer configuration")
        self._scope, self._authorization_trust = scope, authorization_trust
        self._observer_trust, self._observer_key_id = observer_trust, observer_key_id
        self._read_envelope, self._read_receipt = read_envelope, read_receipt

    def verify_at(self, binding, now):
        from .execution_persistence import OutcomeCode

        identity = binding.identity
        if (identity.action_id, identity.device_id, identity.credential_id) != self._scope:
            return None
        try:
            verify_restriction_outcome(binding, self._read_envelope(identity.attempt_id), self._read_receipt(identity.attempt_id),
                authorization_trust=self._authorization_trust, observer_trust=self._observer_trust,
                observer_key_id=self._observer_key_id, now=now)
        except (OSError, ValueError):
            return None
        return OutcomeCode.POSTCONDITION_VERIFIED


def _original_restriction(binding, original, original_wire, original_receipt, completion, completed_at, *,
                          authorization_trust, observer_trust, observer_key):
    signed = _authorization(original, original_wire, authorization_trust)
    baseline, applied = verify_restriction_outcome(original, original_wire, original_receipt,
        authorization_trust=authorization_trust, observer_trust=observer_trust,
        observer_key_id=observer_key.key_id, now=completed_at)
    verify_primary_completion(completion, authorization_trust, authorization=signed,
        authorization_digest=original.authorization_digest, receipt_digest=sha256(original_receipt).hexdigest())
    binding.match_original(signed, original_wire, applied.owned_effect_digest)
    kind = signed.action.action_type
    if binding.action.action_type is not ROLLBACK_TYPES[kind]:
        raise ValueError("reversal action does not match the original restriction")
    return kind, baseline, applied


def observe_restriction_ownership(binding, original, original_wire, original_receipt, completion, completed_at, current, *,
                                  authorization_trust, observer_trust, observer_key, now):
    """Attest current ownership only when it agrees with the exact committed primary proof."""
    kind, _, applied = _original_restriction(binding, original, original_wire, original_receipt, completion, completed_at,
        authorization_trust=authorization_trust, observer_trust=observer_trust, observer_key=observer_key)
    if (type(current) is not RestrictionReadback or current.payload(kind)[1:] != applied.payload(kind)[1:]
            or not _utc(completed_at) <= _utc(current.captured_at) <= _utc(now) < binding.expires_at
            or _utc(now) - _utc(current.captured_at) > _FRESHNESS):
        raise ValueError("current restriction ownership is unproven")
    return sign_reversal_ownership(binding, current.captured_at, observer_key)


def observe_restriction_restoration(grant_wire, original, original_wire, original_receipt, completion, completed_at,
                                    before, after, *, authorization_trust, observer_trust, observer_key, now):
    """Confirm restoration of the exact independently established baseline."""
    grant = read_reversal_authorization(grant_wire, authorization_trust)
    kind, baseline, applied = _original_restriction(grant, original, original_wire, original_receipt, completion, completed_at,
        authorization_trust=authorization_trust, observer_trust=observer_trust, observer_key=observer_key)
    if type(before) is not RestrictionReadback or type(after) is not RestrictionReadback:
        raise ValueError("independent snapshots are required")
    before_data, after_data = before.payload(kind), after.payload(kind)
    if (before_data[1:] != applied.payload(kind)[1:]
            or after_data[1:] != baseline.payload(kind)[1:]
            or not grant.acknowledged_at <= _utc(before.captured_at) < _utc(after.captured_at) <= _utc(now)
                < min(grant.expires_at, grant.lease_expires_at)
            or _utc(now) - _utc(after.captured_at) > _FRESHNESS):
        raise ValueError("independent restoration does not match the recorded baseline and ownership")
    evidence = sha256(_canonical_json([sha256(original_receipt).hexdigest(), before_data, after_data])).hexdigest()
    return sign_reversal_observation(grant_wire, grant, ReversalObservation("restored", evidence, after.captured_at),
        authorization_trust=authorization_trust, observer_key=observer_key)
