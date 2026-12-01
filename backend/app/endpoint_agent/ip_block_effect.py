"""Validate scoped native readback and controlled traffic observations for IP actions."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from hashlib import sha256

from app.response.action_protocol import _canonical_json, _is_digest, _utc, _wire_time, verify_action_envelope
from app.response.domain import ActionType, ProtectedTargets
from app.response.defender_timing import parse_signed_ip_block_acknowledgement
from app.response.ip_block_receipt import sign_ip_block_receipt
from app.response.reversal_protocol import (
    ReversalBinding, ReversalObservation, read_reversal_authorization, sign_reversal_observation, sign_reversal_ownership,
)

from .config import detect_platform
from .ip_block import IPBlockRejected, owned_ip_block_rules
from .ip_block_native import _validated_pair, linux_unblock_plan, windows_unblock_plan
from .ip_block_observation import linux_ip_block_observed, windows_ip_block_absent, windows_ip_block_observed
from .journal import JournalEntry, JournalState
from .timing import TimeBounds


@dataclass(frozen=True)
class IPFirewallSnapshot:
    platform: str
    active: bytes
    captured_at: datetime
    persistent: bytes | None = None

    def matches(self, pair, *, blocked: bool) -> bool:
        if self.platform == "windows" and type(self.persistent) is bytes:
            if blocked:
                return windows_ip_block_observed(self.active, pair) and windows_ip_block_observed(self.persistent, pair)
            return windows_ip_block_absent(self.active, self.persistent, pair)
        if self.platform == "linux" and self.persistent is None:
            return linux_ip_block_observed(self.active, pair, absent=not blocked)
        raise IPBlockRejected("unsupported independent firewall inventory")

    def removal_plan(self, pair) -> bytes | tuple[str, str]:
        if self.platform == "windows" and type(self.persistent) is bytes:
            return windows_unblock_plan(pair, self.active, self.persistent)
        if self.platform == "linux" and self.persistent is None:
            return linux_unblock_plan(pair, self.active)
        raise IPBlockRejected("unsupported independent firewall inventory")


@dataclass(frozen=True)
class ControlledIPObservation:
    """A trusted observer's correlated packet dispositions and management control check."""

    authorization_digest: str
    target: str
    observed_at: datetime
    inbound: str
    outbound: str
    management_reachable: bool


def ip_ownership_digest(original_digest: str, pair) -> str:
    """Identify the exact owned rule pair independently of native handles or capture time."""
    _validated_pair(pair)
    if not _is_digest(original_digest):
        raise IPBlockRejected("invalid original authorization digest")
    return sha256(_canonical_json({"authorization_digest": original_digest,
                                  "rules": [asdict(rule) for rule in pair]})).hexdigest()


def _original_rule_pair(binding: ReversalBinding, original: JournalEntry, trust, identity):
    if (type(binding) is not ReversalBinding or type(original) is not JournalEntry or original.state is not JournalState.REPORTED
            or binding.action.action_type is not ActionType.UNBLOCK_IP
            or (binding.action.device_id, binding.credential_id, binding.journal_id) != identity):
        raise IPBlockRejected("invalid IP reversal identity")
    primary = verify_action_envelope(original._wire, trusted_keys=trust, expected_device_id=identity[0],
        expected_credential_id=original.authorization.credential_id, now=original.received_at,
        protected_targets=ProtectedTargets())
    if primary != original.authorization or original.digest != binding.original_authorization_digest:
        raise IPBlockRejected("invalid original IP authorization")
    pair = owned_ip_block_rules(primary.action_id, primary.action)
    binding.match_original(primary, original._wire, ip_ownership_digest(original.digest, pair))
    return pair


def _authorized_ip_unblock(wire: bytes, original: JournalEntry, trust, identity):
    binding = read_reversal_authorization(wire, trust)
    return binding, _original_rule_pair(binding, original, trust, identity)


def observe_ip_reversal_ownership(binding: ReversalBinding, original: JournalEntry, *, identity, trust,
                                  observer_key, timing: TimeBounds, snapshot: IPFirewallSnapshot,
                                  management_reachable: bool) -> bytes:
    """Sign a fresh, exact owned-rule inventory from the independent observer."""
    pair = _original_rule_pair(binding, original, trust, identity)
    if (type(timing) is not TimeBounds or not timing.fits_window(binding.issued_at, binding.expires_at)
            or type(snapshot) is not IPFirewallSnapshot or snapshot.platform != detect_platform()
            or management_reachable is not True or trust.get(observer_key.key_id) is not None
            or not max(_utc(binding.issued_at), _utc(timing.latest) - timedelta(seconds=3))
                <= _utc(snapshot.captured_at) <= _utc(timing.latest)
            or not snapshot.matches(pair, blocked=True)):
        raise IPBlockRejected("original IP mitigation ownership is unproven or stale")
    return sign_reversal_ownership(binding, snapshot.captured_at, observer_key)


def verify_ip_postcondition(pair, snapshot: IPFirewallSnapshot, packets: ControlledIPObservation, *,
                            authorization_digest: str, started_at: datetime, latest_at: datetime,
                            blocked: bool) -> str:
    """Require both exact rule state and independently correlated traffic evidence."""
    try:
        if (type(snapshot) is not IPFirewallSnapshot or type(packets) is not ControlledIPObservation
                or not _is_digest(authorization_digest) or packets.authorization_digest != authorization_digest
                or type(pair) is not tuple or len(pair) != 2 or type(blocked) is not bool
                or packets.target != pair[0].remote_address or packets.management_reachable is not True):
            raise ValueError
        _validated_pair(pair)
        first, observed, captured, last = map(_utc, (started_at, packets.observed_at, snapshot.captured_at, latest_at))
        if (not first <= min(observed, captured) <= max(observed, captured) <= last
                or abs(observed - captured) > timedelta(seconds=5)):
            raise ValueError
        expected = "observed_drop" if blocked else "observed_delivery"
        if (packets.inbound, packets.outbound) != (expected, expected) or not snapshot.matches(pair, blocked=blocked):
            raise ValueError
    except (AttributeError, TypeError, ValueError):
        raise IPBlockRejected("independent IP rule or controlled packet evidence did not verify") from None
    return sha256(_canonical_json({
        "authorization_digest": authorization_digest, "target": packets.target, "platform": snapshot.platform,
        "observed_at": _wire_time(packets.observed_at), "inbound": packets.inbound, "outbound": packets.outbound,
        "captured_at": _wire_time(snapshot.captured_at),
        "active_digest": sha256(snapshot.active).hexdigest(),
        "persistent_digest": sha256(snapshot.persistent).hexdigest() if snapshot.persistent is not None else None,
        "management_reachable": True,
    })).hexdigest()


def observe_ip_unblock(wire: bytes, original: JournalEntry, *, identity, trust, observer_key,
                       timing: TimeBounds, native_finished_at: datetime,
                       snapshot: IPFirewallSnapshot, packets: ControlledIPObservation) -> bytes:
    """Issue a receipt in the protected observer after independently collecting both readbacks."""
    binding, pair = _authorized_ip_unblock(wire, original, trust, identity)
    if (type(timing) is not TimeBounds or not timing.fits_window(binding.issued_at, binding.expires_at)
            or type(snapshot) is not IPFirewallSnapshot or snapshot.platform != detect_platform()
            or not _utc(binding.issued_at) <= _utc(native_finished_at) <= _utc(timing.latest)):
        raise IPBlockRejected("independent IP verification window is unavailable")
    digest = verify_ip_postcondition(pair, snapshot, packets, authorization_digest=sha256(wire).hexdigest(),
                                    started_at=native_finished_at, latest_at=timing.latest, blocked=False)
    checked_at = max(_utc(snapshot.captured_at), _utc(packets.observed_at))
    if _utc(timing.latest) - checked_at > timedelta(seconds=30):
        raise IPBlockRejected("independent IP evidence is stale")
    return sign_reversal_observation(wire, binding, ReversalObservation("restored", digest, checked_at),
                                     authorization_trust=trust, observer_key=observer_key)


def observe_ip_block(wire: bytes, permit: str, *, device, credential, trust, observer_key,
                     timing: TimeBounds, native_finished_at: datetime,
                     snapshot: IPFirewallSnapshot, packets: ControlledIPObservation) -> bytes:
    """Issue a primary outcome receipt from separate native readback and packet evidence."""
    ack = parse_signed_ip_block_acknowledgement(permit, trust)
    primary = verify_action_envelope(wire, trusted_keys=trust, expected_device_id=device,
        expected_credential_id=credential, now=ack.issued_at, protected_targets=ProtectedTargets())
    if (not ack.matches(primary, wire) or type(snapshot) is not IPFirewallSnapshot or snapshot.platform != detect_platform()
            or type(timing) is not TimeBounds or not timing.fits_window(ack.acknowledged_at, ack.expires_at)
            or not _utc(ack.acknowledged_at) <= _utc(native_finished_at) <= _utc(timing.latest)
            or trust.get(observer_key.key_id) is not None):
        raise IPBlockRejected("independent IP verification window is unavailable")
    digest = verify_ip_postcondition(owned_ip_block_rules(primary.action_id, primary.action), snapshot, packets,
                                    authorization_digest=ack.authorization_digest, started_at=native_finished_at,
                                    latest_at=timing.latest, blocked=True)
    checked_at = max(_utc(snapshot.captured_at), _utc(packets.observed_at))
    if _utc(timing.latest) - checked_at > timedelta(seconds=30):
        raise IPBlockRejected("independent IP evidence is stale")
    return sign_ip_block_receipt(ack, checked_at, digest, observer_key)


def plan_expired_ip_mitigation(entry: JournalEntry, snapshot: IPFirewallSnapshot, *,
                              trusted_keys, timing: TimeBounds) -> bytes | tuple[str, str] | None:
    """Prepare exact cleanup after a signed mitigation's upper lifetime bound has elapsed."""
    try:
        if (type(entry) is not JournalEntry or type(snapshot) is not IPFirewallSnapshot
                or entry.digest != sha256(entry._wire).hexdigest() or type(timing) is not TimeBounds
                or not any(event.state is JournalState.EXECUTING for event in entry.history)):
            raise ValueError
        recorded = entry.authorization
        original = verify_action_envelope(entry._wire, trusted_keys=trusted_keys,
            expected_device_id=recorded.action.device_id, expected_credential_id=recorded.credential_id,
            now=entry.received_at, protected_targets=ProtectedTargets())
        if original != recorded or original.action.action_type is not ActionType.BLOCK_IP:
            raise ValueError
        earliest, latest = map(_utc, (timing.earliest, timing.latest))
        if earliest > latest:
            raise ValueError
        expires = original.issued_at + timedelta(seconds=original.action.duration_seconds)
        if earliest < expires:
            return None
        if not max(expires, earliest - timedelta(seconds=5)) <= _utc(snapshot.captured_at) <= latest:
            raise ValueError
        pair = owned_ip_block_rules(original.action_id, original.action)
        return None if snapshot.matches(pair, blocked=False) else snapshot.removal_plan(pair)
    except (AttributeError, OverflowError, TypeError, ValueError):
        raise IPBlockRejected("IP mitigation expiry or ownership could not be established") from None
