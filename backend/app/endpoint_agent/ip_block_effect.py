"""Validate scoped native readback and controlled traffic observations for IP actions."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256

from app.response.action_protocol import _canonical_json, _is_digest, _utc, _wire_time
from app.response.domain import ActionType, ProtectedTargets
from app.response.signed_actions import verify_action_envelope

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
