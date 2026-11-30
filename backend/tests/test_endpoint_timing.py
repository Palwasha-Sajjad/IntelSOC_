"""Isolated tests for advisory authenticated timing."""

from datetime import datetime, timedelta, timezone
import sys
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.endpoint_agent.client import AgentClient
from app.endpoint_agent.config import AgentConfig
from app.endpoint_agent.timing import ClockReading, SystemTimingClock, TimingTracker
from app.endpoint_agent.transport import HEARTBEAT, MAX_METADATA_BYTES, AgentReply, HttpsTransport, ProtocolError
from app.response.agent_wire import TIMING_HEALTH_HEADER, TIMING_NONCE_HEADER, TIMING_TIME_HEADER, TimingHealth
from test_endpoint_agent import SyntheticTransport, credential, profile, reply, run, setup, signing, tls


NOW = datetime(2026, 11, 30, tzinfo=timezone.utc)
NONCE = "a" * 32
NS = 1_000_000_000


class FakeClock:
    def __init__(self, wall_offset=0):
        self.active = 10 * NS
        self.continuous = 10 * NS
        self.wall = 1_700_000_000 * NS + wall_offset * NS

    def __call__(self):
        return ClockReading(self.active, self.continuous, self.wall)

    def advance(self, ns, *, suspend=0, step=0):
        self.active += ns - suspend
        self.continuous += ns
        self.wall += ns + step


def timestamp(value=NOW):
    return value.isoformat(timespec="microseconds")


@pytest.mark.skipif(sys.platform not in {"win32", "linux"}, reason="requires the target OS timing clocks")
def test_native_suspend_aware_clock_api_is_available():
    clock = SystemTimingClock()
    first, second = clock(), clock()
    assert second.active_ns >= first.active_ns > 0
    assert second.continuous_ns >= first.continuous_ns > 0


@pytest.mark.parametrize("offset", [-3600, 0, 3600])
def test_round_trip_bounds_do_not_depend_on_endpoint_wall_offset(offset):
    clock = FakeClock(offset)
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    request = tracker.begin(uuid4())
    clock.advance(475_000_001)
    tracker.receive(request, NONCE, timestamp())
    original = tracker.bounds()
    assert tracker.health is TimingHealth.READY
    assert original.earliest <= NOW
    assert original.latest > NOW + timedelta(microseconds=475_000)
    clock.advance(NS + 1)
    later = tracker.bounds()
    assert later.earliest <= original.earliest + timedelta(seconds=1)
    assert later.latest > original.latest + timedelta(seconds=1)
    budget = timedelta(milliseconds=100)
    assert not later.fits_window(NOW, later.latest)
    assert not later.fits_window(NOW, later.latest + budget, budget=budget)
    assert later.fits_window(NOW, later.latest + budget + timedelta(microseconds=1), budget=budget)
    assert not later.fits_window(later.earliest + timedelta(microseconds=1), later.latest + budget)


@pytest.mark.parametrize(("kwargs", "health"), [
    ({"suspend": NS}, TimingHealth.SUSPEND),
    ({"step": NS}, TimingHealth.CLOCK_STEP),
    ({"step": -2 * NS}, TimingHealth.CLOCK_STEP),
])
def test_suspend_and_wall_steps_invalidate_pending_samples_and_existing_bounds(kwargs, health):
    clock = FakeClock()
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    credential_id = uuid4()
    initial = tracker.begin(credential_id)
    tracker.receive(initial, NONCE, timestamp())
    pending = tracker.begin(credential_id)
    clock.advance(NS, **kwargs)
    tracker.receive(pending, NONCE, timestamp(NOW + timedelta(seconds=1)))
    assert tracker.health is health and tracker.bounds() is None


@pytest.mark.parametrize(("age_ns", "health"), [
    (2 * NS + 1, TimingHealth.LATENCY),
    (90 * NS, TimingHealth.STALE),
])
def test_delayed_reply_and_stale_anchor_are_distinct(age_ns, health):
    clock = FakeClock()
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    pending = tracker.begin(uuid4())
    if health is TimingHealth.LATENCY:
        clock.advance(age_ns)
        tracker.receive(pending, NONCE, timestamp())
    else:
        tracker.receive(pending, NONCE, timestamp())
        clock.advance(age_ns)
    assert tracker.bounds() is None and tracker.health is health


def test_replayed_challenge_and_response_cannot_refresh_timing():
    clock = FakeClock()
    tokens = iter((NONCE, "b" * 32))
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: next(tokens))
    credential_id = uuid4()
    first = tracker.begin(credential_id)
    tracker.receive(first, NONCE, timestamp())
    second = tracker.begin(credential_id)
    tracker.receive(first, NONCE, timestamp(NOW + timedelta(seconds=10)))
    assert tracker.health is TimingHealth.READY and tracker.bounds().latest < NOW + timedelta(seconds=1)
    tracker.receive(second, NONCE, timestamp())
    tracker.receive(second, second.nonce, timestamp())
    assert tracker.bounds() is None and tracker.health is TimingHealth.INVALID_RESPONSE


def test_counter_reset_process_restart_and_credential_change_require_new_sample():
    clock = FakeClock()
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    first_id = uuid4()
    pending = tracker.begin(first_id)
    tracker.receive(pending, NONCE, timestamp())
    restarted = TimingTracker(clock=clock)
    assert restarted.bounds() is None and restarted.health is TimingHealth.NOT_SAMPLED
    changed = tracker.begin(uuid4())
    assert changed.health is TimingHealth.NOT_SAMPLED and tracker.bounds() is None
    tracker.receive(changed, NONCE, timestamp())
    clock.active = clock.continuous = 0
    assert tracker.bounds() is None and tracker.health is TimingHealth.CLOCK_STEP


@pytest.mark.parametrize("seconds", [-3, 3])
def test_server_clock_discontinuity_invalidates_health(seconds):
    clock = FakeClock()
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    credential_id = uuid4()
    initial = tracker.begin(credential_id)
    tracker.receive(initial, NONCE, timestamp())
    next_sample = tracker.begin(credential_id)
    tracker.receive(next_sample, NONCE, timestamp(NOW + timedelta(seconds=seconds)))
    assert tracker.bounds() is None and tracker.health is TimingHealth.SERVER_CLOCK_STEP


@pytest.mark.parametrize(("timing_headers", "health"), [
    ((), TimingHealth.UNAVAILABLE),
    (((TIMING_NONCE_HEADER, NONCE),), TimingHealth.INVALID_RESPONSE),
    (((TIMING_NONCE_HEADER, NONCE), (TIMING_NONCE_HEADER, NONCE), (TIMING_TIME_HEADER, timestamp())),
     TimingHealth.INVALID_RESPONSE),
    (((TIMING_NONCE_HEADER, NONCE), (TIMING_TIME_HEADER, timestamp())), TimingHealth.READY),
])
def test_timed_client_preserves_heartbeat_json_and_validates_only_matching_timing(profile, credential,
                                                                                      timing_headers, health):
    tracker = TimingTracker(clock=FakeClock(), nonce_factory=lambda: NONCE)
    response = reply(200, {"last_heartbeat_at": timestamp(NOW - timedelta(seconds=1)), "heartbeat_interval_seconds": 30})
    transport = SyntheticTransport(response)
    transport.timed_heartbeat = AsyncMock(return_value=AgentReply(response.status, response.headers + timing_headers,
                                                                 response.body))
    client = AgentClient(AgentConfig(**profile), transport)
    assert run(client.heartbeat(credential, timing=tracker)) == NOW - timedelta(seconds=1)
    sent = transport.timed_heartbeat.await_args
    assert sent.kwargs["nonce"] == NONCE and sent.kwargs["health"] is TimingHealth.NOT_SAMPLED
    assert b'"reported_capabilities":[]' in sent.args[0]
    assert tracker.health is health
    if health is TimingHealth.READY:
        assert tracker.bounds().earliest > NOW - timedelta(seconds=1)
    else:
        assert tracker.bounds() is None


def test_https_timing_probe_uses_only_the_existing_authenticated_heartbeat_path(monkeypatch, tls, credential):
    send = AsyncMock()
    monkeypatch.setattr(HttpsTransport, "_send", send)
    config, _, _ = tls
    transport = HttpsTransport(config)
    run(transport.timed_heartbeat(b"{}", bearer=credential.value, nonce=NONCE, health=TimingHealth.STALE))
    assert send.await_args.args == (HEARTBEAT, b"{}")
    assert send.await_args.kwargs == {"bearer": credential.value, "response_limit": MAX_METADATA_BYTES,
                                      "timing_headers": {TIMING_NONCE_HEADER: NONCE, TIMING_HEALTH_HEADER: "stale"}}
    with pytest.raises(ProtocolError):
        run(transport.timed_heartbeat(b"{}", bearer=credential.value, nonce="invalid", health=TimingHealth.READY))
    assert send.await_count == 1
