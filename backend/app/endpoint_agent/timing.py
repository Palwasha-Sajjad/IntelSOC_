"""Advisory bounds on server UTC from authenticated, nonce-bound heartbeats."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hmac import compare_digest
import secrets
import sys
import time
from uuid import UUID

from app.response.agent_wire import TimingHealth, valid_timing_nonce


_MAX_RTT_NS = 2_000_000_000
_MAX_AGE_NS = 90_000_000_000
_MAX_CLOCK_SAMPLE_NS = 10_000_000
_SUSPEND_THRESHOLD_NS = 20_000_000
_WALL_STEP_THRESHOLD_NS = 100_000_000
# Diagnostic margin for sampling and rate uncertainty. This is not an execution policy.
_SAMPLE_ERROR = timedelta(milliseconds=20)
_RATE_ERROR_PPM = 1000


@dataclass(frozen=True)
class ClockReading:
    active_ns: int
    continuous_ns: int
    wall_ns: int


class SystemTimingClock:
    def __init__(self):
        if sys.platform == "linux":
            self._continuous = lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            self._active = time.monotonic_ns
        elif sys.platform == "win32":
            import ctypes

            # Use the documented API set and restrict DLL resolution to the system directory.
            kernel = ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1.dll", winmode=0x800)

            def counter(name):
                call = getattr(kernel, name)
                call.argtypes = (ctypes.POINTER(ctypes.c_uint64),)
                call.restype = None

                def read():
                    value = ctypes.c_uint64()
                    call(ctypes.byref(value))
                    return value.value * 100  # Interrupt clocks are in 100 ns units.

                return read

            self._continuous = counter("QueryInterruptTimePrecise")
            self._active = counter("QueryUnbiasedInterruptTimePrecise")
        else:
            raise OSError("suspend-aware timing is unavailable")

    def __call__(self):
        before = self._continuous()
        active = self._active()
        wall = time.time_ns()
        after = self._continuous()
        if not 0 <= after - before <= _MAX_CLOCK_SAMPLE_NS:
            raise OSError("clock readings could not be sampled together")
        return ClockReading(active, after, wall)


def _outward_duration(ns: int) -> timedelta:
    return timedelta(microseconds=(ns + 999) // 1000)


def _rate_error(ns: int) -> timedelta:
    return _outward_duration((ns * _RATE_ERROR_PPM + 999_999) // 1_000_000)


@dataclass(frozen=True)
class TimeBounds:
    earliest: datetime
    latest: datetime

    def fits_window(self, issued_at: datetime, expires_at: datetime, *, budget: timedelta = timedelta(0)) -> bool:
        """Check the entire interval against an unchanged window, for diagnostics only."""
        instants = (issued_at, self.earliest, self.latest, expires_at)
        if any(value.utcoffset() is None for value in instants) or budget < timedelta(0):
            return False
        issued, earliest, latest, expires = (value.astimezone(timezone.utc) for value in instants)
        return issued <= earliest <= latest < expires and budget < expires - latest


def execution_window_wait(bounds: TimeBounds | None, issued_at: datetime, expires_at: datetime, *,
                          budget: timedelta = timedelta(0)) -> float:
    """Return a bounded wait for an unproven lower edge of a signed window."""
    if (type(bounds) is not TimeBounds or budget < timedelta(0)
            or any(not isinstance(value, datetime) or value.utcoffset() is None
                   for value in (issued_at, expires_at, bounds.earliest, bounds.latest))):
        raise ValueError("authenticated execution timing unavailable")
    if bounds.fits_window(issued_at, expires_at, budget=budget):
        return 0
    issued, expires, earliest, latest = (value.astimezone(timezone.utc)
        for value in (issued_at, expires_at, bounds.earliest, bounds.latest))
    delay = issued - earliest + timedelta(milliseconds=5)
    if (not earliest < issued or not earliest <= latest or not delay <= timedelta(seconds=5)
            or latest + delay + budget >= expires):
        raise ValueError("authenticated execution window is unproven")
    return delay.total_seconds()


@dataclass(frozen=True)
class TimingChallenge:
    nonce: str
    health: TimingHealth


class TimingTracker:
    """Process-local timing health. No anchors or challenges survive restart."""

    def __init__(self, *, clock=None, nonce_factory=None):
        if clock is None:
            try:
                clock = SystemTimingClock()
            except (AttributeError, OSError):
                clock = None
        self._clock = clock
        self._nonce = nonce_factory if nonce_factory is not None else lambda: secrets.token_hex(16)
        self._last: ClockReading | None = None
        self._anchor: tuple[ClockReading, TimeBounds] | None = None
        self._pending: tuple[TimingChallenge, ClockReading] | None = None
        self._credential: UUID | None = None
        self.health = TimingHealth.NOT_SAMPLED

    def _invalidate(self, health: TimingHealth) -> None:
        self.health = health
        self._anchor = None
        self._pending = None

    def _read(self) -> ClockReading | None:
        try:
            if self._clock is None:
                raise OSError
            current = self._clock()
        except (AttributeError, OSError, OverflowError, ValueError):
            self._last = None
            self._invalidate(TimingHealth.UNAVAILABLE)
            return None
        previous, self._last = self._last, current
        if previous is None:
            return current
        active = current.active_ns - previous.active_ns
        continuous = current.continuous_ns - previous.continuous_ns
        wall = current.wall_ns - previous.wall_ns
        if active < 0 or continuous < 0 or wall < 0:
            self._invalidate(TimingHealth.CLOCK_STEP)
        elif continuous - active > _SUSPEND_THRESHOLD_NS:
            self._invalidate(TimingHealth.SUSPEND)
        elif active - continuous > _SUSPEND_THRESHOLD_NS or abs(wall - continuous) > _WALL_STEP_THRESHOLD_NS:
            self._invalidate(TimingHealth.CLOCK_STEP)
        else:
            return current
        return None

    def _bounds_at(self, now: ClockReading) -> TimeBounds | None:
        if self._anchor is None:
            return None
        then, bounds = self._anchor
        age = now.continuous_ns - then.continuous_ns
        if age >= _MAX_AGE_NS:
            return None
        # Round outward rather than truncating the upper bound at an expiry boundary.
        earliest_elapsed = timedelta(microseconds=age // 1000)
        try:
            return TimeBounds(bounds.earliest + earliest_elapsed - _rate_error(age),
                              bounds.latest + _outward_duration(age) + _rate_error(age))
        except OverflowError:
            self._invalidate(TimingHealth.INVALID_RESPONSE)
            return None

    def bounds(self) -> TimeBounds | None:
        now = self._read()
        if now is None:
            return None
        value = self._bounds_at(now)
        if value is None and self._anchor is not None:
            self._invalidate(TimingHealth.STALE)
        return value

    def begin(self, credential_id: UUID) -> TimingChallenge:
        if self._credential != credential_id:
            self._invalidate(TimingHealth.NOT_SAMPLED)
            self._credential = credential_id
        started = self._read()
        if started is not None and self._anchor is not None and self._bounds_at(started) is None:
            self._invalidate(TimingHealth.STALE)
        request = TimingChallenge(self._nonce(), self.health)
        self._pending = None if started is None else (request, started)
        return request

    def fail(self, request: TimingChallenge, health: TimingHealth = TimingHealth.UNAVAILABLE) -> None:
        if self._pending is not None and self._pending[0] is request:
            self._invalidate(health)

    def receive(self, request: TimingChallenge, echoed: str | None, timestamp: str | None) -> None:
        if self._pending is None or self._pending[0] is not request:
            return
        started = self._pending[1]
        ended = self._read()
        self._pending = None  # Every reply consumes its matching challenge, including invalid replies.
        if ended is None:
            return
        if echoed is None and timestamp is None:  # Compatible with an older heartbeat server.
            self._invalidate(TimingHealth.UNAVAILABLE)
            return
        try:
            if not valid_timing_nonce(echoed) or not compare_digest(echoed, request.nonce):
                raise ValueError
            if type(timestamp) is not str or len(timestamp) != 32:
                raise ValueError
            server = datetime.fromisoformat(timestamp)
            if server.utcoffset() != timedelta(0) or server.isoformat(timespec="microseconds") != timestamp:
                raise ValueError
            server = server.astimezone(timezone.utc)
            elapsed = ended.continuous_ns - started.continuous_ns
            if not 0 <= elapsed <= _MAX_RTT_NS:
                self._invalidate(TimingHealth.LATENCY)
                return
            bounds = TimeBounds(server - _SAMPLE_ERROR,
                                server + _outward_duration(elapsed) + _rate_error(elapsed) + _SAMPLE_ERROR)
            previous = self._bounds_at(ended)
            if previous and (bounds.latest < previous.earliest or bounds.earliest > previous.latest):
                self._invalidate(TimingHealth.SERVER_CLOCK_STEP)
                return
            self._anchor = ended, bounds
            self.health = TimingHealth.READY
        except (TypeError, ValueError, OverflowError):
            self._invalidate(TimingHealth.INVALID_RESPONSE)
