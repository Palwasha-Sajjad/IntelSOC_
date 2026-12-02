"""Sign a fresh, correlated set of measurements from a protected packet collector."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from app.response.action_protocol import _is_digest, _utc
from app.response.action_signing_keys import ActionSigningKey

from .host_isolation import IsolationPathObservation, sign_isolation_path_observation
from .host_isolation_native import IsolationError
from .timing import TimeBounds


PATHS = ("management", "recovery", "ipv4_in", "ipv4_out", "ipv6_in", "ipv6_out")


@dataclass(frozen=True)
class PacketMeasurement:
    """One positive collector observation, bound to the current challenge."""

    action_id: UUID
    scope_digest: str
    nonce: UUID
    path: str
    observed_at: datetime
    outcome: str


class IsolationWitness:
    """Run only under the independent witness identity with a trusted collector.

    The collector must correlate the challenge with peer delivery or exact
    action-owned drop evidence. A timeout is not a drop observation.
    """

    def __init__(self, *, scope_digest, key, collect, timing):
        if (not _is_digest(scope_digest) or type(key) is not ActionSigningKey
                or not callable(collect) or not callable(timing)):
            raise IsolationError("invalid isolation witness configuration")
        self._scope, self._key, self._collect, self._timing = scope_digest, key, collect, timing

    def __call__(self, action_id, scope_digest):
        if type(action_id) is not UUID or not action_id.int or scope_digest != self._scope:
            raise IsolationError("isolation witness request outside configured scope")
        try:
            before = self._timing()
            if type(before) is not TimeBounds:
                raise ValueError
            nonce = uuid4()
            batch = self._collect(action_id, self._scope, nonce)
            after = self._timing()
            if type(after) is not TimeBounds or type(batch) is not tuple or len(batch) != len(PATHS):
                raise ValueError
            if not _utc(before.earliest) <= _utc(before.latest) <= _utc(after.earliest) <= _utc(after.latest):
                raise ValueError
            outcomes = {}
            timestamps = []
            for item in batch:
                if (type(item) is not PacketMeasurement or item.action_id != action_id
                        or item.scope_digest != self._scope or item.nonce != nonce
                        or item.path not in PATHS or item.path in outcomes):
                    raise ValueError
                if item.outcome not in ({"delivered"} if item.path in PATHS[:2] else {"delivered", "owned_drop"}):
                    raise ValueError
                at = _utc(item.observed_at)
                if not max(_utc(before.latest), _utc(after.latest) - timedelta(seconds=5)) <= at <= _utc(after.earliest):
                    raise ValueError
                outcomes[item.path] = item.outcome
                timestamps.append(at)
        except (AttributeError, OSError, OverflowError, TypeError, ValueError):
            raise IsolationError("independent packet measurements unavailable or invalid") from None
        observed = IsolationPathObservation(
            action_id, self._scope, min(timestamps), True, True, tuple(outcomes[path] for path in PATHS[2:]),
        )
        return sign_isolation_path_observation(observed, self._key)
