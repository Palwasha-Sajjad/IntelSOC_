"""Challenge binding and conservative capture validation for the isolation witness."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from app.endpoint_agent.host_isolation import NativeHostIsolation
from app.endpoint_agent.host_isolation_native import IsolationError, IsolationInterfaces, IsolationRoutes
from app.endpoint_agent.isolation_witness import IsolationWitness, PacketMeasurement, PATHS
from app.endpoint_agent.timing import TimeBounds
from test_response_execution import ephemeral_dispatch_key


@pytest.mark.parametrize("outcome", ["delivered", "owned_drop"])
def test_producer_receipt_is_accepted_by_existing_independent_consumer(outcome):
    at = datetime(2026, 12, 2, 12, tzinfo=UTC)
    action = uuid4()
    scope = IsolationInterfaces("Data", "Management", "Recovery", "192.0.2.4", "198.51.100.4")
    witness_key, trust = ephemeral_dispatch_key()
    timing = lambda: TimeBounds(at, at)

    def collect(action_id, digest, nonce):
        return tuple(PacketMeasurement(action_id, digest, nonce, path, at,
            "delivered" if path in PATHS[:2] else outcome) for path in reversed(PATHS))

    def witness(action_id, digest):
        producer = IsolationWitness(scope_digest=digest, key=witness_key, collect=collect, timing=timing)
        return producer(action_id, digest)

    host = NativeHostIsolation(platform="linux", interfaces=scope, timing=timing, witness=witness,
        witness_trust=trust, witness_key_id=witness_key.key_id,
        read_routes=lambda *_: IsolationRoutes(frozenset({"Data", "Management", "Recovery"}), "Management", "Recovery"))
    assert host._read_paths(action).data == (outcome,) * 4


@pytest.mark.parametrize("bad", ["replay", "action", "scope", "duplicate", "missing",
                                 "timeout", "management_drop", "future", "old", "no_timing"])
def test_producer_rejects_unsafe_capture(bad):
    at = datetime(2026, 12, 2, 12, tzinfo=UTC)
    expected_digest = "b" * 64
    witness_key, _ = ephemeral_dispatch_key()

    def collect(action_id, digest, nonce):
        items = [PacketMeasurement(action_id, digest, nonce, path, at, "delivered") for path in PATHS]
        if bad == "missing":
            return tuple(items[:-1])
        fields = {
            "replay": {"nonce": uuid4()}, "action": {"action_id": uuid4()}, "scope": {"scope_digest": "f" * 64},
            "duplicate": {"path": PATHS[1]}, "timeout": {"outcome": "unknown"},
            "management_drop": {"outcome": "owned_drop"}, "future": {"observed_at": at + timedelta(seconds=1)},
            "old": {"observed_at": at - timedelta(seconds=1)},
        }
        return (replace(items[0], **fields.get(bad, {})), *items[1:])

    producer = IsolationWitness(scope_digest=expected_digest, key=witness_key, collect=collect,
        timing=lambda: None if bad == "no_timing" else TimeBounds(at, at))
    with pytest.raises(IsolationError):
        producer(uuid4(), expected_digest)
