"""Isolated orchestration and configuration tests for the response worker."""

from datetime import timedelta
from threading import Event
from unittest.mock import MagicMock, Mock
from uuid import uuid4

from psycopg.pq import Conninfo
import pytest

from app.response import execution
from app.response.domain import ExecutionState
from app.response.service import ResponseConflict, ResponseForbidden, ResponseStorageError
from app.workers import response_worker as worker
from test_response_service import NOW, existing, setup


def item(*, attempt=False, seconds=0):
    return worker.WorkItem(NOW + timedelta(seconds=seconds), uuid4(), uuid4() if attempt else None)


def unexpected_connect():
    pytest.fail("worker attempted to connect outside its isolated fixture")


@pytest.fixture
def orchestration(monkeypatch):
    job = worker.ResponseWorker(worker.WorkerSettings(batch_size=1), connect=unexpected_connect)
    service = Mock(spec=worker.ResponseExecutionService)
    monkeypatch.setattr(job, "_service", service)
    return job, service


def test_empty_cycle_discovers_each_lane_and_does_not_mutate(orchestration, monkeypatch):
    job, service = orchestration
    discover = Mock(return_value=[])
    monkeypatch.setattr(job, "_discover", discover)
    assert job.process_cycle() == worker.CycleResult()
    assert [call.args[0] for call in discover.call_args_list] == list(worker.WorkLane)
    assert not service.method_calls


def test_cycle_routes_work_without_reserving_signing_or_approving(orchestration, monkeypatch):
    job, service = orchestration
    queue, expire, lease = item(), item(), item(attempt=True)
    discover = Mock(side_effect=[[queue], [expire], [lease], [], [], []])
    monkeypatch.setattr(job, "_discover", discover)
    assert job.process_cycle() == worker.CycleResult(queued=1, expired_actions=1, reconciled_leases=1)
    service.queue.assert_called_once_with(queue.action_id)
    service.expire_action.assert_called_once_with(expire.action_id)
    service.expire_lease.assert_called_once_with(lease.action_id, lease.attempt_id)
    assert job.process_cycle() == worker.CycleResult()
    assert [call[0] for call in service.method_calls] == ["queue", "expire_action", "expire_lease"]


def test_full_pages_advance_past_denied_records_and_other_lanes_get_turns(orchestration, monkeypatch):
    job, service = orchestration
    denied, valid, expiry = item(), item(seconds=1), item(attempt=True)

    def discover(lane):
        if lane is worker.WorkLane.QUEUE:
            return {None: [denied], denied.position: [valid], valid.position: []}[job._positions.get(lane)]
        return [expiry] if lane is worker.WorkLane.LEASE_EXPIRY and lane not in job._positions else []

    monkeypatch.setattr(job, "_discover", discover)
    service.queue.side_effect = [ResponseForbidden("synthetic reason"), Mock()]
    assert job.process_cycle() == worker.CycleResult(reconciled_leases=1, deferred=1)
    assert job.process_cycle() == worker.CycleResult(queued=1)
    assert [call.args[0] for call in service.queue.call_args_list] == [denied.action_id, valid.action_id]
    assert job.process_cycle() == worker.CycleResult(reconciled_leases=1)
    assert worker.WorkLane.QUEUE not in job._positions


@pytest.mark.parametrize(("error", "counter"), [
    (ResponseConflict("concurrent change"), "deferred"),
    (ResponseStorageError("connection failed"), "storage_failures"),
    (ValueError("malformed record"), "invalid_records"),
])
def test_record_failure_keeps_other_records_eligible(monkeypatch, error, counter):
    job = worker.ResponseWorker(worker.WorkerSettings(batch_size=2), connect=unexpected_connect)
    first, second = item(), item()
    monkeypatch.setattr(job, "_discover", Mock(side_effect=[[first, second], [], []]))
    queue = Mock(side_effect=[error, None])
    monkeypatch.setattr(job._service, "queue", queue)
    result = job.process_cycle()
    assert result.queued == 1 and getattr(result, counter) == 1
    assert [call.args[0] for call in queue.call_args_list] == [first.action_id, second.action_id]


def test_database_discovery_failure_does_not_stop_other_lanes(orchestration, monkeypatch):
    job, service = orchestration
    due = item()
    monkeypatch.setattr(job, "_discover", Mock(side_effect=[ResponseStorageError(), [due], []]))
    assert job.process_cycle() == worker.CycleResult(expired_actions=1, storage_failures=1)
    service.expire_action.assert_called_once_with(due.action_id)


def test_cycle_stops_between_mutations(orchestration, monkeypatch):
    job, service = orchestration
    stop = Event()
    monkeypatch.setattr(job, "_discover", Mock(return_value=[item()]))
    service.queue.side_effect = lambda _: stop.set()
    assert job.process_cycle(stop) == worker.CycleResult(queued=1)
    job._discover.assert_called_once_with(worker.WorkLane.QUEUE)
    assert len(service.method_calls) == 1
    assert job.process_cycle(stop) == worker.CycleResult()


def test_runtime_caps_backoff_resets_after_recovery_and_logs_counts(monkeypatch, caplog):
    job = worker.ResponseWorker(worker.WorkerSettings(poll_seconds=2, max_backoff_seconds=5), connect=unexpected_connect)
    stop = MagicMock(spec=Event)
    stop.is_set.return_value = False
    stop.wait.side_effect = [False, False, False, True]
    failure = worker.CycleResult(storage_failures=1)
    process = Mock(side_effect=[failure, failure, failure, worker.CycleResult()])
    monkeypatch.setattr(job, "process_cycle", process)
    job.run(stop)
    assert [call.args[0] for call in stop.wait.call_args_list] == [4, 5, 5, 2]
    assert process.call_count == 4
    assert [record.getMessage() for record in caplog.records] == ["Response cycle encountered 1 storage failures"] * 3


@pytest.mark.parametrize("settings", [
    {"batch_size": 0}, {"batch_size": 101}, {"batch_size": True}, {"batch_size": 2.5},
    {"poll_seconds": 0}, {"poll_seconds": float("nan")}, {"poll_seconds": float("inf")},
    {"max_backoff_seconds": 1}, {"max_backoff_seconds": 301}, {"poll_seconds": True},
])
def test_config_rejects_unbounded_inputs(settings):
    with pytest.raises(ValueError):
        worker.WorkerSettings(**settings)


def test_main_rejects_invalid_config_before_connecting(monkeypatch, caplog):
    secret = "synthetic malformed value"
    monkeypatch.setenv("RESPONSE_WORKER_BATCH_SIZE", secret)
    constructor = Mock()
    monkeypatch.setattr(worker, "ResponseWorker", constructor)
    assert worker.main() == 2
    constructor.assert_not_called()
    assert secret not in caplog.text


@pytest.mark.parametrize(("lane", "field"), [
    (worker.WorkLane.QUEUE, "a.execution_deadline, a.action_id"),
    (worker.WorkLane.ACTION_EXPIRY, "a.execution_deadline, a.action_id"),
    (worker.WorkLane.LEASE_EXPIRY, "a.created_at, a.attempt_id"),
])
def test_candidate_discovery_uses_bounded_keyset_pages(lane, field):
    cursor = Mock()
    row = item(attempt=lane is worker.WorkLane.LEASE_EXPIRY)
    cursor.execute.return_value.fetchall.return_value = [vars(row)]
    repository = worker.WorkerRepository(cursor)
    assert repository.candidates(lane, NOW, row.position, 2) == [row]
    query, params = cursor.execute.call_args.args
    assert f"({field}) > (%s, %s)" in query
    assert f"ORDER BY {field} LIMIT %s" in query
    assert "a.created_at < %s" in query
    assert params == (NOW, NOW, *row.position, 2)
    assert "FOR UPDATE" not in query and "UNKNOWN" not in query


POSTGRES_SETTINGS = {
    "POSTGRES_HOST": "fixture.invalid",
    "POSTGRES_PORT": "15433",
    "POSTGRES_DB": "synthetic",
    "POSTGRES_USER": "synthetic",
    "POSTGRES_PASSWORD": "test-only",
}


@pytest.fixture
def explicit_environment(monkeypatch):
    for option in Conninfo.parse(b""):
        if option.envvar:
            monkeypatch.delenv(option.envvar.decode("ascii"), raising=False)
    for name in ("PGSERVICEFILE", "PGSYSCONFDIR", "PGREQUIRESSL"):
        monkeypatch.delenv(name, raising=False)
    for key, value in POSTGRES_SETTINGS.items():
        monkeypatch.setenv(key, value)
    return monkeypatch


def test_programmatic_worker_requires_a_callable_connection_factory(monkeypatch):
    opening = Mock(side_effect=AssertionError("unexpected connection"))
    monkeypatch.setattr(worker, "open_postgres", opening)
    with pytest.raises(TypeError):
        worker.ResponseWorker()
    for invalid in (None, object(), "synthetic"):
        with pytest.raises(TypeError, match="connection factory"):
            worker.ResponseWorker(connect=invalid)
    opening.assert_not_called()


@pytest.mark.parametrize("name", POSTGRES_SETTINGS)
def test_incomplete_cli_settings_fail_before_constructing_worker(explicit_environment, name):
    explicit_environment.delenv(name)
    constructor = Mock()
    opening = Mock()
    explicit_environment.setattr(worker, "ResponseWorker", constructor)
    explicit_environment.setattr(worker, "open_postgres", opening)
    assert worker.main() == 2
    constructor.assert_not_called()
    opening.assert_not_called()


@pytest.mark.parametrize("port", ["0", "65536", "invalid", " "])
def test_invalid_database_port_is_rejected(explicit_environment, port):
    explicit_environment.setenv("POSTGRES_PORT", port)
    opening = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    assert worker.main() == 2
    opening.assert_not_called()


def test_cli_supplies_factory_using_only_validated_settings(explicit_environment):
    constructor = Mock()
    opening = Mock()
    explicit_environment.setattr(worker, "ResponseWorker", constructor)
    explicit_environment.setattr(worker, "open_postgres", opening)
    explicit_environment.setattr(worker.signal, "signal", Mock())
    assert worker.main() == 0
    constructor.return_value.run.assert_called_once()
    opening.assert_not_called()
    factory = constructor.call_args.kwargs["connect"]
    explicit_environment.delenv("POSTGRES_HOST")
    assert factory() is opening.return_value
    opening.assert_called_once_with(host="fixture.invalid", port=15433, dbname="synthetic",
                                    user="synthetic", password="test-only", connect_timeout=5)


def test_discovery_and_real_queue_service_share_the_injected_connection(setup, existing, monkeypatch):
    from dataclasses import replace

    approved = replace(existing, execution_state=ExecutionState.APPROVED)
    setup.repo.get.return_value = approved
    setup.repo.execution_approval.return_value = {
        "decision": "approved", "actor_type": "administrator", "actor_user_id": uuid4(),
        "decided_at": NOW, "authorization_policy_revision": 1,
    }
    selected = worker.WorkItem(approved.execution_deadline, approved.action_id, None)
    discovery = Mock()
    discovery.now.return_value = NOW
    discovery.candidates.side_effect = [[selected], [], []]
    monkeypatch.setattr(worker, "WorkerRepository", lambda _: discovery)
    monkeypatch.setattr(execution, "ExecutionRepository", lambda _: setup.repo)
    connections = [MagicMock() for _ in range(4)]
    for connection in connections:
        connection.__enter__.return_value = connection
    connect = Mock(side_effect=connections)
    job = worker.ResponseWorker(connect=connect)
    assert job.process_cycle() == worker.CycleResult(queued=1)
    assert connect.call_count == 4
    setup.repo.update_state.assert_called_once_with(approved, ExecutionState.QUEUED, NOW)
    for connection in connections:
        connection.transaction.return_value.__exit__.assert_called_once()
        connection.__exit__.assert_called_once()


def test_short_page_releases_each_sweep_clock_and_full_pages_keep_it(monkeypatch):
    job = worker.ResponseWorker(worker.WorkerSettings(batch_size=1), connect=unexpected_connect)
    repo = Mock()
    later = NOW + timedelta(seconds=1)
    newest = later + timedelta(seconds=1)
    repo.now.side_effect = [NOW, later, newest, newest, newest, newest]
    selected = [item(), item(), item(attempt=True)]
    repo.candidates.side_effect = [[row] for row in selected] + [[], [], [], [], [], []]

    from contextlib import contextmanager
    @contextmanager
    def transaction(connect, repository):
        assert connect is unexpected_connect and repository is worker.WorkerRepository
        yield None, repo

    service = Mock()
    monkeypatch.setattr(worker, "response_transaction", transaction)
    monkeypatch.setattr(job, "_service", service)
    assert job.process_cycle() == worker.CycleResult(queued=1, expired_actions=1, reconciled_leases=1)
    assert job.process_cycle() == worker.CycleResult()
    assert not job._positions and not job._cutoffs
    assert job.process_cycle() == worker.CycleResult()
    assert [call.args[1] for call in repo.candidates.call_args_list] == [NOW, later, newest] * 2 + [newest] * 3
    assert [call.args[2] for call in repo.candidates.call_args_list[3:6]] == [row.position for row in selected]


@pytest.mark.parametrize(("name", "value"), [
    ("PGHOSTADDR", "192.0.2.16"),
    ("PGSERVICE", "synthetic-service"),
    ("PGSERVICEFILE", "synthetic-service.conf"),
    ("PGSYSCONFDIR", "synthetic-config-dir"),
    ("PGPASSFILE", "synthetic-password-file"),
    ("PGREQUIREAUTH", "none"),
    ("PGCHANNELBINDING", "disable"),
    ("PGSSLMODE", "disable"),
    ("PGREQUIRESSL", "0"),
    ("PGSSLROOTCERT", "synthetic-cert"),
    ("PGGSSENCMODE", "disable"),
    ("PGTARGETSESSIONATTRS", "standby"),
    ("PGOPTIONS", "-c role=synthetic"),
])
def test_cli_rejects_ambient_libpq_settings_before_startup(explicit_environment, caplog, name, value):
    explicit_environment.setenv(name, value)
    opening = Mock()
    constructor = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    explicit_environment.setattr(worker, "ResponseWorker", constructor)
    assert worker.main() == 2
    constructor.assert_not_called()
    opening.assert_not_called()
    assert [record.getMessage() for record in caplog.records] == [
        "Invalid response worker or PostgreSQL configuration",
    ]


@pytest.mark.parametrize("name", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSSLMODE"])
def test_factory_rechecks_ambient_settings_immediately_before_connect(explicit_environment, name):
    opening = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    factory = worker._configured_connection()
    explicit_environment.setenv(name, "synthetic-value")

    with pytest.raises(worker.WorkerConnectionConfigurationError, match="conflicting PostgreSQL") as caught:
        factory()
    assert "synthetic-value" not in str(caught.value)
    opening.assert_not_called()


def test_cli_reports_a_sanitized_error_if_environment_changes_after_startup(explicit_environment, caplog):
    opening = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    explicit_environment.setattr(worker.signal, "signal", Mock())

    def construct(settings, *, connect):
        def run(_):
            explicit_environment.setenv("PGHOSTADDR", "192.0.2.16")
            connect()
        return Mock(run=run)

    explicit_environment.setattr(worker, "ResponseWorker", construct)
    assert worker.main() == 2
    opening.assert_not_called()
    assert caplog.records[-1].getMessage() == "Invalid response worker or PostgreSQL configuration"


@pytest.mark.parametrize("host", ["fixture.invalid,", ",fixture.invalid", "fixture.invalid, ,other.invalid"])
def test_cli_rejects_host_list_entries_that_could_select_a_default(explicit_environment, host):
    explicit_environment.setenv("POSTGRES_HOST", host)
    opening = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    assert worker.main() == 2
    opening.assert_not_called()


def test_already_explicit_connection_parameters_take_precedence(explicit_environment):
    for name in ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGCONNECT_TIMEOUT"):
        explicit_environment.setenv(name, "synthetic-ambient")
    opening = Mock()
    explicit_environment.setattr(worker, "open_postgres", opening)
    assert worker._configured_connection()() is opening.return_value
    opening.assert_called_once_with(host="fixture.invalid", port=15433, dbname="synthetic",
                                    user="synthetic", password="test-only", connect_timeout=5)


@pytest.mark.parametrize("error", [TypeError("bad row"), ValueError("bad row"), OverflowError("bad row")])
def test_invalid_discovery_does_not_starve_expiry_lanes(orchestration, monkeypatch, error):
    job, service = orchestration
    old = item()
    due, lease = item(), item(attempt=True)
    job._positions[worker.WorkLane.QUEUE] = old.position
    job._cutoffs[worker.WorkLane.QUEUE] = NOW
    monkeypatch.setattr(job, "_discover", Mock(side_effect=[error, [due], [lease]]))
    result = job.process_cycle()
    assert result == worker.CycleResult(expired_actions=1, reconciled_leases=1, invalid_records=1)
    assert job._positions[worker.WorkLane.QUEUE] == old.position
    assert job._cutoffs[worker.WorkLane.QUEUE] == NOW
    service.queue.assert_not_called()
    service.expire_action.assert_called_once_with(due.action_id)
    service.expire_lease.assert_called_once_with(lease.action_id, lease.attempt_id)


def test_discovery_bounds_lock_and_statement_waits(monkeypatch):
    from contextlib import contextmanager

    job = worker.ResponseWorker(connect=unexpected_connect)
    repo = Mock()
    repo.now.return_value = NOW
    repo.candidates.return_value = []

    @contextmanager
    def transaction(connect, repository):
        assert connect is unexpected_connect
        assert repository is worker.WorkerRepository
        yield None, repo

    monkeypatch.setattr(worker, "response_transaction", transaction)
    assert job._discover(worker.WorkLane.QUEUE) == []
    assert [call.args[0] for call in repo.cursor.execute.call_args_list] == [
        "SET LOCAL lock_timeout = '5s'",
        "SET LOCAL statement_timeout = '10s'",
    ]
    repo.candidates.assert_called_once_with(worker.WorkLane.QUEUE, NOW, None, job.settings.batch_size)
