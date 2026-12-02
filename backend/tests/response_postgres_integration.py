"""Opt-in service integration against a separately verified disposable PG17.

Run explicitly from backend with RE007_INTEGRATION=1. Supply the separately
verified container's RE007_DISPOSABLE_HOST (127.0.0.1), RE007_DISPOSABLE_PORT,
RE007_DISPOSABLE_SERVER_IP, RE007_DISPOSABLE_ID, and RE007_DISPOSABLE_PASSWORD.
The disposable database must be re007_<id>, with role re007, SCRAM authentication
and server setting intelsoc.re007_disposable=<id>. Apply migrations 001-024
before running. Also create the empty database re008_upgrade_<id> in the
same instance. Windows can instead use a temporary, loopback-only PostgreSQL 18
cluster by providing its marked RE007_DISPOSABLE_NATIVE_DATA directory.
The caller verifies isolation and removes the instance.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
from queue import Queue
from threading import Barrier, Event, get_ident, local
from time import monotonic, sleep
from uuid import UUID, uuid4

import psycopg
from psycopg.pq import TransactionStatus
from psycopg.rows import dict_row
import pytest

from app.response.authorization import TRUSTED_RECOMMENDATION_PRODUCER
from app.response.domain import ExecutionState, ProtectedTargets
from app.response.persistence import ResponseRepository
from app.response.service import (
    ActionRequest, IdempotencyConflict, RecommendationConflict,
    ResponseConflict, ResponseForbidden, ResponseService, ResponseStorageError,
)

from test_response_authorization import authenticated_principal


_race_context = local()


class DisposableConnection(psycopg.Connection):
    @contextmanager
    def transaction(self, *args, **kwargs):
        observer = getattr(_race_context, "observer", None)
        outer = self.info.transaction_status is TransactionStatus.IDLE
        with super().transaction(*args, **kwargs) as transaction:
            if observer is not None and outer:
                identity = self.execute("SELECT pg_backend_pid(), pg_current_xact_id()::text").fetchone()
                observer(identity)
            yield transaction


@pytest.fixture(scope="module")
def verified_connection():
    if os.environ.get("RE007_INTEGRATION") != "1":
        pytest.fail("explicit disposable PostgreSQL integration opt-in is required")
    token = os.environ.get("RE007_DISPOSABLE_ID", "")
    host = os.environ.get("RE007_DISPOSABLE_HOST")
    port_text = os.environ.get("RE007_DISPOSABLE_PORT", "")
    password = os.environ.get("RE007_DISPOSABLE_PASSWORD", "")
    if (
        host != "127.0.0.1" or not re.fullmatch(r"[0-9]{4,5}", port_text)
        or not 1024 <= int(port_text) <= 65535 or int(port_text) in {5432, 5433}
        or not re.fullmatch(r"[a-z0-9]{8,32}", token)
        or not re.fullmatch(r"[a-f0-9]{64}", password)
    ):
        pytest.fail("a disposable loopback endpoint, test identity and synthetic password are required")
    try:
        server_address = IPv4Address(os.environ.get("RE007_DISPOSABLE_SERVER_IP", ""))
    except ValueError:
        pytest.fail("a verified disposable container address is required")
    native_root = os.environ.get("RE007_DISPOSABLE_NATIVE_DATA")
    if native_root:
        native_root = Path(native_root).resolve()
        if (os.name != "nt" or server_address != IPv4Address(host) or native_root.name != f"intelsoc-pg-{token}"
                or not native_root.joinpath("PG_VERSION").is_file()):
            pytest.fail("the native disposable cluster must use a dedicated Windows data directory and loopback")
    elif not server_address.is_private or server_address.is_loopback or server_address.is_unspecified:
        pytest.fail("the disposable server must use a private container address")
    def connect(*, upgrade=False):
        prefix = "re008_upgrade" if upgrade else "re007"
        database = f"{prefix}_{token}"
        connection = DisposableConnection.connect(
            host=host, hostaddr=host, port=int(port_text), user="re007", dbname=database,
            password=password, require_auth="scram-sha-256", sslmode="disable",
            connect_timeout=5, autocommit=True,
            options="-c statement_timeout=10000 -c lock_timeout=5000",
        )
        try:
            actual = connection.execute(
                """
                SELECT current_database(), current_user, host(inet_server_addr()), inet_server_port(),
                       current_setting('listen_addresses'), current_setting('server_version_num')::int,
                       current_setting('intelsoc.re007_disposable', true)
                """
            ).fetchone()
            if actual != (
                database, "re007", str(server_address), int(port_text) if native_root else 5432, str(server_address),
                connection.info.server_version, token,
            ) or not (
                180000 <= connection.info.server_version < 190000 if native_root
                else 170000 <= connection.info.server_version < 180000
            ):
                raise RuntimeError("database failed disposable identity validation")
            if native_root and Path(connection.execute("SHOW data_directory").fetchone()[0]).resolve() != native_root:
                raise RuntimeError("database failed disposable data directory validation")
            connection.autocommit = False
            return connection
        except BaseException:
            connection.close()
            raise

    with connect() as connection:
        counts = connection.execute(
            """
            SELECT (SELECT count(*) FROM public.response_actions),
                   (SELECT count(*) FROM public.response_approvals),
                   (SELECT count(*) FROM public.response_audit_logs)
            """
        ).fetchone()
        assert counts == (0, 0, 0), "integration suite requires a fresh disposable database"
    return connect


@pytest.fixture
def world(verified_connection):
    connect = verified_connection
    admin, analyst, device, incident, alert, detection, event = (uuid4() for _ in range(7))
    with connect() as connection:
        for user, role in [(admin, "administrator"), (analyst, "analyst")]:
            connection.execute(
                """
                INSERT INTO public.users (user_id, username, email, role, status, password_hash)
                VALUES (%s, %s, %s, %s, 'active', 'synthetic fixture')
                """, (user, user.hex, f"{user.hex}@example.invalid", role),
            )
        connection.execute(
            """
            INSERT INTO public.registered_devices (device_id, hostname, platform, status)
            VALUES (%s, 'synthetic', 'linux', 'active')
            """, (device,),
        )
        connection.execute(
            """
            INSERT INTO public.detections
                (detection_id, rule_id, rule_name, severity, device_id, source_ip, grouping_basis,
                 fingerprint, event_count, window_start, window_end)
            VALUES (%s, 'fixture', 'fixture', 'medium', %s, '8.8.8.8', 'fixture', %s, 1, now(), now())
            """, (detection, device, detection.hex),
        )
        connection.execute(
            """
            INSERT INTO public.security_alerts (alert_id, detection_id, rule_id, title, severity, device_id, source_ip)
            VALUES (%s, %s, 'fixture', 'fixture', 'medium', %s, '8.8.8.8')
            """, (alert, detection, device),
        )
        connection.execute(
            """
            INSERT INTO public.incidents
                (incident_id, correlation_key, title, severity, device_id, first_seen_at, last_seen_at)
            VALUES (%s, %s, 'fixture', 'medium', %s, now(), now())
            """, (incident, incident.hex, device),
        )
        connection.execute(
            "INSERT INTO public.incident_alerts (incident_id, alert_id) VALUES (%s, %s)", (incident, alert),
        )
        connection.execute("""
            INSERT INTO public.security_events
                (event_id, schema_version, event_time, source, hostname, event_type, src_ip, message, raw_event, device_id)
            VALUES (%s, '1', now(), 'linux_syslog', 'synthetic', 'ssh', '8.8.8.8', 'Synthetic evidence', '{}', %s)
        """, (event, device))
        connection.execute(
            "INSERT INTO public.detection_events (detection_id, event_id) VALUES (%s, %s)", (detection, event),
        )
    service = ResponseService(protected_targets=ProtectedTargets(), connect=connect)
    request = ActionRequest(
        device, "scan_endpoint", {"profile": "quick"}, "synthetic request",
        datetime.now(timezone.utc) + timedelta(minutes=5), "fixture-key", incident, alert,
    )
    return service, request, authenticated_principal(admin, "administrator"), authenticated_principal(analyst), connect


def race(*operations):
    identities = []
    barrier = Barrier(len(operations))

    def observe(identity):
        identities.append(identity)
        # All peers hold open database transactions before service SQL proceeds.
        barrier.wait(timeout=10)

    def run(operation):
        def observe_first_transaction(identity):
            # Dispatch may read the database clock again once issuance commits.
            _race_context.observer = None
            observe(identity)

        _race_context.observer = observe_first_transaction
        try:
            return operation()
        except ResponseConflict as error:
            return error
        finally:
            del _race_context.observer

    with ThreadPoolExecutor(max_workers=len(operations)) as executor:
        futures = [executor.submit(run, operation) for operation in operations]
        results = [future.result(timeout=25) for future in futures]
    assert len({pid for pid, _ in identities}) == len(operations)
    assert len({txid for _, txid in identities}) == len(operations)
    print("Overlapping PostgreSQL transactions (backend PID, transaction ID):", identities)
    return results


def action_events(connect, action_id):
    with connect() as connection:
        decisions = connection.execute(
            "SELECT decision FROM public.response_approvals WHERE action_id=%s", (action_id,),
        ).fetchall()
        audits = connection.execute(
            "SELECT event_type FROM public.response_audit_logs WHERE action_id=%s ORDER BY created_at, audit_id",
            (action_id,),
        ).fetchall()
    return [row[0] for row in decisions], [row[0] for row in audits]


def test_concurrent_creation_idempotency_and_conflict(world):
    service, request, _, analyst, connect = world
    a, b = race(lambda: service.create_manual(request, analyst), lambda: service.create_manual(request, analyst))
    assert a.action_id == b.action_id
    assert action_events(connect, a.action_id) == ([], ["created"])
    second = replace(request, idempotency_key="another-key")
    results = race(
        lambda: service.create_manual(second, analyst),
        lambda: service.create_manual(replace(second, reason="another request"), analyst),
    )
    assert sum(isinstance(result, IdempotencyConflict) for result in results) == 1


def test_concurrent_recommendations_do_not_replace_evidence(world):
    service, request, _, analyst, _ = world
    results = race(
        lambda: service.create_recommendation(
            request, TRUSTED_RECOMMENDATION_PRODUCER, attributed_operator_id=analyst.user_id,
        ),
        lambda: service.create_recommendation(
            replace(request, idempotency_key="other"), TRUSTED_RECOMMENDATION_PRODUCER,
            attributed_operator_id=analyst.user_id,
        ),
    )
    assert sum(isinstance(result, RecommendationConflict) for result in results) == 1
    winner = next(result for result in results if not isinstance(result, ResponseConflict))
    persisted = service.get_action(winner.action_id, analyst)
    assert persisted.evidence_snapshot == winner.evidence_snapshot
    assert persisted.evidence_snapshot["source_ip"] == "8.8.8.8"
    assert persisted.evidence_snapshot["alert_id"] == str(request.alert_id)


@pytest.mark.parametrize("other", ["approve", "reject"])
def test_concurrent_administrator_decisions_record_one_outcome(world, other):
    service, request, admin, analyst, connect = world
    action = service.create_manual(request, analyst)
    results = race(
        lambda: service.approve(action.action_id, admin, reason="first"),
        lambda: getattr(service, other)(action.action_id, admin, reason="second"),
    )
    assert sum(isinstance(result, ResponseConflict) for result in results) == 1
    decisions, audits = action_events(connect, action.action_id)
    assert len(decisions) == 1 and audits == ["created", decisions[0]]
    assert service.get_action(action.action_id, admin).execution_state.value.lower() == decisions[0]


@pytest.mark.parametrize("approval_failure", [False, True])
def test_failed_decision_or_audit_rolls_back_state_and_decision(world, approval_failure):
    service, request, admin, analyst, connect = world
    action = service.create_manual(request, analyst)
    with connect() as connection:
        if approval_failure:
            # Force a unique violation on the decision insert.
            connection.execute(
                """
                INSERT INTO public.response_approvals
                    (approval_id,action_id,decision,actor_type,actor_user_id,reason)
                VALUES (%s,%s,'approved','administrator',%s,'fixture')
                """, (uuid4(), action.action_id, admin.user_id),
            )
        else:
            # Test-only constraint, present only in the disposable test database.
            connection.execute(
                """
                ALTER TABLE public.response_audit_logs ADD CONSTRAINT re007_audit_failure
                CHECK (event_type <> 'approved') NOT VALID
                """
            )
    try:
        with pytest.raises(ResponseStorageError):
            service.approve(action.action_id, admin, reason="will fail")
        assert service.get_action(action.action_id, admin).execution_state is ExecutionState.PENDING_APPROVAL
        assert action_events(connect, action.action_id) == (
            ["approved"] if approval_failure else [], ["created"],
        )
    finally:
        if not approval_failure:
            with connect() as connection:
                connection.execute(
                    "ALTER TABLE public.response_audit_logs DROP CONSTRAINT re007_audit_failure"
                )


def test_queue_cancel_and_due_approval_are_consistent(world):
    service, request, admin, analyst, connect = world
    action = service.create_manual(request, admin, directly_authorized=True)
    race(lambda: service.queue(action.action_id), lambda: service.cancel(action.action_id, admin, reason="cancel"))
    assert service.get_action(action.action_id, admin).execution_state is ExecutionState.CANCELLED
    decisions, audits = action_events(connect, action.action_id)
    assert decisions == ["approved"]
    assert audits in [
        ["created", "direct_authorization", "cancelled"],
        ["created", "direct_authorization", "queued", "cancelled"],
    ]
    pending = service.create_manual(request, analyst)
    with connect() as connection:
        connection.execute(
            """
            UPDATE public.response_actions SET created_at = now() - interval '2 minutes',
                   execution_deadline = now() - interval '1 minute'
            WHERE action_id = %s
            """, (pending.action_id,),
        )
    expired, approval = race(
        lambda: service.expire_due(), lambda: service.approve(pending.action_id, admin, reason="late"),
    )
    assert isinstance(approval, ResponseConflict)
    assert pending.action_id in {item.action_id for item in expired}
    assert action_events(connect, pending.action_id) == ([], ["created", "expired"])


def test_identical_concurrent_creations_recover_from_actual_unique_index_violation(world, monkeypatch):
    service, request, admin, _, connect = world
    initial_misses = set()
    violation_names = []
    both_missed = Barrier(2)
    find_by_key = ResponseRepository.find_by_key
    insert_action = ResponseRepository.insert_action

    def synchronize_initial_miss(repo, scope, key):
        found = find_by_key(repo, scope, key)
        if found is None:
            # Operator and device reads take shared row locks; rendezvous here
            # before inserting, with no exclusive row lock held by either peer.
            initial_misses.add(repo.cursor.connection.info.backend_pid)
            both_missed.wait(timeout=8)
        return found

    def record_database_violation(repo, entry):
        try:
            return insert_action(repo, entry)
        except psycopg.errors.UniqueViolation as error:
            violation_names.append(error.diag.constraint_name)
            raise

    monkeypatch.setattr(ResponseRepository, "find_by_key", synchronize_initial_miss)
    monkeypatch.setattr(ResponseRepository, "insert_action", record_database_violation)
    first, second = race(
        lambda: service.create_manual(request, admin, directly_authorized=True),
        lambda: service.create_manual(request, admin, directly_authorized=True),
    )
    assert len(initial_misses) == 2
    assert violation_names == ["response_actions_idempotency_scope_idempotency_key_key"]
    print("PostgreSQL unique violation recovered by the creation savepoint:", violation_names[0])
    assert first.action_id == second.action_id
    assert first.execution_state is second.execution_state is ExecutionState.APPROVED
    assert action_events(connect, first.action_id) == (["approved"], ["created", "direct_authorization"])
    with connect() as connection:
        assert connection.execute(
            "SELECT count(*) FROM public.response_actions WHERE device_id = %s", (request.device_id,),
        ).fetchone() == (1,)


@pytest.mark.parametrize("failed_insert", ["approval", "audit"])
def test_direct_authorization_creation_rolls_back_atomically(world, failed_insert):
    service, request, admin, _, connect = world
    if failed_insert == "approval":
        add_failure = """
            ALTER TABLE public.response_approvals ADD CONSTRAINT re007f_creation_failure
            CHECK (reason <> 'synthetic request') NOT VALID
        """
        remove_failure = """
            ALTER TABLE public.response_approvals DROP CONSTRAINT re007f_creation_failure
        """
    else:
        add_failure = """
            ALTER TABLE public.response_audit_logs ADD CONSTRAINT re007f_creation_failure
            CHECK (event_type <> 'direct_authorization') NOT VALID
        """
        remove_failure = """
            ALTER TABLE public.response_audit_logs DROP CONSTRAINT re007f_creation_failure
        """

    def snapshot():
        with connect() as connection:
            return connection.execute(
                """
                SELECT (SELECT count(*) FROM public.response_actions),
                       (SELECT count(*) FROM public.response_approvals),
                       (SELECT count(*) FROM public.response_audit_logs)
                """
            ).fetchone()

    before = snapshot()
    with connect() as connection:
        connection.execute(add_failure)
    try:
        with pytest.raises(ResponseStorageError) as error:
            service.create_manual(request, admin, directly_authorized=True)
        underlying = error.value.__context__
        assert isinstance(underlying, psycopg.errors.CheckViolation)
        assert underlying.diag.constraint_name == "re007f_creation_failure"
        assert snapshot() == before
    finally:
        with connect() as connection:
            connection.execute(remove_failure)
    retry = service.create_manual(request, admin, directly_authorized=True)
    assert retry.execution_state is ExecutionState.APPROVED
    assert action_events(connect, retry.action_id) == (["approved"], ["created", "direct_authorization"])
    assert snapshot() == tuple(count + added for count, added in zip(before, (1, 1, 2)))


def enable_delegated_policy(service, admin):
    previous = service.get_policy(admin)
    settings = previous.settings.model_copy(update={
        "delegated_analyst_approval": True,
        "analyst_allowed_actions": ("block_ip",),
    })
    return service.update_policy(admin, settings, expected_revision=previous.revision, reason="Fixture delegation")


def temporary_block(request):
    return replace(request, action_type="block_ip", parameters={"ip": "8.8.8.8"}, duration_seconds=600)


@pytest.mark.parametrize("operation", ["approve", "reject"])
def test_analyst_decision_persists_actor_and_current_policy(world, operation):
    service, request, admin, analyst, connect = world
    action = service.create_manual(temporary_block(request), admin)
    policy = enable_delegated_policy(service, admin)
    result = getattr(service, operation)(action.action_id, analyst, reason="Reviewed linked fixture evidence")
    decision = "approved" if operation == "approve" else "rejected"
    assert result.execution_state.value.lower() == decision
    assert result.policy_snapshot == action.policy_snapshot
    assert result.policy_snapshot["revision"] < policy.revision
    with connect() as connection:
        assert connection.execute(
            """
            SELECT decision, actor_type, actor_user_id, authorization_policy_revision, reason
            FROM public.response_approvals WHERE action_id=%s
            """, (action.action_id,),
        ).fetchone() == (decision, "analyst", analyst.user_id, policy.revision, "Reviewed linked fixture evidence")
        assert connection.execute(
            """
            SELECT actor_user_id, details FROM public.auth_audit_logs
            WHERE event_type = 'response_policy_updated' AND (details->>'revision')::bigint = %s
            """, (policy.revision,),
        ).fetchone() == (
            admin.user_id, {**policy.snapshot(), "previous_revision": policy.revision - 1, "reason": "Fixture delegation"},
        )
    audit = service.get_action_audit(action.action_id, admin)
    assert [entry["event_type"] for entry in audit] == ["created", decision]
    assert audit[-1]["actor_type"] == "analyst" and audit[-1]["actor_user_id"] == analyst.user_id
    assert audit[-1]["metadata"]["policy_revision"] == policy.revision
    assert audit[-1]["decision_reason"] == "Reviewed linked fixture evidence"


@pytest.mark.parametrize("change", ["self", "high"])
def test_analyst_denial_leaves_action_pending(world, change):
    service, request, admin, analyst, connect = world
    enable_delegated_policy(service, admin)
    action = service.create_manual(temporary_block(request), analyst if change == "self" else admin)
    if change == "high":
        with connect() as connection:
            connection.execute(
                "UPDATE public.registered_devices SET criticality = 'high' WHERE device_id = %s",
                (request.device_id,),
            )
    with pytest.raises(ResponseForbidden):
        service.approve(action.action_id, analyst, reason="Fixture decision")
    assert service.get_action(action.action_id, analyst).execution_state is ExecutionState.PENDING_APPROVAL
    assert action_events(connect, action.action_id) == ([], ["created"])


def test_concurrent_analyst_and_admin_approval_records_only_winner(world):
    service, request, admin, analyst, connect = world
    policy = enable_delegated_policy(service, admin)
    action = service.create_manual(temporary_block(request), admin)
    results = race(
        lambda: service.approve(action.action_id, analyst, reason="Analyst reviewed"),
        lambda: service.approve(action.action_id, admin, reason="Administrator reviewed"),
    )
    assert sum(isinstance(result, ResponseConflict) for result in results) == 1
    with connect() as connection:
        records = connection.execute(
            """
            SELECT a.actor_type, a.actor_user_id, a.authorization_policy_revision, l.actor_type, l.actor_user_id
            FROM public.response_approvals a JOIN public.response_audit_logs l USING (action_id)
            WHERE a.action_id = %s AND l.event_type = 'approved'
            """, (action.action_id,),
        ).fetchall()
    actor, user, revision, audit_actor, audit_user = records[0]
    assert len(records) == 1 and actor == audit_actor and user == audit_user and revision == policy.revision
    assert (actor, user) in {("analyst", analyst.user_id), ("administrator", admin.user_id)}
    assert action_events(connect, action.action_id) == (["approved"], ["created", "approved"])


@pytest.mark.parametrize("change", ["policy", "device", "operator", "recovery"])
def test_waiting_analyst_revalidates_committed_changes(world, change):
    service, request, admin, analyst, connect = world
    policy = enable_delegated_policy(service, admin)
    action = service.create_manual(temporary_block(request), admin)
    starting = Queue()
    if change == "recovery":
        store_malformed_policy(connect)
        with pytest.raises(ResponseStorageError):
            service.approve(action.action_id, analyst, reason="Fail closed before recovery")

    def approve():
        _race_context.observer = lambda identity: starting.put(identity[0])
        try:
            return service.approve(action.action_id, analyst, reason="Concurrent review")
        finally:
            del _race_context.observer

    with ThreadPoolExecutor(max_workers=1) as executor:
        with connect() as writer:
            if change in {"policy", "recovery"}:
                disabled = policy.settings.model_copy(update={"delegated_analyst_approval": False})

                # The policy service normally sets isolation before starting a
                # transaction. Hold its real repository write open here.
                with writer.cursor(row_factory=dict_row) as cursor:
                    repo = ResponseRepository(cursor)
                    repo.operator(admin.user_id)
                    repo.policy(write=True)
                    repo.update_policy(replace(policy, revision=policy.revision + 1, settings=disabled),
                                       policy.revision, admin.user_id, "Disable during review", repo.now())
            elif change == "device":
                writer.execute(
                    "UPDATE public.registered_devices SET criticality='high' WHERE device_id=%s",
                    (request.device_id,),
                )
            else:
                writer.execute(
                    "UPDATE public.users SET status='suspended' WHERE user_id=%s", (analyst.user_id,),
                )
            future = executor.submit(approve)
            pid = starting.get(timeout=5)
            until = monotonic() + 3
            while writer.info.backend_pid not in writer.execute("SELECT pg_blocking_pids(%s)", (pid,)).fetchone()[0]:
                if monotonic() >= until:
                    pytest.fail("analyst transaction did not wait on the relevant locked row")
                sleep(0.02)
        with pytest.raises(ResponseForbidden):
            future.result(timeout=10)
    assert service.get_action(action.action_id, admin).execution_state is ExecutionState.PENDING_APPROVAL
    assert action_events(connect, action.action_id) == ([], ["created"])


@pytest.mark.parametrize("target,event_column", [
    ("response_approvals", "decision"), ("response_audit_logs", "event_type"),
])
def test_failed_analyst_decision_or_audit_write_is_atomic(world, target, event_column):
    from psycopg import sql

    service, request, admin, analyst, connect = world
    enable_delegated_policy(service, admin)
    action = service.create_manual(temporary_block(request), admin)
    with connect() as connection:
        connection.execute(sql.SQL("""
            ALTER TABLE public.{} ADD CONSTRAINT re008_analyst_failure
            CHECK (actor_type <> 'analyst' OR {} <> 'approved') NOT VALID
        """).format(sql.Identifier(target), sql.Identifier(event_column)))
    try:
        with pytest.raises(ResponseStorageError) as failure:
            service.approve(action.action_id, analyst, reason="Atomic test")
        assert failure.value.__context__.diag.constraint_name == "re008_analyst_failure"
        assert service.get_action(action.action_id, analyst).execution_state is ExecutionState.PENDING_APPROVAL
        assert action_events(connect, action.action_id) == ([], ["created"])
    finally:
        with connect() as connection:
            connection.execute(sql.SQL("ALTER TABLE public.{} DROP CONSTRAINT re008_analyst_failure").format(
                sql.Identifier(target),
            ))
    assert service.approve(action.action_id, analyst, reason="Retry after fault").execution_state is ExecutionState.APPROVED


def test_policy_update_rolls_back_on_audit_failure(world):
    service, _, admin, _, connect = world
    previous = service.get_policy(admin)
    with connect() as connection:
        connection.execute("""
            ALTER TABLE public.auth_audit_logs ADD CONSTRAINT re008_policy_audit_failure
            CHECK (event_type <> 'response_policy_updated') NOT VALID
        """)
    try:
        with pytest.raises(ResponseStorageError) as failure:
            enable_delegated_policy(service, admin)
        assert failure.value.__context__.diag.constraint_name == "re008_policy_audit_failure"
        assert service.get_policy(admin) == previous
    finally:
        with connect() as connection:
            connection.execute("ALTER TABLE public.auth_audit_logs DROP CONSTRAINT re008_policy_audit_failure")


def test_upgrade_preserves_migration_015_history_and_constraints(verified_connection):
    folder = Path(__file__).resolve().parents[1] / "migrations"
    previous = sorted(path for path in folder.glob("*.sql") if 1 <= int(path.name[:3]) <= 15)
    assert [int(path.name[:3]) for path in previous] == list(range(1, 16))
    admin, analyst, device = (uuid4() for _ in range(3))
    original_actions = [uuid4() for _ in range(3)]
    analyst_actions = [uuid4() for _ in range(2)]

    def approval(conn, action, decision, actor, operator, old_revision=None, revision=None):
        columns = "approval_id, action_id, decision, actor_type, actor_user_id, policy_revision, reason"
        values = (uuid4(), action, decision, actor, operator, old_revision, "Synthetic administrative review")
        if revision is None:
            conn.execute(
                f"INSERT INTO public.response_approvals ({columns}) VALUES (%s,%s,%s,%s,%s,%s,%s)", values,
            )
        else:
            conn.execute(
                f"INSERT INTO public.response_approvals ({columns}, authorization_policy_revision) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s,%s)", (*values, revision),
            )

    def relationships(conn):
        indexes = conn.execute("""
            SELECT tablename, indexname, indexdef FROM pg_indexes
            WHERE schemaname='public' AND tablename IN ('response_actions', 'response_approvals', 'response_audit_logs')
            ORDER BY tablename, indexname
        """).fetchall()
        foreign_keys = conn.execute("""
            SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid)
            FROM pg_constraint WHERE contype='f' AND conrelid IN (
                'public.response_actions'::regclass, 'public.response_approvals'::regclass,
                'public.response_audit_logs'::regclass
            ) ORDER BY 1, 2
        """).fetchall()
        return indexes, foreign_keys

    def history(conn):
        actions = conn.execute("SELECT to_jsonb(a) FROM response_actions a ORDER BY action_id").fetchall()
        decisions = conn.execute("""
            SELECT to_jsonb(a) - 'authorization_policy_revision' FROM response_approvals a ORDER BY approval_id
        """).fetchall()
        events = conn.execute("SELECT to_jsonb(a) FROM response_audit_logs a ORDER BY audit_id").fetchall()
        return actions, decisions, events

    with verified_connection(upgrade=True) as conn:
        assert conn.execute("SELECT to_regclass('public.users')").fetchone() == (None,)
        for path in previous:
            conn.execute(path.read_text(encoding="utf-8-sig"))
        for user, role in ((admin, "administrator"), (analyst, "analyst")):
            conn.execute("""
                INSERT INTO public.users (user_id, username, email, role, status, password_hash)
                VALUES (%s, %s, %s, %s, 'active', 'synthetic fixture')
            """, (user, user.hex, f"{user.hex}@example.invalid", role))
        conn.execute("""
            INSERT INTO public.registered_devices (device_id, hostname, platform, status)
            VALUES (%s, 'synthetic', 'linux', 'active')
        """, (device,))
        for action in original_actions + analyst_actions:
            conn.execute("""
                INSERT INTO public.response_actions
                (action_id, device_id, action_type, authorization_mode, target_key, parameters, requested_by,
                 reason, execution_deadline, policy_snapshot)
                VALUES (%s, %s, 'scan_endpoint', 'manual', 'scan:quick', '{"profile":"quick"}',
                        %s, 'Synthetic fixture', now() + interval '15 minutes', '{"legacy":true}')
            """, (action, device, admin))
        for action, decision, actor in zip(
            original_actions, ("approved", "rejected", "approved"), ("administrator", "administrator", "policy"),
        ):
            user = admin if actor == "administrator" else None
            conn.execute("UPDATE public.response_actions SET execution_state=%s WHERE action_id=%s",
                         (decision.upper(), action))
            approval(conn, action, decision, actor, user, "legacy-policy" if user is None else None)
            conn.execute("""
                INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code)
                VALUES (%s, %s, %s, %s, %s, 'PENDING_APPROVAL', %s, %s)
            """, (uuid4(), action, actor if user else "service", user, decision, decision.upper(), decision))
        previous_history = history(conn)
        previous_relationships = relationships(conn)
    with verified_connection(upgrade=True) as conn:
        conn.execute((folder / "016_add_response_authorization_policy.sql").read_text(encoding="utf-8"))
        assert history(conn) == previous_history
        assert relationships(conn) == previous_relationships
        assert conn.execute("""
            SELECT revision, settings->'automatic_response_enabled', settings->'delegated_analyst_approval',
                   (settings->>'analyst_max_block_seconds')::int, updated_by
            FROM public.response_policies
        """).fetchone() == (1, False, False, 1800, None)
        assert conn.execute("SELECT count(*) FROM public.response_approvals WHERE authorization_policy_revision IS NULL").fetchone() == (3,)
        for operator, revision, error in [
            (None, 1, psycopg.errors.CheckViolation),
            (analyst, None, psycopg.errors.CheckViolation),
            (analyst, 0, psycopg.errors.CheckViolation),
            (uuid4(), 1, psycopg.errors.ForeignKeyViolation),
        ]:
            with pytest.raises(error), conn.transaction():
                approval(conn, analyst_actions[0], "approved", "analyst", operator, revision=revision)
        for assignment in (
            "revision=0", "revision=2", "singleton=false",
            "settings=settings - 'automatic_response_enabled'",
            "settings=jsonb_set(settings, '{automatic_response_enabled}', 'true')",
        ):
            with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
                conn.execute(f"UPDATE public.response_policies SET {assignment}")
        for action, decision in zip(analyst_actions, ("approved", "rejected")):
            approval(conn, action, decision, "analyst", analyst, revision=1)
        assert conn.execute("""
            SELECT decision, actor_type, authorization_policy_revision FROM public.response_approvals
            WHERE actor_user_id=%s ORDER BY decision
        """, (analyst,)).fetchall() == [("approved", "analyst", 1), ("rejected", "analyst", 1)]
        before_017 = history(conn)
        before_policy = conn.execute("SELECT to_jsonb(p) FROM public.response_policies p").fetchone()
        conn.execute((folder / "017_create_response_agent_credentials.sql").read_text(encoding="utf-8"))
        assert history(conn) == before_017
        assert relationships(conn) == previous_relationships
        assert conn.execute("SELECT to_jsonb(p) FROM public.response_policies p").fetchone() == before_policy
        assert conn.execute("SELECT count(*) FROM public.response_agent_credentials").fetchone() == (0,)
        enrollment_id, credential_id = uuid4(), uuid4()
        conn.execute("""
            INSERT INTO public.response_agent_enrollment_tokens
                (enrollment_id, device_id, verifier, authorized_by, status, issued_at, expires_at, consumed_at)
            VALUES (%s, %s, repeat('0', 64), %s, 'consumed',
                    now(), now()+interval '10 minutes', now())
        """, (enrollment_id, device, admin))
        conn.execute("""
            INSERT INTO public.response_agent_credentials
                (credential_id, device_id, enrollment_id, verifier, issued_at)
            VALUES (%s, %s, %s, repeat('1', 64), now())
        """, (credential_id, device, enrollment_id))
        credentials_before = conn.execute("SELECT to_jsonb(c) FROM public.response_agent_credentials c").fetchall()
        enrollments_before = conn.execute("SELECT to_jsonb(t) FROM public.response_agent_enrollment_tokens t").fetchall()
        conn.execute((folder / "018_create_response_agent_state.sql").read_text(encoding="utf-8"))
        assert history(conn) == before_017
        assert relationships(conn) == previous_relationships
        assert conn.execute("SELECT to_jsonb(p) FROM public.response_policies p").fetchone() == before_policy
        assert conn.execute("SELECT to_jsonb(c) FROM public.response_agent_credentials c").fetchall() == credentials_before
        assert conn.execute("SELECT to_jsonb(t) FROM public.response_agent_enrollment_tokens t").fetchall() == enrollments_before
        assert conn.execute("SELECT count(*) FROM public.response_agent_state").fetchone() == (0,)
        conn.execute("""
            INSERT INTO public.response_agent_state
                (device_id, credential_id, first_heartbeat_at, last_heartbeat_at,
                 agent_version, protocol_version, platform, reported_capabilities)
            VALUES (%s,%s,now(),now(),'1.0.0',1,'linux',ARRAY['scan_endpoint'])
        """, (device, credential_id))
        state_before = conn.execute("SELECT to_jsonb(s) FROM public.response_agent_state s").fetchall()
        audit_before = conn.execute("SELECT to_jsonb(a) FROM public.auth_audit_logs a").fetchall()
        conn.execute((folder / "019_create_response_execution_attempts.sql").read_text(encoding="utf-8"))
        assert history(conn) == before_017
        assert relationships(conn) == previous_relationships
        assert conn.execute("SELECT to_jsonb(p) FROM public.response_policies p").fetchone() == before_policy
        assert conn.execute("SELECT to_jsonb(c) FROM public.response_agent_credentials c").fetchall() == credentials_before
        assert conn.execute("SELECT to_jsonb(t) FROM public.response_agent_enrollment_tokens t").fetchall() == enrollments_before
        assert conn.execute("SELECT to_jsonb(s) FROM public.response_agent_state s").fetchall() == state_before
        assert conn.execute("SELECT to_jsonb(a) FROM public.auth_audit_logs a").fetchall() == audit_before
        assert conn.execute("SELECT count(*) FROM public.response_execution_attempts").fetchone() == (0,)

        action_id, attempt_id = original_actions[0], uuid4()
        conn.execute("UPDATE public.response_actions SET execution_state='UNKNOWN' WHERE action_id=%s", (action_id,))
        conn.execute("""
            INSERT INTO public.response_execution_attempts
                (attempt_id, action_id, device_id, credential_id, owner_id, state, created_at, updated_at,
                 lease_started_at, lease_expires_at, dispatched_at, authorization_expires_at,
                 authorization_digest, outcome_code)
            VALUES (%s,%s,%s,%s,%s,'UNKNOWN',now(),now(),now(),now()+interval '30 seconds',now(),
                    now()+interval '15 seconds',repeat('a',64),'inconclusive')
        """, (attempt_id, action_id, device, credential_id, uuid4()))
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, event_type, from_state, to_state, reason_code, metadata)
            VALUES (%s,%s,'agent_gateway','execution_outcome','DISPATCHED','UNKNOWN','execution_outcome',
                    jsonb_build_object('attempt_id',%s::text))
        """, (uuid4(), action_id, str(attempt_id)))
        attempts_query = "SELECT to_jsonb(t) FROM public.response_execution_attempts t ORDER BY attempt_id"
        constraints_query = """
            SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint
            WHERE conrelid='public.response_execution_attempts'::regclass ORDER BY conname
        """
        before_020 = history(conn), conn.execute(attempts_query).fetchall(), conn.execute(constraints_query).fetchall()
        conn.execute((folder / "020_create_response_evidence_reviews.sql").read_text(encoding="utf-8"))
        assert (history(conn), conn.execute(attempts_query).fetchall(), conn.execute(constraints_query).fetchall()) == (
            before_020
        )
        assert conn.execute("SELECT count(*) FROM public.response_evidence_reviews").fetchone() == (0,)
        review_id = uuid4()
        conn.execute("""
            INSERT INTO public.response_evidence_reviews
                (review_id, attempt_id, reviewer_user_id, request_id, reviewed_at, disposition, evidence_reference)
            VALUES (%s,%s,%s,%s,now(),'insufficient',%s)
        """, (review_id, attempt_id, admin, uuid4(), uuid4()))
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code, metadata)
            VALUES (%s,%s,'administrator',%s,'execution_review_recorded','UNKNOWN','UNKNOWN','execution_review_recorded',
                    jsonb_build_object('attempt_id',%s::text))
        """, (review_id, action_id, admin, str(attempt_id)))
        conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
        reviews_query = "SELECT to_jsonb(r) FROM public.response_evidence_reviews r ORDER BY review_id"
        before_021 = (
            history(conn), conn.execute(attempts_query).fetchall(), conn.execute(constraints_query).fetchall(),
            conn.execute(reviews_query).fetchall(),
        )
        conn.execute((folder / "021_create_response_historical_adjudications.sql").read_text(encoding="utf-8"))
        assert (
            history(conn), conn.execute(attempts_query).fetchall(), conn.execute(constraints_query).fetchall(),
            conn.execute(reviews_query).fetchall(),
        ) == before_021
        assert conn.execute("SELECT count(*) FROM public.response_historical_adjudications").fetchone() == (0,)
        adjudication_id = uuid4()
        dispatched, digest = conn.execute("""
            SELECT dispatched_at, authorization_digest FROM public.response_execution_attempts WHERE attempt_id=%s
        """, (attempt_id,)).fetchone()
        decided = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        conn.execute("SET CONSTRAINTS ALL DEFERRED")
        conn.execute("""
            INSERT INTO public.response_historical_adjudications (
                adjudication_id, action_id, attempt_id, device_id, reviewer_user_id, request_id, conclusion,
                authorization_digest, evidence_digest, source_id, verifier_version, policy_version,
                observed_from, observed_to, verified_at, decided_at, evidence_review_count
            ) VALUES (%s,%s,%s,%s,%s,%s,'postcondition_verified',%s,repeat('b',64),%s,1,1,%s,%s,%s,%s,1)
        """, (adjudication_id, action_id, attempt_id, device, admin, uuid4(), digest, uuid4(),
              dispatched, dispatched, decided, decided))
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code,
                 metadata, created_at)
            VALUES (%s,%s,'administrator',%s,'historical_adjudication_recorded','UNKNOWN','UNKNOWN',
                    'historical_adjudication_recorded',jsonb_build_object('attempt_id',%s::text),%s)
        """, (adjudication_id, action_id, admin, str(attempt_id), decided))
        conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
        decisions_query = "SELECT to_jsonb(a) FROM public.response_historical_adjudications a ORDER BY adjudication_id"
        before_022 = (
            history(conn), conn.execute(attempts_query).fetchall(), conn.execute(reviews_query).fetchall(),
            conn.execute(decisions_query).fetchall(),
        )
        conn.execute((folder / "022_create_response_historical_adjudication_disputes.sql").read_text(encoding="utf-8"))
        assert (
            history(conn), conn.execute(attempts_query).fetchall(), conn.execute(reviews_query).fetchall(),
            conn.execute(decisions_query).fetchall(),
        ) == before_022
        assert conn.execute("SELECT count(*) FROM public.response_historical_adjudication_disputes").fetchone() == (0,)


@pytest.mark.parametrize("failure", ["mismatch", "missing", "wrong-device", "no-event", "wrong-alert"])
def test_unproven_indicator_cannot_change_action_or_audit(world, failure):
    service, request, admin, analyst, connect = world
    enable_delegated_policy(service, admin)
    request = temporary_block(request)
    if failure == "mismatch":
        request = replace(request, parameters={"ip": "1.1.1.1"})
    if failure == "wrong-alert":
        # Same device and incident, but a distinct alert for another source.
        with connect() as connection:
            other_detection, other_alert = uuid4(), uuid4()
            connection.execute("""
                INSERT INTO public.detections
                (detection_id, rule_id, rule_name, severity, device_id, source_ip, grouping_basis,
                 fingerprint, event_count, window_start, window_end)
                VALUES (%s,'fixture','fixture','medium',%s,'1.1.1.1','fixture',%s,1,now(),now())
            """, (other_detection, request.device_id, other_detection.hex))
            connection.execute("""
                INSERT INTO public.detection_events (detection_id, event_id)
                SELECT %s, de.event_id FROM public.detection_events de
                JOIN public.security_alerts a USING (detection_id) WHERE a.alert_id=%s
            """, (other_detection, request.alert_id))
            connection.execute("""
                INSERT INTO public.security_alerts (alert_id,detection_id,rule_id,title,severity,device_id,source_ip)
                VALUES (%s,%s,'fixture','unrelated fixture','medium',%s,'1.1.1.1')
            """, (other_alert, other_detection, request.device_id))
            connection.execute(
                "INSERT INTO public.incident_alerts (incident_id, alert_id) VALUES (%s,%s)",
                (request.incident_id, other_alert),
            )
        request = replace(request, alert_id=other_alert)
    action = service.create_manual(request, admin)
    with connect() as connection:
        if failure == "missing":
            connection.execute("UPDATE public.security_alerts SET source_ip=NULL WHERE alert_id=%s", (request.alert_id,))
            connection.execute("""
                UPDATE public.detections SET source_ip=NULL
                WHERE detection_id = (SELECT detection_id FROM public.security_alerts WHERE alert_id=%s)
            """, (request.alert_id,))
        if failure == "no-event":
            connection.execute("""
                DELETE FROM public.detection_events
                WHERE detection_id = (SELECT detection_id FROM public.security_alerts WHERE alert_id=%s)
            """, (request.alert_id,))
        if failure == "wrong-device":
            connection.execute("""
                UPDATE public.detections SET device_id=%s
                WHERE detection_id = (SELECT detection_id FROM public.security_alerts WHERE alert_id=%s)
            """, (uuid4(), request.alert_id))
    for operation in (service.approve, service.reject):
        with pytest.raises(ResponseForbidden, match="target IP"):
            operation(action.action_id, analyst, reason="Synthetic review")
    assert service.get_action(action.action_id, analyst) == action
    assert action_events(connect, action.action_id) == ([], ["created"])


def test_human_cannot_create_service_attributed_recommendation(world):
    service, request, _, analyst, connect = world
    with pytest.raises(ResponseForbidden, match="trusted recommendation producer"):
        service.create_recommendation(request, analyst, attributed_operator_id=analyst.user_id)
    with connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_actions WHERE device_id=%s
        """, (request.device_id,)).fetchone() == (0,)


def store_malformed_policy(connect):
    with connect() as connection:
        connection.execute("""
            UPDATE public.response_policies
            SET settings='{"automatic_response_enabled":false,"malformed":"synthetic fixture"}'
            WHERE singleton
        """)


@pytest.mark.parametrize("failed_audit", [False, True])
def test_administrator_policy_recovery_is_atomic(world, failed_audit):
    service, request, admin, analyst, connect = world
    previous = enable_delegated_policy(service, admin)
    action = service.create_manual(temporary_block(request), admin)
    store_malformed_policy(connect)
    with pytest.raises(ResponseStorageError):
        service.approve(action.action_id, analyst, reason="Malformed policy must deny")
    assert action_events(connect, action.action_id) == ([], ["created"])
    if failed_audit:
        with connect() as connection:
            connection.execute("""
                ALTER TABLE public.auth_audit_logs ADD CONSTRAINT re008f_recovery_audit_failure
                CHECK (event_type <> 'response_policy_updated') NOT VALID
            """)
        try:
            with pytest.raises(ResponseStorageError) as failure:
                service.update_policy(admin, previous.settings, expected_revision=previous.revision, reason="Recovery")
            assert failure.value.__context__.diag.constraint_name == "re008f_recovery_audit_failure"
            with connect() as connection:
                assert connection.execute("""
                    SELECT revision, settings->>'malformed' FROM public.response_policies WHERE singleton
                """).fetchone() == (previous.revision, "synthetic fixture")
                assert connection.execute("""
                    SELECT count(*) FROM public.auth_audit_logs WHERE event_type='response_policy_updated'
                    AND (details->>'revision')::bigint = %s
                """, (previous.revision + 1,)).fetchone() == (0,)
        finally:
            with connect() as connection:
                connection.execute("ALTER TABLE public.auth_audit_logs DROP CONSTRAINT re008f_recovery_audit_failure")
    recovered = service.update_policy(admin, previous.settings, expected_revision=previous.revision, reason="Recovery")
    assert service.get_policy(admin) == recovered and recovered.revision == previous.revision + 1
    assert recovered.settings.automatic_response_enabled is False
    with connect() as connection:
        actor, details = connection.execute("""
            SELECT actor_user_id, details FROM public.auth_audit_logs
            WHERE event_type='response_policy_updated' AND (details->>'revision')::bigint=%s
        """, (recovered.revision,)).fetchone()
        assert actor == admin.user_id
        assert details == {**recovered.snapshot(), "previous_revision": previous.revision, "reason": "Recovery"}
    approved = service.approve(action.action_id, analyst, reason="Review after recovery")
    assert approved.policy_snapshot == action.policy_snapshot
    assert action_events(connect, action.action_id) == (["approved"], ["created", "approved"])


@pytest.fixture
def operator_api(world, monkeypatch):
    from types import SimpleNamespace

    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.routes import response as routes
    from app.api.routes.auth import SESSION_COOKIE
    from app.services import auth_session_service

    service, request, admin, analyst, connect = world
    tokens = {role: auth_session_service.generate_secure_token() for role in ("admin", "analyst", "revoked", "expired")}
    session_ids = {role: uuid4() for role in tokens}
    with connect() as connection:
        for role, token in tokens.items():
            user_id = admin.user_id if role == "admin" else analyst.user_id
            session_id = session_ids[role]
            connection.execute("""
                INSERT INTO public.auth_sessions (session_id, user_id, token_hash, created_at, expires_at, revoked_at)
                VALUES (%s, %s, %s, now() - interval '10 minutes',
                        now() + CASE WHEN %s THEN interval '-1 minute' ELSE interval '30 minutes' END,
                        CASE WHEN %s THEN now() ELSE NULL END)
            """, (session_id, user_id, auth_session_service.hash_token(token), role == "expired", role == "revoked"))

    def isolated_session_connect(**kwargs):
        connection = connect()
        connection.row_factory = kwargs["row_factory"]
        return connection

    monkeypatch.setattr(auth_session_service, "get_postgres_config", lambda: {})
    monkeypatch.setattr(auth_session_service, "psycopg", SimpleNamespace(connect=isolated_session_connect))
    monkeypatch.setenv("INTELSOC_DASHBOARD_ORIGIN", "https://dashboard.example.invalid")
    monkeypatch.setattr(routes, "enforce_response_mutation_rate_limit", lambda **_: None)

    app = FastAPI()
    app.include_router(routes.router, prefix="/api/v1")
    app.dependency_overrides[routes.get_response_service] = lambda: service
    client = TestClient(app)

    def send(role, method, path, *, key="api-integration", **kwargs):
        headers = {
            "Cookie": f"{SESSION_COOKIE}={tokens[role]}", "Origin": "https://dashboard.example.invalid",
            "Idempotency-Key": key,
        }
        return client.request(method, "/api/v1/response" + path, headers=headers, **kwargs)

    block = {
        "device_id": str(request.device_id), "incident_id": str(request.incident_id), "alert_id": str(request.alert_id),
        "action_type": "block_ip", "parameters": {"ip": "8.8.8.8"}, "mitigation_duration_seconds": 600,
        "reason": "Synthetic API response request", "execution_deadline": request.deadline.isoformat(),
    }
    return SimpleNamespace(
        service=service, request=request, admin=admin, connect=connect, send=send, block=block, app=app, session_ids=session_ids,
    )


@pytest.mark.parametrize(("change", "status"), [("revoke", 401), ("demote", 403)])
def test_postgres_admin_attempt_reads_recheck_session_and_role(operator_api, change, status):
    api = operator_api
    action = api.service.create_manual(api.request, api.admin)
    path = f"/actions/{action.action_id}/attempts"
    query = {"action_id": str(action.action_id), "attempt_id": str(uuid4())}
    assert api.send("admin", "GET", path).json() == []
    assert api.send("admin", "GET", "/audit", params=query).status_code == 404
    with api.connect() as conn:
        if change == "revoke":
            conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE user_id=%s", (api.admin.user_id,))
        else:
            conn.execute("UPDATE public.users SET role='analyst' WHERE user_id=%s", (api.admin.user_id,))
    assert api.send("admin", "GET", path).status_code == status
    assert api.send("admin", "GET", "/audit", params=query).status_code == status


def test_postgres_admin_attempt_history_and_audit_are_bounded_correlated_reads(operator_api, execution_world):
    from psycopg.types.json import Jsonb

    from app.response.execution_persistence import OutcomeCode

    api, w = operator_api, execution_world
    action_id, attempt_id = w.action.action_id, w.identity.attempt_id
    foreign = api.service.create_manual(replace(api.request, idempotency_key="separate-history"), api.admin).action_id
    assert w.reserve()
    w.mark_issued()
    w.service.report_outcome(w.identity, w.principal, OutcomeCode.INCONCLUSIVE)

    older_attempts = sorted((uuid4(), uuid4()), reverse=True)
    tied_audits = sorted((uuid4(), uuid4()))
    older = w.action.created_at - timedelta(seconds=10)
    hidden = "synthetic-database-audit-content"
    with api.connect() as conn:
        for older_attempt in older_attempts:
            conn.execute("""
                INSERT INTO public.response_execution_attempts
                    (attempt_id, action_id, device_id, credential_id, owner_id, state, created_at,
                     updated_at, lease_started_at, lease_expires_at, completed_at, outcome_code)
                VALUES (%s, %s, %s, %s, %s, 'ABANDONED', %s, %s, %s, %s, %s, 'lease_expired')
            """, (older_attempt, action_id, w.device, w.issued.credential_id, uuid4(),
                  older, older, older, older + timedelta(seconds=1), older))
        for audit_id, audit_action, audit_attempt in (
            (tied_audits[1], action_id, attempt_id),
            (tied_audits[0], action_id, attempt_id),
            (uuid4(), action_id, older_attempts[0]),
            (uuid4(), foreign, attempt_id),
        ):
            conn.execute("""
                INSERT INTO public.response_audit_logs
                    (audit_id, action_id, actor_type, event_type, from_state, to_state, reason_code, metadata, created_at)
                VALUES (%s, %s, 'service', 'execution_reserved', 'QUEUED', 'QUEUED', %s, %s, %s)
            """, (audit_id, audit_action, hidden,
                  Jsonb({"attempt_id": str(audit_attempt), "command_output": hidden, "reason": hidden}), older))

    def snapshot():
        with api.connect() as conn:
            return (
                conn.execute("SELECT to_jsonb(a) FROM public.response_actions a WHERE action_id=%s", (action_id,)).fetchall(),
                conn.execute("""
                    SELECT to_jsonb(t) FROM public.response_execution_attempts t
                    WHERE action_id=%s ORDER BY attempt_id
                """, (action_id,)).fetchall(),
                conn.execute("""
                    SELECT to_jsonb(l) FROM public.response_audit_logs l
                    WHERE action_id IN (%s,%s) ORDER BY audit_id
                """, (action_id, foreign)).fetchall(),
            )

    before = snapshot()
    path = f"/actions/{action_id}/attempts"
    pages = [api.send("admin", "GET", path, params={"limit": 1, "offset": offset}) for offset in range(4)]
    assert all(page.status_code == 200 and len(page.json()) <= 1 for page in pages)
    attempts = [record for page in pages for record in page.json()]
    assert [a["attempt_id"] for a in attempts] == [str(value) for value in (attempt_id, *older_attempts)]
    assert all(a["action_id"] == str(action_id) and a["device_id"] == str(w.device) for a in attempts)
    current, *history = attempts
    assert current["state"] == "UNKNOWN" and current["uncertainty_reason"] == "inconclusive"
    assert current["dispatched_at"] and current["authorization_expires_at"]
    assert current["acknowledged_at"] is None and current["completed_at"] is None
    assert all(a["state"] == "ABANDONED" and a["uncertainty_reason"] is None for a in history)
    assert api.send("admin", "GET", f"/actions/{foreign}/attempts").json() == []
    assert api.send("analyst", "GET", path).status_code == 403

    params = {"action_id": str(action_id), "attempt_id": str(attempt_id)}
    filtered = api.send("admin", "GET", "/audit", params=params)
    assert filtered.status_code == 200
    events = filtered.json()["items"]
    assert [event["audit_id"] for event in events[:2]] == [str(value) for value in tied_audits]
    assert {event["event_type"] for event in events} == {"execution_reserved", "execution_issued", "execution_outcome"}
    assert len(events) == 5 and all(event["action_id"] == str(action_id) for event in events)
    assert any(event["to_state"] == "UNKNOWN" for event in events)
    paged_audit = api.send("admin", "GET", "/audit", params=params | {"limit": 1, "offset": 1})
    assert paged_audit.json()["items"] == events[1:2]
    assert api.send("admin", "GET", "/audit", params=params | {"action_id": str(foreign)}).json() == {
        "detail": {"code": "attempt_not_found", "message": "Response execution attempt not found"},
    }
    assert api.send("admin", "GET", "/audit", params=params | {"action_id": str(uuid4())}).json()["detail"]["code"] == (
        "action_not_found"
    )
    assert api.send("analyst", "GET", "/audit", params=params).status_code == 403
    for value in (hidden, w.issued.credential, str(w.issued.credential_id), str(w.identity.owner_id),
                  w.authorization_row()[2], "8.8.8.8"):
        assert all(value not in response.text for response in [*pages, filtered])
    assert snapshot() == before


def test_api_database_idempotency_and_authorized_decision(operator_api):
    api = operator_api
    first = api.send("analyst", "POST", "/actions", json=api.block)
    assert first.status_code == 200 and first.json()["execution_state"] == "PENDING_APPROVAL"
    assert api.send("analyst", "POST", "/actions", json=api.block).json() == first.json()
    conflict = api.send("analyst", "POST", "/actions", json={**api.block, "reason": "Different request"})
    assert conflict.status_code == 409
    action_id = UUID(first.json()["action_id"])
    assert action_events(api.connect, action_id) == ([], ["created"])
    decision = api.send("admin", "POST", f"/actions/{action_id}/approve", json={"reason": "Approved in API test"})
    assert decision.status_code == 200 and decision.json()["execution_state"] == "APPROVED"
    with api.connect() as connection:
        assert connection.execute("""
            SELECT a.execution_state, p.actor_user_id, p.actor_type
            FROM public.response_actions a JOIN public.response_approvals p USING (action_id)
            WHERE a.action_id = %s
        """, (action_id,)).fetchone() == ("APPROVED", api.admin.user_id, "administrator")
        assert connection.execute(
            "SELECT count(*) FROM public.response_actions WHERE device_id=%s", (api.request.device_id,),
        ).fetchone() == (1,)
    page = api.send("analyst", "GET", "/actions", params={
        "device_id": str(api.request.device_id), "state": "APPROVED", "action_type": "block_ip", "limit": 1,
    })
    assert page.json() == [decision.json()]
    assert action_events(api.connect, action_id) == (["approved"], ["created", "approved"])


def test_api_database_denials_have_no_response_side_effects(operator_api):
    api = operator_api
    for role in ("revoked", "expired"):
        assert api.send(role, "POST", "/actions", json=api.block).status_code == 401
    assert api.send("analyst", "POST", "/actions", json={**api.block, "directly_authorized": True}).status_code == 403
    with api.connect() as connection:
        assert connection.execute(
            "SELECT count(*) FROM public.response_actions WHERE device_id=%s", (api.request.device_id,),
        ).fetchone() == (0,)
    created = api.send("admin", "POST", "/actions", json={**api.block, "parameters": {"ip": "1.1.1.1"}})
    assert created.status_code == 200
    action_id = UUID(created.json()["action_id"])
    enable_delegated_policy(api.service, api.admin)
    denied = api.send("analyst", "POST", f"/actions/{action_id}/approve", json={"reason": "Synthetic decision"})
    assert denied.status_code == 403
    assert api.send("analyst", "GET", f"/actions/{action_id}").json() == created.json()
    assert action_events(api.connect, action_id) == ([], ["created"])


def test_api_database_policy_recovery_revision_and_audit(operator_api):
    api = operator_api
    before = api.send("admin", "GET", "/policies").json()
    store_malformed_policy(api.connect)
    recovery = api.send("admin", "GET", "/policies")
    assert recovery.json() == {"revision": before["revision"], "recovery_required": True, "settings": None}
    assert api.send("analyst", "GET", "/policies").status_code == 403
    body = {"expected_revision": before["revision"], "settings": before["settings"], "reason": "API recovery"}
    replaced = api.send("admin", "PATCH", "/policies", json=body)
    assert replaced.status_code == 200 and replaced.json()["revision"] == before["revision"] + 1
    assert api.send("admin", "PATCH", "/policies", json=body).status_code == 409
    assert api.send("analyst", "GET", "/audit", params={"scope": "policies"}).status_code == 403
    audit = api.send("admin", "GET", "/audit", params={"scope": "policies", "limit": 100})
    event, = [item for item in audit.json()["items"] if item["policy_revision"] == before["revision"] + 1]
    assert event["actor_user_id"] == str(api.admin.user_id) and event["previous_revision"] == before["revision"]
    assert "API recovery" not in audit.text and "synthetic fixture" not in audit.text
    with api.connect() as connection:
        assert connection.execute("""
            SELECT revision, settings->'automatic_response_enabled' FROM public.response_policies WHERE singleton
        """).fetchone() == (before["revision"] + 1, False)


@pytest.fixture
def agent_world(world, monkeypatch):
    from app.response.agent_service import ResponseAgentService

    _, request, admin, _, connect = world
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_enrollment_identifier_limit", lambda *_: None)
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_verification_limit", lambda *_: None)
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_heartbeat_credential_limit", lambda *_: None)
    return ResponseAgentService(connect=connect), request.device_id, admin, connect


def exchange(service, device, authorization):
    return service.enroll(device, authorization.enrollment_token)


def test_response_agent_enrollment_is_atomic_single_use_and_secret_free(agent_world):
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    with connect() as connection:
        previous = connection.execute(
            "SELECT to_jsonb(d) FROM public.registered_devices d WHERE device_id=%s", (device,),
        ).fetchone()
    authorization = service.authorize_enrollment(device, admin)
    issued = exchange(service, device, authorization)
    assert service.authenticate(issued.credential, source_ip="192.0.2.1", device=device).is_authenticated()
    with pytest.raises(AgentAuthenticationFailed):
        exchange(service, device, authorization)
    with connect() as connection:
        records = connection.execute("""
            SELECT to_jsonb(t), to_jsonb(c) FROM public.response_agent_enrollment_tokens t
            JOIN public.response_agent_credentials c USING (enrollment_id)
            WHERE t.device_id=%s
        """, (device,)).fetchall()
        audit = connection.execute("""
            SELECT actor_user_id, event_type, details FROM public.auth_audit_logs
            WHERE details->>'device_id'=%s AND event_type LIKE 'response_agent_%%'
        """, (str(device),)).fetchall()
        current = connection.execute(
            "SELECT to_jsonb(d) FROM public.registered_devices d WHERE device_id=%s", (device,),
        ).fetchone()
    assert current == previous
    assert len(records) == 1 and records[0][0]["status"] == "consumed" and records[0][1]["status"] == "active"
    assert {item[1] for item in audit} == {
        "response_agent_enrollment_authorized", "response_agent_enrollment_consumed", "response_agent_credential_issued",
    }
    assert all(item[0] == (admin.user_id if item[1].endswith("_authorized") else None) for item in audit)
    assert all(item[2].get("authorized_by") == str(admin.user_id) for item in audit if item[0] is None)
    if any(value in repr((records, audit)) for value in (issued.credential, authorization.enrollment_token)):
        pytest.fail("plaintext Response Agent secret reached persistence")
    if any(record["verifier"] in repr(audit) for record in records[0]):
        pytest.fail("Response Agent verifier reached audit")


@pytest.mark.parametrize("case", ["expired", "revoked", "cross-device", "inactive"])
def test_response_agent_rejects_ineligible_exchange_in_postgres(agent_world, case):
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    token = service.authorize_enrollment(device, admin)
    chosen_device = device
    if case == "revoked":
        service.revoke_enrollment(device, token.enrollment_id, admin)
    with connect() as connection:
        if case == "expired":
            connection.execute("""
                UPDATE public.response_agent_enrollment_tokens
                SET issued_at=clock_timestamp()-interval '11 minutes', expires_at=clock_timestamp()-interval '2 minutes'
                WHERE enrollment_id=%s
            """, (token.enrollment_id,))
        if case == "inactive":
            connection.execute("UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s", (device,))
        if case == "cross-device":
            chosen_device = uuid4()
            connection.execute("""
                INSERT INTO public.registered_devices (device_id, hostname, platform, status)
                VALUES (%s, 'other synthetic', 'linux', 'active')
            """, (chosen_device,))
    with pytest.raises(AgentAuthenticationFailed):
        exchange(service, chosen_device, token)
    with connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_agent_credentials WHERE enrollment_id=%s
        """, (token.enrollment_id,)).fetchone() == (0,)
        assert connection.execute("""
            SELECT consumed_at FROM public.response_agent_enrollment_tokens WHERE enrollment_id=%s
        """, (token.enrollment_id,)).fetchone() == (None,)


def test_concurrent_agent_exchange_allows_only_one_winner(agent_world):
    from app.response.agent_service import AgentAuthenticationFailed, EnrolledAgent

    service, device, admin, connect = agent_world
    token = service.authorize_enrollment(device, admin)

    def attempt():
        try:
            return exchange(service, device, token)
        except AgentAuthenticationFailed as failure:
            return failure

    outcomes = race(attempt, attempt)
    assert sum(isinstance(outcome, EnrolledAgent) for outcome in outcomes) == 1
    assert sum(isinstance(outcome, AgentAuthenticationFailed) for outcome in outcomes) == 1
    with connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_agent_credentials WHERE device_id=%s AND status='active'
        """, (device,)).fetchone() == (1,)


def test_replacement_and_revocation_cannot_create_two_active_credentials(agent_world):
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    old = exchange(service, device, service.authorize_enrollment(device, admin))
    token = service.authorize_enrollment(device, admin, replaces=old.credential_id)
    assert service.authenticate(old.credential, source_ip=None).credential_id == old.credential_id

    def replace_now():
        try:
            return exchange(service, device, token)
        except AgentAuthenticationFailed as failure:
            return failure

    replacement, revocation = race(replace_now, lambda: service.revoke_credential(device, old.credential_id, admin))
    with pytest.raises(AgentAuthenticationFailed):
        service.authenticate(old.credential, source_ip=None)
    with connect() as connection:
        active = connection.execute("""
            SELECT credential_id FROM public.response_agent_credentials WHERE device_id=%s AND status='active'
        """, (device,)).fetchall()
    if isinstance(replacement, AgentAuthenticationFailed):
        assert revocation is None and active == []
        with pytest.raises(AgentAuthenticationFailed):
            exchange(service, device, token)
    else:
        assert isinstance(revocation, ResponseConflict) and active == [(replacement.credential_id,)]
        assert service.authenticate(replacement.credential, source_ip=None).credential_id == replacement.credential_id


@pytest.mark.parametrize("failure_table,check", [
    ("response_agent_credentials", "status <> 'active'"),
    ("auth_audit_logs", "event_type <> 'response_agent_credential_issued'"),
])
def test_agent_rotation_rolls_back_on_issue_or_audit_failure(agent_world, failure_table, check):
    from psycopg import sql

    service, device, admin, connect = agent_world
    old = exchange(service, device, service.authorize_enrollment(device, admin))
    token = service.authorize_enrollment(device, admin, replaces=old.credential_id)
    with connect() as connection:
        connection.execute(sql.SQL("""
            ALTER TABLE public.{} ADD CONSTRAINT synthetic_agent_failure CHECK ({}) NOT VALID
        """).format(sql.Identifier(failure_table), sql.SQL(check)))
    try:
        with pytest.raises(ResponseStorageError):
            exchange(service, device, token)
        with connect() as connection:
            assert connection.execute("""
                SELECT status FROM public.response_agent_enrollment_tokens WHERE enrollment_id=%s
            """, (token.enrollment_id,)).fetchone() == ("pending",)
            assert connection.execute("""
                SELECT credential_id FROM public.response_agent_credentials WHERE device_id=%s AND status='active'
            """, (device,)).fetchall() == [(old.credential_id,)]
            assert connection.execute("""
                SELECT count(*) FROM public.auth_audit_logs
                WHERE details->>'enrollment_id'=%s AND event_type IN (
                    'response_agent_credential_superseded','response_agent_enrollment_consumed','response_agent_credential_issued'
                )
            """, (str(token.enrollment_id),)).fetchone() == (0,)
    finally:
        with connect() as connection:
            connection.execute(sql.SQL("""
                ALTER TABLE public.{} DROP CONSTRAINT synthetic_agent_failure
            """).format(sql.Identifier(failure_table)))
    assert exchange(service, device, token).credential_id != old.credential_id


def test_response_agent_schema_rejects_cross_device_binding_and_second_active_row(agent_world):
    service, device, admin, connect = agent_world
    first = exchange(service, device, service.authorize_enrollment(device, admin))
    replacement = service.authorize_enrollment(device, admin, replaces=first.credential_id)
    with connect() as connection:
        second_device = uuid4()
        connection.execute("""
            INSERT INTO public.registered_devices (device_id, hostname, platform, status)
            VALUES (%s,'second synthetic','linux','active')
        """, (second_device,))
        for target, error in [(device, psycopg.errors.UniqueViolation),
                              (second_device, psycopg.errors.ForeignKeyViolation)]:
            with pytest.raises(error), connection.transaction():
                connection.execute("""
                    INSERT INTO public.response_agent_credentials
                        (credential_id,device_id,enrollment_id,verifier,issued_at)
                    VALUES (%s,%s,%s,%s,clock_timestamp())
                """, (uuid4(), target, replacement.enrollment_id, "0" * 64))
        with pytest.raises(psycopg.errors.CheckViolation), connection.transaction():
            connection.execute("""
                UPDATE public.response_agent_enrollment_tokens SET status='consumed' WHERE enrollment_id=%s
            """, (replacement.enrollment_id,))


@pytest.mark.parametrize("case", ["unknown", "wrong-secret", "other-device"])
def test_invalid_enrollment_does_not_wait_for_exclusive_device_lock(agent_world, case):
    from app.response.agent_secrets import ENROLLMENT_PREFIX, generate_agent_secret
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    authorization = service.authorize_enrollment(device, admin)
    token = authorization.enrollment_token
    if case == "unknown":
        _, token = generate_agent_secret(ENROLLMENT_PREFIX)
    elif case == "wrong-secret":
        prefix, _, secret = token.rpartition(".")
        token = prefix + "." + ("B" if secret[0] == "A" else "A") + secret[1:]
    else:
        device = uuid4()
        with connect() as connection:
            connection.execute("""
                INSERT INTO public.registered_devices (device_id, hostname, platform, status)
                VALUES (%s, 'synthetic lock target', 'linux', 'active')
            """, (device,))
    with connect() as blocker:
        blocker.execute("SELECT FROM public.registered_devices WHERE device_id=%s FOR UPDATE", (device,))
        with pytest.raises(AgentAuthenticationFailed):
            service.enroll(device, token)


def test_metadata_update_does_not_wait_for_invalid_enrollment(agent_world, monkeypatch):
    from app.response.agent_persistence import AgentRepository
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    authorization = service.authorize_enrollment(device, admin)
    prefix, _, secret = authorization.enrollment_token.rpartition(".")
    wrong_token = prefix + "." + ("B" if secret[0] == "A" else "A") + secret[1:]
    read, release = Event(), Event()
    original = AgentRepository.enrollment

    def pause_after_read(repo, *args, **kwargs):
        record = original(repo, *args, **kwargs)
        read.set()
        assert release.wait(timeout=8)
        return record

    monkeypatch.setattr(AgentRepository, "enrollment", pause_after_read)
    with ThreadPoolExecutor(max_workers=1) as worker:
        attempt = worker.submit(service.enroll, device, wrong_token)
        try:
            assert read.wait(timeout=8)
            with connect() as connection:
                connection.execute("SET LOCAL lock_timeout = '1s'")
                assert connection.execute("""
                    UPDATE public.registered_devices SET last_seen_at = clock_timestamp()
                    WHERE device_id=%s RETURNING device_id
                """, (device,)).fetchone() == (device,)
        finally:
            release.set()
        with pytest.raises(AgentAuthenticationFailed):
            attempt.result(timeout=10)


@pytest.mark.parametrize("change", ["revoke", "consume", "expire", "disable"])
def test_exchange_observes_committed_changes_after_preliminary_verification(agent_world, monkeypatch, change):
    from app.response.agent_service import AgentAuthenticationFailed, ResponseAgentService

    service, device, admin, connect = agent_world
    authorization = service.authorize_enrollment(device, admin)
    verified, release = Event(), Event()
    main_thread = get_ident()
    original = ResponseAgentService._verified_enrollment

    def pause_after_precheck(*args, lock, **kwargs):
        result = original(*args, lock=lock, **kwargs)
        if not lock and get_ident() != main_thread:
            verified.set()
            assert release.wait(timeout=8)
        return result

    monkeypatch.setattr(ResponseAgentService, "_verified_enrollment", staticmethod(pause_after_precheck))
    with ThreadPoolExecutor(max_workers=1) as worker:
        attempt = worker.submit(exchange, service, device, authorization)
        try:
            assert verified.wait(timeout=8)
            if change == "revoke":
                service.revoke_enrollment(device, authorization.enrollment_id, admin)
            elif change == "consume":
                exchange(service, device, authorization)
            else:
                with connect() as connection:
                    if change == "expire":
                        connection.execute("""
                            UPDATE public.response_agent_enrollment_tokens
                            SET issued_at=clock_timestamp()-interval '11 minutes',
                                expires_at=clock_timestamp()-interval '2 minutes'
                            WHERE enrollment_id=%s
                        """, (authorization.enrollment_id,))
                    else:
                        connection.execute("""
                            UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s
                        """, (device,))
        finally:
            release.set()
        with pytest.raises(AgentAuthenticationFailed):
            attempt.result(timeout=10)
    expected = int(change == "consume")
    with connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_agent_credentials WHERE enrollment_id=%s
        """, (authorization.enrollment_id,)).fetchone() == (expected,)
        assert connection.execute("""
            SELECT count(*) FROM public.auth_audit_logs
            WHERE event_type='response_agent_credential_issued' AND details->>'enrollment_id'=%s
        """, (str(authorization.enrollment_id),)).fetchone() == (expected,)


@pytest.mark.parametrize("recommendation", [False, True])
def test_agent_secrets_do_not_reach_postgres_response_actions(world, recommendation):
    from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret

    service, request, admin, _, connect = world
    for format_prefix in (CREDENTIAL_PREFIX, ENROLLMENT_PREFIX):
        _, token = generate_agent_secret(format_prefix)
        bad = replace(request, action_type="kill_process", duration_seconds=None, parameters={
            "pid": 42, "started_at": datetime.now(timezone.utc).isoformat(), "executable": rf"C:\Tools\{token}\tool.exe",
        })
        with pytest.raises(ValueError, match="must not contain response agent secrets") as error:
            if recommendation:
                service.create_recommendation(bad, TRUSTED_RECOMMENDATION_PRODUCER,
                                              attributed_operator_id=admin.user_id)
            else:
                service.create_manual(bad, admin)
        assert token not in str(error.value)
    with connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_actions WHERE device_id=%s
        """, (request.device_id,)).fetchone() == (0,)



def heartbeat_report(platform="windows", version="1.2.3"):
    from app.response.agent_state import HeartbeatReport

    return HeartbeatReport(
        platform=platform, agent_version=version, protocol_version=1, reported_capabilities=["scan_endpoint", "block_ip"],
    )


def test_postgres_heartbeat_persists_latest_valid_state_and_preserves_telemetry(agent_world, monkeypatch):
    from app.response.agent_persistence import AgentRepository

    service, device, admin, connect = agent_world
    status = lambda: service.history(device, admin, limit=10, offset=0)["agent_status"]
    assert status()["availability"] == "not_enrolled"
    with connect() as connection:
        platform, before = connection.execute("""
            UPDATE public.registered_devices SET last_seen_at=now()-interval '1 minute'
            WHERE device_id=%s RETURNING platform, last_seen_at
        """, (device,)).fetchone()
        lower = connection.execute("SELECT clock_timestamp()").fetchone()[0]
    issued = exchange(service, device, service.authorize_enrollment(device, admin))
    assert status()["availability"] == "awaiting_heartbeat"
    principal = service.authenticate_heartbeat(issued.credential)
    first = service.heartbeat(principal, heartbeat_report(platform))
    second = service.heartbeat(principal, heartbeat_report(platform, "2.0.1"))
    with connect() as connection:
        row = connection.execute("""
            SELECT credential_id, first_heartbeat_at, last_heartbeat_at, agent_version,
                   reported_capabilities, clock_timestamp()
            FROM public.response_agent_state WHERE device_id=%s
        """, (device,)).fetchone()
        assert lower <= first < second <= row[5]
        assert row[:5] == (issued.credential_id, first, second, "2.0.1", ["block_ip", "scan_endpoint"])
        assert connection.execute("""
            SELECT last_seen_at FROM public.registered_devices WHERE device_id=%s
        """, (device,)).fetchone() == (before,)
        counts = connection.execute("""
            SELECT
                (SELECT count(*) FROM public.response_agent_state WHERE device_id=%s),
                (SELECT count(*) FROM public.auth_audit_logs WHERE details->>'device_id'=%s),
                (SELECT settings->'automatic_response_enabled' FROM public.response_policies WHERE singleton)
        """, (device, str(device))).fetchone()
        assert counts == (1, 3, False)
    assert status()["availability"] == "online"
    monkeypatch.setattr(AgentRepository, "now", lambda _: first)
    assert service.heartbeat(principal, heartbeat_report(platform, "0.0.1")) == second
    assert status()["agent_version"] == "2.0.1"
    assert status()["last_heartbeat_at"] == second
    for age, label in [(91, "stale"), (181, "offline")]:
        with connect() as connection:
            connection.execute("""
                UPDATE public.response_agent_state
                SET first_heartbeat_at=clock_timestamp()-interval '1 hour',
                    last_heartbeat_at=clock_timestamp()-(%s * interval '1 second') WHERE device_id=%s
            """, (age, device))
        assert status()["availability"] == label


@pytest.mark.parametrize("change", ["replace", "revoke", "disable"])
def test_postgres_heartbeat_denies_principal_after_concurrent_lifecycle_change(agent_world, change):
    from app.response.agent_service import AgentAuthenticationFailed

    service, device, admin, connect = agent_world
    issued = exchange(service, device, service.authorize_enrollment(device, admin))
    with connect() as connection:
        platform = connection.execute(
            "SELECT platform FROM public.registered_devices WHERE device_id=%s", (device,),
        ).fetchone()[0]
    first = service.heartbeat(service.authenticate_heartbeat(issued.credential), heartbeat_report(platform))
    authenticated, release = Event(), Event()

    def attempt():
        principal = service.authenticate_heartbeat(issued.credential)
        authenticated.set()
        assert release.wait(timeout=8)
        return service.heartbeat(principal, heartbeat_report(platform, "5.0.0"))

    with ThreadPoolExecutor(max_workers=1) as worker:
        old = worker.submit(attempt)
        try:
            assert authenticated.wait(timeout=8)
            if change == "replace":
                authorization = service.authorize_enrollment(device, admin, replaces=issued.credential_id)
                replacement = exchange(service, device, authorization)
            elif change == "revoke":
                service.revoke_credential(device, issued.credential_id, admin)
            else:
                with connect() as connection:
                    connection.execute("UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s", (device,))
        finally:
            release.set()
        with pytest.raises(AgentAuthenticationFailed):
            old.result(timeout=10)
    with connect() as connection:
        assert connection.execute("""
            SELECT credential_id, last_heartbeat_at FROM public.response_agent_state WHERE device_id=%s
        """, (device,)).fetchone() == (issued.credential_id, first)
    current = service.history(device, admin, limit=10, offset=0)["agent_status"]
    assert current["availability"] == {
        "replace": "awaiting_heartbeat", "revoke": "credential_revoked", "disable": "inactive_device",
    }[change]
    if change == "replace":
        assert current["agent_version"] is None and current["last_heartbeat_at"] is None
        accepted = service.heartbeat(service.authenticate_heartbeat(replacement.credential), heartbeat_report(platform))
        with connect() as connection:
            assert connection.execute("""
                SELECT credential_id, first_heartbeat_at, last_heartbeat_at
                FROM public.response_agent_state WHERE device_id=%s
            """, (device,)).fetchone() == (replacement.credential_id, accepted, accepted)


def test_postgres_heartbeat_write_and_constraint_failures_leave_valid_state_intact(agent_world):
    service, device, admin, connect = agent_world
    issued = exchange(service, device, service.authorize_enrollment(device, admin))
    principal = service.authenticate_heartbeat(issued.credential)
    with connect() as connection:
        platform = connection.execute(
            "SELECT platform FROM public.registered_devices WHERE device_id=%s", (device,),
        ).fetchone()[0]
    stamp = service.heartbeat(principal, heartbeat_report(platform))
    with connect() as connection:
        connection.execute("""
            ALTER TABLE public.response_agent_state ADD CONSTRAINT synthetic_heartbeat_failure
            CHECK (agent_version <> '2.0.0') NOT VALID
        """)
    try:
        with pytest.raises(ResponseStorageError):
            service.heartbeat(principal, heartbeat_report(platform, "2.0.0"))
        with connect() as connection:
            assert connection.execute("""
                SELECT agent_version,last_heartbeat_at FROM public.response_agent_state WHERE device_id=%s
            """, (device,)).fetchone() == ("1.2.3", stamp)
            other = uuid4()
            connection.execute("""
                INSERT INTO public.registered_devices (device_id, hostname, platform, status)
                VALUES (%s, 'synthetic state target', %s, 'active')
            """, (other, platform))
            with pytest.raises(psycopg.errors.ForeignKeyViolation), connection.transaction():
                connection.execute("UPDATE public.response_agent_state SET device_id=%s WHERE device_id=%s", (other, device))
            for illegal in (["unknown"], ["scan_endpoint", "scan_endpoint"], [None]):
                with pytest.raises(psycopg.errors.CheckViolation), connection.transaction():
                    connection.execute("""
                        UPDATE public.response_agent_state SET reported_capabilities=%s WHERE device_id=%s
                    """, (illegal, device))
            with pytest.raises(psycopg.errors.CheckViolation), connection.transaction():
                connection.execute("""
                    UPDATE public.response_agent_state SET last_heartbeat_at=first_heartbeat_at-interval '1 second'
                    WHERE device_id=%s
                """, (device,))
    finally:
        with connect() as connection:
            connection.execute("ALTER TABLE public.response_agent_state DROP CONSTRAINT synthetic_heartbeat_failure")



@pytest.fixture
def execution_world(world, agent_world):
    from types import SimpleNamespace

    from app.response.dispatch import ResponseDispatchService
    from app.response.execution_persistence import AttemptIdentity
    from test_response_execution import ephemeral_dispatch_key

    response, request, admin, _, connect = world
    agents, device, _, _ = agent_world
    issued = exchange(agents, device, agents.authorize_enrollment(device, admin))
    principal = agents.authenticate_heartbeat(issued.credential)
    agents.heartbeat(principal, heartbeat_report("linux"))
    approved = response.create_manual(request, admin, directly_authorized=True)
    action = response.queue(approved.action_id)
    verified_fixtures = {}

    def verify_fixture(binding):
        key = (binding.identity, binding.authorization_digest, binding.outcome)
        return verified_fixtures.get(key)

    signing_key, trusted_keys = ephemeral_dispatch_key()
    service = ResponseDispatchService(connect=connect, outcome_verifier=verify_fixture, signing_key=signing_key)
    identity = AttemptIdentity(action.action_id, uuid4(), device, issued.credential_id, uuid4())

    def authorization_row():
        with connect() as conn:
            return conn.execute("""
                SELECT dispatched_at, authorization_expires_at, authorization_digest
                FROM public.response_execution_attempts WHERE attempt_id=%s
            """, (identity.attempt_id,)).fetchone()

    def proof(outcome):
        verified_fixtures[(identity, authorization_row()[2], outcome)] = outcome
        return service.verify_reported_outcome(identity, principal, outcome)

    def reserve(**kwargs):
        return service.reserve(identity, lease_seconds=kwargs.get("lease_seconds", 60))

    def mark_issued():
        return service.dispatch(identity)

    def attempt_row():
        with connect() as conn:
            return conn.execute("""
                SELECT state, outcome_code FROM public.response_execution_attempts WHERE attempt_id=%s
            """, (identity.attempt_id,)).fetchone()

    return SimpleNamespace(**locals())


@pytest.fixture
def evidence_review_world(operator_api, agent_communication_world):
    from app.response.execution_persistence import OutcomeCode

    api, w = operator_api, agent_communication_world
    assert w.reserve()
    w.mark_issued()
    w.service.report_outcome(w.identity, w.principal, OutcomeCode.INCONCLUSIVE)
    action_id, attempt_id = w.action.action_id, w.identity.attempt_id
    path = f"/actions/{action_id}/attempts/{attempt_id}/reviews"
    body = {"disposition": "recorded", "evidence_reference": str(uuid4())}
    return api, w, path, body


def test_postgres_evidence_review_history_is_correlated_and_preserves_uncertainty(evidence_review_world, monkeypatch):
    from app.response.persistence import ResponseRepository

    api, w, path, body = evidence_review_world
    action_id, attempt_id = w.action.action_id, w.identity.attempt_id

    def execution_snapshot():
        with w.connect() as conn:
            return (
                conn.execute("SELECT to_jsonb(a) FROM public.response_actions a WHERE action_id=%s", (action_id,)).fetchone(),
                conn.execute("""
                    SELECT to_jsonb(t) FROM public.response_execution_attempts t WHERE attempt_id=%s
                """, (attempt_id,)).fetchone(),
            )

    before = execution_snapshot()
    key = str(uuid4())
    first = api.send("admin", "POST", path, key=key, json=body)
    assert first.status_code == 200
    review = first.json()
    assert review["source"] == "operator_reported" and review["reviewer_user_id"] == str(w.admin.user_id)
    assert key not in first.text
    assert api.send("admin", "POST", path, key=key, json=body).json() == review
    assert api.send("admin", "POST", path, key=key, json=body | {
        "evidence_reference": str(uuid4()),
    }).json()["detail"]["code"] == "idempotency_conflict"

    with w.connect() as conn:
        tied_time = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    with monkeypatch.context() as patch:
        patch.setattr(ResponseRepository, "now", lambda _: tied_time)
        tied = [
            api.send("admin", "POST", path, key=str(uuid4()), json=body | {"disposition": value}).json()
            for value in ("insufficient", "conflicting")
        ]
    expected = sorted(tied, key=lambda item: item["review_id"], reverse=True) + [review]
    page = api.send("admin", "GET", path, params={"limit": 2})
    assert page.status_code == 200 and page.json() == expected[:2]
    second_page = api.send("admin", "GET", path, params={"limit": 2, "offset": 2})
    assert second_page.json() == expected[2:]
    assert api.send("analyst", "GET", path).status_code == 403
    assert api.send("analyst", "POST", path, key=str(uuid4()), json=body).status_code == 403
    foreign = api.service.create_manual(replace(api.request, idempotency_key="review-foreign-action"), api.admin)
    foreign_path = path.replace(str(action_id), str(foreign.action_id))
    assert api.send("admin", "GET", foreign_path).status_code == 404
    assert api.send("admin", "POST", foreign_path, key=str(uuid4()), json=body).status_code == 404

    response = api.send("admin", "GET", "/audit", params={"action_id": str(action_id), "attempt_id": str(attempt_id)})
    events = [event for event in response.json()["items"] if event["event_type"] == "execution_review_recorded"]
    assert {event["audit_id"] for event in events} == {item["review_id"] for item in expected}
    for event in events:
        assert event["from_state"] == event["to_state"] == "UNKNOWN"
        assert event["actor_user_id"] == str(w.admin.user_id)
    assert body["evidence_reference"] not in response.text and key not in response.text
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204
    assert execution_snapshot() == before


@pytest.mark.parametrize("interruption", ["revoke", "demote"])
def test_postgres_evidence_review_denies_revoked_and_demoted_operators(evidence_review_world, interruption):
    api, w, path, body = evidence_review_world
    key = str(uuid4())
    assert api.send("admin", "POST", path, key=key, json=body).status_code == 200
    with w.connect() as conn:
        if interruption == "revoke":
            conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE user_id=%s", (w.admin.user_id,))
        else:
            conn.execute("UPDATE public.users SET role='analyst' WHERE user_id=%s", (w.admin.user_id,))
    expected = 401 if interruption == "revoke" else 403
    assert api.send("admin", "GET", path).status_code == expected
    assert api.send("admin", "POST", path, key=key, json=body).status_code == expected
    assert action_events(w.connect, w.action.action_id)[1].count("execution_review_recorded") == 1


@pytest.mark.parametrize("scenario", ["identical", "conflicting", "separate_keys"])
def test_postgres_evidence_review_concurrent_submissions_are_append_only(evidence_review_world, scenario):
    from app.response.domain import EvidenceDisposition

    api, w, _, _ = evidence_review_world
    key, reference = uuid4(), uuid4()

    def record(request, disposition):
        return api.service.record_evidence_review(
            w.action.action_id, w.identity.attempt_id, w.admin, request_id=request,
            disposition=disposition, evidence_reference=reference,
        )

    first, second = race(
        lambda: record(key, EvidenceDisposition.RECORDED),
        lambda: record(
            uuid4() if scenario == "separate_keys" else key,
            EvidenceDisposition.CONFLICTING if scenario == "conflicting" else EvidenceDisposition.RECORDED,
        ),
    )
    reviews = api.service.list_evidence_reviews(w.action.action_id, w.identity.attempt_id, w.admin)
    if scenario == "identical":
        assert len(reviews) == 1 and first == second == reviews[0]
    elif scenario == "conflicting":
        rejected = [row for row in (first, second) if isinstance(row, IdempotencyConflict)]
        accepted = [row for row in (first, second) if not isinstance(row, IdempotencyConflict)]
        assert len(rejected) == 1 and reviews == accepted
    else:
        assert len(reviews) == 2 and {row["review_id"] for row in reviews} == {first["review_id"], second["review_id"]}
    assert action_events(w.connect, w.action.action_id)[1].count("execution_review_recorded") == len(reviews)


def test_postgres_evidence_review_and_audit_rollback_together(evidence_review_world):
    api, w, path, body = evidence_review_world
    with w.connect() as conn:
        conn.execute("""
            ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_review_audit_failure
            CHECK (event_type <> 'execution_review_recorded') NOT VALID
        """)
    key = str(uuid4())
    try:
        error = api.send("admin", "POST", path, key=key, json=body)
        assert error.status_code == 503 and "synthetic_review_audit_failure" not in error.text
        assert api.send("admin", "GET", path).json() == []
        assert "execution_review_recorded" not in action_events(w.connect, w.action.action_id)[1]
    finally:
        with w.connect() as conn:
            conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_review_audit_failure")
    assert api.send("admin", "POST", path, key=key, json=body).status_code == 200
    assert len(api.send("admin", "GET", path).json()) == 1
    assert action_events(w.connect, w.action.action_id)[1].count("execution_review_recorded") == 1


def test_postgres_evidence_review_migration_enforces_append_only_and_audit_link(evidence_review_world):
    api, w, path, body = evidence_review_world
    key = uuid4()
    first = api.send("admin", "POST", path, key=str(key), json=body)
    assert first.status_code == 200
    review = first.json()
    statements = (
        "UPDATE public.response_evidence_reviews SET disposition='conflicting' WHERE review_id=%s",
        "DELETE FROM public.response_evidence_reviews WHERE review_id=%s",
        "TRUNCATE public.response_evidence_reviews",
    )
    for sql in statements:
        with pytest.raises(psycopg.errors.CheckViolation, match="append-only"), w.connect() as conn:
            conn.execute(sql, (review["review_id"],) if "%s" in sql else ())
    insert = """
        INSERT INTO public.response_evidence_reviews
            (review_id, attempt_id, reviewer_user_id, request_id, reviewed_at, disposition, evidence_reference)
        VALUES (%s,%s,%s,%s,clock_timestamp(),%s,%s)
    """
    values = w.identity.attempt_id, w.admin.user_id, uuid4()
    with pytest.raises(psycopg.errors.CheckViolation), w.connect() as conn:
        conn.execute(insert, (uuid4(), *values, "succeeded", uuid4()))
    with pytest.raises(psycopg.errors.UniqueViolation), w.connect() as conn:
        conn.execute(insert, (uuid4(), w.identity.attempt_id, w.admin.user_id, key, "recorded", uuid4()))
    with pytest.raises(psycopg.errors.ForeignKeyViolation) as failure, w.connect() as conn:
        conn.execute(insert, (uuid4(), *values, "recorded", uuid4()))
    assert failure.value.diag.constraint_name == "fk_response_evidence_review_audit"
    assert api.send("admin", "GET", path).json() == [review]


@pytest.mark.parametrize("mismatch", ["audit_id", "action", "attempt", "reviewer", "actor_type", "event_type"])
def test_postgres_evidence_review_audit_binding_rejects_mismatch_and_rolls_back(evidence_review_world, world, mismatch):
    from psycopg.types.json import Jsonb

    api, w, path, _ = evidence_review_world
    _, _, _, analyst, _ = world
    foreign = api.service.create_manual(replace(api.request, idempotency_key="audit-binding-foreign"), api.admin)
    review_id = uuid4()
    audit_id = uuid4() if mismatch == "audit_id" else review_id
    action_id = foreign.action_id if mismatch == "action" else w.action.action_id
    attempt_id = uuid4() if mismatch == "attempt" else w.identity.attempt_id
    actor_id = analyst.user_id if mismatch == "reviewer" else w.admin.user_id
    actor_type = "analyst" if mismatch == "actor_type" else "administrator"
    event_type = "created" if mismatch == "event_type" else "execution_review_recorded"
    error = psycopg.errors.ForeignKeyViolation if mismatch == "audit_id" else psycopg.errors.CheckViolation

    with pytest.raises(error) as failure, w.connect() as conn:
        conn.execute("""
            INSERT INTO public.response_evidence_reviews
                (review_id, attempt_id, reviewer_user_id, request_id, reviewed_at, disposition, evidence_reference)
            VALUES (%s,%s,%s,%s,clock_timestamp(),'recorded',%s)
        """, (review_id, w.identity.attempt_id, w.admin.user_id, uuid4(), uuid4()))
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code, metadata)
            VALUES (%s,%s,%s,%s,%s,'UNKNOWN','UNKNOWN',%s,%s)
        """, (audit_id, action_id, actor_type, actor_id, event_type, event_type,
              Jsonb({"attempt_id": str(attempt_id)})))
        assert conn.execute("SELECT 1 FROM public.response_evidence_reviews WHERE review_id=%s", (review_id,)).fetchone()
        assert conn.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s", (audit_id,)).fetchone()
    assert failure.value.diag.constraint_name == (
        "fk_response_evidence_review_audit" if mismatch == "audit_id" else "response_evidence_review_audit_binding"
    )
    assert api.send("admin", "GET", path).json() == []
    with w.connect() as conn:
        assert conn.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s", (audit_id,)).fetchone() is None


def test_postgres_evidence_review_audit_binding_rejects_preexisting_wrong_event(evidence_review_world):
    api, w, path, _ = evidence_review_world
    action_id, attempt_id = w.action.action_id, w.identity.attempt_id
    with w.connect() as conn:
        audit_id = conn.execute("""
            SELECT audit_id FROM public.response_audit_logs WHERE action_id=%s AND event_type='execution_issued'
        """, (action_id,)).fetchone()[0]
    with pytest.raises(psycopg.errors.CheckViolation) as failure, w.connect() as conn:
        conn.execute("""
            INSERT INTO public.response_evidence_reviews
                (review_id, attempt_id, reviewer_user_id, request_id, reviewed_at, disposition, evidence_reference)
            VALUES (%s,%s,%s,%s,clock_timestamp(),'recorded',%s)
        """, (audit_id, attempt_id, w.admin.user_id, uuid4(), uuid4()))
    assert failure.value.diag.constraint_name == "response_evidence_review_audit_binding"
    assert api.send("admin", "GET", path).json() == []
    assert "execution_issued" in action_events(w.connect, action_id)[1]


def test_postgres_evidence_review_audit_binding_cannot_be_changed_after_commit(evidence_review_world, world):
    api, w, path, body = evidence_review_world
    _, _, _, analyst, _ = world
    response = api.send("admin", "POST", path, key=str(uuid4()), json=body)
    assert response.status_code == 200
    review = response.json()
    review_id = UUID(review["review_id"])
    attempt_id, action_id = w.identity.attempt_id, w.action.action_id
    foreign = api.service.create_manual(replace(api.request, idempotency_key="audit-binding-move"), api.admin)
    statements = (
        ("audit_id=%s", uuid4()),
        ("action_id=%s", foreign.action_id),
        ("metadata=jsonb_build_object('attempt_id', %s::text)", str(uuid4())),
        ("metadata=metadata - %s::text", "attempt_id"),
        ("actor_user_id=%s", analyst.user_id),
        ("actor_type=%s", "analyst"),
        ("event_type=%s", "created"),
    )
    for assignment, value in statements:
        with pytest.raises(psycopg.errors.CheckViolation, match="audit binding is immutable"), w.connect() as conn:
            conn.execute(f"UPDATE public.response_audit_logs SET {assignment} WHERE audit_id=%s", (value, review_id))
    with pytest.raises(psycopg.errors.CheckViolation, match="audit binding is immutable"), w.connect() as conn:
        conn.execute("DELETE FROM public.response_audit_logs WHERE audit_id=%s", (review_id,))
    with pytest.raises(psycopg.errors.CheckViolation, match="audit binding is immutable"), w.connect() as conn:
        conn.execute("""
            WITH deleted AS (
                DELETE FROM public.response_audit_logs WHERE audit_id=%s
                RETURNING audit_id, action_id, actor_type, actor_user_id
            )
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, reason_code)
            SELECT audit_id, action_id, actor_type, actor_user_id, 'created', 'created' FROM deleted
        """, (review_id,))
    with pytest.raises(psycopg.errors.ForeignKeyViolation) as failure, w.connect() as conn:
        conn.execute("UPDATE public.response_execution_attempts SET action_id=%s WHERE attempt_id=%s",
                     (foreign.action_id, attempt_id))
    assert failure.value.diag.constraint_name == "fk_response_evidence_review_attempt_action"

    with w.connect() as conn:
        assert conn.execute("""
            SELECT audit.action_id, audit.actor_user_id, audit.actor_type, audit.event_type,
                   audit.metadata->>'attempt_id', attempt.action_id, review.action_id
            FROM public.response_audit_logs audit
            JOIN public.response_evidence_reviews review ON review.review_id=audit.audit_id
            JOIN public.response_execution_attempts attempt ON attempt.attempt_id=review.attempt_id
            WHERE review.review_id=%s
        """, (review_id,)).fetchone() == (
            action_id, w.admin.user_id, "administrator", "execution_review_recorded", str(attempt_id), action_id, action_id,
        )
        # The new guard is limited to review bindings; unrelated audit rows retain existing behavior.
        assert conn.execute("""
            UPDATE public.response_audit_logs SET metadata=jsonb_build_object('synthetic_note','updated')
            WHERE action_id=%s AND event_type='created' RETURNING metadata->>'synthetic_note'
        """, (foreign.action_id,)).fetchone() == ("updated",)
        assert conn.execute("""
            DELETE FROM public.response_audit_logs WHERE action_id=%s AND event_type='created' RETURNING action_id
        """, (foreign.action_id,)).fetchone() == (foreign.action_id,)

    assert api.send("admin", "GET", path).json() == [review]
    audit = api.send("admin", "GET", "/audit", params={"action_id": str(action_id), "attempt_id": str(attempt_id)})
    assert sum(event["audit_id"] == str(review_id) for event in audit.json()["items"]) == 1
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204


@pytest.fixture
def historical_adjudication_world(evidence_review_world):
    from app.response.adjudication import HistoricalAdjudicationService, HistoricalEvidence, VerifierIdentity
    from app.response.execution_persistence import OutcomeCode

    api, w, _, _ = evidence_review_world
    attempt_id, action_id = w.identity.attempt_id, w.action.action_id
    principal = authenticated_principal(w.admin.user_id, "administrator", session_id=api.session_ids["admin"])
    with w.connect() as conn:
        conn.execute("""
            UPDATE public.response_execution_attempts
            SET created_at=now()-interval '2 hours', updated_at=now()-interval '119 minutes',
                dispatched_at=now()-interval '2 hours', authorization_expires_at=now()-interval '119.5 minutes',
                lease_started_at=now()-interval '2 hours', lease_expires_at=now()-interval '119 minutes',
                authorization_digest=repeat('a',64), outcome_code='lease_expired'
            WHERE attempt_id=%s
        """, (attempt_id,))

    signer = VerifierIdentity(uuid4(), 1, 2)
    digest, key = "b" * 64, uuid4()

    def proof(binding):
        with w.connect() as conn:
            now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        return HistoricalEvidence(
            binding, signer, (OutcomeCode.POSTCONDITION_VERIFIED,),
            binding.attempt.dispatched_at + timedelta(seconds=1),
            binding.attempt.dispatched_at + timedelta(seconds=15), now,
        )

    def record(*, verifier=proof, request=key, evidence_digest=digest, operator=principal):
        service = HistoricalAdjudicationService(connect=w.connect, verifier=verifier, verifier_identity=signer)
        return service.record_adjudication(
            action_id, attempt_id, operator, request_id=request, evidence_digest=evidence_digest,
        )

    def snapshot():
        with w.connect() as conn:
            return (
                conn.execute("""
                    SELECT to_jsonb(a) FROM public.response_actions a WHERE action_id=%s
                """, (action_id,)).fetchone(),
                conn.execute("""
                    SELECT to_jsonb(t) FROM public.response_execution_attempts t WHERE attempt_id=%s
                """, (attempt_id,)).fetchone(),
            )

    return api, w, record, proof, snapshot


@pytest.fixture
def adjudication_dispute_world(historical_adjudication_world):
    from types import SimpleNamespace

    from app.response.adjudication import HistoricalAdjudicationService, VerifierIdentity
    from app.response.execution_persistence import OutcomeCode

    api, w, record_original, original_proof, snapshot = historical_adjudication_world
    original = record_original()
    action_id, attempt_id = w.identity.action_id, w.identity.attempt_id
    principal = authenticated_principal(w.admin.user_id, "administrator", session_id=api.session_ids["admin"])
    signer = VerifierIdentity(uuid4(), 3, 4)
    key = uuid4()

    def proof(binding):
        return replace(original_proof(binding), verifier=signer, conclusions=(OutcomeCode.EXECUTION_FAILED,))

    def record(*, verifier=proof, request=key, evidence_digest="c" * 64, operator=principal):
        service = HistoricalAdjudicationService(connect=w.connect, verifier=verifier, verifier_identity=signer)
        return service.record_dispute(
            action_id, attempt_id, original["adjudication_id"], operator,
            request_id=request, evidence_digest=evidence_digest,
        )

    def stored():
        with w.connect() as conn:
            return conn.execute("""
                SELECT to_jsonb(d) FROM public.response_historical_adjudication_disputes d WHERE adjudication_id=%s
            """, (original["adjudication_id"],)).fetchall()

    return SimpleNamespace(**locals())


def test_postgres_verified_dispute_visibility_preserves_original_and_barrier(adjudication_dispute_world):
    from app.response.domain import EvidenceDisposition
    from app.response.execution_persistence import ExecutionAttempt, OutcomeCode
    from app.response.reconciliation import (
        AttemptReference, Availability, EndpointSnapshot, Finding, JournalIdentity, JournalProvenance,
        ServerSnapshot, VerifiedConclusion, compare_history,
    )

    d = adjudication_dispute_world
    path = f"/actions/{d.action_id}/attempts"
    query = {"include_adjudication": "true"}
    legacy = d.api.send("admin", "GET", path).json()
    d.api.service.record_evidence_review(
        d.action_id, d.attempt_id, d.api.admin, request_id=uuid4(),
        disposition=EvidenceDisposition.CONFLICTING, evidence_reference=uuid4(),
    )
    uncontested, = d.api.send("admin", "GET", path, params=query).json()
    assert uncontested["historical_adjudication"]["verified_dispute"] is None
    before = d.snapshot()
    dispute = d.record()
    audit_before = action_events(d.w.connect, d.action_id)
    reported, = d.api.send("admin", "GET", path, params=query).json()
    published = reported["historical_adjudication"].pop("verified_dispute")
    assert published == {
        "dispute_id": str(dispute["dispute_id"]), "reviewer_user_id": str(d.w.admin.user_id),
        "conclusion": "execution_failed", "source": "independently_verified", "source_id": str(d.signer.source_id),
        "verifier_version": 3, "policy_version": 4,
        **{key: published[key] for key in ("observed_from", "observed_to", "verified_at", "decided_at")},
    }
    for field in ("observed_from", "observed_to", "verified_at", "decided_at"):
        assert datetime.fromisoformat(published[field]) == dispute[field]
    assert reported == uncontested | {
        "historical_adjudication": {k: v for k, v in uncontested["historical_adjudication"].items()
                                   if k != "verified_dispute"},
    }
    assert reported["state"] == "UNKNOWN" and reported["uncertainty_reason"] == "lease_expired"
    assert reported["historical_adjudication"]["conclusion"] == "postcondition_verified"
    assert d.api.send("admin", "GET", path).json() == legacy
    assert d.api.send("admin", "GET", path, params={"include_adjudication": "false"}).json() == legacy
    operator_review, = d.api.send("admin", "GET", path + f"/{d.attempt_id}/reviews").json()
    assert operator_review["source"] == "operator_reported" and operator_review["disposition"] == "conflicting"
    audit = d.api.send("admin", "GET", "/audit", params={
        "action_id": str(d.action_id), "attempt_id": str(d.attempt_id),
    })
    event, = [row for row in audit.json()["items"] if row["audit_id"] == str(dispute["dispute_id"])]
    assert event["event_type"] == "historical_adjudication_disputed"
    assert event["from_state"] == event["to_state"] == "UNKNOWN"

    with d.w.connect() as conn, conn.transaction(), conn.cursor(row_factory=dict_row) as cursor:
        cursor.execute("SET TRANSACTION READ ONLY")
        row = cursor.execute("""
            SELECT *, clock_timestamp() AS captured_at FROM public.response_execution_attempts
            WHERE action_id=%s AND attempt_id=%s
        """, (d.action_id, d.attempt_id)).fetchone()
    target = AttemptReference(d.action_id, d.attempt_id, d.w.device)
    original = VerifiedConclusion(
        AttemptReference(d.original["action_id"], d.original["attempt_id"], d.original["device_id"]),
        d.original["adjudication_id"], OutcomeCode(d.original["conclusion"]),
        d.original["verified_at"], d.original["source_id"],
    )
    opposing = VerifiedConclusion(
        original.target, dispute["dispute_id"], OutcomeCode(dispute["conclusion"]),
        dispute["verified_at"], dispute["source_id"], dispute["adjudication_id"],
    )
    captured_at = row["captured_at"]
    server = ServerSnapshot(
        target, captured_at, Availability.PRESENT, ExecutionAttempt.from_row(row), original, opposing,
    )
    instance = JournalIdentity(target.device_id, "https://fixture.invalid", uuid4())
    endpoint = EndpointSnapshot(target, captured_at, Availability.MISSING, instance, JournalProvenance.CONTROLLED_CAPTURE)
    comparison = compare_history(
        server, endpoint, expected_journal=instance, reference_time=captured_at, max_age=timedelta(minutes=1),
    )
    assert comparison.findings == (Finding.MISSING_RECORD,)
    assert comparison.adjudication == original and comparison.dispute == opposing
    assert comparison.adjudication.outcome is OutcomeCode.POSTCONDITION_VERIFIED
    assert comparison.dispute.outcome is OutcomeCode.EXECUTION_FAILED

    assert d.record() == dispute and d.record_original() == d.original
    assert d.snapshot() == before and action_events(d.w.connect, d.action_id) == audit_before
    assert d.w.client.post(_AGENT_POLL, json={}, headers=d.w.headers).status_code == 204


@pytest.mark.parametrize("change", ["revoke", "demote"])
def test_postgres_verified_dispute_rechecks_session_and_role(adjudication_dispute_world, change):
    d = adjudication_dispute_world
    before = d.snapshot()

    def verify(binding):
        evidence = d.proof(binding)
        with d.w.connect() as conn:
            if change == "revoke":
                conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE session_id=%s",
                             (d.api.session_ids["admin"],))
            else:
                conn.execute("UPDATE public.users SET role='analyst' WHERE user_id=%s", (d.w.admin.user_id,))
        return evidence

    with pytest.raises(ResponseForbidden):
        d.record(verifier=verify)
    assert d.stored() == [] and d.snapshot() == before
    assert "historical_adjudication_disputed" not in action_events(d.w.connect, d.action_id)[1]


@pytest.mark.parametrize("identical", [False, True])
def test_postgres_verified_dispute_concurrent_submissions(adjudication_dispute_world, identical):
    d = adjudication_dispute_world
    before = d.snapshot()
    barrier = Barrier(2)

    def verify(binding):
        barrier.wait(timeout=10)
        return d.proof(binding)

    first, second = race(
        lambda: d.record(verifier=verify),
        lambda: d.record(verifier=verify, evidence_digest="c" * 64 if identical else "d" * 64),
    )
    if identical:
        assert isinstance(first, dict) and first == second
    else:
        assert sum(isinstance(value, IdempotencyConflict) for value in (first, second)) == 1
        assert sum(isinstance(value, dict) for value in (first, second)) == 1
    assert len(d.stored()) == 1 and d.snapshot() == before
    assert d.record_original() == d.original
    assert action_events(d.w.connect, d.action_id)[1].count("historical_adjudication_disputed") == 1


@pytest.mark.parametrize("failure", ["parent", "conclusion", "evidence", "window", "audit_id", "audit_attempt", "audit_write"])
def test_postgres_verified_dispute_rolls_back_on_database_binding_failure(adjudication_dispute_world, monkeypatch, failure):
    from app.response.adjudication_persistence import AdjudicationRepository

    d = adjudication_dispute_world
    before = d.snapshot()
    audit_before = action_events(d.w.connect, d.action_id)
    if failure == "audit_write":
        with d.w.connect() as conn:
            conn.execute("""
                ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_dispute_audit_failure
                CHECK (event_type <> 'historical_adjudication_disputed') NOT VALID
            """)
    insert = AdjudicationRepository.insert_dispute
    append = AdjudicationRepository.append_audit

    def wrong_dispute(self, row):
        alterations = {
            "parent": {"adjudication_id": uuid4()},
            "conclusion": {"conclusion": d.original["conclusion"]},
            "evidence": {"evidence_digest": d.original["evidence_digest"]},
            "window": {"observed_to": d.original["attempt_lease_expires_at"]},
        }
        return insert(self, row | alterations.get(failure, {}))

    def wrong_audit(self, action, actor, actor_id, event, previous, now, **options):
        if failure == "audit_id":
            options["audit_id"] = uuid4()
        elif failure == "audit_attempt":
            options["attempt_id"] = uuid4()
        return append(self, action, actor, actor_id, event, previous, now, **options)

    try:
        with monkeypatch.context() as patch, pytest.raises(ResponseStorageError) as error:
            patch.setattr(AdjudicationRepository, "insert_dispute", wrong_dispute)
            patch.setattr(AdjudicationRepository, "append_audit", wrong_audit)
            d.record()
        cause = error.value.__context__
        if failure == "parent":
            assert isinstance(cause, psycopg.errors.ForeignKeyViolation)
        else:
            constraint = {
                "audit_id": "fk_response_adjudication_dispute_audit",
                "audit_attempt": "response_adjudication_dispute_audit_binding",
                "audit_write": "synthetic_dispute_audit_failure",
            }.get(failure, "response_adjudication_dispute_original_binding")
            assert cause.diag.constraint_name == constraint
        assert d.stored() == [] and d.snapshot() == before
        assert action_events(d.w.connect, d.action_id) == audit_before
    finally:
        if failure == "audit_write":
            with d.w.connect() as conn:
                conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_dispute_audit_failure")
    assert d.record()["adjudication_id"] == d.original["adjudication_id"]


@pytest.mark.parametrize("winner", [0, 1])
def test_postgres_verified_dispute_database_serializes_competing_writes(adjudication_dispute_world, winner):
    d = adjudication_dispute_world
    before = d.snapshot()
    contenders = [(uuid4(), uuid4(), outcome, digest * 64)
                  for outcome, digest in (("execution_failed", "c"), ("already_satisfied", "d"))]

    def insert(conn, data):
        dispute_id, request_id, conclusion, digest = data
        decided = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code,
                 metadata, created_at)
            VALUES (%s,%s,'administrator',%s,'historical_adjudication_disputed','UNKNOWN','UNKNOWN',
                    'historical_adjudication_disputed',jsonb_build_object('attempt_id',%s::text),%s)
        """, (dispute_id, d.action_id, d.w.admin.user_id, str(d.attempt_id), decided))
        conn.execute("""
            INSERT INTO public.response_historical_adjudication_disputes
                (dispute_id, adjudication_id, reviewer_user_id, request_id, conclusion, evidence_digest,
                 source_id, verifier_version, policy_version, observed_from, observed_to, verified_at, decided_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,3,4,%s,%s,%s,%s)
        """, (dispute_id, d.original["adjudication_id"], d.w.admin.user_id, request_id, conclusion, digest,
              d.signer.source_id, d.original["observed_from"], d.original["observed_to"], decided, decided))

    starting = Queue()

    def compete():
        with d.w.connect() as conn:
            starting.put(conn.info.backend_pid)
            insert(conn, contenders[1 - winner])

    with ThreadPoolExecutor(max_workers=1) as executor:
        with d.w.connect() as conn:
            insert(conn, contenders[winner])
            future = executor.submit(compete)
            pid = starting.get(timeout=5)
            until = monotonic() + 3
            while conn.info.backend_pid not in conn.execute("SELECT pg_blocking_pids(%s)", (pid,)).fetchone()[0]:
                if monotonic() >= until:
                    pytest.fail("competing dispute did not wait on the unique adjudication key")
                sleep(0.02)
        with pytest.raises(psycopg.errors.UniqueViolation):
            future.result(timeout=10)
    dispute_id, request_id, _, digest = contenders[winner]
    assert d.record(request=request_id, evidence_digest=digest)["dispute_id"] == dispute_id
    assert d.snapshot() == before and d.record_original() == d.original
    with d.w.connect() as conn:
        assert conn.execute("""
            SELECT audit_id FROM public.response_audit_logs
            WHERE action_id=%s AND event_type='historical_adjudication_disputed'
        """, (d.action_id,)).fetchall() == [(dispute_id,)]


def test_postgres_verified_dispute_and_audit_resist_mutation_replacement_and_truncation(adjudication_dispute_world):
    d = adjudication_dispute_world
    dispute = d.record()
    dispute_id = dispute["dispute_id"]
    before = d.snapshot()
    events = action_events(d.w.connect, d.action_id)
    for statement in (
        "UPDATE public.response_historical_adjudication_disputes SET evidence_digest=repeat('d',64) WHERE dispute_id=%s",
        "DELETE FROM public.response_historical_adjudication_disputes WHERE dispute_id=%s",
        "TRUNCATE public.response_historical_adjudication_disputes",
        "UPDATE public.response_audit_logs SET metadata='{}' WHERE audit_id=%s",
        "UPDATE public.response_audit_logs SET audit_id=gen_random_uuid() WHERE audit_id=%s",
        "TRUNCATE public.response_audit_logs CASCADE",
        """WITH removed AS (
            DELETE FROM public.response_audit_logs WHERE audit_id=%s
            RETURNING audit_id, action_id, actor_type, actor_user_id
        )
        INSERT INTO public.response_audit_logs (audit_id, action_id, actor_type, actor_user_id, event_type, reason_code)
        SELECT audit_id, action_id, actor_type, actor_user_id, 'created', 'created' FROM removed""",
    ):
        with pytest.raises(psycopg.errors.CheckViolation, match="append-only"), d.w.connect() as conn:
            conn.execute(statement, (dispute_id,) if "%s" in statement else ())
    with pytest.raises(psycopg.errors.CheckViolation, match="append-only"), d.w.connect() as conn:
        conn.execute("""
            UPDATE public.response_historical_adjudications SET conclusion='execution_failed' WHERE adjudication_id=%s
        """, (d.original["adjudication_id"],))
    with pytest.raises(psycopg.errors.ForeignKeyViolation), d.w.connect() as conn:
        conn.execute("""
            UPDATE public.response_execution_attempts SET authorization_digest=repeat('e',64) WHERE attempt_id=%s
        """, (d.attempt_id,))
    with d.w.connect() as conn:
        assert conn.execute("""
            UPDATE public.response_audit_logs SET metadata=jsonb_build_object('synthetic_probe','retained')
            WHERE action_id=%s AND event_type='created' RETURNING metadata->>'synthetic_probe'
        """, (d.action_id,)).fetchone() == ("retained",)
    assert d.record() == dispute and d.record_original() == d.original
    assert d.snapshot() == before and action_events(d.w.connect, d.action_id) == events


def test_postgres_admin_adjudication_visibility_is_opt_in_and_read_only(historical_adjudication_world):
    from app.response.domain import EvidenceDisposition

    api, w, record, _, snapshot = historical_adjudication_world
    path = f"/actions/{w.action.action_id}/attempts"
    query = {"include_adjudication": "true"}
    legacy = api.send("admin", "GET", path).json()
    assert len(legacy) == 1 and "historical_adjudication" not in legacy[0]
    assert api.send("admin", "GET", path, params=query).json() == [legacy[0] | {"historical_adjudication": None}]

    w.response.record_evidence_review(
        w.action.action_id, w.identity.attempt_id, w.admin, request_id=uuid4(),
        disposition=EvidenceDisposition.RECORDED, evidence_reference=uuid4(),
    )
    before = snapshot()
    decision = record()
    with w.connect() as conn:
        events_query = """
            SELECT to_jsonb(a) FROM public.response_audit_logs a WHERE action_id=%s ORDER BY audit_id
        """
        events = conn.execute(events_query, (w.action.action_id,)).fetchall()

    response = api.send("admin", "GET", path, params=query)
    assert response.status_code == 200 and response.headers["Cache-Control"] == "no-store"
    item, = response.json()
    historical = item.pop("historical_adjudication")
    assert item == legacy[0] and item["state"] == "UNKNOWN" and item["uncertainty_reason"] == "lease_expired"
    assert historical["source"] == "independently_verified" and historical["conclusion"] == decision["conclusion"]
    assert historical["verified_dispute"] is None
    assert set(historical) == {
        "adjudication_id", "reviewer_user_id", "conclusion", "source", "source_id",
        "verifier_version", "policy_version", "observed_from", "observed_to", "verified_at", "decided_at", "verified_dispute",
    }
    for key in ("adjudication_id", "reviewer_user_id", "source_id"):
        assert historical[key] == str(decision[key])
    for key in ("observed_from", "observed_to", "verified_at", "decided_at"):
        assert datetime.fromisoformat(historical[key]) == decision[key]
    for key in ("verifier_version", "policy_version"):
        assert historical[key] == decision[key]
    assert not any(str(decision[key]) in response.text for key in ("request_id", "authorization_digest", "evidence_digest"))
    assert api.send("admin", "GET", path).json() == legacy
    assert api.send("admin", "GET", path, params={"include_adjudication": "false"}).json() == legacy
    reviews = api.send("admin", "GET", path + f"/{w.identity.attempt_id}/reviews").json()
    assert len(reviews) == 1 and reviews[0]["source"] == "operator_reported" and "conclusion" not in reviews[0]
    foreign = api.service.create_manual(replace(api.request, idempotency_key="foreign-adjudication-read"), api.admin)
    assert api.send("admin", "GET", f"/actions/{foreign.action_id}/attempts", params=query).json() == []
    assert api.send("admin", "GET", f"/actions/{uuid4()}/attempts", params=query).status_code == 404
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204
    assert record() == decision and snapshot() == before
    with w.connect() as conn:
        assert conn.execute(events_query, (w.action.action_id,)).fetchall() == events


@pytest.mark.parametrize(("change", "status"), [("revoke", 401), ("demote", 403)])
def test_postgres_admin_adjudication_visibility_rejects_revoked_and_demoted(historical_adjudication_world, change, status):
    api, w, record, _, _ = historical_adjudication_world
    record()
    path = f"/actions/{w.action.action_id}/attempts"
    params = {"include_adjudication": "true"}
    assert api.send("analyst", "GET", path, params=params).status_code == 403
    with w.connect() as conn:
        if change == "revoke":
            conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE session_id=%s",
                         (api.session_ids["admin"],))
        else:
            conn.execute("UPDATE public.users SET role='analyst' WHERE user_id=%s", (w.admin.user_id,))
    assert api.send("admin", "GET", path, params=params).status_code == status


@pytest.mark.parametrize("acknowledged", [False, True])
def test_postgres_historical_adjudication_preserves_expired_lease_and_original_rows(historical_adjudication_world, acknowledged):
    api, w, record, _, snapshot = historical_adjudication_world
    if acknowledged:
        with w.connect() as conn:
            conn.execute("""
                UPDATE public.response_execution_attempts SET acknowledged_at=dispatched_at+interval '1 second'
                WHERE attempt_id=%s
            """, (w.identity.attempt_id,))
    before = snapshot()
    result = record()
    assert result["conclusion"] == "postcondition_verified"
    assert result["observed_to"] < result["verified_at"] <= result["decided_at"]
    assert record() == result and snapshot() == before
    audit = api.send("admin", "GET", "/audit", params={
        "action_id": str(w.action.action_id), "attempt_id": str(w.identity.attempt_id),
    })
    event, = [row for row in audit.json()["items"] if row["audit_id"] == str(result["adjudication_id"])]
    assert event["event_type"] == "historical_adjudication_recorded"
    assert event["from_state"] == event["to_state"] == "UNKNOWN"
    assert str(result["source_id"]) not in audit.text and result["evidence_digest"] not in audit.text
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204


@pytest.mark.parametrize("change", ["revoked_request", "demoted", "revoked_during_verify", "operator_review_changed"])
def test_postgres_historical_adjudication_rechecks_administrator_session_and_evidence(
    historical_adjudication_world, change,
):
    from app.api.routes.response import Operator, _invoke
    from app.response.domain import EvidenceDisposition

    api, w, record, proof, snapshot = historical_adjudication_world
    before = snapshot()

    def verify(binding):
        result = proof(binding)
        if change == "operator_review_changed":
            api.service.record_evidence_review(
                w.action.action_id, w.identity.attempt_id, w.admin, request_id=uuid4(),
                disposition=EvidenceDisposition.CONFLICTING, evidence_reference=uuid4(),
            )
        elif change in {"demoted", "revoked_during_verify"}:
            with w.connect() as conn:
                if change == "demoted":
                    conn.execute("UPDATE public.users SET role='analyst' WHERE user_id=%s", (w.admin.user_id,))
                else:
                    conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE session_id=%s",
                                 (api.session_ids["admin"],))
        return result

    @api.app.post("/api/v1/response/historical-adjudication-fixture")
    def test_only_adjudication(operator: Operator):
        return _invoke(record, verifier=verify, operator=operator)

    path = "/historical-adjudication-fixture"
    assert api.send("analyst", "POST", path).status_code == 403
    if change == "revoked_request":
        with w.connect() as conn:
            conn.execute("UPDATE public.auth_sessions SET revoked_at=now() WHERE session_id=%s",
                         (api.session_ids["admin"],))
    expected = {"revoked_request": 401, "demoted": 403, "revoked_during_verify": 403, "operator_review_changed": 409}
    assert api.send("admin", "POST", path).status_code == expected[change]
    with w.connect() as conn:
        assert conn.execute("SELECT 1 FROM public.response_historical_adjudications WHERE attempt_id=%s",
                            (w.identity.attempt_id,)).fetchone() is None
    assert "historical_adjudication_recorded" not in action_events(w.connect, w.action.action_id)[1]
    assert snapshot() == before


@pytest.mark.parametrize("same_submission", [False, True])
def test_postgres_historical_adjudication_concurrent_idempotency(historical_adjudication_world, same_submission):
    _, w, record, proof, snapshot = historical_adjudication_world
    before = snapshot()
    barrier = Barrier(2)
    key = uuid4()

    def verified(binding):
        barrier.wait(timeout=10)
        return proof(binding)

    first, second = race(
        lambda: record(verifier=verified, request=key),
        lambda: record(verifier=verified, request=key, evidence_digest="b" * 64 if same_submission else "c" * 64),
    )
    if same_submission:
        assert isinstance(first, dict) and first == second
    else:
        assert sum(isinstance(value, IdempotencyConflict) for value in (first, second)) == 1
        assert sum(isinstance(value, dict) for value in (first, second)) == 1
    assert action_events(w.connect, w.action.action_id)[1].count("historical_adjudication_recorded") == 1
    assert snapshot() == before


@pytest.mark.parametrize("failure", [
    "write", "audit_id", "action", "attempt", "event", "reviewer", "timestamp", "authorization_digest",
    "before_dispatch", "past_lease",
])
def test_postgres_historical_adjudication_and_audit_rollback_on_integrity_failure(
    historical_adjudication_world, monkeypatch, world, failure,
):
    from app.response.adjudication_persistence import AdjudicationRepository

    _, w, record, _, snapshot = historical_adjudication_world
    _, _, _, analyst, _ = world
    before = snapshot()
    if failure == "write":
        with w.connect() as conn:
            conn.execute("""
                ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_historical_audit_failure
                CHECK (event_type <> 'historical_adjudication_recorded') NOT VALID
            """)
    foreign = None
    if failure == "action":
        foreign = w.response.create_manual(replace(w.request, idempotency_key="wrong-adjudication-audit"), w.admin)
    original_audit = AdjudicationRepository.append_audit
    original_insert = AdjudicationRepository.insert_adjudication

    def mismatched_audit(self, action, actor, actor_id, event, previous, now, **options):
        if failure == "audit_id":
            options["audit_id"] = uuid4()
        if failure == "action":
            action = foreign
        if failure == "attempt":
            options["attempt_id"] = uuid4()
        if failure == "event":
            event = "execution_review_recorded"
        if failure == "reviewer":
            actor_id = analyst.user_id
        if failure == "timestamp":
            now += timedelta(seconds=1)
        return original_audit(self, action, actor, actor_id, event, previous, now, **options)

    def mismatched_record(self, decision):
        if failure == "authorization_digest":
            decision = decision | {"authorization_digest": "c" * 64}
        elif failure == "before_dispatch":
            decision = decision | {"observed_from": decision["observed_from"] - timedelta(seconds=2)}
        elif failure == "past_lease":
            decision = decision | {"observed_to": decision["observed_to"] + timedelta(seconds=60)}
        return original_insert(self, decision)

    try:
        with monkeypatch.context() as patch, pytest.raises(ResponseStorageError) as error:
            patch.setattr(AdjudicationRepository, "append_audit", mismatched_audit)
            patch.setattr(AdjudicationRepository, "insert_adjudication", mismatched_record)
            record()
        expected = {
            "write": "synthetic_historical_audit_failure",
            "audit_id": "fk_response_historical_adjudication_audit",
            "authorization_digest": "fk_response_historical_adjudication_attempt_snapshot",
            "before_dispatch": "response_historical_adjudication_observation_window",
            "past_lease": "response_historical_adjudication_observation_window",
        }.get(failure, "response_historical_adjudication_audit_binding")
        assert error.value.__context__.diag.constraint_name == expected
        with w.connect() as conn:
            assert conn.execute("SELECT 1 FROM public.response_historical_adjudications WHERE attempt_id=%s",
                                (w.identity.attempt_id,)).fetchone() is None
        assert not {"historical_adjudication_recorded", "execution_review_recorded"}.intersection(
            action_events(w.connect, w.action.action_id)[1],
        )
        if foreign is not None:
            assert "historical_adjudication_recorded" not in action_events(w.connect, foreign.action_id)[1]
        assert snapshot() == before
    finally:
        if failure == "write":
            with w.connect() as conn:
                conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_historical_audit_failure")
    assert record()["conclusion"] == "postcondition_verified"


@pytest.mark.parametrize("change", ["digest", "dispatch", "lease"])
def test_postgres_historical_adjudication_pins_original_attempt_snapshot(historical_adjudication_world, change):
    _, w, record, _, snapshot = historical_adjudication_world
    attempt_id = w.identity.attempt_id
    before = snapshot()
    decision = record()
    original = before[1][0]
    assert decision["authorization_digest"] == original["authorization_digest"]
    assert decision["attempt_dispatched_at"] == datetime.fromisoformat(original["dispatched_at"])
    assert decision["attempt_lease_expires_at"] == datetime.fromisoformat(original["lease_expires_at"])
    changes = {
        "digest": "authorization_digest=repeat('d',64)",
        "dispatch": "dispatched_at=dispatched_at+interval '5 seconds'",
        "lease": "lease_expires_at=dispatched_at+interval '10 seconds', "
                 "authorization_expires_at=dispatched_at+interval '9 seconds'",
    }
    preceding_audit = uuid4()
    with pytest.raises(psycopg.errors.ForeignKeyViolation) as failure, w.connect() as conn:
        conn.execute("""
            INSERT INTO public.response_audit_logs (audit_id, action_id, actor_type, event_type, reason_code)
            VALUES (%s,%s,'service','synthetic_snapshot_probe','synthetic_snapshot_probe')
        """, (preceding_audit, w.action.action_id))
        conn.execute(
            f"UPDATE public.response_execution_attempts SET {changes[change]} WHERE attempt_id=%s", (attempt_id,),
        )
    assert failure.value.diag.constraint_name == "fk_response_historical_adjudication_attempt_snapshot"
    assert record() == decision and snapshot() == before
    with w.connect() as conn:
        assert conn.execute("SELECT 1 FROM public.response_audit_logs WHERE audit_id=%s",
                            (preceding_audit,)).fetchone() is None


@pytest.mark.parametrize("first", ["decision", "attempt"])
def test_postgres_historical_adjudication_snapshot_integrity_survives_concurrent_writes(
    historical_adjudication_world, first,
):
    _, w, record, _, _ = historical_adjudication_world
    attempt_id, action_id, reviewer = w.identity.attempt_id, w.action.action_id, w.admin.user_id
    decision_id, request_id, source_id = uuid4(), uuid4(), uuid4()

    def insert_decision(conn):
        decided = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        observed = conn.execute("""
            SELECT dispatched_at FROM public.response_execution_attempts WHERE attempt_id=%s
        """, (attempt_id,)).fetchone()[0]
        conn.execute("""
            INSERT INTO public.response_historical_adjudications
                (adjudication_id, action_id, attempt_id, device_id, reviewer_user_id, request_id, conclusion,
                 authorization_digest, evidence_digest, source_id, verifier_version, policy_version,
                 observed_from, observed_to, verified_at, decided_at, evidence_review_count)
            VALUES (%s,%s,%s,%s,%s,%s,'postcondition_verified',repeat('a',64),repeat('b',64),%s,1,2,%s,%s,%s,%s,0)
        """, (decision_id, action_id, attempt_id, w.device, reviewer, request_id, source_id,
              observed + timedelta(seconds=1), observed + timedelta(seconds=15), decided, decided))
        conn.execute("""
            INSERT INTO public.response_audit_logs
                (audit_id, action_id, actor_type, actor_user_id, event_type, from_state, to_state, reason_code,
                 metadata, created_at)
            VALUES (%s,%s,'administrator',%s,'historical_adjudication_recorded','UNKNOWN','UNKNOWN',
                    'historical_adjudication_recorded',jsonb_build_object('attempt_id',%s::text),%s)
        """, (decision_id, action_id, reviewer, str(attempt_id), decided))

    def change_attempt(conn):
        conn.execute("""
            UPDATE public.response_execution_attempts SET authorization_digest=repeat('d',64) WHERE attempt_id=%s
        """, (attempt_id,))

    winner, contender = (insert_decision, change_attempt) if first == "decision" else (change_attempt, insert_decision)
    starting = Queue()

    def competing_write():
        with w.connect() as conn:
            starting.put(conn.info.backend_pid)
            contender(conn)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with w.connect() as conn:
            winner(conn)
            future = executor.submit(competing_write)
            competing_pid = starting.get(timeout=5)
            until = monotonic() + 3
            while conn.info.backend_pid not in conn.execute("SELECT pg_blocking_pids(%s)", (competing_pid,)).fetchone()[0]:
                if monotonic() >= until:
                    pytest.fail("the competing write did not wait on the snapshot key")
                sleep(0.02)
        with pytest.raises(psycopg.errors.ForeignKeyViolation) as failure:
            future.result(timeout=10)
    assert failure.value.diag.constraint_name == "fk_response_historical_adjudication_attempt_snapshot"

    with w.connect() as conn:
        adjudications = conn.execute("""
            SELECT authorization_digest FROM public.response_historical_adjudications WHERE attempt_id=%s
        """, (attempt_id,)).fetchall()
        current_digest = conn.execute("""
            SELECT authorization_digest FROM public.response_execution_attempts WHERE attempt_id=%s
        """, (attempt_id,)).fetchone()[0]
    events = action_events(w.connect, action_id)[1]
    if first == "decision":
        assert adjudications == [("a" * 64,)] and current_digest == "a" * 64
        assert record(request=request_id)["adjudication_id"] == decision_id
        assert events.count("historical_adjudication_recorded") == 1
    else:
        assert adjudications == [] and current_digest == "d" * 64
        assert "historical_adjudication_recorded" not in events


def test_postgres_historical_adjudication_does_not_pin_unrelated_attempts(historical_adjudication_world):
    _, w, record, _, snapshot = historical_adjudication_world
    before = snapshot()
    decision = record()
    foreign = w.response.create_manual(replace(w.request, idempotency_key="unrelated-attempt-snapshot"), w.admin)
    other_attempt = uuid4()
    with w.connect() as conn:
        conn.execute("""
            INSERT INTO public.response_execution_attempts
                (attempt_id, action_id, device_id, credential_id, owner_id, state, created_at, updated_at,
                 lease_started_at, lease_expires_at, dispatched_at, authorization_expires_at,
                 authorization_digest, outcome_code)
            SELECT %s,%s,device_id,credential_id,%s,state,created_at,updated_at,lease_started_at,lease_expires_at,
                   dispatched_at,authorization_expires_at,authorization_digest,outcome_code
            FROM public.response_execution_attempts WHERE attempt_id=%s
        """, (other_attempt, foreign.action_id, uuid4(), w.identity.attempt_id))
        assert conn.execute("""
            UPDATE public.response_execution_attempts
            SET authorization_digest=repeat('e',64), dispatched_at=dispatched_at+interval '5 seconds',
                lease_expires_at=lease_expires_at+interval '5 seconds'
            WHERE attempt_id=%s RETURNING authorization_digest
        """, (other_attempt,)).fetchone() == ("e" * 64,)
    assert snapshot() == before and record() == decision


def test_postgres_historical_adjudication_and_linked_audit_are_append_only(historical_adjudication_world):
    _, w, record, _, snapshot = historical_adjudication_world
    before = snapshot()
    decision = record()
    identifier = decision["adjudication_id"]
    with pytest.raises(psycopg.errors.FeatureNotSupported, match="referenced in a foreign key constraint"):
        with w.connect() as conn:
            conn.execute("TRUNCATE public.response_historical_adjudications")
    for statement in (
        "UPDATE public.response_historical_adjudications SET conclusion='execution_failed' WHERE adjudication_id=%s",
        "DELETE FROM public.response_historical_adjudications WHERE adjudication_id=%s",
        "TRUNCATE public.response_historical_adjudications CASCADE",
        "UPDATE public.response_audit_logs SET event_type='execution_outcome' WHERE audit_id=%s",
        "UPDATE public.response_audit_logs SET metadata='{}' WHERE audit_id=%s",
        "DELETE FROM public.response_audit_logs WHERE audit_id=%s",
    ):
        with pytest.raises(psycopg.errors.CheckViolation, match="append-only"), w.connect() as conn:
            conn.execute(statement, (identifier,) if "%s" in statement else ())
    assert record() == decision and snapshot() == before


def test_postgres_concurrent_execution_reservation_has_one_owner(execution_world):
    from app.response.execution_persistence import ExecutionAttempt

    w = execution_world
    alternate = replace(w.identity, attempt_id=uuid4(), owner_id=uuid4())
    results = race(w.reserve, lambda: w.service.reserve(alternate, lease_seconds=60))
    assert sum(isinstance(value, ExecutionAttempt) for value in results) == 1
    stored = next(value for value in results if isinstance(value, ExecutionAttempt))
    assert w.service.reserve(stored.identity, lease_seconds=60) == stored
    with w.connect() as conn:
        assert conn.execute("""
            SELECT attempt_id, owner_id, state FROM public.response_execution_attempts WHERE action_id=%s
        """, (w.identity.action_id,)).fetchall() == [(stored.identity.attempt_id, stored.identity.owner_id, "RESERVED")]
        assert conn.execute("""
            SELECT event_type, metadata->>'attempt_id' FROM public.response_audit_logs
            WHERE action_id=%s AND event_type='execution_reserved'
        """, (w.identity.action_id,)).fetchall() == [("execution_reserved", str(stored.identity.attempt_id))]


def test_postgres_execution_schema_enforces_action_credential_and_unresolved_constraints(execution_world):
    w = execution_world
    w.reserve()
    with w.connect() as conn:
        other = uuid4()
        conn.execute("""
            INSERT INTO public.registered_devices(device_id, hostname, platform, status)
            VALUES (%s,'fixture constraint target','linux','active')
        """, (other,))
        kwargs = (w.identity.attempt_id,)
        with pytest.raises(psycopg.errors.ForeignKeyViolation), conn.transaction():
            conn.execute("""
                UPDATE public.response_execution_attempts SET device_id=%s WHERE attempt_id=%s
            """, (other, *kwargs))
    other_token = exchange(w.agents, other, w.agents.authorize_enrollment(other, w.admin))
    with w.connect() as conn:
        kwargs = (w.identity.attempt_id,)
        with pytest.raises(psycopg.errors.ForeignKeyViolation), conn.transaction():
            conn.execute("""
                UPDATE public.response_execution_attempts SET credential_id=%s WHERE attempt_id=%s
            """, (other_token.credential_id, *kwargs))
        with pytest.raises(psycopg.errors.UniqueViolation), conn.transaction():
            conn.execute("""
                INSERT INTO public.response_execution_attempts
                    (attempt_id, action_id,device_id,credential_id,owner_id,state,created_at,
                     updated_at,lease_started_at,lease_expires_at)
                SELECT %s,action_id,device_id,credential_id,%s,state,created_at,updated_at,lease_started_at,lease_expires_at
                FROM public.response_execution_attempts WHERE attempt_id=%s
            """, (uuid4(), uuid4(), *kwargs))
        with pytest.raises(psycopg.errors.CheckViolation), conn.transaction():
            conn.execute("""
                UPDATE public.response_execution_attempts
                SET state='ABANDONED', completed_at=updated_at, outcome_code=NULL WHERE attempt_id=%s
            """, kwargs)


def test_postgres_reservation_and_operator_cancellation_serialize(execution_world):
    w = execution_world
    reservation, cancelled = race(w.reserve, lambda: w.response.cancel(w.action.action_id, w.admin, reason="Test cancel"))
    assert cancelled.execution_state is ExecutionState.CANCELLED
    if isinstance(reservation, ResponseConflict):
        assert w.attempt_row() is None
    else:
        assert w.attempt_row() == ("ABANDONED", "action_cancelled")
    with pytest.raises(ResponseConflict):
        w.mark_issued()


@pytest.mark.parametrize("has_reservation", [False, True])
def test_postgres_reservation_and_action_expiry_cannot_issue(execution_world, has_reservation):
    w = execution_world
    if has_reservation:
        w.reserve()
    with w.connect() as conn:
        conn.execute("""
            UPDATE public.response_actions
            SET created_at=now()-interval '2 minutes', execution_deadline=now()-interval '1 minute'
            WHERE action_id=%s
        """, (w.action.action_id,))
    reservation, expired = race(w.reserve, w.response.expire_due)
    assert isinstance(reservation, ResponseConflict)
    if not any(row.action_id == w.action.action_id for row in expired):
        expired = w.response.expire_due()
    assert any(row.action_id == w.action.action_id and row.execution_state is ExecutionState.EXPIRED for row in expired)
    assert w.attempt_row() == (("ABANDONED", "action_expired") if has_reservation else None)


@pytest.mark.parametrize("change", ["replace", "revoke", "disable"])
def test_postgres_reservation_rereads_committed_device_and_credential_changes(execution_world, monkeypatch, change):
    w = execution_world
    reached, release = Event(), Event()
    original = w.service._bound_device

    def pause(repo, identity):
        reached.set()
        assert release.wait(timeout=8)
        return original(repo, identity)

    monkeypatch.setattr(w.service, "_bound_device", pause)
    with ThreadPoolExecutor(max_workers=1) as worker:
        future = worker.submit(w.reserve)
        try:
            assert reached.wait(timeout=8)
            if change == "replace":
                exchange(w.agents, w.device, w.agents.authorize_enrollment(
                    w.device, w.admin, replaces=w.issued.credential_id,
                ))
            elif change == "revoke":
                w.agents.revoke_credential(w.device, w.issued.credential_id, w.admin)
            else:
                with w.connect() as conn:
                    conn.execute("UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s", (w.device,))
        finally:
            release.set()
        with pytest.raises(ResponseForbidden):
            future.result(timeout=10)
    assert w.attempt_row() is None


def test_postgres_duplicate_start_and_completion_are_atomic(execution_world):
    from app.response.execution_persistence import OutcomeCode

    w = execution_world
    initial = w.reserve()
    with w.connect() as conn:
        lower = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    renewed = w.service.renew(w.identity, lease_seconds=120)
    assert initial.created_at < lower <= renewed.lease_started_at
    assert renewed.lease_expires_at - renewed.lease_started_at == timedelta(seconds=120)
    w.mark_issued()
    with pytest.raises(ResponseConflict):
        w.response.cancel(w.action.action_id, w.admin, reason="Cannot prove cancellation")
    ack = lambda: w.service.acknowledge(w.identity, w.principal)
    left, right = race(ack, ack)
    assert left == right and left.state == "EXECUTING"
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    verification = w.proof(outcome)
    conflict = w.proof(OutcomeCode.EXECUTION_FAILED)
    complete = lambda: w.service.finalize_outcome(w.identity, w.principal, outcome, verification=verification)
    left, right = race(complete, complete)
    assert left == right and left.state == "SUCCEEDED"
    with pytest.raises(ResponseConflict):
        w.service.finalize_outcome(w.identity, w.principal, OutcomeCode.EXECUTION_FAILED, verification=conflict)
    with w.connect() as conn:
        assert conn.execute("""
            SELECT count(*) FROM public.response_audit_logs
            WHERE action_id=%s AND event_type IN ('execution_acknowledged','execution_outcome')
        """, (w.action.action_id,)).fetchone() == (2,)


@pytest.mark.parametrize("issued", [False, True])
def test_postgres_execution_expired_lease_distinguishes_issued_from_reserved(execution_world, issued):
    w = execution_world
    reservation = w.reserve(lease_seconds=4)
    if issued:
        w.mark_issued()
        assert w.authorization_row()[1] == reservation.lease_expires_at
    with w.connect() as conn:
        remaining = conn.execute("SELECT extract(epoch FROM %s - clock_timestamp())",
                                 (reservation.lease_expires_at,)).fetchone()[0]
    if remaining > 0:
        sleep(float(remaining) + 0.03)
    result = w.service.expire_lease(w.action.action_id, w.identity.attempt_id)
    assert result.state == ("UNKNOWN" if issued else "ABANDONED")
    assert w.attempt_row() == (result.state, "lease_expired")
    alternate = replace(w.identity, attempt_id=uuid4(), owner_id=uuid4())
    if issued:
        with pytest.raises(ResponseConflict):
            w.service.reserve(alternate, lease_seconds=60)
        with pytest.raises(ResponseConflict):
            w.mark_issued()
    else:
        assert w.service.reserve(alternate, lease_seconds=60).identity == alternate


@pytest.mark.parametrize("step", ["action", "attempt", "audit"])
def test_postgres_execution_issuance_rolls_back_on_failure(execution_world, step):
    from psycopg import sql

    w = execution_world
    w.reserve()
    table, test = {
        "action": ("response_actions", "execution_state <> 'DISPATCHED'"),
        "attempt": ("response_execution_attempts", "state <> 'DISPATCHED'"),
        "audit": ("response_audit_logs", "event_type <> 'execution_issued'"),
    }[step]
    with w.connect() as conn:
        conn.execute(sql.SQL("ALTER TABLE public.{} ADD CONSTRAINT synthetic_execution_failure CHECK ({}) NOT VALID")
                     .format(sql.Identifier(table), sql.SQL(test)))
    try:
        with pytest.raises(ResponseStorageError):
            w.mark_issued()
        assert w.attempt_row() == ("RESERVED", None)
        with w.connect() as conn:
            assert conn.execute("""
                SELECT execution_state FROM public.response_actions WHERE action_id=%s
            """, (w.action.action_id,)).fetchone() == ("QUEUED",)
            assert conn.execute("""
                SELECT count(*) FROM public.response_audit_logs WHERE action_id=%s AND event_type='execution_issued'
            """, (w.action.action_id,)).fetchone() == (0,)
    finally:
        with w.connect() as conn:
            conn.execute(sql.SQL("ALTER TABLE public.{} DROP CONSTRAINT synthetic_execution_failure").format(
                sql.Identifier(table),
            ))



def test_postgres_agent_report_and_unbound_verification_cannot_finalize(execution_world):
    from app.response.execution import VerifiedOutcome
    from app.response.execution_persistence import AttemptIdentity, OutcomeCode

    w = execution_world
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    w.reserve()
    w.mark_issued()
    started = w.service.acknowledge(w.identity, w.principal)
    with pytest.raises(TypeError):
        w.service.report_outcome(w.identity, w.principal, outcome, verified=True)
    assert w.service.report_outcome(w.identity, w.principal, outcome) == started
    with pytest.raises(ResponseForbidden):
        w.service.verify_reported_outcome(w.identity, w.principal, outcome)
    proof = w.proof(outcome)
    fake_proof = VerifiedOutcome(proof.binding, proof.checked_at, proof.expires_at)
    for untrusted in (True, fake_proof):
        with pytest.raises(ResponseForbidden):
            w.service.finalize_outcome(w.identity, w.principal, outcome, verification=untrusted)
    with pytest.raises(ResponseForbidden):
        w.service.finalize_outcome(w.identity, w.principal, OutcomeCode.EXECUTION_FAILED, verification=proof)

    approved = w.response.create_manual(
        replace(w.request, idempotency_key="second"), w.admin, directly_authorized=True,
    )
    other_action = w.response.queue(approved.action_id)
    other = AttemptIdentity(other_action.action_id, uuid4(), w.device, w.issued.credential_id, uuid4())
    w.service.reserve(other, lease_seconds=60)
    w.service.dispatch(other)
    w.service.acknowledge(other, w.principal)
    with pytest.raises(ResponseForbidden):
        w.service.finalize_outcome(other, w.principal, outcome, verification=proof)

    assert w.attempt_row() == ("EXECUTING", None)
    with w.connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_audit_logs
            WHERE action_id IN (%s,%s) AND event_type='execution_outcome'
        """, (w.action.action_id, other_action.action_id)).fetchone() == (0,)
    assert w.service.finalize_outcome(w.identity, w.principal, outcome, verification=proof).state == "SUCCEEDED"


@pytest.mark.parametrize("change", ["replace", "revoke", "disable"])
def test_postgres_finalization_revalidates_credential_and_device_after_verification(execution_world, change):
    from app.response.execution_persistence import OutcomeCode

    w = execution_world
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    w.reserve()
    w.mark_issued()
    w.service.acknowledge(w.identity, w.principal)
    proof = w.proof(outcome)
    if change == "replace":
        exchange(w.agents, w.device, w.agents.authorize_enrollment(
            w.device, w.admin, replaces=w.issued.credential_id,
        ))
    elif change == "revoke":
        w.agents.revoke_credential(w.device, w.issued.credential_id, w.admin)
    else:
        with w.connect() as connection:
            connection.execute("UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s", (w.device,))
    with pytest.raises(ResponseForbidden):
        w.service.finalize_outcome(w.identity, w.principal, outcome, verification=proof)
    assert w.attempt_row() == ("EXECUTING", None)
    with w.connect() as connection:
        assert connection.execute("""
            SELECT count(*) FROM public.response_audit_logs WHERE action_id=%s AND event_type='execution_outcome'
        """, (w.action.action_id,)).fetchone() == (0,)


@pytest.mark.parametrize("step", ["action", "attempt", "audit"])
def test_postgres_finalization_rolls_back_on_action_attempt_or_audit_failure(execution_world, step):
    from psycopg import sql

    from app.response.execution_persistence import OutcomeCode

    w = execution_world
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    w.reserve()
    w.mark_issued()
    w.service.acknowledge(w.identity, w.principal)
    proof = w.proof(outcome)
    table, check = {
        "action": ("response_actions", "execution_state <> 'SUCCEEDED'"),
        "attempt": ("response_execution_attempts", "state <> 'SUCCEEDED'"),
        "audit": ("response_audit_logs", "event_type <> 'execution_outcome'"),
    }[step]
    with w.connect() as connection:
        connection.execute(sql.SQL("ALTER TABLE public.{} ADD CONSTRAINT synthetic_finalization_failure CHECK ({}) NOT VALID")
                           .format(sql.Identifier(table), sql.SQL(check)))
    try:
        with pytest.raises(ResponseStorageError):
            w.service.finalize_outcome(w.identity, w.principal, outcome, verification=proof)
        assert w.attempt_row() == ("EXECUTING", None)
        with w.connect() as connection:
            assert connection.execute("""
                SELECT execution_state FROM public.response_actions WHERE action_id=%s
            """, (w.action.action_id,)).fetchone() == ("EXECUTING",)
            assert connection.execute("""
                SELECT count(*) FROM public.response_audit_logs
                WHERE action_id=%s AND event_type='execution_outcome'
            """, (w.action.action_id,)).fetchone() == (0,)
    finally:
        with w.connect() as connection:
            connection.execute(sql.SQL("ALTER TABLE public.{} DROP CONSTRAINT synthetic_finalization_failure")
                               .format(sql.Identifier(table)))
    assert w.service.finalize_outcome(w.identity, w.principal, outcome, verification=proof).state == "SUCCEEDED"


@pytest.mark.parametrize("bound", ["lease", "deadline"])
def test_postgres_dispatch_commits_exact_signed_envelope(execution_world, bound):
    from hashlib import sha256

    from app.response.signed_actions import ActionAuthorizationError, verify_action_envelope

    w = execution_world
    if bound == "deadline":
        with w.connect() as connection:
            deadline = connection.execute("""
                UPDATE public.response_actions SET execution_deadline=clock_timestamp()+interval '30 seconds'
                WHERE action_id=%s RETURNING execution_deadline
            """, (w.identity.action_id,)).fetchone()[0]
    else:
        deadline = w.action.execution_deadline

    attempt = w.reserve(lease_seconds=120 if bound == "deadline" else 35)
    with w.connect() as connection:
        lower = connection.execute("SELECT clock_timestamp()").fetchone()[0]
    wire = w.mark_issued()
    with w.connect() as connection:
        upper = connection.execute("SELECT clock_timestamp()").fetchone()[0]
    verified = verify_action_envelope(
        wire, trusted_keys=w.trusted_keys, expected_device_id=w.device, expected_credential_id=w.issued.credential_id,
        now=upper, protected_targets=ProtectedTargets(),
    )
    with pytest.raises(ActionAuthorizationError):
        verify_action_envelope(
            wire, trusted_keys=w.trusted_keys, expected_device_id=w.device, expected_credential_id=uuid4(),
            now=upper, protected_targets=ProtectedTargets(),
        )
    assert lower <= verified.issued_at <= upper
    assert verified.expires_at == (attempt.lease_expires_at if bound == "lease" else deadline)
    assert verified.execution_deadline == deadline
    assert (verified.action_id, verified.attempt_id, verified.action.device_id, verified.credential_id) == (
        w.identity.action_id, w.identity.attempt_id, w.device, w.issued.credential_id,
    )
    assert verified.action.parameters.model_dump() == w.action.parameters
    assert verified.action.target_key == w.action.target_key
    assert w.authorization_row() == (verified.issued_at, verified.expires_at, sha256(wire).hexdigest())
    assert w.attempt_row() == ("DISPATCHED", None)
    assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.DISPATCHED
    assert action_events(w.connect, w.identity.action_id)[1].count("execution_issued") == 1


def test_postgres_concurrent_dispatch_issues_once_and_cannot_recover_envelope(execution_world):
    from hashlib import sha256

    w = execution_world
    w.reserve()
    results = race(w.mark_issued, w.mark_issued)
    envelopes = [result for result in results if isinstance(result, bytes)]
    assert len(envelopes) == 1 and sum(isinstance(result, ResponseConflict) for result in results) == 1
    assert w.authorization_row()[2] == sha256(envelopes[0]).hexdigest()
    with pytest.raises(ResponseConflict):
        w.mark_issued()
    assert w.attempt_row() == ("DISPATCHED", None)
    assert action_events(w.connect, w.identity.action_id)[1].count("execution_issued") == 1


def test_postgres_dispatch_and_cancellation_serialize(execution_world):
    w = execution_world
    w.reserve()
    dispatched, cancelled = race(
        w.mark_issued, lambda: w.response.cancel(w.identity.action_id, w.admin, reason="Synthetic cancellation"),
    )
    _, events = action_events(w.connect, w.identity.action_id)
    state = w.response.get_action(w.identity.action_id, w.admin).execution_state
    if isinstance(dispatched, bytes):
        assert isinstance(cancelled, ResponseConflict)
        assert state is ExecutionState.DISPATCHED and w.attempt_row() == ("DISPATCHED", None)
        assert "cancelled" not in events and events.count("execution_issued") == 1
    else:
        assert isinstance(dispatched, ResponseConflict) and cancelled.execution_state is ExecutionState.CANCELLED
        assert state is ExecutionState.CANCELLED and w.attempt_row() == ("ABANDONED", "action_cancelled")
        assert w.authorization_row() == (None, None, None)
        assert "execution_issued" not in events and events.count("cancelled") == 1


@pytest.mark.parametrize("change", ["revoke", "replace", "disable", "stale_heartbeat", "incompatible"])
def test_postgres_dispatch_rechecks_changed_readiness(execution_world, change):
    w = execution_world
    w.reserve()
    if change == "revoke":
        w.agents.revoke_credential(w.device, w.issued.credential_id, w.admin)
    elif change == "replace":
        exchange(w.agents, w.device, w.agents.authorize_enrollment(
            w.device, w.admin, replaces=w.issued.credential_id,
        ))
    elif change == "disable":
        with w.connect() as conn:
            conn.execute("UPDATE public.registered_devices SET status='disabled' WHERE device_id=%s", (w.device,))
    elif change == "stale_heartbeat":
        with w.connect() as conn:
            conn.execute("""
                UPDATE public.response_agent_state
                SET first_heartbeat_at = clock_timestamp()-interval '3 minutes',
                    last_heartbeat_at = clock_timestamp()-interval '2 minutes'
                WHERE device_id=%s
            """, (w.device,))
    else:
        report = heartbeat_report("linux").model_copy(update={"reported_capabilities": ("block_ip",)})
        w.agents.heartbeat(w.principal, report)
    denial = ResponseConflict if change in {"stale_heartbeat", "incompatible"} else ResponseForbidden
    with pytest.raises(denial):
        w.mark_issued()
    assert w.attempt_row() == ("RESERVED", None) and w.authorization_row() == (None, None, None)
    assert "execution_issued" not in action_events(w.connect, w.identity.action_id)[1]


def test_postgres_dispatch_rejects_stale_delegated_approval(execution_world):
    w = execution_world
    analyst = w.world[3]
    policy = enable_delegated_policy(w.response, w.admin)
    request = temporary_block(replace(w.request, idempotency_key="delegated-dispatch"))
    action = w.response.create_manual(request, w.admin)
    w.response.approve(action.action_id, analyst, reason="Synthetic approval")
    w.response.queue(action.action_id)
    identity = replace(w.identity, action_id=action.action_id, attempt_id=uuid4())
    w.service.reserve(identity, lease_seconds=60)
    w.response.update_policy(w.admin, policy.settings, expected_revision=policy.revision, reason="Synthetic revision")
    with pytest.raises(ResponseForbidden, match="delegated approval"):
        w.service.dispatch(identity)
    assert w.response.get_action(identity.action_id, w.admin).execution_state is ExecutionState.QUEUED
    assert "execution_issued" not in action_events(w.connect, identity.action_id)[1]


def test_postgres_signing_failure_does_not_record_issuance(execution_world, monkeypatch):
    from app.response import dispatch
    from app.response.signed_actions import ActionAuthorizationError

    w = execution_world
    w.reserve()

    def unavailable(*args, **kwargs):
        raise ActionAuthorizationError("synthetic signing failure")

    with monkeypatch.context() as patch:
        patch.setattr(dispatch, "_sign_action", unavailable)
        with pytest.raises(ActionAuthorizationError, match="synthetic signing failure"):
            w.mark_issued()
    assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.QUEUED
    assert w.attempt_row() == ("RESERVED", None) and w.authorization_row() == (None, None, None)
    assert "execution_issued" not in action_events(w.connect, w.identity.action_id)[1]
    assert isinstance(w.mark_issued(), bytes)


def test_postgres_dispatch_commit_failure_returns_no_envelope_and_rolls_back(execution_world):
    w = execution_world
    w.reserve()
    with w.connect() as conn:
        conn.execute("""
            CREATE FUNCTION public.synthetic_dispatch_commit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE check_violation USING CONSTRAINT = 'synthetic_dispatch_commit_failure';
            END
            $$
        """)
        conn.execute("""
            CREATE CONSTRAINT TRIGGER synthetic_dispatch_commit_failure
            AFTER INSERT ON public.response_audit_logs DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.event_type = 'execution_issued')
            EXECUTE FUNCTION public.synthetic_dispatch_commit_failure()
        """)
    envelopes = []
    try:
        with pytest.raises(ResponseStorageError) as failure:
            envelopes.append(w.mark_issued())
        underlying = failure.value.__context__
        assert isinstance(underlying, psycopg.errors.CheckViolation)
        assert underlying.diag.constraint_name == "synthetic_dispatch_commit_failure"
        assert envelopes == []
        assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.QUEUED
        assert w.attempt_row() == ("RESERVED", None) and w.authorization_row() == (None, None, None)
        assert "execution_issued" not in action_events(w.connect, w.identity.action_id)[1]
    finally:
        with w.connect() as conn:
            conn.execute("DROP TRIGGER synthetic_dispatch_commit_failure ON public.response_audit_logs")
            conn.execute("DROP FUNCTION public.synthetic_dispatch_commit_failure()")
    assert isinstance(w.mark_issued(), bytes)


@pytest.mark.parametrize("failure", ["expiry_during_commit", "database_clock_read_failure"])
def test_postgres_freshness_failure_preserves_committed_issuance(execution_world, monkeypatch, failure):
    from hashlib import sha256

    from app.response import dispatch
    from app.response.execution_persistence import ExecutionRepository

    w = execution_world
    digests = []
    sign = dispatch._sign_action

    def observe_signature(*args, **kwargs):
        wire = sign(*args, **kwargs)
        digests.append(sha256(wire).hexdigest())
        return wire

    monkeypatch.setattr(dispatch, "_sign_action", observe_signature)
    if failure == "expiry_during_commit":
        with w.connect() as conn:
            conn.execute("""
                CREATE FUNCTION public.synthetic_dispatch_commit_delay() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    PERFORM pg_sleep(greatest(extract(epoch FROM authorization_expires_at - clock_timestamp()), 0)
                                     + 0.02)
                    FROM public.response_execution_attempts
                    WHERE action_id = NEW.action_id AND state = 'DISPATCHED';
                    RETURN NEW;
                END
                $$
            """)
            conn.execute("""
                CREATE CONSTRAINT TRIGGER synthetic_dispatch_commit_delay
                AFTER INSERT ON public.response_audit_logs DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN (NEW.event_type = 'execution_issued')
                EXECUTE FUNCTION public.synthetic_dispatch_commit_delay()
            """)
    try:
        reservation = w.reserve(lease_seconds=4 if failure == "expiry_during_commit" else 60)
        if failure == "database_clock_read_failure":
            original_now = ExecutionRepository.now
            clock_reads = []

            def fail_post_commit_read(repo):
                clock_reads.append(len(clock_reads) + 1)
                if len(clock_reads) == 3:
                    repo.cursor.execute("SELECT 1 / 0")
                return original_now(repo)

            monkeypatch.setattr(ExecutionRepository, "now", fail_post_commit_read)
        reason = "expired before return" if failure == "expiry_during_commit" else "freshness could not be established"
        envelopes = []
        with pytest.raises(dispatch.CommittedAuthorizationUnavailable, match=reason):
            envelopes.append(w.mark_issued())
        assert envelopes == [] and len(digests) == 1
        assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.DISPATCHED
        assert w.attempt_row() == ("DISPATCHED", None)
        issued_at, expiry, digest = w.authorization_row()
        assert reservation.created_at <= issued_at < expiry == reservation.lease_expires_at
        assert digest == digests[0]
        assert action_events(w.connect, w.identity.action_id)[1].count("execution_issued") == 1

        with pytest.raises(ResponseConflict, match="issued once"):
            w.mark_issued()
        assert len(digests) == 1
        if failure == "expiry_during_commit":
            unresolved = w.service.expire_lease(w.identity.action_id, w.identity.attempt_id)
            assert unresolved.state == "UNKNOWN" and unresolved.authorization_digest == digest
            with pytest.raises(ResponseConflict):
                w.service.reserve(replace(w.identity, attempt_id=uuid4()), lease_seconds=60)
    finally:
        if failure == "expiry_during_commit":
            with w.connect() as conn:
                conn.execute("DROP TRIGGER synthetic_dispatch_commit_delay ON public.response_audit_logs")
                conn.execute("DROP FUNCTION public.synthetic_dispatch_commit_delay()")



def test_postgres_worker_bounded_discovery_and_authoritative_queueing(world):
    from app.workers.response_worker import ResponseWorker, WorkerSettings, WorkLane

    service, request, admin, _, connect = world
    actions = [service.create_manual(replace(request, idempotency_key=f"worker-{index}"), admin,
                                     directly_authorized=True) for index in range(3)]
    invalid = actions[0]
    with connect() as conn:
        conn.execute("UPDATE public.response_approvals SET decision='rejected' WHERE action_id=%s", (invalid.action_id,))
        for offset, action in enumerate(actions):
            conn.execute("""
                UPDATE public.response_actions SET execution_deadline=clock_timestamp()+(%s * interval '1 second')
                WHERE action_id=%s
            """, (20 + offset, action.action_id))
    job = ResponseWorker(WorkerSettings(batch_size=1), connect=connect)
    first, = job._discover(WorkLane.QUEUE)
    assert first.action_id == actions[1].action_id
    job.process_cycle()
    second, = job._discover(WorkLane.QUEUE)
    assert second.action_id == actions[2].action_id and first.position < second.position
    job.process_cycle()
    restarted = ResponseWorker(WorkerSettings(batch_size=100), connect=connect)
    restarted.process_cycle()
    for action in actions[1:]:
        assert service.get_action(action.action_id, admin).execution_state is ExecutionState.QUEUED
        assert action_events(connect, action.action_id)[1].count("queued") == 1
    assert service.get_action(invalid.action_id, admin).execution_state is ExecutionState.APPROVED
    assert "queued" not in action_events(connect, invalid.action_id)[1]


def test_postgres_worker_defers_policy_denial_and_advances_past_the_record(world):
    from app.response.policy import PolicySettings
    from app.workers.response_worker import ResponseWorker, WorkerSettings, WorkLane

    service, request, admin, _, connect = world
    denied = service.create_manual(temporary_block(request), admin, directly_authorized=True)
    allowed = service.create_manual(replace(request, idempotency_key="later"), admin, directly_authorized=True)
    with connect() as conn:
        for offset, action in enumerate((denied, allowed)):
            conn.execute("""
                UPDATE public.response_actions SET execution_deadline=clock_timestamp()+(%s * interval '1 second')
                WHERE action_id=%s
            """, (20 + offset, action.action_id))
    previous = service.get_policy(admin)
    restricted = PolicySettings.from_document(previous.settings.model_dump(mode="json") | {
        "allowed_actions": ["scan_endpoint"], "analyst_allowed_actions": [],
    })
    updated = service.update_policy(admin, restricted, expected_revision=previous.revision, reason="Synthetic policy")
    try:
        job = ResponseWorker(WorkerSettings(batch_size=1), connect=connect)
        assert job._discover(WorkLane.QUEUE)[0].action_id == denied.action_id
        assert job.process_cycle().deferred >= 1
        assert job._discover(WorkLane.QUEUE)[0].action_id == allowed.action_id
        assert job.process_cycle().queued == 1
        assert service.get_action(denied.action_id, admin).execution_state is ExecutionState.APPROVED
        assert service.get_action(allowed.action_id, admin).execution_state is ExecutionState.QUEUED
    finally:
        service.update_policy(admin, previous.settings, expected_revision=updated.revision, reason="Restore fixture policy")


def test_postgres_overlapping_worker_cycles_are_restart_safe(world, monkeypatch):
    from app.workers.response_worker import ResponseWorker, WorkerSettings

    service, request, admin, _, connect = world
    action = service.create_manual(request, admin, directly_authorized=True)
    jobs = [ResponseWorker(WorkerSettings(batch_size=100), connect=connect) for _ in range(2)]
    ready = Barrier(2)

    def sync_queue(queue):
        def advance(identifier):
            if identifier == action.action_id:
                ready.wait(timeout=6)
            return queue(identifier)
        return advance

    for job in jobs:
        monkeypatch.setattr(job._service, "queue", sync_queue(job._service.queue))
    results = race(*(job.process_cycle for job in jobs))
    assert sum(result.deferred for result in results) >= 1
    assert service.get_action(action.action_id, admin).execution_state is ExecutionState.QUEUED
    assert action_events(connect, action.action_id)[1].count("queued") == 1
    ResponseWorker(connect=connect).process_cycle()
    assert action_events(connect, action.action_id)[1].count("queued") == 1


def test_postgres_worker_expires_actions_and_reconciles_attempts(execution_world):
    from app.workers.response_worker import ResponseWorker, WorkerSettings, WorkLane

    w = execution_world
    issued_reservation = w.reserve(lease_seconds=4)
    wire = w.mark_issued()

    def add_reserved(key):
        approved = w.response.create_manual(replace(w.request, idempotency_key=key), w.admin, directly_authorized=True)
        action = w.response.queue(approved.action_id)
        identity = replace(w.identity, action_id=action.action_id, attempt_id=uuid4())
        w.service.reserve(identity, lease_seconds=60)
        return identity

    expired_action = add_reserved("worker-action-expiry")
    expired_lease = add_reserved("worker-lease-expiry")
    with w.connect() as conn:
        conn.execute("UPDATE public.response_actions SET execution_deadline=clock_timestamp() WHERE action_id=%s",
                     (expired_action.action_id,))
        conn.execute("UPDATE public.response_execution_attempts SET lease_expires_at=clock_timestamp() WHERE attempt_id=%s",
                     (expired_lease.attempt_id,))
        wait = conn.execute("SELECT extract(epoch FROM %s - clock_timestamp())",
                            (issued_reservation.lease_expires_at,)).fetchone()[0]
    if wait > 0:
        sleep(float(wait) + 0.03)
    job = ResponseWorker(WorkerSettings(batch_size=100), connect=w.connect)
    job.process_cycle()
    assert w.response.get_action(expired_action.action_id, w.admin).execution_state is ExecutionState.EXPIRED
    assert w.response.get_action(expired_lease.action_id, w.admin).execution_state is ExecutionState.QUEUED
    assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.UNKNOWN
    with w.connect() as conn:
        for identity, state, outcome in (
            (expired_action, "ABANDONED", "action_expired"),
            (expired_lease, "ABANDONED", "lease_expired"),
            (w.identity, "UNKNOWN", "lease_expired"),
        ):
            assert conn.execute("""
                SELECT state, outcome_code FROM public.response_execution_attempts WHERE attempt_id=%s
            """, (identity.attempt_id,)).fetchone() == (state, outcome)
    from hashlib import sha256
    assert w.authorization_row()[2] == sha256(wire).hexdigest()
    assert w.identity.attempt_id not in [row.attempt_id for row in job._discover(WorkLane.LEASE_EXPIRY)]
    with pytest.raises(ResponseConflict):
        w.service.reserve(replace(w.identity, attempt_id=uuid4()), lease_seconds=60)
    job.process_cycle()
    for identity, event in (
        (expired_action, "expired"), (expired_lease, "execution_reservation_expired"),
        (w.identity, "execution_lease_uncertain"),
    ):
        assert action_events(w.connect, identity.action_id)[1].count(event) == 1


def test_postgres_worker_loop_resumes_expired_lease_after_stop(execution_world):
    from app.workers.response_worker import ResponseWorker, WorkerSettings

    w = execution_world
    reservation = w.reserve(lease_seconds=8)
    w.mark_issued()
    settings = WorkerSettings(poll_seconds=0.1)

    def run_until(pool, predicate):
        stop = Event()
        worker = ResponseWorker(settings, connect=w.connect)
        future = pool.submit(worker.run, stop)
        try:
            deadline = monotonic() + 6
            while not predicate() and monotonic() < deadline:
                sleep(0.05)
            assert predicate()
            assert not future.done()
        finally:
            stop.set()
            future.result(timeout=6)

    with ThreadPoolExecutor(max_workers=1) as pool:
        approved = w.response.create_manual(replace(w.request, idempotency_key="worker-loop-start"), w.admin,
                                           directly_authorized=True)
        run_until(pool, lambda: w.response.get_action(approved.action_id, w.admin).execution_state is ExecutionState.QUEUED)
        assert w.attempt_row() == ("DISPATCHED", None)
        with w.connect() as connection:
            remaining = connection.execute("SELECT extract(epoch FROM %s - clock_timestamp())",
                                           (reservation.lease_expires_at,)).fetchone()[0]
        if remaining > 0:
            sleep(float(remaining) + 0.05)
        assert w.attempt_row() == ("DISPATCHED", None)
        run_until(pool, lambda: w.attempt_row() == ("UNKNOWN", "lease_expired"))

    events = action_events(w.connect, w.identity.action_id)[1]
    assert events.count("execution_lease_uncertain") == 1
    assert w.response.get_action(w.identity.action_id, w.admin).execution_state is ExecutionState.UNKNOWN


def test_postgres_worker_contends_safely_with_cancellation_and_issuance(execution_world):
    from app.workers.response_worker import ResponseWorker, WorkerSettings

    w = execution_world
    w.reserve()
    with w.connect() as conn:
        conn.execute("UPDATE public.response_execution_attempts SET lease_expires_at=clock_timestamp() WHERE attempt_id=%s",
                     (w.identity.attempt_id,))
    approved = w.response.create_manual(
        replace(w.request, idempotency_key="worker-cancel"), w.admin, directly_authorized=True,
    )
    job = ResponseWorker(WorkerSettings(batch_size=100), connect=w.connect)
    _, cancelled, issued = race(
        job.process_cycle,
        lambda: w.response.cancel(approved.action_id, w.admin, reason="Synthetic cancel"),
        w.mark_issued,
    )
    assert cancelled.execution_state is ExecutionState.CANCELLED
    assert isinstance(issued, ResponseConflict)
    assert w.attempt_row() == ("ABANDONED", "lease_expired") and w.authorization_row() == (None, None, None)
    events = action_events(w.connect, approved.action_id)[1]
    assert events.count("cancelled") == 1 and events.count("queued") <= 1


@pytest.mark.parametrize("lane", ["queue", "expiry", "lease"])
def test_postgres_worker_rolls_back_failed_audit_and_continues(execution_world, lane):
    from psycopg import sql

    from app.workers.response_worker import ResponseWorker, WorkerSettings

    w = execution_world
    approved = w.response.create_manual(
        replace(w.request, idempotency_key="worker-independent"), w.admin, directly_authorized=True,
    )
    if lane == "queue":
        target = w.response.create_manual(
            replace(w.request, idempotency_key="worker-fail"), w.admin, directly_authorized=True,
        )
        action_id, event, state = target.action_id, "queued", ExecutionState.APPROVED
    else:
        w.reserve()
        action_id, state = w.identity.action_id, ExecutionState.QUEUED
        event = "expired" if lane == "expiry" else "execution_reservation_expired"
        with w.connect() as conn:
            if lane == "expiry":
                conn.execute("UPDATE public.response_actions SET execution_deadline=clock_timestamp() WHERE action_id=%s",
                             (action_id,))
            else:
                conn.execute("""
                    UPDATE public.response_execution_attempts SET lease_expires_at=clock_timestamp() WHERE attempt_id=%s
                """, (w.identity.attempt_id,))
    with w.connect() as conn:
        conn.execute(sql.SQL("""
            ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_worker_audit_failure
            CHECK (action_id <> {} OR event_type <> {}) NOT VALID
        """).format(sql.Literal(action_id), sql.Literal(event)))
    try:
        result = ResponseWorker(WorkerSettings(batch_size=100), connect=w.connect).process_cycle()
        assert result.storage_failures >= 1
        assert w.response.get_action(action_id, w.admin).execution_state is state
        assert event not in action_events(w.connect, action_id)[1]
        assert w.response.get_action(approved.action_id, w.admin).execution_state is ExecutionState.QUEUED
        if lane != "queue":
            assert w.attempt_row() == ("RESERVED", None)
    finally:
        with w.connect() as conn:
            conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_worker_audit_failure")

    ResponseWorker(WorkerSettings(batch_size=100), connect=w.connect).process_cycle()
    assert action_events(w.connect, action_id)[1].count(event) == 1
    if lane != "queue":
        assert w.attempt_row() == ("ABANDONED", "action_expired" if lane == "expiry" else "lease_expired")



def test_postgres_worker_finishes_full_sweep_and_recovers_failed_expiry(world, monkeypatch):
    from psycopg import sql

    from app.workers import response_worker as worker

    service, request, admin, _, connect = world

    def new_pending(key):
        return service.create_manual(replace(request, idempotency_key=key), admin).action_id

    initial = sorted(new_pending(f"sweep-existing-{index}") for index in range(13))
    failed = initial[0]
    with connect() as conn:
        # All original candidates share a deadline and must paginate by UUID.
        conn.execute("""
            UPDATE public.response_actions
            SET created_at='2000-01-01T00:00:00Z', execution_deadline='2000-01-02T00:00:00Z'
            WHERE action_id=ANY(%s)
        """, (initial,))
        conn.execute(sql.SQL("""
            ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_worker_sweep_failure
            CHECK (action_id <> {} OR event_type <> 'expired') NOT VALID
        """).format(sql.Literal(failed)))

    opened = []
    def injected():
        conn = connect()
        opened.append(conn)
        return conn

    def prohibit_default(*args, **kwargs):
        pytest.fail("worker unexpectedly used a built-in connection path")

    monkeypatch.setattr(worker, "open_postgres", prohibit_default)
    job = worker.ResponseWorker(worker.WorkerSettings(batch_size=1), connect=injected)
    lane = worker.WorkLane.ACTION_EXPIRY
    try:
        result = job.process_cycle()
        assert result.storage_failures == 1
        assert len(opened) == 4 and all(conn.closed for conn in opened)
        cutoff = job._cutoffs[lane]
    finally:
        with connect() as conn:
            conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_worker_sweep_failure")

    late = []
    def add_arrival(index):
        identifier = new_pending(f"sweep-arrival-{index}")
        with connect() as conn:
            conn.execute("""
                UPDATE public.response_actions SET execution_deadline=clock_timestamp() WHERE action_id=%s
            """, (identifier,))
            created_at = conn.execute("""
                SELECT created_at FROM public.response_actions WHERE action_id=%s
            """, (identifier,)).fetchone()[0]
            assert created_at >= cutoff
        late.append(identifier)

    for index, identifier in enumerate(initial[1:]):
        add_arrival(index)
        assert job.process_cycle().expired_actions == 1
        assert job._positions[lane][1] == identifier and job._cutoffs[lane] == cutoff
    assert service.get_action(failed, admin).execution_state is ExecutionState.PENDING_APPROVAL
    assert all(service.get_action(identifier, admin).execution_state is ExecutionState.PENDING_APPROVAL
               for identifier in late)

    # Sustained arrivals cannot keep the original sweep open after its finite workset.
    for index in range(12, 24):
        add_arrival(index)
        job.process_cycle()
        if service.get_action(failed, admin).execution_state is ExecutionState.EXPIRED:
            break
    assert service.get_action(failed, admin).execution_state is ExecutionState.EXPIRED
    assert all(action_events(connect, identifier)[1].count("expired") == 1 for identifier in initial)
    for _ in range(3):
        job.process_cycle()
    assert service.get_action(late[0], admin).execution_state is ExecutionState.EXPIRED
    assert all(conn.closed for conn in opened)



_AGENT_API = "/api/v1/response/agent"
_AGENT_POLL = _AGENT_API + "/poll"


@pytest.fixture
def agent_communication_world(execution_world, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api.routes import response_agents as routes
    from app.main import app
    from app.response import agent_service
    from app.response.dispatch import ResponseDispatchService

    w = execution_world
    dispatch = ResponseDispatchService(connect=w.connect, signing_key=w.signing_key)
    monkeypatch.setattr(routes, "enforce_response_agent_communication_source_limit", lambda *_: None)
    monkeypatch.setattr(agent_service, "enforce_response_agent_communication_credential_limit", lambda *_: None)
    monkeypatch.setattr(app, "dependency_overrides", {
        routes.get_agent_service: lambda: w.agents,
        routes.get_poll_service: lambda: dispatch,
        routes.get_execution_service: lambda: dispatch,
    })
    w.api_dispatch = dispatch
    w.client = TestClient(app)
    w.headers = {"Authorization": "Bearer " + w.issued.credential}
    return w


def test_postgres_agent_communication_binds_wire_ack_and_results(agent_communication_world):
    from hashlib import sha256

    from app.response.signed_actions import verify_action_envelope

    w = agent_communication_world
    issued = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
    assert issued.status_code == 200 and issued.headers["cache-control"] == "no-store"
    with w.connect() as conn:
        now = conn.execute("SELECT clock_timestamp()").fetchone()[0]
        persisted = conn.execute("""
            SELECT device_id, credential_id, state, authorization_digest, authorization_expires_at, owner_id
            FROM public.response_execution_attempts WHERE action_id=%s
        """, (w.action.action_id,)).fetchone()
    proof = verify_action_envelope(
        issued.content, trusted_keys=w.trusted_keys, expected_device_id=w.device,
        expected_credential_id=w.issued.credential_id, now=now, protected_targets=ProtectedTargets(),
    )
    assert proof.action_id == w.action.action_id
    assert persisted[:5] == (
        w.device, w.issued.credential_id, "DISPATCHED", sha256(issued.content).hexdigest(), proof.expires_at,
    )
    assert persisted[-1].int and str(persisted[-1]) not in issued.text
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204
    body = {"attempt_id": str(proof.attempt_id)}
    url = f"{_AGENT_API}/actions/{w.action.action_id}"
    assert w.client.post(f"{_AGENT_API}/actions/{uuid4()}/ack", json=body, headers=w.headers).status_code == 404
    assert w.client.post(url + "/ack", json={"attempt_id": str(uuid4())}, headers=w.headers).status_code == 404

    for _ in range(2):
        response = w.client.post(url + "/ack", json=body, headers=w.headers)
        assert response.status_code == 200 and response.json()["state"] == "EXECUTING"
    response = w.client.post(url + "/result", json=body | {"outcome": "execution_failed"}, headers=w.headers)
    assert response.status_code == 200 and response.json() == body | {"state": "EXECUTING", "outcome_verified": False}
    response = w.client.post(url + "/result", json=body | {"outcome": "inconclusive"}, headers=w.headers)
    assert response.status_code == 200 and response.json() == body | {"state": "UNKNOWN", "outcome_verified": False}
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204
    _, audits = action_events(w.connect, w.action.action_id)
    assert audits.count("execution_acknowledged") == 1 and audits.count("execution_outcome") == 1
    assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.UNKNOWN


def test_postgres_process_exit_commits_exact_signed_confirmation(agent_communication_world, monkeypatch):
    from hashlib import sha256
    from types import SimpleNamespace

    from app.api.routes.response_agents import get_execution_service
    from app.response.domain import ActionType
    from app.response.lab_scan_evidence import LabScanExecutionService
    from app.response.primary_completion import PRIMARY_COMPLETION_HEADER, verify_primary_completion
    from app.response.process_receipt import ProcessExitObservation, sign_process_exit
    from test_response_execution import ephemeral_dispatch_key

    w = agent_communication_world
    with w.connect() as conn:
        started = conn.execute("SELECT clock_timestamp() - interval '2 minutes'").fetchone()[0]
    executable = "/opt/disposable/fixture"
    request = replace(w.request, action_type=ActionType.KILL_PROCESS, idempotency_key="process-confirmation",
                      parameters={"pid": 1932, "started_at": started.isoformat(), "executable": executable})
    action = w.response.create_manual(request, w.admin, directly_authorized=True)
    w.response.queue(action.action_id)
    w.agents.heartbeat(w.principal, heartbeat_report("linux").model_copy(update={"reported_capabilities": ("kill_process",)}))
    identity = replace(w.identity, action_id=action.action_id, attempt_id=uuid4())
    w.api_dispatch.reserve(identity, lease_seconds=60)
    wire = w.api_dispatch.dispatch(identity)
    digest = sha256(wire).hexdigest()
    observer, observer_trust = ephemeral_dispatch_key()
    service = LabScanExecutionService.live_process(scope=(identity.action_id, identity.device_id, identity.credential_id),
        authorization_trust=w.trusted_keys, observer_trust=observer_trust, observer_key_id=observer.key_id,
        read_envelope=lambda attempt: wire if attempt == identity.attempt_id else None,
        completion_signer=w.signing_key, connect=w.connect)
    monkeypatch.setitem(w.client.app.dependency_overrides, get_execution_service, lambda: service)
    endpoint = f"{_AGENT_API}/actions/{action.action_id}"
    body = {"attempt_id": str(identity.attempt_id)}
    assert w.client.post(endpoint + "/ack", json=body, headers=w.headers).status_code == 200
    with w.connect() as conn:
        exited = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    facts = ProcessExitObservation(identity.attempt_id, digest, 1932, started, executable, exited)
    good = sign_process_exit(facts, observer)
    report = body | {"outcome": "postcondition_verified", "observer_receipt": good.decode("ascii")}
    recover = report | {"observer_confirmation_only": True}
    assert w.client.post(endpoint + "/result", json=recover, headers=w.headers).status_code == 409
    forged = sign_process_exit(facts, w.signing_key).decode("ascii")
    assert w.client.post(endpoint + "/result", json=report | {"observer_receipt": forged}, headers=w.headers).status_code == 403
    result = w.client.post(endpoint + "/result", json=report, headers=w.headers)
    assert result.status_code == 200 and result.json() == body | {"state": "SUCCEEDED", "outcome_verified": True}
    completion = result.headers[PRIMARY_COMPLETION_HEADER].encode("ascii")
    replay = w.client.post(endpoint + "/result", json=recover, headers=w.headers)
    assert replay.status_code == 200 and replay.headers[PRIMARY_COMPLETION_HEADER].encode("ascii") == completion
    verify_primary_completion(completion, w.trusted_keys, authorization=SimpleNamespace(action_id=identity.action_id,
        attempt_id=identity.attempt_id, credential_id=identity.credential_id, action=SimpleNamespace(device_id=identity.device_id)),
        authorization_digest=digest, receipt_digest=sha256(good).hexdigest())
    changed = sign_process_exit(replace(facts, exited_at=exited - timedelta(microseconds=1)), observer).decode("ascii")
    assert w.client.post(endpoint + "/result", json=recover | {"observer_receipt": changed}, headers=w.headers).status_code == 409
    _, audit = action_events(w.connect, action.action_id)
    assert audit.count("execution_outcome") == audit.count("execution_process_exit_verified") == 1


@pytest.mark.parametrize("name", ["lock_user", "sinkhole_domain"])
def test_postgres_restriction_and_restoration_require_independent_readback(agent_communication_world, operator_api,
                                                                       monkeypatch, name):
    from hashlib import sha256

    from app.api.routes.response_agents import get_execution_service
    from app.response.defender_timing import RESTRICTION_ACK_HEADER, parse_signed_restriction_acknowledgement
    from app.response.domain import ActionType
    from app.response.execution import OutcomeBinding
    from app.response.execution_persistence import OutcomeCode
    from app.response.lab_scan_evidence import LabScanExecutionService
    from app.response.primary_completion import PRIMARY_COMPLETION_HEADER
    from app.response.restriction_evidence import (
        RestrictionReadback, observe_restriction_ownership, observe_restriction_restoration, sign_restriction_outcome,
    )
    from app.response.reversal_exchange import OperatorReversalScope, ReversalExchangeService
    from app.response.reversal_protocol import domain_effect_digest, read_reversal_authorization
    from app.response.signed_actions import verify_action_envelope
    from test_response_execution import ephemeral_dispatch_key

    w = agent_communication_world
    kind, domain = ActionType(name), name == "sinkhole_domain"
    params = ({"domain": "fixture.test", "profile": "pilot-hosts"} if domain else
              {"account_id": "uid:1550", "restriction": "pilot-account"})
    original = w.response.create_manual(replace(w.request, action_type=kind, parameters=params,
        duration_seconds=120, idempotency_key=f"scoped-{name}"), w.admin, directly_authorized=True)
    w.response.queue(original.action_id)
    w.agents.heartbeat(w.principal, heartbeat_report("linux").model_copy(update={"reported_capabilities": (name,)}))
    identity = replace(w.identity, action_id=original.action_id, attempt_id=uuid4())
    w.api_dispatch.reserve(identity, lease_seconds=60)
    wire = w.api_dispatch.dispatch(identity)

    def clock():
        with w.connect() as connection:
            return connection.execute("SELECT clock_timestamp()").fetchone()[0]

    before = RestrictionReadback(clock(), original.target_key, False, "c" * 64, "d" * 64,
                                 addresses=("192.0.2.20",) if domain else None)
    signed = verify_action_envelope(wire, trusted_keys=w.trusted_keys, expected_device_id=w.device,
        expected_credential_id=w.issued.credential_id, now=before.captured_at, protected_targets=ProtectedTargets())
    digest = sha256(wire).hexdigest()
    owned = domain_effect_digest(signed, digest) if domain else "e" * 64
    observer, observer_trust = ephemeral_dispatch_key()
    service = LabScanExecutionService.live_restriction(action_type=kind, scope=(original.action_id, w.device, w.issued.credential_id),
        authorization_trust=w.trusted_keys, observer_trust=observer_trust, observer_key_id=observer.key_id,
        read_envelope=lambda attempt: wire if attempt == identity.attempt_id else None,
        completion_signer=w.signing_key, protected_start=True, connect=w.connect)
    monkeypatch.setitem(w.client.app.dependency_overrides, get_execution_service, lambda: service)
    purl = f"{_AGENT_API}/actions/{original.action_id}"
    body = {"attempt_id": str(identity.attempt_id)}
    assert w.client.post(purl + "/ack", json=body, headers=w.headers).status_code == 403
    nonce = "f" * 32
    reply = w.client.post(purl + "/ack", json=body | {"restriction_nonce": nonce}, headers=w.headers)
    assert reply.status_code == 200
    permit = parse_signed_restriction_acknowledgement(reply.headers[RESTRICTION_ACK_HEADER], w.trusted_keys)
    assert permit.nonce == nonce and permit.matches(signed, wire)
    with w.connect() as connection:
        acknowledged = connection.execute("SELECT acknowledged_at FROM public.response_execution_attempts WHERE attempt_id=%s",
                                          (identity.attempt_id,)).fetchone()[0]
    applied = RestrictionReadback(clock(), original.target_key, True, "f" * 64, before.controls_digest, owned,
                                 identity.attempt_id, ("127.0.0.1", "::1") if domain else None)
    initial = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, digest, signed.issued_at, signed.expires_at, acknowledged)
    secret_scope = {"authorization_trust": w.trusted_keys, "observer_key": observer}
    receipt = sign_restriction_outcome(initial, wire, before, applied, **secret_scope)
    data = body | {"outcome": "postcondition_verified", "observer_receipt": receipt.decode("ascii")}
    rejected = w.client.post(purl + "/result", json=data | {"observer_confirmation_only": True}, headers=w.headers)
    assert rejected.status_code == 409
    accepted = w.client.post(purl + "/result", json=data, headers=w.headers)
    assert accepted.status_code == 200 and accepted.json()["outcome_verified"] is True
    completion = accepted.headers[PRIMARY_COMPLETION_HEADER].encode("ascii")
    with w.connect() as connection:
        completed = connection.execute("SELECT completed_at FROM public.response_execution_attempts WHERE attempt_id=%s",
                                       (identity.attempt_id,)).fetchone()[0]
    journal = uuid4()

    def current_ownership(binding):
        at = clock()
        return observe_restriction_ownership(binding, initial, wire, receipt, completion, completed,
            replace(applied, captured_at=at), observer_trust=observer_trust, now=at, **secret_scope)

    reversal_type = ActionType.UNSINKHOLE_DOMAIN if domain else ActionType.UNLOCK_USER
    exchange_service = ReversalExchangeService(device_id=w.device, connect=w.connect, signing_key=w.signing_key,
        ownership_verifier=current_ownership, authorization_trust=w.trusted_keys, observer_trust=observer_trust,
        observer_key_id=observer.key_id, operator_actions=frozenset({reversal_type}),
        operator_scope_reader=lambda *_: OperatorReversalScope(w.issued.credential_id, journal, owned))
    monkeypatch.setattr(operator_api.app.state, "response_reversal_exchange", exchange_service, raising=False)
    monkeypatch.setattr(w.client.app.state, "response_reversal_exchange", exchange_service, raising=False)
    requested = operator_api.send("admin", "POST", f"/actions/{original.action_id}/attempts/{identity.attempt_id}/reversal",
                                  json={"reason": "Restore the disposable baseline"})
    assert requested.status_code == 201 and requested.json()["action_type"] == reversal_type.value
    offer = w.client.post(_AGENT_POLL, json={"reversal_journal_id": str(journal)}, headers=w.headers)
    assert offer.status_code == 200
    reversal_id, reversal_attempt = requested.json()["action_id"], requested.json()["attempt_id"]
    rurl = f"{_AGENT_API}/actions/{reversal_id}"
    grant_reply = w.client.post(rurl + "/ack", headers=w.headers,
        json={"attempt_id": reversal_attempt, "reversal_offer_digest": sha256(offer.content).hexdigest()})
    assert grant_reply.status_code == 200
    grant = read_reversal_authorization(grant_reply.content, w.trusted_keys)
    owned_now = replace(applied, captured_at=clock())
    restored = replace(before, captured_at=clock())
    final_receipt = observe_restriction_restoration(grant_reply.content, initial, wire, receipt, completion, completed,
        owned_now, restored, observer_trust=observer_trust, now=restored.captured_at, **secret_scope)
    final = w.client.post(rurl + "/result", json={"attempt_id": reversal_attempt, "outcome": "postcondition_verified",
        "reversal_receipt": final_receipt.decode("ascii")}, headers=w.headers)
    assert final.status_code == 200 and final.json()["state"] == "SUCCEEDED"
    assert grant.original_attempt_id == identity.attempt_id and grant.owned_effect_digest == owned
    assert w.response.get_action(original.action_id, w.admin).execution_state is ExecutionState.SUCCEEDED


def test_postgres_unimplemented_host_isolation_cannot_reserve_or_dispatch(agent_communication_world):
    from app.response.domain import ActionType

    w = agent_communication_world
    original = w.response.create_manual(replace(w.request, action_type=ActionType.ISOLATE_HOST,
        parameters={"profile": "pilot-isolation"}, duration_seconds=60,
        idempotency_key="blocked-host-isolation"), w.admin, directly_authorized=True)
    w.response.queue(original.action_id)
    w.agents.heartbeat(w.principal, heartbeat_report("linux").model_copy(update={"reported_capabilities": ("isolate_host",)}))
    identity = replace(w.identity, action_id=original.action_id, attempt_id=uuid4())
    with pytest.raises(ResponseForbidden, match="recovery path"):
        w.api_dispatch.reserve(identity, lease_seconds=60)
    assert w.client.post(_AGENT_POLL, headers=w.headers, json={}).status_code == 204
    with w.connect() as connection:
        assert connection.execute("SELECT count(*) FROM public.response_execution_attempts WHERE action_id=%s",
                                  (original.action_id,)).fetchone() == (0,)


@pytest.mark.parametrize("different_actions", [False, True])
def test_postgres_concurrent_agent_polls_serialize_per_device(agent_communication_world, monkeypatch, different_actions):
    w = agent_communication_world
    second = w.response.create_manual(
        replace(w.request, idempotency_key="poll-competitor"), w.admin, directly_authorized=True,
    )
    w.response.queue(second.action_id)
    from app.api.routes.response_agents import _format_cursor
    from app.response.execution_persistence import PollCursor

    with w.connect() as conn:
        cutoff = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    after_first = _format_cursor(PollCursor(cutoff, w.action.created_at, w.action.action_id))
    both = Barrier(2)
    original = w.api_dispatch._issue_on_poll
    actions = []

    def synchronized(principal, action_id):
        actions.append(action_id)
        if len(actions) <= 2:
            both.wait(timeout=8)
        return original(principal, action_id)

    monkeypatch.setattr(w.api_dispatch, "_issue_on_poll", synchronized)
    payloads = [{}, {"cursor": after_first} if different_actions else {}]
    with ThreadPoolExecutor(max_workers=2) as callers:
        futures = [callers.submit(w.client.post, _AGENT_POLL, json=body, headers=w.headers) for body in payloads]
        responses = [future.result(timeout=15) for future in futures]
    assert sorted(response.status_code for response in responses) == [200, 204]
    assert len(set(actions[:2])) == (2 if different_actions else 1)
    with w.connect() as conn:
        assert conn.execute("""
            SELECT state, count(*) FROM public.response_execution_attempts WHERE device_id=%s GROUP BY state
        """, (w.device,)).fetchall() == [("DISPATCHED", 1)]
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204


@pytest.mark.parametrize("phase", ["before_issuance", "after_commit"])
def test_postgres_agent_poll_revalidates_replaced_credential(agent_communication_world, monkeypatch, phase):
    w = agent_communication_world
    ready, proceed = Event(), Event()
    method = "_issue_on_poll" if phase == "before_issuance" else "_require_fresh_authorization"
    original = getattr(w.api_dispatch, method)

    def pause(*args, **kwargs):
        ready.set()
        assert proceed.wait(timeout=8)
        return original(*args, **kwargs)

    monkeypatch.setattr(w.api_dispatch, method, pause)
    with ThreadPoolExecutor(max_workers=1) as caller:
        future = caller.submit(w.client.post, _AGENT_POLL, json={}, headers=w.headers)
        try:
            assert ready.wait(timeout=8)
            replacement = exchange(w.agents, w.device, w.agents.authorize_enrollment(
                w.device, w.admin, replaces=w.issued.credential_id,
            ))
        finally:
            proceed.set()
        response = future.result(timeout=12)
    if phase == "before_issuance":
        assert response.status_code == 403
        assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.QUEUED
        assert "execution_issued" not in action_events(w.connect, w.action.action_id)[1]
    else:
        assert response.status_code == 503 and response.json()["detail"]["code"] == "authorization_committed_unavailable"
        assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.DISPATCHED
        assert w.client.post(_AGENT_POLL, json={}, headers={"Authorization": "Bearer " + replacement.credential}).status_code == 204
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 401
    assert "signature" not in response.text


def test_postgres_agent_cross_device_and_revoked_credential_cannot_report(agent_communication_world):
    w = agent_communication_world
    payload = w.client.post(_AGENT_POLL, json={}, headers=w.headers).json()["payload"]
    other = uuid4()
    with w.connect() as conn:
        conn.execute("""
            INSERT INTO public.registered_devices(device_id, hostname, platform, status)
            VALUES (%s,'synthetic other','linux','active')
        """, (other,))
    another = exchange(w.agents, other, w.agents.authorize_enrollment(other, w.admin))
    body = {"attempt_id": payload["attempt_id"]}
    other_headers = {"Authorization": "Bearer " + another.credential}
    base = f"{_AGENT_API}/actions/{payload['action_id']}"
    assert w.client.post(base + "/ack", json=body, headers=other_headers).status_code == 404
    assert w.client.post(_AGENT_POLL, json={}, headers=other_headers).status_code == 204
    w.agents.revoke_credential(w.device, w.issued.credential_id, w.admin)
    assert w.client.post(base + "/result", json=body | {"outcome": "inconclusive"}, headers=w.headers).status_code == 401
    assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.DISPATCHED


@pytest.mark.parametrize("operation", ["poll", "ack", "result"])
def test_postgres_agent_communication_rolls_back_audit_failure(agent_communication_world, operation):
    from psycopg import sql

    w = agent_communication_world
    if operation == "poll":
        path, body, before, event = _AGENT_POLL, {}, ExecutionState.QUEUED, "execution_issued"
    else:
        wire = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
        assert wire.status_code == 200
        payload = wire.json()["payload"]
        body = {"attempt_id": payload["attempt_id"]}
        base = f"{_AGENT_API}/actions/{payload['action_id']}"
        path = base + "/" + operation
        before, event = ExecutionState.DISPATCHED, "execution_acknowledged"
        if operation == "result":
            assert w.client.post(base + "/ack", json=body, headers=w.headers).status_code == 200
            body["outcome"] = "inconclusive"
            before, event = ExecutionState.EXECUTING, "execution_outcome"
    with w.connect() as conn:
        conn.execute(sql.SQL("""
            ALTER TABLE public.response_audit_logs ADD CONSTRAINT synthetic_communication_failure
            CHECK (event_type <> {}) NOT VALID
        """).format(sql.Literal(event)))
    try:
        response = w.client.post(path, json=body, headers=w.headers)
        assert response.status_code == 503 and "signature" not in response.text
        assert w.response.get_action(w.action.action_id, w.admin).execution_state is before
        _, events = action_events(w.connect, w.action.action_id)
        assert event not in events
        if operation == "poll":
            assert "execution_reserved" not in events
        with w.connect() as conn:
            rows = conn.execute("""
                SELECT state FROM public.response_execution_attempts WHERE action_id=%s
            """, (w.action.action_id,)).fetchall()
        assert rows == ([] if operation == "poll" else [(before.value,)])
    finally:
        with w.connect() as conn:
            conn.execute("ALTER TABLE public.response_audit_logs DROP CONSTRAINT synthetic_communication_failure")
    assert w.client.post(path, json=body, headers=w.headers).status_code == 200


def test_postgres_agent_poll_commit_failure_exposes_no_authorization(agent_communication_world):
    w = agent_communication_world
    with w.connect() as conn:
        conn.execute("""
            CREATE FUNCTION public.synthetic_poll_commit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE check_violation USING MESSAGE = 'synthetic private failure';
            END
            $$
        """)
        conn.execute("""
            CREATE CONSTRAINT TRIGGER synthetic_poll_commit_failure
            AFTER INSERT ON public.response_audit_logs DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.event_type = 'execution_issued')
            EXECUTE FUNCTION public.synthetic_poll_commit_failure()
        """)
    try:
        failed = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
        assert failed.status_code == 503 and failed.json()["detail"]["code"] == "unavailable"
        assert "signature" not in failed.text and "synthetic" not in failed.text
        assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.QUEUED
        assert "execution_reserved" not in action_events(w.connect, w.action.action_id)[1]
        with w.connect() as conn:
            assert conn.execute("""
                SELECT count(*) FROM public.response_execution_attempts WHERE action_id=%s
            """, (w.action.action_id,)).fetchone() == (0,)
    finally:
        with w.connect() as conn:
            conn.execute("DROP TRIGGER synthetic_poll_commit_failure ON public.response_audit_logs")
            conn.execute("DROP FUNCTION public.synthetic_poll_commit_failure()")
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 200


def test_postgres_agent_poll_post_commit_expiry_returns_no_authorization(agent_communication_world, monkeypatch):
    w = agent_communication_world
    with w.connect() as conn:
        conn.execute("""
            UPDATE public.response_actions SET execution_deadline=clock_timestamp()+interval '3 seconds'
            WHERE action_id=%s
        """, (w.action.action_id,))
    original = w.api_dispatch._require_fresh_authorization

    def delay(checked, expires, **kwargs):
        with w.connect() as conn:
            remaining = conn.execute("SELECT extract(epoch FROM %s - clock_timestamp())", (expires,)).fetchone()[0]
        if remaining > 0:
            sleep(float(remaining) + 0.02)
        return original(checked, expires, **kwargs)

    monkeypatch.setattr(w.api_dispatch, "_require_fresh_authorization", delay)
    response = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
    assert response.status_code == 503 and response.json()["detail"]["code"] == "authorization_committed_unavailable"
    assert "signature" not in response.text
    assert w.response.get_action(w.action.action_id, w.admin).execution_state is ExecutionState.DISPATCHED
    assert w.client.post(_AGENT_POLL, json={}, headers=w.headers).status_code == 204
    assert action_events(w.connect, w.action.action_id)[1].count("execution_issued") == 1


def test_postgres_agent_poll_continuation_advances_past_incompatible_actions(agent_communication_world):
    from app.response.dispatch import POLL_CANDIDATE_LIMIT

    w = agent_communication_world
    w.response.cancel(w.action.action_id, w.admin, reason="Synthetic queue setup")
    for index in range(POLL_CANDIDATE_LIMIT):
        request = replace(temporary_block(w.request), idempotency_key=f"poll-incompatible-{index}")
        action = w.response.create_manual(request, w.admin, directly_authorized=True)
        w.response.queue(action.action_id)
    allowed = w.response.create_manual(
        replace(w.request, idempotency_key="poll-compatible"), w.admin, directly_authorized=True,
    )
    w.response.queue(allowed.action_id)
    only_scan = heartbeat_report("linux").model_copy(update={"reported_capabilities": ("scan_endpoint",)})
    w.agents.heartbeat(w.principal, only_scan)
    page = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
    assert page.status_code == 204 and not page.content
    continuation = page.headers["X-IntelSOC-Poll-Cursor"]
    delivered = w.client.post(_AGENT_POLL, json={"cursor": continuation}, headers=w.headers)
    assert delivered.status_code == 200
    assert delivered.json()["payload"]["action_id"] == str(allowed.action_id)



def test_postgres_agent_poll_finishes_scan_during_continuous_arrivals(agent_communication_world):
    from app.api.routes.response_agents import _parse_cursor

    w = agent_communication_world
    template = w.response.create_manual(
        replace(temporary_block(w.request), idempotency_key="finite-scan-template"), w.admin,
        directly_authorized=True,
    )
    w.response.queue(template.action_id)

    def append_candidates(count):
        identifiers = sorted(uuid4() for _ in range(count))
        with w.connect() as conn:
            conn.execute("""
                INSERT INTO public.response_actions
                    (action_id, device_id, action_type, authorization_mode, execution_state,
                     target_key, parameters, requested_by, mitigation_duration_seconds, reason,
                     created_at, updated_at, execution_deadline, policy_snapshot)
                SELECT unnest(%s::uuid[]), device_id, action_type, authorization_mode, execution_state,
                       target_key, parameters, requested_by, mitigation_duration_seconds, reason,
                       statement_timestamp(), statement_timestamp(), execution_deadline, policy_snapshot
                FROM public.response_actions WHERE action_id=%s
            """, (identifiers, template.action_id))
            conn.execute("""
                INSERT INTO public.response_approvals
                    (approval_id, action_id, decision, actor_type, actor_user_id, reason, authorization_policy_revision,
                     decided_at)
                SELECT id, id, 'approved', 'administrator', %s, 'Synthetic approval', 1, clock_timestamp()
                FROM unnest(%s::uuid[]) AS id
            """, (w.admin.user_id, identifiers))
        return identifiers

    # Old scan has thirteen full pages. Most candidates share one ordering timestamp.
    initial = [w.action.action_id, template.action_id, *append_candidates(154)]
    incompatible = heartbeat_report("linux").model_copy(update={"reported_capabilities": ("sinkhole_domain",)})
    w.agents.heartbeat(w.principal, incompatible)
    response = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
    assert response.status_code == 204
    cursor = response.headers["X-IntelSOC-Poll-Cursor"]
    cutoff = _parse_cursor(cursor).cutoff
    assert _parse_cursor(cursor).action_id == initial[11]

    scan_only = heartbeat_report("linux").model_copy(update={"reported_capabilities": ("scan_endpoint",)})
    w.agents.heartbeat(w.principal, scan_only)
    arrivals = []
    for page in range(1, 13):
        arrivals.extend(append_candidates(12))
        response = w.client.post(_AGENT_POLL, json={"cursor": cursor}, headers=w.headers)
        assert response.status_code == 204 and not response.content
        cursor = response.headers["X-IntelSOC-Poll-Cursor"]
        checkpoint = _parse_cursor(cursor)
        assert checkpoint.cutoff == cutoff and checkpoint.action_id == initial[12 * (page + 1) - 1]

    arrivals.extend(append_candidates(12))
    response = w.client.post(_AGENT_POLL, json={"cursor": cursor}, headers=w.headers)
    assert response.status_code == 204 and "X-IntelSOC-Poll-Cursor" not in response.headers
    with w.connect() as conn:
        assert conn.execute("""
            SELECT count(*) FROM public.response_actions WHERE action_id=ANY(%s) AND created_at >= %s
        """, (arrivals, cutoff)).fetchone() == (len(arrivals),)
    # A fresh scan can select newly committed work. A caller-supplied cursor still
    # only changes its paging position, and all candidates recheck eligibility.
    from app.api.routes.response_agents import _format_cursor
    from app.response.execution_persistence import PollCursor
    with w.connect() as conn:
        fresh = conn.execute("SELECT clock_timestamp()").fetchone()[0]
    tail = _parse_cursor(cursor)
    moved = w.client.post(_AGENT_POLL, json={
        "cursor": _format_cursor(PollCursor(fresh, tail.created_at, tail.action_id)),
    }, headers=w.headers)
    assert moved.status_code == 204 and _parse_cursor(moved.headers["X-IntelSOC-Poll-Cursor"]).action_id in arrivals
    restarted = w.client.post(_AGENT_POLL, json={}, headers=w.headers)
    assert restarted.status_code == 200
    assert restarted.json()["payload"]["action_id"] == str(w.action.action_id)


@pytest.mark.parametrize("interruption", ["lost_ack", "lost_result", "rotated_credential"])
def test_postgres_endpoint_journal_preserves_uncertain_communication(
    agent_communication_world, tmp_path, interruption,
):
    import asyncio
    from hashlib import sha256

    from app.endpoint_agent.client import AgentClient
    from app.endpoint_agent.config import AgentConfig, AgentCredential
    import sqlite3
    from contextlib import closing

    from app.endpoint_agent.journal import ExecutionJournal, JournalConflict, JournalState, LocalObservation, _read_entry
    from app.endpoint_agent.transport import AgentReply
    from app.response.action_protocol import _encode_base64url
    from app.response.execution_persistence import ExecutionAttempt
    from app.response.reconciliation import (
        AttemptReference, Availability, EndpointSnapshot, Finding, JournalIdentity, JournalObservation,
        JournalProvenance, ServerSnapshot, compare_history,
    )

    from test_endpoint_journal import Credentials

    w = agent_communication_world
    key_id = w.signing_key.key_id
    public_key = w.trusted_keys.get(key_id).public_bytes_raw()
    config = AgentConfig(
        "https://fixture.invalid", w.device, str(tmp_path / "fixture-ca.pem"),
        {key_id: _encode_base64url(public_key)},
    )
    credential = AgentCredential(w.issued.credential)
    credentials = Credentials(w.device, credential)
    private_dir = tmp_path / "private"
    private_dir.mkdir(mode=0o700)
    path = private_dir / "journal.sqlite3"
    journal = ExecutionJournal.initialize(path, config, credentials)

    class InProcessTransport:
        async def post(self, route, body, *, bearer, response_limit):
            response = w.client.post(
                route, content=body,
                headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"},
            )
            assert len(response.content) <= response_limit
            return AgentReply(response.status_code, tuple(response.headers.multi_items()), response.content)

    client = AgentClient(config, InProcessTransport())
    delivery = asyncio.run(client.poll_delivery(credential))
    assert delivery is not None
    proof = delivery.authorization
    assert (proof.action_id, proof.action.device_id, proof.credential_id) == (
        w.action.action_id, w.device, credential.identifier,
    )
    action_id, attempt_id = proof.action_id, proof.attempt_id
    target = AttemptReference(action_id, attempt_id, w.device)
    expected_journal = JournalIdentity(w.device, config.server_url, journal.instance_id)

    def capture_endpoint():
        # Disposable fixture only. Never open the operational journal or recover rows.
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as connection:
            connection.execute("BEGIN")
            device, origin, instance = connection.execute(
                "SELECT device, origin, instance FROM journal_identity WHERE singleton=1",
            ).fetchone()
            row = connection.execute(
                "SELECT * FROM receipts WHERE action_id=? AND attempt_id=?", (str(action_id), str(attempt_id)),
            ).fetchone()
        identity = JournalIdentity(UUID(device), origin, UUID(instance))
        return EndpointSnapshot(
            target, datetime.now(timezone.utc), Availability.PRESENT if row else Availability.MISSING,
            identity, JournalProvenance.CONTROLLED_CAPTURE,
            JournalObservation.from_entry(_read_entry(row)) if row else None,
        )

    def capture_server():
        with w.connect() as connection, connection.transaction(), connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            attempt_row = cursor.execute("""
                SELECT * FROM public.response_execution_attempts WHERE action_id=%s AND attempt_id=%s
            """, (action_id, attempt_id)).fetchone()
            action_row = cursor.execute("""
                SELECT * FROM public.response_actions WHERE action_id=%s
            """, (action_id,)).fetchone()
            audit_rows = cursor.execute("""
                SELECT * FROM public.response_audit_logs WHERE action_id=%s ORDER BY created_at, audit_id
            """, (action_id,)).fetchall()
            captured_at = cursor.execute("SELECT clock_timestamp() AS captured").fetchone()["captured"]
        return (
            ServerSnapshot(target, captured_at, Availability.PRESENT, ExecutionAttempt.from_row(attempt_row)),
            (attempt_row, action_row, audit_rows),
        )

    def compare(endpoint, server, *, previous=None):
        return compare_history(
            server, endpoint, expected_journal=expected_journal, reference_time=max(server.captured_at, endpoint.captured_at),
            max_age=timedelta(minutes=2), previous_endpoint=previous,
        )

    issued, _ = capture_server()
    assert compare(capture_endpoint(), issued).findings == (Finding.MISSING_RECORD,)
    assert journal.receive(delivery.wire)
    initial_receipt = capture_endpoint()
    assert compare(initial_receipt, issued).findings == (Finding.COMPATIBLE,)
    assert not journal.receive(delivery.wire)
    digest = sha256(delivery.wire).hexdigest()
    assert journal.get(action_id).digest == digest
    assert journal.get(action_id).authorization == proof
    assert journal.begin_acknowledgement(action_id, attempt_id)
    url = f"{_AGENT_API}/actions/{action_id}"
    body = {"attempt_id": str(attempt_id)}

    if interruption == "rotated_credential":
        replacement = exchange(w.agents, w.device, w.agents.authorize_enrollment(
            w.device, w.admin, replaces=credential.identifier,
        ))
        rejected = w.client.post(url + "/ack", json=body, headers=w.headers)
        assert rejected.status_code == 401
        assert credential.value.encode() not in rejected.content
        assert replacement.credential.encode() not in rejected.content
        credentials.current = AgentCredential(replacement.credential)
        backend_state, ack_count, outcome_count = ExecutionState.DISPATCHED, 0, 0
    else:
        acknowledgement = w.client.post(url + "/ack", json=body, headers=w.headers)
        assert acknowledgement.status_code == 200
        assert acknowledgement.json() == body | {"state": "EXECUTING"}
        backend_state, ack_count, outcome_count = ExecutionState.EXECUTING, 1, 0
        if interruption == "lost_result":
            assert journal.confirm_acknowledgement(action_id, attempt_id)
            instruction = journal.claim_instruction(action_id, attempt_id, expected_digest=digest)
            assert instruction is not None and instruction.action == proof.action
            assert journal.record_outcome(action_id, attempt_id, LocalObservation.EFFECT_UNVERIFIED)
            report = w.client.post(url + "/result", json=body | {"outcome": "inconclusive"}, headers=w.headers)
            assert report.status_code == 200
            assert report.json() == body | {"state": "UNKNOWN", "outcome_verified": False}
            backend_state, outcome_count = ExecutionState.UNKNOWN, 1
            # Simulate a lost reply by never marking the journal record reported.
        # A lost acknowledgement likewise never reaches the journal.

    server, server_rows = capture_server()
    journal_bytes = path.read_bytes()
    endpoint = capture_endpoint()
    comparison = compare(endpoint, server, previous=initial_receipt)
    assert comparison.findings == (Finding.COMPATIBLE_UNCERTAIN,)
    assert comparison == compare(endpoint, server, previous=initial_receipt)
    assert comparison.adjudication is None and comparison.dispute is None

    # A preserved older observation has the same instance and envelope digest.
    # A later capture time alone cannot make the shorter history current.
    older_history = replace(initial_receipt, captured_at=endpoint.captured_at)
    assert Finding.RESTORATION_CONCERN in compare(older_history, server, previous=endpoint).findings
    assert capture_server()[1] == server_rows
    assert capture_endpoint().observation == endpoint.observation
    assert path.read_bytes() == journal_bytes

    reopened = ExecutionJournal.reopen(path, config, credentials, expected_instance_id=journal.instance_id)
    if interruption == "lost_result":
        assert reopened.recover() == 0
        assert reopened.get(action_id).state is JournalState.OUTCOME_RECORDED
        assert reopened.get(action_id).history[-1].code == "EFFECT_UNVERIFIED"
    else:
        assert reopened.recover() == 1
        assert reopened.get(action_id).state is JournalState.RECOVERY_REQUIRED
        assert reopened.get(action_id).history[-1].code == "ACK_UNCERTAIN"
    assert reopened.recover() == 0
    assert reopened.get(action_id).authorization == proof
    if interruption == "lost_result":
        assert reopened.claim_instruction(action_id, attempt_id, expected_digest=digest) is None
    else:
        with pytest.raises(JournalConflict):
            reopened.claim_instruction(action_id, attempt_id, expected_digest=digest)

    assert asyncio.run(client.poll_delivery(credentials.current)) is None
    assert w.response.get_action(action_id, w.admin).execution_state is backend_state
    with w.connect() as conn:
        assert conn.execute("""
            SELECT attempt_id, credential_id, state, authorization_digest
            FROM public.response_execution_attempts WHERE action_id=%s
        """, (action_id,)).fetchall() == [(attempt_id, credential.identifier, backend_state.value, digest)]
        audits = conn.execute("""
            SELECT event_type, row_to_json(audit)::text FROM public.response_audit_logs AS audit
            WHERE action_id=%s
        """, (action_id,)).fetchall()
    events = [event for event, _ in audits]
    assert events.count("execution_issued") == 1
    assert events.count("execution_acknowledged") == ack_count
    assert events.count("execution_outcome") == outcome_count
    for secret in {credential.value, credentials.current.value}:
        assert not any(secret in audit for _, audit in audits)
        assert secret.encode() not in path.read_bytes()
def test_postgres_reversal_exchange_requires_exact_independent_evidence(agent_communication_world, operator_api, monkeypatch):
    from hashlib import sha256

    from app.response.action_protocol import _canonical_json, _encode_base64url, _wire_time
    from app.response.agent_wire import REVERSAL_COMPLETION_HEADER
    from app.response.defender_timing import (
        IP_BLOCK_ACK_HEADER, parse_signed_acknowledgement, parse_signed_ip_block_acknowledgement,
    )
    from app.response.dispatch import ResponseDispatchService
    from app.response.domain import ActionType, AuthorizationMode, validate_action
    from app.response.execution_persistence import OutcomeCode
    from app.response.ip_block_receipt import sign_ip_block_receipt
    from app.response.primary_completion import PRIMARY_COMPLETION_HEADER, verify_primary_completion
    from app.response.reversal_exchange import OperatorReversalScope, ReversalExchangeService
    from app.response.reversal_protocol import (
        ReversalBinding, _OBSERVATION_DOMAIN, read_reversal_authorization, require_linked_reversal_grant,
        sign_reversal_ownership, verify_reversal_completion,
    )
    from test_response_execution import ephemeral_dispatch_key

    w = agent_communication_world
    request = replace(temporary_block(w.request), idempotency_key="reversal-exchange-original")
    original = w.response.create_manual(request, w.admin, directly_authorized=True)
    w.response.queue(original.action_id)
    identity = replace(w.identity, action_id=original.action_id, attempt_id=uuid4())
    observer, observation_trust = ephemeral_dispatch_key()
    dispatcher = ResponseDispatchService(connect=w.connect, signing_key=w.signing_key, ip_block_start=True,
                                         ip_block_observers={w.device: (observation_trust, observer.key_id)})
    dispatcher.reserve(identity, lease_seconds=60)
    original_wire = dispatcher.dispatch(identity)
    from app.api.routes.response_agents import get_execution_service

    endpoint = f"{_AGENT_API}/actions/{original.action_id}"
    nonce = "1" * 32
    start = {"attempt_id": str(identity.attempt_id), "ip_block_nonce": nonce}
    assert w.client.post(endpoint+"/ack", json=start, headers=w.headers).status_code == 403
    monkeypatch.setitem(w.client.app.dependency_overrides, get_execution_service, lambda: dispatcher)
    permitted = w.client.post(endpoint+"/ack", json=start, headers=w.headers)
    assert permitted.status_code == 200
    permit = permitted.headers[IP_BLOCK_ACK_HEADER]
    ack = parse_signed_ip_block_acknowledgement(permit, w.trusted_keys)
    assert ack.nonce == nonce and ack.attempt_id == identity.attempt_id
    assert ack.authorization_digest == sha256(original_wire).hexdigest()
    with pytest.raises(ValueError):
        parse_signed_acknowledgement(permit, w.trusted_keys)
    evidence = sign_ip_block_receipt(ack, ack.sampled_at, "a"*64, observer).decode("ascii")
    block_report = {"attempt_id": str(identity.attempt_id), "outcome": "postcondition_verified", "ip_block_receipt": evidence}
    block_recovery = block_report | {"ip_block_confirmation_only": True}
    assert w.client.post(endpoint+"/result", json=block_recovery, headers=w.headers).status_code == 409
    primary_confirmations = []
    for submission in (block_report, block_recovery):
        outcome = w.client.post(endpoint+"/result", json=submission, headers=w.headers)
        assert outcome.status_code == 200 and outcome.json()["state"] == "SUCCEEDED"
        primary_confirmations.append(outcome.headers[PRIMARY_COMPLETION_HEADER].encode("ascii"))
    assert primary_confirmations[0] == primary_confirmations[1]
    from types import SimpleNamespace
    verify_primary_completion(primary_confirmations[0], w.trusted_keys,
        authorization=SimpleNamespace(action_id=identity.action_id, attempt_id=identity.attempt_id,
            credential_id=identity.credential_id, action=SimpleNamespace(device_id=identity.device_id)),
        authorization_digest=sha256(original_wire).hexdigest(), receipt_digest=sha256(evidence.encode("ascii")).hexdigest())
    assert w.client.post(endpoint+"/result", json=block_recovery | {"ip_block_receipt": evidence + " "},
                         headers=w.headers).status_code == 409
    _, primary_audit = action_events(w.connect, identity.action_id)
    assert primary_audit.count("execution_ip_block_verified") == primary_audit.count("execution_outcome") == 1
    ownership_signer = w.signing_key
    journal_id = uuid4()

    def db_time():
        with w.connect() as connection:
            return connection.execute("SELECT clock_timestamp()").fetchone()[0]

    def own(binding):
        return sign_reversal_ownership(binding, db_time(), ownership_signer)

    service = ReversalExchangeService(device_id=w.device, connect=w.connect, signing_key=w.signing_key, ownership_verifier=own,
        authorization_trust=w.trusted_keys, observer_trust=observation_trust, observer_key_id=observer.key_id,
        operator_scope_reader=lambda *_: OperatorReversalScope(w.issued.credential_id, journal_id, "a" * 64),
        operator_actions=frozenset({ActionType.UNBLOCK_IP}))
    current = db_time()
    scope = ReversalBinding(original.action_id, identity.attempt_id, uuid4(), uuid4(), w.issued.credential_id,
        journal_id, uuid4(), sha256(original_wire).hexdigest(), "a" * 64,
        validate_action(w.device, ActionType.UNBLOCK_IP, AuthorizationMode.MANUAL, original.parameters),
        current, current, current+timedelta(seconds=30), current+timedelta(seconds=40), current+timedelta(seconds=45))
    admin = authenticated_principal(w.admin.user_id, "administrator", session_id=operator_api.session_ids["admin"])
    with pytest.raises(ResponseForbidden, match="ownership"):
        service.prepare_delivery(scope, admin, reason="Synthetic forged ownership")
    path = f"/actions/{original.action_id}/attempts/{identity.attempt_id}/reversal"
    submit = {"reason": "Synthetic independent reversal"}
    poll = {"reversal_journal_id": str(journal_id)}
    assert w.client.post(_AGENT_POLL, json=poll, headers=w.headers).status_code == 403
    monkeypatch.setattr(operator_api.app.state, "response_reversal_exchange", service, raising=False)
    monkeypatch.setattr(w.client.app.state, "response_reversal_exchange", service, raising=False)
    assert operator_api.send("admin", "POST", path, json=submit).status_code == 403
    ownership_signer = observer
    accepted = operator_api.send("admin", "POST", path, json=submit)
    assert accepted.status_code == 201
    assert operator_api.send("admin", "POST", path, json=submit).status_code == 409
    assert w.client.post(_AGENT_POLL, json={"reversal_journal_id": str(uuid4())}, headers=w.headers).status_code == 204
    delivery = w.client.post(_AGENT_POLL, json=poll, headers=w.headers)
    assert delivery.status_code == 200
    wire = delivery.content
    offer = read_reversal_authorization(wire, w.trusted_keys, offer=True)
    scope = offer
    assert accepted.json() == {
        "action_id": str(scope.reversal_action_id), "attempt_id": str(scope.reversal_attempt_id),
        "original_action_id": str(original.action_id), "original_attempt_id": str(identity.attempt_id),
        "action_type": "unblock_ip", "state": "DISPATCHED", "offer_expires_at": _wire_time(scope.expires_at),
    }

    route = f"{_AGENT_API}/actions/{scope.reversal_action_id}"
    body = {"attempt_id": str(scope.reversal_attempt_id)}
    assert w.client.post(route+"/ack", json=body, headers=w.headers).status_code == 403
    assert w.client.post(route+"/ack", json=body|{"reversal_offer_digest": "0"*64}, headers=w.headers).status_code == 409
    ack = body | {"reversal_offer_digest": sha256(wire).hexdigest()}
    with ThreadPoolExecutor(max_workers=2) as callers:
        calls = [callers.submit(w.client.post, route+"/ack", json=ack, headers=w.headers) for _ in range(2)]
        issued, repeated = [call.result(timeout=10) for call in calls]
    assert issued.status_code == repeated.status_code == 200 and issued.content == repeated.content
    grant = read_reversal_authorization(issued.content, w.trusted_keys)
    require_linked_reversal_grant(offer, grant)
    assert w.client.post(route+"/ack", json=ack, headers=w.headers).content == issued.content
    assert w.client.post(_AGENT_POLL, json=poll, headers=w.headers).status_code == 204

    def receipt(signer):
        payload = {"authorization_digest": sha256(issued.content).hexdigest(), "key_id": observer.key_id,
            "outcome": "restored", "evidence_digest": "b"*64,
            "acknowledged_at": _wire_time(grant.acknowledged_at), "checked_at": _wire_time(db_time())}
        signature = signer._private_key.sign(_OBSERVATION_DOMAIN + _canonical_json(payload))
        return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)}).decode("ascii")

    report = body | {"outcome": "postcondition_verified"}
    forged = w.client.post(route+"/result", json=report|{"reversal_receipt": receipt(w.signing_key)}, headers=w.headers)
    assert forged.status_code == 403
    valid_report = report | {"reversal_receipt": receipt(observer)}
    recovery = valid_report | {"reversal_confirmation_only": True}
    assert w.client.post(route+"/result", json=recovery, headers=w.headers).status_code == 409
    completions = []
    for request in (valid_report, recovery):
        result = w.client.post(route+"/result", json=request, headers=w.headers)
        assert result.status_code == 200 and result.json() == body | {"state": "SUCCEEDED", "outcome_verified": True}
        completions.append(result.headers[REVERSAL_COMPLETION_HEADER].encode("ascii"))
    assert completions[0] == completions[1]
    verify_reversal_completion(completions[0], w.trusted_keys, binding=grant,
        authorization_digest=sha256(issued.content).hexdigest(),
        receipt_digest=sha256(valid_report["reversal_receipt"].encode("ascii")).hexdigest())
    _, audit = action_events(w.connect, scope.reversal_action_id)
    for event in ("execution_reversal_offered", "execution_acknowledged",
                  "execution_reversal_claim_authorized", "execution_outcome"):
        assert audit.count(event) == 1
    with w.connect() as connection:
        saved = connection.execute("""SELECT original_attempt_id, receipt_digest FROM public.response_reversal_exchanges
                                   WHERE attempt_id=%s""", (scope.reversal_attempt_id,)).fetchone()
        assert saved == (identity.attempt_id, sha256(valid_report["reversal_receipt"].encode("ascii")).hexdigest())
    with w.connect() as connection, pytest.raises(psycopg.errors.RaiseException):
        connection.execute("UPDATE public.response_reversal_exchanges SET completion=%s WHERE attempt_id=%s",
                           (b"untrusted", scope.reversal_attempt_id))
    with w.connect() as connection, pytest.raises(psycopg.errors.ForeignKeyViolation):
        connection.execute("UPDATE public.response_execution_attempts SET authorization_digest=%s WHERE attempt_id=%s",
                           ("f"*64, identity.attempt_id))
    assert w.response.get_action(original.action_id, w.admin).execution_state is ExecutionState.SUCCEEDED
