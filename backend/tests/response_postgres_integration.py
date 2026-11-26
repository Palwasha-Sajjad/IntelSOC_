"""Opt-in service integration against a separately verified disposable PG17.

Run explicitly from backend with RE007_INTEGRATION=1. Supply the separately
verified container's RE007_DISPOSABLE_HOST (127.0.0.1), RE007_DISPOSABLE_PORT,
RE007_DISPOSABLE_SERVER_IP, RE007_DISPOSABLE_ID, and RE007_DISPOSABLE_PASSWORD.
The disposable database must be re007_<id>, with role re007, SCRAM authentication
and server setting intelsoc.re007_disposable=<id>. Apply migrations 001-016
before running. Also create the empty database re008_upgrade_<id> in the
same instance. The caller verifies Docker isolation and removes the instance.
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
from threading import Barrier, local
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
    if not server_address.is_private or server_address.is_loopback or server_address.is_unspecified:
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
                database, "re007", str(server_address), 5432, str(server_address),
                connection.info.server_version, token,
            ) or not (
                170000 <= connection.info.server_version < 180000
            ):
                raise RuntimeError("database failed disposable identity validation")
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
        _race_context.observer = observe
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
    with connect() as connection:
        for role, token in tokens.items():
            user_id = admin.user_id if role == "admin" else analyst.user_id
            session_id = uuid4()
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
        service=service, request=request, admin=admin, connect=connect, send=send, block=block,
    )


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
