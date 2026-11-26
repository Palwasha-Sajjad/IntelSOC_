"""Opt-in service integration against a separately verified disposable PG17.

Run explicitly from backend with RE007_INTEGRATION=1. Supply the separately
verified container's RE007_DISPOSABLE_HOST (127.0.0.1), RE007_DISPOSABLE_PORT,
RE007_DISPOSABLE_SERVER_IP, RE007_DISPOSABLE_ID, and RE007_DISPOSABLE_PASSWORD.
The disposable database must be re007_<id>, with role re007, SCRAM authentication
and server setting intelsoc.re007_disposable=<id>. Apply migrations 001-015
before running. The caller verifies Docker isolation and removes the instance.
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import os
import re
from threading import Barrier, local
from uuid import uuid4

import psycopg
from psycopg.pq import TransactionStatus
import pytest

from app.response.domain import ExecutionState, ProtectedTargets
from app.response.persistence import ResponseRepository
from app.response.service import (
    ActionRequest, IdempotencyConflict, OperatorPrincipal, RecommendationConflict,
    ResponseConflict, ResponseService, ResponseStorageError,
)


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
    database = f"re007_{token}"

    def connect():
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
    admin, analyst, device, incident, alert, detection = (uuid4() for _ in range(6))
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
                (detection_id, rule_id, rule_name, severity, device_id, grouping_basis,
                 fingerprint, event_count, window_start, window_end)
            VALUES (%s, 'fixture', 'fixture', 'medium', %s, 'fixture', %s, 1, now(), now())
            """, (detection, device, detection.hex),
        )
        connection.execute(
            """
            INSERT INTO public.security_alerts (alert_id, detection_id, rule_id, title, severity, device_id)
            VALUES (%s, %s, 'fixture', 'fixture', 'medium', %s)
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
    service = ResponseService(protected_targets=ProtectedTargets(), connect=connect)
    request = ActionRequest(
        device, "scan_endpoint", {"profile": "quick"}, "synthetic request",
        datetime.now(timezone.utc) + timedelta(minutes=5), "fixture-key", incident, alert,
    )
    return service, request, OperatorPrincipal(admin), OperatorPrincipal(analyst), connect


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
        lambda: service.create_recommendation(request, analyst, evidence={"case": 1}),
        lambda: service.create_recommendation(
            replace(request, idempotency_key="other"), analyst, evidence={"case": 2},
        ),
    )
    assert sum(isinstance(result, RecommendationConflict) for result in results) == 1
    winner = next(result for result in results if not isinstance(result, ResponseConflict))
    assert service.get_action(winner.action_id).evidence_snapshot == winner.evidence_snapshot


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
    assert service.get_action(action.action_id).execution_state.value.lower() == decisions[0]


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
        assert service.get_action(action.action_id).execution_state is ExecutionState.PENDING_APPROVAL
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
    assert service.get_action(action.action_id).execution_state is ExecutionState.CANCELLED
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
