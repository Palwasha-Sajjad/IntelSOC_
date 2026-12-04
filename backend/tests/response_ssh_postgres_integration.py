"""Inert SSH integration against the marked disposable PostgreSQL fixture."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest

from app.response.domain import ActionType, ExecutionState
from app.response.service import ResponseConflict, ResponseForbidden
from app.response.ssh_execution import SSHExecutionService
from app.response.ssh_transport import ProbeResult, ProbeStatus
from app.response.ssh_windows_mitigation import (
    WindowsAccountAcceptance, WindowsDomainAcceptance, WindowsFirewallInventory, WindowsHostsInventory,
    WindowsIPAcceptance,
)
from app.response.ssh_windows_process import ProcessPhase, WindowsProcessFixture
from app.workers.response_ssh_worker import SSHActionHandler, SSHResponseWorker, SSHVerifiedResult

from response_postgres_integration import agent_world, execution_world, verified_connection, world
from test_response_authorization import authenticated_principal
from test_response_ssh_transport import _key
from test_response_ssh_worker import fixture_config, fixture_identity
from test_response_ssh_windows_mitigation import firewall_rows


@pytest.fixture
def ssh_world(world, tmp_path):
    response, request, admin, analyst, connect = world
    with connect() as conn:
        conn.execute("UPDATE public.registered_devices SET platform='windows' WHERE device_id=%s", (request.device_id,))
    config = fixture_config()
    ssh = SSHExecutionService(connect=connect)
    device = ssh.configure(admin, request.device_id, config, expected_revision=0)
    (tmp_path / "fixture.pub").write_bytes(_key(b"b")[0])
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, fixture_identity(config))

    def verify(claim, deadline):
        job = claim.job
        return SSHVerifiedResult(job.job_id, job.action_id, job.device_id, ExecutionState.SUCCEEDED, uuid4())

    execute = Mock(return_value=None)
    verifier = Mock(side_effect=verify)

    def make_worker():
        return SSHResponseWorker(ssh, tmp_path,
                                 handlers={ActionType.SCAN_ENDPOINT: SSHActionHandler(execute, verifier)},
                                 transport=transport)

    worker = make_worker()

    def make_action():
        entry = response.create_manual(replace(request, idempotency_key=uuid4().hex), admin, directly_authorized=True)
        return response.queue(entry.action_id)

    return SimpleNamespace(**locals())


def test_admin_configuration_revision_and_empty_registry(ssh_world):
    s = ssh_world
    changed = replace(s.config, host="192.0.2.29")
    with pytest.raises(ResponseForbidden):
        s.ssh.configure(s.analyst, s.device.device_id, changed, expected_revision=1)
    with pytest.raises(ResponseConflict):
        s.ssh.configure(s.admin, s.device.device_id, changed, expected_revision=0)
    updated = s.ssh.configure(s.admin, s.device.device_id, changed, expected_revision=1)
    assert s.ssh.probe_configuration(s.device.device_id) == updated
    assert updated.revision == 2 and updated.configuration.host_fingerprint == s.config.host_fingerprint
    empty = SSHResponseWorker(s.ssh, s.tmp_path, transport=s.transport)
    with pytest.raises(ResponseForbidden):
        empty.enqueue(s.admin, s.make_action().action_id)
    assert empty.process_once() is None
    s.transport.probe_windows.assert_not_called()


def test_requires_approval_and_admin_assignment(ssh_world):
    s = ssh_world
    pending = s.response.create_manual(s.request, s.analyst)
    with pytest.raises(ResponseForbidden):
        s.worker.enqueue(s.admin, pending.action_id)
    approved = s.make_action()
    with pytest.raises(ResponseForbidden):
        s.worker.enqueue(s.analyst, approved.action_id)
    with s.connect() as conn:
        conn.execute("DELETE FROM public.response_approvals WHERE action_id=%s", (approved.action_id,))
    with pytest.raises(ResponseForbidden):
        s.worker.enqueue(s.admin, approved.action_id)
    s.execute.assert_not_called()


def test_two_workers_claim_an_action_once_without_legacy_agent(ssh_world):
    s = ssh_world
    action = s.make_action()
    queued = s.worker.enqueue(s.admin, action.action_id)
    with pytest.raises(ResponseConflict):
        s.worker.enqueue(s.admin, action.action_id)
    start = Barrier(2, timeout=10)

    def cycle():
        worker = s.make_worker()
        start.wait()
        return worker.process_once()

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = [job for job in executor.map(lambda _: cycle(), range(2)) if job is not None]
    assert len(outcomes) == 1
    result = outcomes[0]
    assert (result.job_id, result.state, result.outcome_code) == (queued.job_id, "SUCCEEDED", "postcondition_verified")
    assert result.evidence_id is not None and s.worker.process_once() is None
    s.execute.assert_called_once()
    s.verifier.assert_called_once()
    assert s.response.get_action(action.action_id, s.admin).execution_state is ExecutionState.SUCCEEDED
    with s.connect() as conn:
        assert conn.execute("SELECT count(*) FROM public.response_agent_credentials WHERE device_id=%s",
                            (s.device.device_id,)).fetchone() == (0,)
        assert conn.execute("""SELECT event_type FROM public.response_audit_logs WHERE action_id=%s
                             AND metadata->>'attempt_id'=%s ORDER BY created_at""",
                            (action.action_id, str(queued.job_id))).fetchall() == [
            ("ssh_execution_queued",), ("ssh_execution_claimed",), ("ssh_execution_postcondition_verified",),
        ]


@pytest.mark.parametrize("case,expected", [
    ("identity", "identity_mismatch"), ("unavailable", "verification_unavailable"),
    ("wrong_binding", "verification_rejected"), ("exception", "executor_unavailable"),
])
def test_denial_and_uncertainty_are_persistent(ssh_world, case, expected):
    s = ssh_world
    if case == "identity":
        s.transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0,
                                                            replace(fixture_identity(s.config), administrator=False))
    elif case == "unavailable":
        s.verifier.side_effect = lambda *_: None
    elif case == "wrong_binding":
        s.verifier.side_effect = lambda _, __: SSHVerifiedResult(
            uuid4(), uuid4(), s.device.device_id, ExecutionState.SUCCEEDED, uuid4(),
        )
    else:
        s.execute.side_effect = TimeoutError("synthetic failure")
    action = s.make_action()
    s.worker.enqueue(s.admin, action.action_id)
    result = s.worker.process_once()
    assert result.outcome_code == expected and result.evidence_id is None
    assert s.make_worker().process_once() is None
    if case == "identity":
        assert result.state == "DENIED"
        s.execute.assert_not_called()
    else:
        assert result.state == "UNKNOWN"
        other_action = s.make_action()
        s.worker.enqueue(s.admin, other_action.action_id)
        assert s.make_worker().process_once() is None


@pytest.mark.parametrize("change", ["config", "cancel", "deadline"])
def test_change_after_assignment_prevents_execution(ssh_world, change):
    s = ssh_world
    action = s.make_action()
    s.worker.enqueue(s.admin, action.action_id)
    if change == "config":
        s.ssh.configure(s.admin, s.device.device_id, replace(s.config, host="192.0.2.30"), expected_revision=1)
    elif change == "cancel":
        s.response.cancel(action.action_id, s.admin, reason="Synthetic cancellation")
    else:
        with s.connect() as conn:
            conn.execute("""UPDATE public.response_actions SET created_at=clock_timestamp()-interval '1 second',
                          execution_deadline=clock_timestamp() WHERE action_id=%s""", (action.action_id,))
    assert s.worker.process_once() is None
    with s.connect() as conn:
        assert conn.execute("SELECT state, outcome_code FROM public.response_ssh_jobs WHERE action_id=%s",
                            (action.action_id,)).fetchone() == ("DENIED", "ineligible")
    s.transport.probe_windows.assert_not_called()
    s.execute.assert_not_called()


def test_restart_reconciles_expired_claim_once(ssh_world):
    s = ssh_world
    action = s.make_action()
    s.worker.enqueue(s.admin, action.action_id)
    claim = s.ssh._claim(frozenset({ActionType.SCAN_ENDPOINT}), uuid4())
    with s.connect() as conn:
        conn.execute("""UPDATE public.response_ssh_jobs SET queued_at=clock_timestamp()-interval '3 seconds',
                       claimed_at=clock_timestamp()-interval '2 seconds',
                       claim_expires_at=clock_timestamp()-interval '1 second' WHERE job_id=%s""", (claim.job.job_id,))
    restarted = s.make_worker()
    assert restarted.process_once().outcome_code == "claim_expired"
    assert restarted.process_once() is None
    assert s.response.get_action(action.action_id, s.admin).execution_state is ExecutionState.UNKNOWN
    s.execute.assert_not_called()


def test_legacy_reservation_and_ssh_assignment_have_one_winner(execution_world, tmp_path):
    legacy = execution_world
    with legacy.connect() as conn:
        conn.execute("UPDATE public.registered_devices SET platform='windows' WHERE device_id=%s", (legacy.device,))
    ssh = SSHExecutionService(connect=legacy.connect)
    ssh.configure(legacy.admin, legacy.device, fixture_config(), expected_revision=0)
    worker = SSHResponseWorker(ssh, tmp_path, handlers={ActionType.SCAN_ENDPOINT: SSHActionHandler(Mock(), Mock())})
    start = Barrier(2, timeout=10)

    def compete(operation):
        start.wait()
        try:
            return operation()
        except ResponseConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(executor.map(compete, (legacy.reserve, lambda: worker.enqueue(legacy.admin, legacy.action.action_id))))
    assert sum(outcome is not None for outcome in outcomes) == 1
    with legacy.connect() as conn:
        assert conn.execute("""
            SELECT (SELECT count(*) FROM public.response_execution_attempts WHERE action_id=%s)
                 + (SELECT count(*) FROM public.response_ssh_jobs WHERE action_id=%s)
            """, (legacy.action.action_id, legacy.action.action_id)).fetchone() == (1,)


@pytest.fixture
def windows_process(ssh_world):
    s = ssh_world
    scope = WindowsProcessFixture(s.device.device_id, r"C:\ProgramData\IntelSOC-SSH-Acceptance\fixture.exe", "f" * 64)
    worker = SSHResponseWorker(s.ssh, s.tmp_path, transport=s.transport, process_fixture=scope)
    with s.connect() as conn:
        session_id = uuid4()
        conn.execute("""
            INSERT INTO public.auth_sessions (session_id, user_id, token_hash, expires_at)
            VALUES (%s,%s,%s,clock_timestamp()+interval '1 hour')
            """, (session_id, s.admin.user_id, uuid4().hex + uuid4().hex))
    reviewer = authenticated_principal(s.admin.user_id, "administrator", session_id=session_id)

    def action():
        request = replace(s.request, idempotency_key=uuid4().hex, action_type=ActionType.KILL_PROCESS,
                          parameters={"pid": 3456, "executable": scope.executable,
                                      "started_at": datetime.now(timezone.utc).isoformat()})
        approved = s.response.create_manual(request, reviewer, directly_authorized=True)
        return s.response.queue(approved.action_id)

    return SimpleNamespace(**locals())


def test_disposable_process_requires_explicit_job_and_independent_readback(windows_process):
    p = windows_process
    selected = p.action()
    unrelated = p.action()
    p.worker.enqueue(p.reviewer, unrelated.action_id)
    job = p.worker.enqueue(p.reviewer, selected.action_id)
    replies = [{"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3},
               {"status": "invoked"}, {"status": "absent"}]
    p.s.transport.windows_process.side_effect = replies
    with pytest.raises(ValueError):
        p.worker.process_once()
    saved = p.worker.process_once(action_id=selected.action_id)
    assert (saved.job_id, saved.state, saved.outcome_code) == (job.job_id, "SUCCEEDED", "postcondition_verified")
    assert [call.args[1].phase for call in p.s.transport.windows_process.call_args_list] == list(ProcessPhase)
    assert all(call.args[1].job_id == job.job_id for call in p.s.transport.windows_process.call_args_list)
    assert p.worker.process_once(action_id=selected.action_id) is None
    assert p.s.response.get_action(unrelated.action_id, p.s.admin).execution_state is ExecutionState.QUEUED


def test_quiescence_review_leaves_unknown_and_releases_only_device_barrier(windows_process):
    p = windows_process
    previous = p.action()
    job = p.worker.enqueue(p.reviewer, previous.action_id)
    claim = p.s.ssh._claim(frozenset({ActionType.KILL_PROCESS}), uuid4(), scope=p.scope)
    assert claim.job.job_id == job.job_id
    with p.s.connect() as conn:
        conn.execute("""UPDATE public.response_ssh_jobs SET queued_at=clock_timestamp()-interval '3 seconds',
                       claimed_at=clock_timestamp()-interval '2 seconds',
                       claim_expires_at=clock_timestamp()-interval '1 second' WHERE job_id=%s""", (job.job_id,))
    assert p.worker.process_once(action_id=previous.action_id).state == "UNKNOWN"
    with pytest.raises(ResponseForbidden):
        p.worker.reconcile_process(p.s.admin, previous.action_id, job.job_id, "Review isolated evidence")
    p.s.transport.windows_process.assert_not_called()
    with pytest.raises(ResponseConflict):
        p.worker.reconcile_process(p.reviewer, previous.action_id, uuid4(), "Review isolated evidence")
    p.s.transport.windows_process.return_value = {"status": "present"}
    with pytest.raises(ResponseConflict):
        p.worker.reconcile_process(p.reviewer, previous.action_id, job.job_id, "Review isolated evidence")
    successor = p.action()
    p.worker.enqueue(p.reviewer, successor.action_id)
    assert p.worker.process_once(action_id=successor.action_id) is None
    p.s.transport.windows_process.return_value = {"status": "absent"}
    retained = p.worker.reconcile_process(p.reviewer, previous.action_id, job.job_id, "Review isolated evidence")
    assert retained.state == "UNKNOWN" and retained.reconciled_at is not None
    assert p.s.response.get_action(previous.action_id, p.s.admin).execution_state is ExecutionState.UNKNOWN
    assert p.s.ssh._claim(frozenset({ActionType.KILL_PROCESS}), uuid4(), action_id=successor.action_id,
                          scope=p.scope).job.action_id == successor.action_id
    with p.s.connect() as conn:
        assert conn.execute("""SELECT count(*) FROM public.response_audit_logs
            WHERE action_id=%s AND event_type='ssh_execution_quiescence_reviewed'""", (previous.action_id,)).fetchone() == (1,)
    with pytest.raises(ResponseConflict):
        p.worker.reconcile_process(p.reviewer, previous.action_id, job.job_id, "Review isolated evidence")


@pytest.mark.parametrize("kind", ["firewall", "hosts", "account"])
@pytest.mark.parametrize("outcome", ["success", "denied", "unknown"])
def test_windows_mitigation_lifecycle_binds_reversal_to_verified_original(windows_process, kind, outcome):
    p = windows_process
    if kind == "firewall":
        scope = WindowsIPAcceptance(p.s.device.device_id, "10.91.0.9")
        profile = {"ip_scope": scope}
        primary, target = ActionType.BLOCK_IP, {"ip": scope.address}
        reverse_method = "prepare_ip_reversal"
    elif kind == "hosts":
        scope = WindowsDomainAcceptance(p.s.device.device_id, "blocked.test")
        profile = {"domain_scope": scope}
        primary, target = ActionType.SINKHOLE_DOMAIN, {"domain": scope.domain, "profile": "hosts"}
        reverse_method = "prepare_domain_reversal"
    else:
        account_sid = p.s.config.expected_sid.rsplit("-", 1)[0] + "-1953"
        scope = WindowsAccountAcceptance(p.s.device.device_id, account_sid, "intelsoc-t-lock")
        profile = {"account_scope": scope}
        primary, target = ActionType.LOCK_USER, {"account_id": scope.sid, "restriction": "disabled"}
        reverse_method = "prepare_account_reversal"
    worker = SSHResponseWorker(p.s.ssh, p.s.tmp_path, transport=p.s.transport, **profile)
    reverse = getattr(worker, reverse_method)
    policy = p.s.response.get_policy(p.reviewer)
    endpoints = policy.settings.protected_management_endpoints.model_copy(
        update={"networks": ("192.168.1.0/24",), "domains": ("management.test",)},
    )
    settings = policy.settings.model_copy(update={"protected_management_endpoints": endpoints})
    p.s.response.update_policy(p.reviewer, settings, expected_revision=policy.revision, reason="Isolated IP verification")
    request = replace(p.s.request, idempotency_key=uuid4().hex, action_type=primary, parameters=target,
                      duration_seconds=300)
    action = p.s.response.queue(p.s.response.create_manual(request, p.reviewer, directly_authorized=True).action_id)
    job = worker.enqueue(p.reviewer, action.action_id)
    with pytest.raises(ResponseForbidden):
        reverse(p.reviewer, action.action_id, job.job_id, "Test reversal")

    counts = {"execute": 0}
    recovery_proof = Mock(return_value=True)

    def observe(_, request, **kwargs):
        present = counts["execute"] == 1
        if kind == "hosts":
            return WindowsHostsInventory("owned" if present else "absent", "a" * 64)
        rows = firewall_rows(request.plan.rules()) if present else []
        raw = json.dumps(rows).encode("ascii")
        return WindowsFirewallInventory(raw, raw)

    def operate(_, request, **kwargs):
        if request.phase is ProcessPhase.PREPARE:
            return {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
        assert request.owner_job_id == job.job_id
        if request.phase is ProcessPhase.EXECUTE:
            if kind == "hosts":
                assert request.expected_unrelated == "a" * 64
            counts["execute"] += 1
            return {"status": "invoked"}
        if request.denied_reversal is not None:
            assert request.phase is ProcessPhase.OBSERVE and request.job_id == job.job_id and not request.plan.reversal
            if not recovery_proof(request.denied_reversal):
                raise OSError("missing ownership or prior reversal marker found")
        if kind == "hosts":
            return dict(state="owned" if counts["execute"] == 1 else "absent",
                        unrelated_sha256="a" * 64, baseline="a" * 64)
        if kind == "account":
            return {"status": "owned" if counts["execute"] == 1 else "open", "sid": scope.sid}
        return {"status": "owned" if counts["execute"] == 1 else "absent"}

    p.s.transport.windows_mitigation_inventory.side_effect = observe
    p.s.transport.windows_ip_operation.side_effect = operate
    assert worker.process_once(action_id=action.action_id).outcome_code == "postcondition_verified"
    with pytest.raises(ResponseForbidden):
        reverse(p.reviewer, action.action_id, uuid4(), "Test reversal")
    reversal = reverse(p.reviewer, action.action_id, job.job_id, "Test reversal")
    with pytest.raises(ResponseConflict):
        reverse(p.reviewer, action.action_id, job.job_id, "Duplicate reversal")
    if outcome == "unknown":
        def uncertain(endpoint, request, **kwargs):
            if request.phase is ProcessPhase.EXECUTE:
                raise OSError("uncertain")
            return operate(endpoint, request, **kwargs)

        with patch.object(p.s.transport, "windows_ip_operation", side_effect=uncertain):
            assert worker.process_once(action_id=reversal.action_id).state == "UNKNOWN"
        with pytest.raises(ResponseConflict):
            reverse(p.reviewer, action.action_id, job.job_id, "Reject uncertain reversal")
        recovery_proof.assert_not_called()
        return

    if outcome == "denied":
        denied = reversal
        with patch.object(worker, "probe", return_value=ProbeResult(ProbeStatus.PROBE_TIMEOUT)):
            assert worker.process_once(action_id=denied.action_id).outcome_code == "preflight_denied"
        with pytest.raises(ResponseConflict):
            reverse(p.reviewer, action.action_id, job.job_id, "Original claim window still open")
        recovery_proof.assert_not_called()
        with p.s.connect() as conn:
            conn.execute("""UPDATE public.response_ssh_jobs
                SET queued_at=clock_timestamp()-interval '3 seconds', claimed_at=clock_timestamp()-interval '2 seconds',
                    claim_expires_at=clock_timestamp()-interval '1 second', finished_at=clock_timestamp()-interval '1.5 seconds'
                WHERE job_id=%s""", (denied.job_id,))
        with pytest.raises(ResponseForbidden):
            reverse(p.s.analyst, action.action_id, job.job_id, "Analyst cannot recover a reversal")
        recovery_proof.return_value = False
        with pytest.raises(ResponseConflict):
            reverse(p.reviewer, action.action_id, job.job_id, "Unavailable evidence")
        recovery_proof.assert_called_once_with(denied.job_id)
        recovery_proof.reset_mock()
        gate = Barrier(2, timeout=10)

        def await_other(request_id):
            assert request_id == denied.job_id
            gate.wait()
            return True

        recovery_proof.side_effect = await_other

        def attempt():
            try:
                return reverse(p.reviewer, action.action_id, job.job_id, "Recover with fresh evidence")
            except ResponseConflict:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: attempt(), range(2)))
        reversal, = [result for result in results if result is not None]
        assert recovery_proof.call_count == 2 and counts["execute"] == 1
        assert reversal.job_id != denied.job_id and reversal.action_id != denied.action_id
        with p.s.connect() as conn:
            assert conn.execute("SELECT state, outcome_code FROM public.response_ssh_jobs WHERE job_id=%s",
                                (denied.job_id,)).fetchone() == ("DENIED", "preflight_denied")
            assert conn.execute("""SELECT metadata->>'attempt_id' FROM public.response_audit_logs
                WHERE action_id=%s AND event_type='ssh_reversal_recovery_approved'""",
                                (reversal.action_id,)).fetchone() == (str(denied.job_id),)
    assert worker.process_once(action_id=reversal.action_id).outcome_code == "postcondition_verified"
    with pytest.raises(ResponseConflict):
        reverse(p.reviewer, action.action_id, job.job_id, "Reject after successful reversal")
    assert p.s.response.get_action(reversal.action_id, p.reviewer).original_action_id == action.action_id
    if kind == "account":
        p.s.transport.windows_mitigation_inventory.assert_not_called()



def test_missing_primary_ip_quiescence_preserves_unknown(windows_process):
    p = windows_process
    scope = WindowsIPAcceptance(p.s.device.device_id, "10.91.0.9")
    worker = SSHResponseWorker(p.s.ssh, p.s.tmp_path, transport=p.s.transport, ip_scope=scope)
    policy = p.s.response.get_policy(p.reviewer)
    endpoints = policy.settings.protected_management_endpoints.model_copy(
        update={"networks": ("192.168.1.0/24",), "domains": ("management.test",)},
    )
    p.s.response.update_policy(
        p.reviewer, policy.settings.model_copy(update={"protected_management_endpoints": endpoints}),
        expected_revision=policy.revision, reason="Isolated primary IP recovery",
    )
    request = replace(p.s.request, idempotency_key=uuid4().hex, action_type=ActionType.BLOCK_IP,
                      parameters={"ip": scope.address}, duration_seconds=300)
    action = p.s.response.queue(p.s.response.create_manual(request, p.reviewer, directly_authorized=True).action_id)
    job = worker.enqueue(p.reviewer, action.action_id)
    claim = p.s.ssh._claim(frozenset({ActionType.BLOCK_IP}), uuid4(), action_id=action.action_id, scope=scope)
    p.s.ssh._finish(claim, ExecutionState.UNKNOWN, "executor_unavailable")

    def observe(_, operation, **kwargs):
        assert operation.phase is ProcessPhase.OBSERVE and operation.review_missing_primary
        assert operation.job_id == operation.owner_job_id == job.job_id and operation.plan.owner == action.action_id
        return operation.decode(b'{"quiescence":"no_record_no_owned_state"}')

    p.s.transport.windows_ip_operation.side_effect = observe
    with pytest.raises(ResponseConflict):
        worker.reconcile_process(p.reviewer, action.action_id, job.job_id, "Pending original cutoff")
    p.s.transport.windows_ip_operation.assert_not_called()
    with p.s.connect() as conn:
        conn.execute("""UPDATE public.response_ssh_jobs
            SET queued_at=clock_timestamp()-interval '4 seconds', claimed_at=clock_timestamp()-interval '3 seconds',
                claim_expires_at=clock_timestamp()-interval '1 second', finished_at=clock_timestamp()-interval '2 seconds'
            WHERE job_id=%s""", (job.job_id,))
    rows = json.dumps(firewall_rows(claim.plan.rules())).encode()
    p.s.transport.windows_mitigation_inventory.return_value = WindowsFirewallInventory(rows, b"[]")
    with pytest.raises(ResponseConflict):
        worker.reconcile_process(p.reviewer, action.action_id, job.job_id, "ActiveStore still has owned rules")
    p.s.transport.windows_mitigation_inventory.return_value = WindowsFirewallInventory(b"[]", b"[]")
    reconciled = worker.reconcile_process(p.reviewer, action.action_id, job.job_id, "Both stores independently absent")
    assert reconciled.state == "UNKNOWN" and reconciled.outcome_code == "executor_unavailable"
    assert reconciled.reconciled_at is not None and reconciled.evidence_id is None
    assert p.s.response.get_action(action.action_id, p.reviewer).execution_state is ExecutionState.UNKNOWN
