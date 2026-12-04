from dataclasses import replace
from unittest.mock import Mock, patch
from uuid import uuid4

import pytest

from app.response.ssh_execution import SSHConfiguration, SSHDevice
from app.response.ssh_transport import ProbeResult, ProbeStatus, WindowsIdentity
from app.workers.response_ssh_worker import SSHResponseWorker

from test_response_ssh_transport import _key


def fixture_config():
    key, pin = _key(b"a")
    return SSHConfiguration("win.fixture.invalid", 22, "lab-ssh", "FIXTURE-WIN", "S-1-5-21-1-2-3-1001",
                            key.decode(), pin, "fixture", True)


def fixture_identity(config):
    return WindowsIdentity(config.expected_hostname, f"{config.expected_hostname}\\{config.username}",
                           config.expected_sid, True)


@pytest.mark.parametrize("changes", [
    {"host": "-oProxyCommand=bad"}, {"port": True}, {"username": "x@untrusted"},
    {"expected_hostname": "server.example"}, {"expected_sid": "S-1-5-32-544"},
    {"expected_sid": "S-1-5-21-0-1-4294967296-10"}, {"identity_ref": "../secret"},
    {"host_public_key": "-----BEGIN OPENSSH PRIVATE KEY-----"},
    {"host_fingerprint": "SHA256:" + "Z" * 43}, {"enabled": 1},
])
def test_configuration_rejects_invalid_boundaries(changes):
    with pytest.raises(ValueError):
        replace(fixture_config(), **changes)


def test_dynamic_address_preserves_host_pin(tmp_path):
    config = fixture_config()
    updated = replace(config, host="192.0.2.67", port=2222)
    target = updated.target(tmp_path / "fixture.pub")
    assert (target.host, target.port, target.host_public_key, target.host_fingerprint) == (
        "192.0.2.67", 2222, config.host_public_key.encode(), config.host_fingerprint,
    )


@pytest.mark.parametrize("changes", [
    {}, {"hostname": "DIFFERENT"}, {"account": "FIXTURE-WIN\\other"}, {"sid": "S-1-5-21-1-2-3-99"},
    {"administrator": False},
])
def test_worker_probes_selected_identity_and_requires_full_windows_identity(tmp_path, changes):
    config = fixture_config()
    public_key = tmp_path / "fixture.pub"
    public_key.write_bytes(_key(b"c")[0])
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, replace(fixture_identity(config), **changes))
    worker = SSHResponseWorker(Mock(), tmp_path, transport=transport)
    result = worker.probe(SSHDevice(uuid4(), config, 1), budget_seconds=4.5)
    assert result.status is (ProbeStatus.IDENTITY_MISMATCH if changes else ProbeStatus.VERIFIED)
    transport.probe_windows.assert_called_once_with(config.target(public_key), budget_seconds=4.5)
    if changes:
        assert result.identity is None


def test_missing_worker_identity_never_connects(tmp_path):
    transport = Mock()
    worker = SSHResponseWorker(Mock(), tmp_path, transport=transport)
    assert worker.probe(SSHDevice(uuid4(), fixture_config(), 1)).status is ProbeStatus.INVALID_CONFIGURATION
    transport.probe_windows.assert_not_called()


@pytest.mark.parametrize("review,reversal", [(True, False), (False, False), (False, True)])
def test_ip_observation_uses_two_bounded_reads(monkeypatch, tmp_path, review, reversal):
    from app.response.ssh_windows_mitigation import WindowsFirewallInventory
    from app.workers import response_ssh_worker as runtime

    now = [100.]
    monkeypatch.setattr(runtime, "monotonic", lambda: now[0])
    worker, claim, transport = _ip_observation_fixture(tmp_path, reversal)
    expected = "absent" if review or reversal else "owned"

    def observe(target, request, *, budget_seconds):
        assert target.probe_timeout == 30 and budget_seconds == (60 if review else 42)
        assert request.phase is runtime.ProcessPhase.OBSERVE
        now[0] += 21
        return {"status": expected}

    def inventory(target, request, *, budget_seconds):
        assert target.probe_timeout == 30 and budget_seconds == (39 if review else 21)
        assert request.plan is claim.plan
        now[0] += 19
        if review or reversal:
            return WindowsFirewallInventory(b"[]", b"[]")
        from test_response_ssh_windows_mitigation import firewall_rows
        import json
        rows = json.dumps(firewall_rows(claim.plan.rules())).encode()
        return WindowsFirewallInventory(rows, rows)

    transport.windows_ip_operation.side_effect = observe
    transport.windows_mitigation_inventory.side_effect = inventory
    if review:
        assert worker._ip_quiescent(claim)
    else:
        proof = worker._verify_ip(claim, 142.)
        assert proof is not None and proof.matches(claim)


def _ip_observation_fixture(tmp_path, reversal=False):
    from ipaddress import ip_network
    from types import SimpleNamespace

    from app.response.domain import ProtectedTargets, validate_action
    from app.response.ssh_windows_mitigation import WindowsMitigationPlan

    device_id, action_id = uuid4(), uuid4()
    device = SSHDevice(device_id, fixture_config(), 1)
    (tmp_path / "fixture.pub").write_bytes(_key(b"c")[0])
    target = {"ip": "192.168.1.3"}
    primary = validate_action(device_id, "block_ip", "manual", target, duration_seconds=180)
    requested = validate_action(device_id, "unblock_ip", "manual", target) if reversal else primary
    management = ProtectedTargets(networks=(ip_network('10.0.0.1/32'),), domains=frozenset({'management.test'}))
    plan = WindowsMitigationPlan(action_id, primary, requested, ProtectedTargets(), management)
    job = SimpleNamespace(job_id=uuid4(), action_id=action_id, device_id=device_id)
    claim = SimpleNamespace(job=job, device=device, plan=plan, original_job_id=uuid4() if reversal else None)
    transport = Mock()
    return SSHResponseWorker(Mock(), tmp_path, transport=transport), claim, transport


@pytest.mark.parametrize("stage,failure,reason", [
    ("claim", OSError("probe_timeout"), "timeout"),
    ("inventory", OSError("host_key_rejected"), "transport_host_key_rejected"),
    ("claim", OSError("private unexpected transport data"), "transport_unavailable"),
    ("inventory", ValueError("private invalid inventory data"), "invalid_reply"),
])
def test_ip_quiescence_denies_missing_evidence_with_sanitized_stage(tmp_path, caplog, stage, failure, reason):
    worker, claim, transport = _ip_observation_fixture(tmp_path)
    transport.windows_ip_operation.return_value = {"status": "absent"}
    operation = transport.windows_ip_operation if stage == "claim" else transport.windows_mitigation_inventory
    operation.side_effect = failure

    assert not worker._ip_quiescent(claim)
    expected = [f"SSH IP quiescence job={claim.job.job_id} stage={stage} reason={reason}"]
    if failure.args == ("probe_timeout",):
        expected.insert(0, f"SSH verification job={claim.job.job_id} stage=ip_claim reason=retry_probe_timeout")
        assert operation.call_count == 2
    assert caplog.messages == expected
    if stage == "claim":
        transport.windows_mitigation_inventory.assert_not_called()


@pytest.mark.parametrize("change,reason", [
    ("scope", "scope_mismatch"),
    ("revision", "configuration_revision_changed"),
    ("state", "state_mismatch"),
    ("reconciled", "already_reconciled"),
    ("claim_time", "claim_deadline_pending"),
])
def test_quiescence_reconciliation_logs_ineligible_state_without_observation(tmp_path, caplog, change, reason):
    from datetime import datetime, timedelta, timezone
    from types import SimpleNamespace

    from app.response.domain import ExecutionState
    from app.response.service import ResponseConflict
    from app.response.ssh_execution import SSHExecutionService
    from app.response.ssh_windows_mitigation import WindowsIPAcceptance

    _, claim, _ = _ip_observation_fixture(tmp_path)
    scope = WindowsIPAcceptance(claim.job.device_id, "192.168.1.3")
    service = object.__new__(SSHExecutionService)
    service._current_policy = Mock()
    service._reviewable_action = Mock(return_value=SimpleNamespace(
        action_id=claim.job.action_id, device_id=claim.job.device_id, execution_state=ExecutionState.UNKNOWN,
    ))
    service._windows_device = Mock()
    now = datetime.now(timezone.utc)
    job = SimpleNamespace(job_id=claim.job.job_id, state="CLAIMED" if change == "state" else "UNKNOWN",
                          reconciled_at=now if change == "reconciled" else None,
                          execution_scope_digest="other" if change == "scope" else scope.digest,
                          config_revision=2 if change == "revision" else 1,
                          claim_expires_at=now + timedelta(seconds=1 if change == "claim_time" else -1))
    repo = Mock()
    repo.ssh_job.return_value = job
    repo.configuration.return_value = claim.device
    repo.now.return_value = now

    with pytest.raises(ResponseConflict):
        service._reconciliation_claim(repo, claim.job.action_id, claim.job.job_id, scope)
    assert caplog.messages == [f"SSH quiescence job={claim.job.job_id} stage=eligibility reason={reason}"]


@pytest.mark.parametrize("case,reason", [
    ("partial", "owned_state_mismatch"),
    ("rule_present", "postcondition_mismatch"),
    ("late_inventory", "timeout"),
])
def test_ip_quiescence_requires_timely_absence_in_both_stores(monkeypatch, tmp_path, caplog, case, reason):
    import json

    from app.response.ssh_windows_mitigation import WindowsFirewallInventory
    from app.workers import response_ssh_worker as runtime

    now = [100.]
    monkeypatch.setattr(runtime, "monotonic", lambda: now[0])
    worker, claim, transport = _ip_observation_fixture(tmp_path)
    transport.windows_ip_operation.return_value = {"status": "partial" if case == "partial" else "absent"}

    def inventory(*args, **kwargs):
        if case == "late_inventory":
            now[0] = 161.
        active = json.dumps([{"name": claim.plan.rules()[0].name}]).encode() if case == "rule_present" else b"[]"
        return WindowsFirewallInventory(active, b"[]")

    transport.windows_mitigation_inventory.side_effect = inventory
    assert not worker._ip_quiescent(claim)
    assert caplog.messages[-1].endswith(f"reason={reason}")
    if case == "partial":
        transport.windows_mitigation_inventory.assert_not_called()


@pytest.mark.parametrize("reverse", [False, True], ids=["block", "unblock"])
@pytest.mark.parametrize("fault,stage,reason", [
    ("inventory_transport", "inventory", "probe_timeout"),
    ("inventory_policy", "inventory_policy", "inventory_rejected"),
    ("remote", "endpoint_prepare", "firewall_policy"),
    ("authorization", "authorization_before_execute", "authorization_denied"),
    ("cutoff", "timing_cutoff", "cutoff_unavailable"),
])
def test_ip_preflight_reports_stage_without_entering_execute(tmp_path, caplog, monkeypatch, reverse, fault, stage, reason):
    from app.endpoint_agent.ip_block import IPBlockRejected
    from app.response.ssh_windows_mitigation import IPObservationError
    from app.workers import response_ssh_worker as runtime

    worker, claim, transport = _ip_observation_fixture(tmp_path, reverse)
    worker._ip_inventory = Mock()
    worker._ip_operation = Mock(return_value={"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3})
    worker._service._may_start.return_value = fault != "authorization"
    plan = Mock()
    claim.plan = plan
    if fault == "inventory_transport":
        worker._ip_inventory.side_effect = OSError("probe_timeout")
    elif fault == "inventory_policy":
        plan.firewall_commands.side_effect = IPBlockRejected("private owned rule information")
    elif fault == "remote":
        worker._ip_operation.side_effect = IPObservationError("firewall_policy")

    deadline = runtime.monotonic() + 80
    if fault == "cutoff":
        from app.response import ssh_windows_process

        def expire_execution_budget(*args):
            monkeypatch.setattr(ssh_windows_process, "monotonic", lambda: deadline - 30)
            return True

        worker._service._may_start.side_effect = expire_execution_budget
    with pytest.raises(runtime.ProcessPreparationDenied):
        worker._execute_ip(claim, deadline)
    assert caplog.messages == [f"SSH preflight job={claim.job.job_id} stage={stage} reason={reason}"]
    assert all(call.args[2] is runtime.ProcessPhase.PREPARE for call in worker._ip_operation.call_args_list)
    transport.windows_ip_operation.assert_not_called()


@pytest.mark.parametrize("fault,stage,reason", [
    ("initial_probe", "initial_probe", "connection_timeout"),
    ("short_claim", "deadline_before_probe", "claim_deadline_elapsed"),
    ("authorization", "authorization_after_probe", "authorization_denied"),
])
def test_ssh_worker_logs_initial_gates_without_running_handler(tmp_path, caplog, fault, stage, reason):
    from datetime import datetime, timedelta, timezone

    from app.response.ssh_windows_mitigation import WindowsIPAcceptance
    from app.workers import response_ssh_worker as runtime

    worker, claim, _ = _ip_observation_fixture(tmp_path)
    worker._scope = WindowsIPAcceptance(claim.job.device_id, "192.168.1.3")
    worker._supported = {runtime.ActionType.BLOCK_IP}
    claim.job.claimed_at = datetime.now(timezone.utc)
    claim.job.claim_expires_at = claim.job.claimed_at + timedelta(seconds=0 if fault == "short_claim" else 30)
    worker.probe = Mock(return_value=ProbeResult(
        ProbeStatus.CONNECTION_TIMEOUT if fault == "initial_probe" else ProbeStatus.VERIFIED))
    worker._service.reconcile_expired.return_value = None
    worker._service._claim.return_value = claim
    worker._service._may_start.return_value = fault != "authorization"
    worker._handlers = {}

    worker.process_once(action_id=claim.job.action_id)
    worker._service._finish.assert_called_once_with(claim, runtime.ExecutionState.FAILED, "preflight_denied")
    assert caplog.messages == [f"SSH preflight job={claim.job.job_id} stage={stage} reason={reason}"]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("after_inventory", [35., 62., 75.])
def test_ip_prepare_reserves_execution_and_verification_time(tmp_path, monkeypatch, reverse, after_inventory):
    from app.response import ssh_windows_process
    from app.workers import response_ssh_worker as runtime

    now = [after_inventory]
    for module in (runtime, ssh_windows_process):
        monkeypatch.setattr(module, "monotonic", lambda: now[0])
    worker, claim, transport = _ip_observation_fixture(tmp_path, reverse)
    worker._ip_inventory = Mock()

    def prepare_and_execute(target, request, *, budget_seconds):
        if request.phase is runtime.ProcessPhase.PREPARE:
            assert target.probe_timeout == 30
            assert budget_seconds == 75 - after_inventory
            now[0] += min(30, budget_seconds)
            return {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
        assert request.phase is runtime.ProcessPhase.EXECUTE and target.probe_timeout == 30
        assert budget_seconds == 90 - now[0]
        assert request.cutoff == 2 + int((budget_seconds - 2) * 10_000_000)
        return {"status": "invoked"}

    transport.windows_ip_operation.side_effect = prepare_and_execute
    with patch.object(type(claim.plan), "firewall_commands"):
        if after_inventory == 75.:
            with pytest.raises(runtime.ProcessPreparationDenied):
                worker._execute_ip(claim, 120.)
            transport.windows_ip_operation.assert_not_called()
        else:
            worker._execute_ip(claim, 120.)
            assert transport.windows_ip_operation.call_count == 2


@pytest.mark.parametrize("handler", ["account", "domain"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize(("failure", "stage", "reason"), [
    ("bad_reply", "endpoint_prepare", "invalid_reply"),
    ("authentication", "endpoint_prepare", "authentication_failed"),
    ("storage", "authorization_before_execute", "storage_unavailable"),
    ("authorization", "authorization_before_execute", "authorization_denied"),
    ("cutoff", "timing_cutoff", "cutoff_unavailable"),
    ("precondition", "execute_precondition", "precondition_rejected"),
])
def test_mitigation_preflight_logs_distinct_failures(tmp_path, monkeypatch, caplog, handler, reverse,
                                                   failure, stage, reason):
    from types import SimpleNamespace
    from uuid import uuid4
    from app.workers import response_ssh_worker as runtime

    service = Mock()
    service._may_start.return_value = failure != "authorization"
    worker = SSHResponseWorker(service, tmp_path)
    claim = SimpleNamespace(job=SimpleNamespace(job_id=uuid4()), plan=SimpleNamespace(reversal=reverse))
    worker._ip_inventory = Mock(return_value=runtime.WindowsHostsInventory(
        "owned" if reverse else "absent", "a" * 64,
    ))
    normal = {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
    worker._ip_operation = Mock(return_value=normal)
    cutoff = Mock(return_value=5)
    monkeypatch.setattr(runtime.ProcessTiming, "cutoff", cutoff)
    if failure == "bad_reply":
        worker._ip_operation.return_value = {"private fixture detail": 1}
    elif failure == "authentication":
        worker._ip_operation.side_effect = OSError("authentication_failed")
    elif failure == "storage":
        service._may_start.side_effect = runtime.ResponseStorageError("private database detail")
    elif failure == "cutoff":
        cutoff.side_effect = TimeoutError("private timing detail")
    elif failure == "precondition":
        worker._ip_operation.side_effect = [normal, {"status": "precondition_failed"}]

    with pytest.raises(runtime.ProcessPreparationDenied):
        getattr(worker, "_execute_" + handler)(claim, runtime.monotonic() + 120)
    phases = [call.args[2] for call in worker._ip_operation.call_args_list]
    expected = [runtime.ProcessPhase.PREPARE]
    if failure == "precondition":
        expected.append(runtime.ProcessPhase.EXECUTE)
    assert phases == expected
    assert caplog.messages == [f"SSH preflight job={claim.job.job_id} stage={stage} reason={reason}"]


@pytest.mark.parametrize(("action", "stage", "first_delay", "retry_deadline", "retry"), [
    ("account", "endpoint_prepare", 30, 60, True),
    ("account", "endpoint_prepare", 46, 60, False),
    ("domain", "inventory", 15, 45, True),
    ("domain", "inventory", 31, 45, False),
    ("ip", "inventory", 30, 45, True),
    ("ip", "inventory", 31, 45, False),
    ("ip", "endpoint_prepare", 30, 75, True),
    ("ip", "endpoint_prepare", 61, 75, False),
    ("scan", "endpoint_prepare", 15, 97, True),
    ("scan", "endpoint_prepare", 83, 97, False),
])
def test_preparation_retry_respects_remaining_work(tmp_path, monkeypatch, caplog, action, stage,
                                                  first_delay, retry_deadline, retry):
    from types import SimpleNamespace
    from uuid import uuid4
    from app.workers import response_ssh_worker as runtime

    now = 0
    monkeypatch.setattr(runtime, "monotonic", lambda: now)
    monkeypatch.setattr(runtime.ProcessTiming, "cutoff", Mock(return_value=5))
    service = Mock()
    service._may_start.return_value = True
    worker = SSHResponseWorker(service, tmp_path)
    plan = Mock(reversal=False)
    claim = SimpleNamespace(job=SimpleNamespace(job_id=uuid4()), plan=plan)
    begins = []
    effects = []
    timing = runtime.ProcessTiming(1, 2, 10_000_000, 3)

    def slow_first(read_stage, deadline):
        nonlocal now
        if stage != read_stage:
            return
        begins.append(deadline)
        if len(begins) == 1:
            now = first_delay
            raise OSError("connection_timeout")

    def inventory(current, limit):
        slow_first("inventory", limit)
        return runtime.WindowsHostsInventory("absent", "a" * 64)

    def operate(current, limit, phase, **kwargs):
        if phase is runtime.ProcessPhase.PREPARE:
            slow_first("endpoint_prepare", limit)
            return {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
        effects.append(limit)
        return {"status": "invoked"}

    def scan(phase, current, limit, **kwargs):
        if phase is runtime.ProcessPhase.PREPARE:
            slow_first("endpoint_prepare", limit)
            return timing
        effects.append(limit)
        return 0

    worker._ip_inventory = inventory
    worker._ip_operation = operate
    worker._scan_operation = scan
    first_limit = 75 if action == "ip" and stage == "endpoint_prepare" else 120
    if retry:
        getattr(worker, "_execute_" + action)(claim, 120)
        assert begins == [first_limit, retry_deadline]
        assert effects == [90 if action == "ip" else 120]
        assert caplog.messages == [f"SSH preflight job={claim.job.job_id} stage={stage} reason=retry_connection_timeout"]
    else:
        with pytest.raises(runtime.ProcessPreparationDenied):
            getattr(worker, "_execute_" + action)(claim, 120)
        assert begins == [first_limit]
        assert not effects
        service._may_start.assert_not_called()


@pytest.mark.parametrize("owned", [False, True])
def test_missing_reversal_claim_review_still_requires_independent_absence(tmp_path, owned):
    import json

    from app.response.ssh_windows_mitigation import IPObservationError, WindowsFirewallInventory
    from app.workers.response_ssh_worker import ProcessPhase

    worker, claim, transport = _ip_observation_fixture(tmp_path, reversal=True)
    worker._ip_operation = Mock(side_effect=[IPObservationError("claim_marker"), {"status": "absent"}])
    active = json.dumps([{"name": claim.plan.rules()[0].name}]).encode() if owned else b"[]"
    transport.windows_mitigation_inventory.return_value = WindowsFirewallInventory(active, b"[]")
    assert worker._ip_quiescent(claim) is not owned
    assert worker._ip_operation.call_args.args[2] is ProcessPhase.OBSERVE
    assert worker._ip_operation.call_args.kwargs == {"review_missing_reversal": True}
