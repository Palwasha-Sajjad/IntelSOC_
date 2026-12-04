import base64
from dataclasses import replace
from hashlib import sha256
from ipaddress import ip_network
import json
from uuid import uuid4

import pytest

from app.response.domain import ProtectedTargets, validate_action
from app.response.ssh_transport import SSHTransport, _Capture
from app.response.ssh_windows_mitigation import (
    WindowsAccountAcceptance, WindowsAccountOperation, WindowsDomainOperation, WindowsFirewallInventory,
    WindowsHostsInventory, WindowsMitigationInventoryRequest,
    WindowsMitigationPlan, is_disposable_target,
)
from app.response.ssh_windows_process import ProcessPhase, ProcessTiming

from test_response_ssh_transport import _key
from test_response_ssh_worker import fixture_config


@pytest.fixture
def plans():
    device, owner = uuid4(), uuid4()
    protection = ProtectedTargets(networks=(ip_network("192.168.1.0/24"),), domains=frozenset({"management.test"}))

    def plan(action, target, *, reverse=False):
        primary = validate_action(device, action, "manual", target, duration_seconds=60)
        reversal = {"block_ip": "unblock_ip", "sinkhole_domain": "unsinkhole_domain"}[action]
        requested = validate_action(device, reversal, "manual", target) if reverse else primary
        return WindowsMitigationPlan(owner, primary, requested, ProtectedTargets(), protection)

    return plan


def firewall_rows(rules):
    return [{
        "name": rule.name, "source": "Local", "profile": "Any", "primary_status": "OK",
        "local_address": ["Any"], "remote_address": [rule.remote_address], "protocol": "Any",
        "program": "Any", "package": "Any", "service": "Any", "interface_alias": ["Any"],
        "interface_type": "Any", "local_port": ["Any"], "remote_port": ["Any"],
        "authentication": "NotRequired", "encryption": "NotRequired", "local_user": "Any",
        "remote_user": "Any", "remote_machine": "Any", "direction": rule.direction,
        "enabled": "True", "action": "Block",
    } for rule in rules]


def test_ip_pair_only_plans_exact_owned_rules_in_both_stores(plans):
    create = plans("block_ip", {"ip": "10.91.0.9"})
    remove = plans("block_ip", {"ip": "10.91.0.9"}, reverse=True)
    rules = create.rules()
    other = [{"name": "third_party"}]
    encode = lambda rows: json.dumps(rows).encode("ascii")
    before = WindowsFirewallInventory(encode(other), encode(other))
    assert all(rules[index].name in cmd and "10.91.0.9/32" in cmd
               for index, cmd in enumerate(create.firewall_commands(before)))
    owned = encode(other + firewall_rows(rules))
    after = WindowsFirewallInventory(owned, owned)
    assert create.firewall_postcondition(after)
    assert not create.firewall_postcondition(replace(after, persistent=encode(other)))
    assert all(rules[index].name in cmd and "third_party" not in cmd
               for index, cmd in enumerate(remove.firewall_commands(after)))
    assert remove.firewall_postcondition(before)
    with pytest.raises(ValueError):
        create.firewall_commands(after)
    with pytest.raises(ValueError):
        remove.firewall_commands(replace(after, active=encode(other)))


def test_reject_protected_targets_and_inexact_reversal(plans):
    with pytest.raises(ValueError):
        plans("block_ip", {"ip": "192.168.1.12"})
    with pytest.raises(ValueError):
        plans("sinkhole_domain", {"domain": "ssh.management.test", "profile": "hosts"})
    plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=True)
    wrong = validate_action(uuid4(), "unblock_ip", "manual", {"ip": "10.91.0.9"})
    with pytest.raises(ValueError):
        replace(plan, requested=wrong)
    assert is_disposable_target(plan.requested, test_ip="10.91.0.9")
    assert not is_disposable_target(plan.requested, test_ip="10.91.0.8")


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_domain_pair_round_trip_preserves_unrelated_bytes(plans, newline):
    target = {"domain": "blocked.test", "profile": "hosts"}
    create = plans("sinkhole_domain", target)
    remove = plans("sinkhole_domain", target, reverse=True)
    baseline = b"\xef\xbb\xbf# untouched" + newline + b"127.0.0.2 other.test # local" + newline
    after = create.hosts_patch(baseline)
    assert after.startswith(baseline)
    assert remove.hosts_patch(after) == baseline
    digest = sha256(baseline).hexdigest()
    before_read = WindowsHostsInventory("absent", digest)
    after_read = WindowsHostsInventory("owned", digest)
    assert create.domain_postcondition(before_read, after_read)
    assert remove.domain_postcondition(after_read, before_read)
    assert not remove.domain_postcondition(after_read, replace(before_read, unrelated_sha256="0" * 64))
    with pytest.raises(ValueError):
        remove.hosts_patch(after + b"192.0.2.1 BLOCKED.TEST." + newline)
    with pytest.raises(ValueError):
        remove.hosts_patch(after.replace(b"127.0.0.1 blocked.test", b"127.0.0.2 blocked.test"))


def test_ssh_inventory_has_fixed_script_and_emits_no_hosts_contents(plans, tmp_path, monkeypatch):
    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"})
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    target = config.target(key)
    request = WindowsMitigationInventoryRequest(plan, config.expected_sid)

    def invoke(args, timeout, payload):
        encoded, frame, tail = payload.split(b"\n")
        assert tail == b""
        script = base64.b64decode(frame, validate=True)
        data = json.loads(base64.b64decode(encoded))
        assert data == {"machine": config.expected_hostname,
                        "account": f"{config.expected_hostname}\\{config.username}",
                        "sid": config.expected_sid, "domain": "blocked.test", "owner": plan.owner.hex}
        loader = base64.b64decode(args[-1].rsplit(" ", 1)[1]).decode("utf-16-le")
        assert "StrictHostKeyChecking=yes" in args and sha256(script).hexdigest() in loader
        assert "In.ReadToEnd" not in loader
        assert b"Unregister" not in script and b"New-NetFirewallRule" not in script
        assert timeout == 4
        return _Capture(0, json.dumps({"state": "absent", "unrelated_sha256": "b" * 64}).encode(), b"", False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", invoke)
    assert SSHTransport().windows_mitigation_inventory(target, request, budget_seconds=4).state == "absent"
    with pytest.raises(ValueError):
        request.decode(b'{"state":"absent"}')


@pytest.mark.parametrize("phase", list(ProcessPhase))
@pytest.mark.parametrize("reverse", [False, True])
def test_domain_phases_send_hash_checked_frames(plans, tmp_path, monkeypatch, phase, reverse):
    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"}, reverse=reverse)
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    target = config.target(key)
    job = uuid4()
    timing = {"timing": ProcessTiming(1, 2, 10_000_000, 3), "cutoff": 5, "expected_unrelated": "b" * 64}
    operation = WindowsDomainOperation(plan, job, uuid4() if reverse else job, config.expected_sid,
                                       phase, **(timing if phase is ProcessPhase.EXECUTE else {}))
    reply = {
        ProcessPhase.PREPARE: {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3},
        ProcessPhase.EXECUTE: {"status": "invoked"},
        ProcessPhase.OBSERVE: {"state": "absent" if reverse else "owned",
                               "unrelated_sha256": "b" * 64, "baseline": "b" * 64},
    }[phase]

    def capture(arguments, timeout, payload):
        request, frame, tail = payload.split(b"\n")
        expected_request, script = operation.payload(target).split(b"\n", 1)
        assert request == expected_request and tail == b""
        assert base64.b64decode(frame, validate=True) == script
        loader = base64.b64decode(arguments[-1].split()[-1]).decode("utf-16-le")
        assert "In.ReadToEnd" not in loader and sha256(script).hexdigest() in loader
        assert "StrictHostKeyChecking=yes" in arguments and timeout == 4
        return _Capture(0, json.dumps(reply).encode(), b"", False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", capture)
    assert SSHTransport().windows_ip_operation(target, operation, budget_seconds=4) == reply


def test_domain_write_binds_readback_digest_and_classifies_pre_write_conflict(plans, tmp_path):
    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"})
    cfg = fixture_config()
    job = uuid4()
    timing = ProcessTiming(1, 2, 10_000_000, 3)
    with pytest.raises(ValueError):
        WindowsDomainOperation(plan, job, job, cfg.expected_sid, ProcessPhase.EXECUTE, timing, 5)
    operation = WindowsDomainOperation(plan, job, job, cfg.expected_sid, ProcessPhase.EXECUTE, timing, 5, "b" * 64)
    wire, _ = operation.payload(cfg.target(tmp_path / "client.pub")).split(b"\n", 1)
    payload = json.loads(base64.b64decode(wire))
    assert (payload["baseline"], payload["domain"], payload["token"]) == ("b" * 64, "blocked.test", job.hex)
    assert operation.decode(b'{"status":"precondition_failed"}') == {"status": "precondition_failed"}
    with pytest.raises(ValueError):
        operation.decode(b'{"status":"precondition_failed","unrelated":"bad"}')


@pytest.mark.parametrize("sid", ["S-1-5-18", "S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-0500", "uid:1001"])
def test_account_scope_rejects_reserved_or_noncanonical_identity(sid):
    with pytest.raises(ValueError):
        WindowsAccountAcceptance(uuid4(), sid, "intelsoc-t-lock")


def test_domain_observer_uses_remaining_budget_and_reports_sanitized_failure(plans, tmp_path, monkeypatch, caplog):
    from types import SimpleNamespace
    from app.response.ssh_windows_mitigation import DomainObservationError
    from app.workers.response_ssh_worker import SSHResponseWorker

    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"})
    config = fixture_config()
    (tmp_path / "fixture.pub").write_bytes(_key(b"b")[0])
    claim = SimpleNamespace(plan=plan, original_job_id=None, job=SimpleNamespace(job_id=uuid4()),
                            device=SimpleNamespace(configuration=config))
    worker = SSHResponseWorker(None, tmp_path)
    monkeypatch.setattr("app.workers.response_ssh_worker.monotonic", lambda: 100.0)
    def invoke(_, target, budget, **kwargs):
        assert min(target.probe_timeout, budget) == 22
        frame = kwargs["operation_payload"].split(b"\n")[1]
        assert b"observation_error" in base64.b64decode(frame, validate=True)
        return _Capture(0, b'{"observation_error":"expiry_task_mismatch"}', b"private diagnostics", False, False)

    monkeypatch.setattr(SSHTransport, "_capture", invoke)
    with pytest.raises(DomainObservationError, match="^expiry_task_mismatch$"):
        worker._verify_domain(claim, 122.0)
    assert "reason=expiry_task_mismatch" in caplog.text
    assert "private diagnostics" not in caplog.text


def test_missing_record_evidence_is_only_accepted_for_primary_domain_review(plans):
    from app.response.ssh_windows_mitigation import WindowsDomainOperation

    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"})
    job = uuid4()
    observe = WindowsDomainOperation(plan, job, job, fixture_config().expected_sid, ProcessPhase.OBSERVE)
    raw = b'{"quiescence":"no_record_no_owned_state"}'
    with pytest.raises(ValueError):
        observe.decode(raw)
    assert replace(observe, missing_record_review=True).decode(raw)["quiescence"] == "no_record_no_owned_state"
    reverse = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"}, reverse=True)
    with pytest.raises(ValueError):
        replace(observe, plan=reverse, missing_record_review=True)


def test_prior_owners_inert_comments_are_preserved_in_a_new_domain_plan(plans):
    plan = plans("sinkhole_domain", {"domain": "blocked.test", "profile": "hosts"})
    old_owner = uuid4().hex.encode("ascii")
    old_comments = b"#27.0.0.1 blocked.test # IntelSOC SSH:" + old_owner + b"\r\n#:1 blocked.test # IntelSOC SSH:" + old_owner + b"\r\n"
    assert plan.hosts_patch(old_comments).startswith(old_comments)


@pytest.mark.parametrize("action", ["block_ip", "unblock_ip", "sinkhole_domain"])
def test_executor_errors_are_allowlisted_instead_of_parsed_as_success(plans, action):
    from app.response.ssh_windows_mitigation import MitigationExecutionError, WindowsDomainOperation, WindowsIPOperation
    from app.response.ssh_windows_process import ProcessTiming

    timing = ProcessTiming(1, 2, 10_000_000, 3)
    job = uuid4()
    args = (fixture_config().expected_sid, ProcessPhase.EXECUTE, timing, 5)
    if action == "sinkhole_domain":
        plan = plans(action, {"domain": "blocked.test", "profile": "hosts"})
        operation = WindowsDomainOperation(plan, job, job, *args, expected_unrelated="a" * 64)
    else:
        plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=action == "unblock_ip")
        operation = WindowsIPOperation(plan, job, uuid4() if plan.reversal else job, *args)
    assert b"execution_error" in operation.script()
    with pytest.raises(MitigationExecutionError, match="^timing_window$"):
        operation.decode(b'{"execution_error":"timing_window"}')
    with pytest.raises(ValueError):
        operation.decode(b'{"execution_error":"raw secret"}')


@pytest.mark.parametrize("reverse", [False, True], ids=["block_ip", "unblock_ip"])
@pytest.mark.parametrize("failure", [False, True], ids=["noisy_success", "terminating_error"])
def test_ip_local_powershell_exposes_only_bounded_protocol_reply(plans, monkeypatch, reverse, failure):
    import os
    from pathlib import Path
    import subprocess

    from app.response import ssh_windows_mitigation as mitigation
    from app.response.ssh_transport import _OUTPUT_LIMIT, _windows_fixed_command

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required for the stream regression")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not powershell.is_file():
        pytest.skip("Windows PowerShell is unavailable")

    script = br'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Invoke-SSHIPAddress {
    Write-Warning ('W' * 5000)
    Write-Verbose ('V' * 5000) -Verbose
    $DebugPreference = 'Continue'
    Write-Debug ('D' * 5000)
    Write-Information ('I' * 5000) -InformationAction Continue
    Write-Host ('H' * 5000)
    Write-Progress -Activity 'synthetic' -Status ('P' * 5000)
    'unsolicited cmdlet result'
'''
    if failure:
        script += b"    Write-Error ('private-error' * 500)\n"
    script += br'''
    [Console]::Out.WriteLine('{"status":"invoked"}')
}
Invoke-SSHIPAddress
'''
    monkeypatch.setattr(mitigation, "fixed_ip_script", lambda: script)
    plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=reverse)
    job = uuid4()
    operation = mitigation.WindowsIPOperation(
        plan, job, uuid4() if reverse else job, fixture_config().expected_sid,
        ProcessPhase.EXECUTE, ProcessTiming(1, 2, 10_000_000, 3), 5,
    )
    body = operation.script()
    encoded_loader = _windows_fixed_command(body).split()[-1]
    result = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded_loader],
        input=b"e30=\n" + body, capture_output=True, timeout=15, check=True,
    )

    assert result.stderr == b""
    assert 0 < len(result.stdout) < _OUTPUT_LIMIT
    if failure:
        with pytest.raises(mitigation.MitigationExecutionError, match="^native_operation$"):
            operation.decode(result.stdout)
    else:
        assert operation.decode(result.stdout) == {"status": "invoked"}


def test_account_operation_binds_exact_sid_and_rejects_response_identity(tmp_path):
    config = fixture_config()
    prefix = config.expected_sid.rsplit("-", 1)[0]
    scope = WindowsAccountAcceptance(uuid4(), prefix + "-1953", "intelsoc-t-lock")
    params = {"account_id": scope.sid, "restriction": "disabled"}
    original = validate_action(scope.device_id, "lock_user", "manual", params, duration_seconds=300)
    reverse = validate_action(scope.device_id, "unlock_user", "manual", params)
    plan = WindowsMitigationPlan(uuid4(), original, reverse, ProtectedTargets(), ProtectedTargets())
    job, original_job = uuid4(), uuid4()
    observation = WindowsAccountOperation(plan, job, original_job, config.expected_sid, ProcessPhase.OBSERVE, scope=scope)
    raw, _ = observation.payload(config.target(tmp_path / "client.pub")).split(b"\n", 1)
    request = json.loads(base64.b64decode(raw))
    assert (request["targetSid"], request["name"], request["token"]) == (scope.sid, scope.name, original_job.hex)
    assert observation.decode(json.dumps({"status": "open", "sid": scope.sid}).encode())["status"] == "open"
    with pytest.raises(ValueError):
        observation.decode(json.dumps({"status": "open", "sid": config.expected_sid}).encode())
    with pytest.raises(ValueError):
        replace(observation, expected_sid=scope.sid)


@pytest.mark.parametrize("failure,reason", [
    ("missing_marker", "claim_marker"),
    ("inventory", "inventory"),
    ("identity", "scope"),
])
def test_ip_local_powershell_observer_classifies_failure_without_raw_output(monkeypatch, plans, failure, reason):
    import os
    from pathlib import Path
    import subprocess

    from app.response import ssh_windows_mitigation as mitigation
    from app.response.ssh_transport import _windows_fixed_command

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required for the observer regression")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not powershell.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    script = br'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$directory = 'C:\fixture'
function Assert-IPStorage($path, $isDirectory) { throw ('private diagnostic' * 800) }
function Read-IPOwnedRules { throw ('private firewall error' * 800) }
function Invoke-SSHIPAddress {
    $q = @{job='test'}
'''
    script += {
        "missing_marker": b'    Assert-IPStorage (Join-Path $directory "$($q.job).claim") $false\n',
        "inventory": b"    Read-IPOwnedRules\n",
        "identity": b"    throw 'identity'\n",
    }[failure]
    script += b"}\nInvoke-SSHIPAddress\n"
    monkeypatch.setattr(mitigation, "fixed_ip_script", lambda: script)
    plan = plans("block_ip", {"ip": "10.91.0.9"})
    job = uuid4()
    request = mitigation.WindowsIPOperation(plan, job, job, fixture_config().expected_sid, ProcessPhase.OBSERVE)
    body = request.script()
    result = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", _windows_fixed_command(body).split()[-1]],
        input=b"e30=\n" + body, capture_output=True, timeout=15, check=True,
    )

    assert result.stderr == b"", result.stderr.decode(errors="replace")
    assert json.loads(result.stdout) == {"observation_error": reason}
    with pytest.raises(mitigation.IPObservationError, match=f"^{reason}$"):
        request.decode(result.stdout)
    with pytest.raises(ValueError):
        request.decode(b'{"observation_error":"raw secret"}')


@pytest.mark.parametrize("phase", list(ProcessPhase))
@pytest.mark.parametrize("reverse", [False, True])
def test_all_ip_phases_send_hash_checked_frames(plans, tmp_path, monkeypatch, phase, reverse):
    from app.response.ssh_windows_mitigation import WindowsIPOperation
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=reverse)
    job = uuid4()
    timing = {"timing": ProcessTiming(1, 2, 10_000_000, 3), "cutoff": 5} if phase is ProcessPhase.EXECUTE else {}
    request = WindowsIPOperation(plan, job, uuid4() if reverse else job, config.expected_sid, phase, **timing)

    def invoke(args, timeout, payload, *, stderr_limit):
        fields = payload.split(b"\n")
        assert len(fields) == 3 and fields[2] == b""
        body = base64.b64decode(fields[1], validate=True)
        assert body == request.script()
        loader = base64.b64decode(args[-1].split()[-1]).decode("utf-16-le")
        assert "In.ReadToEnd" not in loader and sha256(body).hexdigest() in loader
        reply = {ProcessPhase.EXECUTE: b'{"status":"invoked"}', ProcessPhase.OBSERVE: b'{"status":"absent"}',
                 ProcessPhase.PREPARE: b'{"boot":1,"counter":2,"frequency":10000000,"utc":3}'}[phase]
        return _Capture(0, reply, b"", False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", invoke)
    SSHTransport().windows_ip_operation(config.target(key), request, budget_seconds=4)


@pytest.mark.parametrize("phase", list(ProcessPhase))
@pytest.mark.parametrize("reverse", [False, True])
def test_account_phases_send_hash_checked_frames(tmp_path, monkeypatch, phase, reverse):
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    scope = WindowsAccountAcceptance(uuid4(), config.expected_sid.rsplit("-", 1)[0] + "-1953", "intelsoc-t-lock")
    parameters = {"account_id": scope.sid, "restriction": "disabled"}
    primary = validate_action(scope.device_id, "lock_user", "manual", parameters, duration_seconds=300)
    requested = validate_action(scope.device_id, "unlock_user", "manual", parameters) if reverse else primary
    plan = WindowsMitigationPlan(uuid4(), primary, requested, ProtectedTargets(), ProtectedTargets())
    job = uuid4()
    timing = {"timing": ProcessTiming(1, 2, 10_000_000, 3), "cutoff": 5} if phase is ProcessPhase.EXECUTE else {}
    operation = WindowsAccountOperation(plan, job, uuid4() if reverse else job, config.expected_sid,
                                        phase, scope=scope, **timing)
    target = config.target(key)
    reply = {
        ProcessPhase.PREPARE: {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3},
        ProcessPhase.EXECUTE: {"status": "invoked"},
        ProcessPhase.OBSERVE: {"status": "open" if reverse else "owned", "sid": scope.sid},
    }[phase]

    def capture(arguments, timeout, payload):
        request, frame, tail = payload.split(b"\n")
        expected_request, script = operation.payload(target).split(b"\n", 1)
        assert request == expected_request and tail == b""
        assert base64.b64decode(frame, validate=True) == script
        loader = base64.b64decode(arguments[-1].split()[-1]).decode("utf-16-le")
        assert "In.ReadToEnd" not in loader and sha256(script).hexdigest() in loader
        assert "StrictHostKeyChecking=yes" in arguments and timeout == 4
        return _Capture(0, json.dumps(reply).encode(), b"", False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", capture)
    assert SSHTransport().windows_ip_operation(target, operation, budget_seconds=4) == reply


def test_missing_reversal_review_binds_original_and_reversal_jobs(plans, tmp_path):
    from app.response.ssh_windows_mitigation import WindowsIPOperation
    config = fixture_config()
    plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=True)
    job, original = uuid4(), uuid4()
    operation = WindowsIPOperation(plan, job, original, config.expected_sid, ProcessPhase.OBSERVE,
                                   review_missing_reversal=True)
    payload = json.loads(base64.b64decode(operation.payload(config.target(tmp_path / "client.pub")).split(b"\n")[0]))
    assert (payload["job"], payload["token"], payload["missing_reversal_job"]) == (original.hex, original.hex, job.hex)
    with pytest.raises(ValueError):
        replace(operation, phase=ProcessPhase.PREPARE)
    with pytest.raises(ValueError):
        replace(operation, owner_job_id=job)


@pytest.mark.parametrize("case,expected", [("expired_missing", "absent"), ("unexpired", "ownership_record"),
                                           ("expired_present", "ownership_record")])
def test_ip_reversal_review_native_guard(plans, tmp_path, monkeypatch, case, expected):
    import os
    import subprocess
    from pathlib import Path

    from app.response import ssh_windows_mitigation as m
    from app.response.ssh_transport import _windows_fixed_command

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not exe.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    job, original = uuid4(), uuid4()
    if case == "expired_present":
        (tmp_path / f"{job.hex}.claim").touch()
    directory = str(tmp_path).replace("'", "''")
    expires = "[DateTime]::MaxValue.Ticks" if case == "unexpired" else "0"
    script = f"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$directory='{directory}'
function Read-IPRecord($owner) {{ @{{expires={expires}}} }}
function Invoke-SSHIPAddress {{
    $q = @{{ phase='observe'; reverse=$true; job='{original.hex}'; token='{original.hex}'; missing_reversal_job='{job.hex}' }}
    [void](Read-IPRecord $q.job)
    [Console]::Out.WriteLine('{{"status":"absent"}}')
}}
Invoke-SSHIPAddress
""".encode()
    monkeypatch.setattr(m, "fixed_ip_script", lambda: script)
    plan = plans("block_ip", {"ip": "10.91.0.9"}, reverse=True)
    request = m.WindowsIPOperation(plan, job, original, fixture_config().expected_sid, ProcessPhase.OBSERVE,
                                   review_missing_reversal=True)
    body = request.script()
    loader = _windows_fixed_command(body, framed=True).split()[-1]
    result = subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", loader],
                            input=b"e30=\n" + base64.b64encode(body) + b"\n",
                            capture_output=True, timeout=15, check=True)
    if expected == "absent":
        assert request.decode(result.stdout) == {"status": "absent"}
    else:
        with pytest.raises(m.IPObservationError, match=f"^{expected}$"):
            request.decode(result.stdout)



@pytest.mark.parametrize("entry,reader,suffix", [
    ("Invoke-SSHIPAddress", "Read-IPRecord", ".claim"),
    ("Invoke-SSHDomain", "Get-DomainRecord", ".json"),
    ("Invoke-SSHAccount", "Read-AccountRecord", ".json"),
])
@pytest.mark.parametrize("case", ["missing", "present", "expired", "wrong_phase"])
def test_reversal_recovery_native_guard(tmp_path, entry, reader, suffix, case):
    import os
    from pathlib import Path
    import subprocess

    from app.response.ssh_transport import _windows_fixed_command
    from app.response.ssh_windows_mitigation import _reversal_recovery_observer

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not exe.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    original, denied = uuid4(), uuid4()
    if case == "present":
        (tmp_path / (denied.hex + suffix)).touch()
    directory = str(tmp_path).replace("'", "''")
    expires = "0" if case == "expired" else "[DateTime]::MaxValue.Ticks"
    phase = "execute" if case == "wrong_phase" else "observe"
    script = f"""
$directory='{directory}'
function {reader}($id) {{ @{{expires=[long]({expires})}} }}
function {entry} {{
    $q = @{{phase='{phase}'; reverse=$false; job='{original.hex}'; token='{original.hex}'; denied_reversal='{denied.hex}'}}
    [void]({reader} $q.job)
    [Console]::Out.WriteLine('owned')
}}
{entry}
""".encode()
    body = _reversal_recovery_observer(script, entry.encode(), reader.encode(), suffix.encode())
    loader = _windows_fixed_command(body, framed=True).split()[-1]
    result = subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", loader],
                            input=b"e30=\n" + base64.b64encode(body) + b"\n", capture_output=True, timeout=15)
    if case == "missing":
        assert result.returncode == 0 and result.stdout.strip() == b"owned"
    else:
        assert result.returncode != 0 and not result.stdout



@pytest.mark.parametrize("case", ["absent", "existing", "record", "task", "rule", "task_error"])
def test_missing_primary_ip_review_native_guard(tmp_path, monkeypatch, plans, case):
    import os
    from pathlib import Path
    import subprocess

    from app.response import ssh_windows_mitigation as mitigation
    from app.response.ssh_transport import _windows_fixed_command

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required")
    exe = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not exe.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    job = uuid4()
    plan = plans("block_ip", {"ip": "10.91.0.9"})
    if case == "existing":
        (tmp_path / f"{job.hex}.claim").touch()
    if case == "record":
        (tmp_path / f"{plan.owner.hex}.json").touch()
    test_dir = str(tmp_path).replace("'", "''")
    task = {
        "task": f"@{{TaskName='IntelSOC-SSH-IP-{plan.owner.hex}'}}",
        "task_error": "throw 'unavailable'",
    }.get(case, "")
    owned = "@{a=1}" if case == "rule" else "@{}"
    script = f"""
$directory='{test_dir}'
New-Module -Name ScheduledTasks -ScriptBlock {{
    function Get-ScheduledTask {{ [CmdletBinding()]param() {task} }}
}} | Import-Module
function Assert-IPStorage($path,$unused) {{ $null=Get-Item -LiteralPath $path -ErrorAction Stop }}
function Read-IPOwnedRules {{ {owned} }}
function Invoke-SSHIPAddress {{
    $q=@{{phase='observe'; reverse=$false; missing_primary_review=$true; job='{job.hex}';
          token='{job.hex}'; owner='{plan.owner.hex}'; ip='10.91.0.9'}}
    Assert-IPStorage (Join-Path $directory "$($q.job).claim") $false
    [Console]::Out.WriteLine('{{"status":"absent"}}')
}}
Invoke-SSHIPAddress
""".encode()
    monkeypatch.setattr(mitigation, "fixed_ip_script", lambda: script)
    operation = mitigation.WindowsIPOperation(plan, job, job, fixture_config().expected_sid,
                                              ProcessPhase.OBSERVE, review_missing_primary=True)
    body = operation.script()
    loader = _windows_fixed_command(body, framed=True).split()[-1]
    result = subprocess.run([str(exe), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", loader],
                            input=b"e30=\n" + base64.b64encode(body) + b"\n", capture_output=True, timeout=15,
                            check=True)
    if case in {"absent", "existing"}:
        if case == "absent":
            assert json.loads(result.stdout) == {"quiescence": "no_record_no_owned_state"}
        assert operation.decode(result.stdout) == {"status": "absent"}
    else:
        with pytest.raises(mitigation.IPObservationError):
            operation.decode(result.stdout)


def test_missing_primary_ip_reply_is_scoped_to_review(plans):
    from app.response.ssh_windows_mitigation import WindowsIPOperation

    job = uuid4()
    sid = fixture_config().expected_sid
    plan = plans("block_ip", {"ip": "10.91.0.9"})
    operation = WindowsIPOperation(plan, job, job, sid, ProcessPhase.OBSERVE)
    with pytest.raises(ValueError):
        operation.decode(b'{"quiescence":"no_record_no_owned_state"}')
    with pytest.raises(ValueError):
        WindowsIPOperation(plan, job, job, sid, ProcessPhase.PREPARE, review_missing_primary=True)
    with pytest.raises(ValueError):
        replace(operation, plan=plans("block_ip", {"ip": "10.91.0.9"}, reverse=True), review_missing_primary=True)
