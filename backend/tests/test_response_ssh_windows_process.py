import base64
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.domain import ExecutionState, validate_action
from app.response.ssh_execution import SSHDevice
from app.response.ssh_transport import ProbeResult, ProbeStatus, SSHTransport, _Capture
from app.response.ssh_windows_process import (
    ProcessOperation, ProcessPhase, ProcessTiming, WindowsProcessFixture, decode_reply,
)
from test_response_ssh_transport import _key
from app.workers.response_ssh_worker import ProcessPreparationDenied, SSHResponseWorker
from test_response_ssh_worker import fixture_config, fixture_identity


@pytest.fixture
def scoped_target():
    fixture = WindowsProcessFixture(uuid4(), r"C:\ProgramData\IntelSOC-SSH-Acceptance\fixture.exe", "f" * 64)
    spec = validate_action(fixture.device_id, "kill_process", "manual", {
        "pid": 4132, "started_at": "2026-12-02T11:22:33.111111Z", "executable": fixture.executable,
    })
    return fixture, spec


@pytest.mark.parametrize(("phase", "reply"), [
    (ProcessPhase.OBSERVE, {"status": "absent"}),
    (ProcessPhase.PREPARE, {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}),
    (ProcessPhase.EXECUTE, {"status": "invoked"}),
])
def test_typed_operation_preserves_host_pin_and_supplies_fixed_script(scoped_target, tmp_path, monkeypatch, phase, reply):
    fixture, spec = scoped_target
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    target = config.target(key)
    timing = {"timing": ProcessTiming(1, 2, 10_000_000, 3), "cutoff": 3} if phase is ProcessPhase.EXECUTE else {}
    operation = ProcessOperation(phase, uuid4(), fixture, spec, config.expected_sid, **timing)

    def run(args, timeout, payload):
        assert "-n" not in args and "StrictHostKeyChecking=yes" in args
        identity = Path(args[args.index("-i") + 1])
        assert (identity.parent / "known_hosts").read_bytes().endswith(_key(b"a")[0] + b"\n")
        serialized, frame, end = payload.split(b"\n")
        assert end == b""
        script = base64.b64decode(frame, validate=True)
        request = json.loads(base64.b64decode(serialized))
        assert request["sid"] == config.expected_sid and request["phase"] == phase.value
        assert request["job"] == operation.job_id.hex and request["pid"] == 4132
        assert b"Assert-ProtectedItem $marker" in script and timeout == 4
        assert args[-1].startswith(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ")
        loader = base64.b64decode(args[-1].rsplit(" ", 1)[1]).decode("utf-16-le")
        assert sha256(script).hexdigest() in loader
        assert "ReadToEnd" not in loader and "FromBase64String($frame)" in loader
        return _Capture(0, json.dumps(reply).encode(), b"", False, False)

    with monkeypatch.context() as patch:
        patch.setattr("app.response.ssh_transport._execute", run)
        transport = SSHTransport()
        assert transport.windows_process(target, operation, budget_seconds=4) == reply
        with pytest.raises(ValueError):
            transport.windows_process(target, "command", budget_seconds=4)


@pytest.mark.parametrize("parameter,value", [
    ("pid", 4), ("executable", r"C:\Windows\System32\sshd.exe"),
    ("executable", r"C:\Temp\fixture.exe"),
])
def test_process_scope_rejects_wrong_target(scoped_target, parameter, value):
    fixture, spec = scoped_target
    altered = replace(spec, parameters=spec.parameters.model_copy(update={parameter: value}))
    with pytest.raises(ValueError):
        ProcessOperation(ProcessPhase.PREPARE, uuid4(), fixture, altered, fixture_config().expected_sid)


def test_scope_rejects_wrong_device_and_execute_needs_bounded_timing(scoped_target):
    fixture, spec = scoped_target
    sid = fixture_config().expected_sid
    with pytest.raises(ValueError):
        ProcessOperation(ProcessPhase.OBSERVE, uuid4(), fixture, replace(spec, device_id=uuid4()), sid)
    timing = ProcessTiming(10, 20, 10_000_000, 25)
    assert timing.cutoff(monotonic() + 3) > timing.counter
    with pytest.raises(TimeoutError):
        timing.cutoff(monotonic())
    with pytest.raises(ValueError):
        ProcessOperation(ProcessPhase.EXECUTE, uuid4(), fixture, spec, sid, timing, timing.counter)


@pytest.mark.parametrize("result", [
    b'{"status":"invoked"}', b'{"status":"absent","extra":0}', b'{"status":false}', b'null',
])
def test_observation_rejects_executor_receipt_or_malformed_reply(result):
    with pytest.raises(ValueError):
        decode_reply(result, ProcessPhase.OBSERVE)


@pytest.mark.parametrize(("failure", "stage", "reason"), [
    ("timeout", "endpoint_prepare", "probe_timeout"),
    ("unsanitized", "endpoint_prepare", "transport_unavailable"),
    ("malformed", "endpoint_prepare", "invalid_reply"),
    ("revoked", "authorization_before_execute", "authorization_denied"),
    ("cutoff", "timing_cutoff", "cutoff_unavailable"),
])
def test_read_only_preparation_failure_prevents_mutation(scoped_target, tmp_path, monkeypatch, caplog,
                                                        failure, stage, reason):
    fixture, spec = scoped_target
    config = fixture_config()
    (tmp_path / "fixture.pub").write_bytes(_key(b"b")[0])
    action_id = uuid4()
    service = Mock()
    service.reconcile_expired.return_value = None
    service._may_start.return_value = True
    started = datetime.fromisoformat(spec.parameters.started_at)
    job = SimpleNamespace(job_id=uuid4(), claimed_at=started, claim_expires_at=started + timedelta(seconds=100))
    claim = SimpleNamespace(device=SSHDevice(fixture.device_id, config, 1), spec=spec, job=job)
    service._claim.return_value = claim
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, fixture_identity(config))
    transport.windows_process.return_value = {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
    if failure == "timeout":
        transport.windows_process.side_effect = OSError("probe_timeout")
    elif failure == "unsanitized":
        transport.windows_process.side_effect = OSError("read-only preparation unavailable")
    elif failure == "malformed":
        transport.windows_process.return_value = {"invalid": "private response"}
    elif failure == "revoked":
        service._may_start.side_effect = [True, False]
    else:
        monkeypatch.setattr(ProcessTiming, "cutoff", Mock(side_effect=TimeoutError("private timing detail")))
    worker = SSHResponseWorker(service, tmp_path, process_fixture=fixture, transport=transport)
    worker.process_once(action_id=action_id)
    service._finish.assert_called_once_with(claim, ExecutionState.FAILED, "preflight_denied")
    expected_attempts = 2 if failure == "timeout" else 1
    assert [call.args[1].phase for call in transport.windows_process.call_args_list] == [
        ProcessPhase.PREPARE
    ] * expected_attempts
    assert f"job={job.job_id} stage={stage} reason={reason}" in caplog.text
    assert "read-only preparation unavailable" not in caplog.text and "private timing detail" not in caplog.text


@pytest.mark.parametrize(("deadline", "retry_allowed"), [(60, True), (59, False)])
def test_process_prepare_retries_timeout_only_with_execution_and_verification_reserves(
    tmp_path, monkeypatch, deadline, retry_allowed,
):
    from app.workers import response_ssh_worker as runtime

    now = 0
    calls = []
    monkeypatch.setattr(runtime, "monotonic", lambda: now)
    cutoff = Mock(return_value=9)
    monkeypatch.setattr(ProcessTiming, "cutoff", cutoff)
    service = Mock()
    service._may_start.return_value = True
    worker = SSHResponseWorker(service, tmp_path)
    claim = SimpleNamespace(job=SimpleNamespace(job_id=uuid4()))

    def operation(phase, current_claim, budget_deadline, **timing):
        nonlocal now
        assert current_claim is claim
        calls.append((phase, budget_deadline))
        if len(calls) == 1:
            now += 15
            raise OSError("probe_timeout")
        if phase is ProcessPhase.PREPARE:
            now += 8
            return {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
        assert timing["cutoff"] == 9

    monkeypatch.setattr(worker, "_process_operation", operation)
    if retry_allowed:
        worker._execute_process(claim, deadline)
        assert calls == [(ProcessPhase.PREPARE, 30), (ProcessPhase.PREPARE, 30), (ProcessPhase.EXECUTE, 45)]
        cutoff.assert_called_once_with(45)
        service._may_start.assert_called_once_with(claim)
    else:
        with pytest.raises(ProcessPreparationDenied):
            worker._execute_process(claim, deadline)
        assert calls == [(ProcessPhase.PREPARE, 29)]
        cutoff.assert_not_called()
        service._may_start.assert_not_called()


def test_process_transport_rejects_tampered_script_frame(scoped_target, tmp_path, monkeypatch):
    import os
    import subprocess

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not powershell.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    body = b"""[Console]::Out.WriteLine('{"status":"absent"}')\n"""
    monkeypatch.setattr("app.response.ssh_windows_process.fixed_script", lambda: body)
    fixture, spec = scoped_target
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    target = config.target(key)
    operation = ProcessOperation(ProcessPhase.OBSERVE, uuid4(), fixture, spec, config.expected_sid)

    def tamper(args, timeout, payload):
        request, frame, end = payload.split(b"\n")
        assert not end and base64.b64decode(frame, validate=True) == body
        changed = request + b"\n" + base64.b64encode(body + b" ") + b"\n"
        result = subprocess.run(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", args[-1].split()[-1]],
            input=changed, capture_output=True, timeout=timeout, check=False,
        )
        assert result.returncode == 1 and not result.stdout
        assert b"script" in result.stderr
        return _Capture(result.returncode, result.stdout, result.stderr, False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", tamper)
    with pytest.raises(OSError, match="remote_error"):
        SSHTransport().windows_process(target, operation, budget_seconds=15)


@pytest.mark.parametrize(("failure", "expected", "attempts", "diagnostic"), [
    ("timeout_then_absent", "postcondition_verified", 2, "retry_probe_timeout"),
    ("both_timeout", "verification_unavailable", 2, "reason=probe_timeout"),
    ("bad_evidence", "verification_unavailable", 1, "reason=invalid_evidence"),
    ("target_present", "verification_unavailable", 1, "reason=not_verified"),
    ("deadline_exhausted", "claim_expired", 1, "reason=claim_deadline_elapsed"),
    ("late_evidence", "claim_expired", 1, "stage=evidence reason=claim_deadline_elapsed"),
])
def test_process_verification_observation_outcomes(
    scoped_target, tmp_path, monkeypatch, caplog, failure, expected, attempts, diagnostic,
):
    from app.workers import response_ssh_worker as runtime

    fixture, spec = scoped_target
    config = fixture_config()
    (tmp_path / "fixture.pub").write_bytes(_key(b"b")[0])
    service = Mock()
    service.reconcile_expired.return_value = None
    service._may_start.return_value = True
    started = datetime.fromisoformat(spec.parameters.started_at)
    job = SimpleNamespace(job_id=uuid4(), action_id=uuid4(), device_id=fixture.device_id,
                          claimed_at=started, claim_expires_at=started + timedelta(seconds=120))
    claim = SimpleNamespace(device=SSHDevice(fixture.device_id, config, 1), spec=spec, job=job)
    service._claim.return_value = claim
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, fixture_identity(config))
    worker = SSHResponseWorker(service, tmp_path, process_fixture=fixture, transport=transport)
    now = 100.0
    observed = []
    monkeypatch.setattr(runtime, "monotonic", lambda: now)
    monkeypatch.setattr(ProcessTiming, "cutoff", Mock(return_value=5))

    def run(target, operation, *, budget_seconds):
        nonlocal now
        if operation.phase is ProcessPhase.PREPARE:
            return {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3}
        if operation.phase is ProcessPhase.EXECUTE:
            now = 191.0
            return {"status": "invoked"}
        observed.append(budget_seconds)
        if failure in ("deadline_exhausted", "late_evidence"):
            now = 220.0
        if failure in ("both_timeout", "deadline_exhausted") or (failure == "timeout_then_absent" and len(observed) == 1):
            now += min(15 if len(observed) == 1 else 5, budget_seconds)
            raise OSError("probe_timeout")
        if failure == "bad_evidence":
            raise ValueError("private evidence")
        return {"status": "present" if failure == "target_present" else "absent"}

    transport.windows_process.side_effect = run
    worker.process_once(action_id=job.action_id)
    assert len(observed) == attempts and observed[0] == 29
    if attempts == 2:
        assert observed == [29, 14]
    phases = [c.args[1].phase for c in transport.windows_process.call_args_list]
    assert phases == [ProcessPhase.PREPARE, ProcessPhase.EXECUTE] + [ProcessPhase.OBSERVE] * attempts
    args = service._finish.call_args.args
    assert args[:3] == (claim, ExecutionState.SUCCEEDED if expected == "postcondition_verified" else ExecutionState.UNKNOWN,
                        expected)
    assert len(args) == (4 if expected == "postcondition_verified" else 3)
    if diagnostic:
        assert diagnostic in caplog.text
    assert "private evidence" not in caplog.text
