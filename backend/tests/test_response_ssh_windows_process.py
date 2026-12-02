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
from app.workers.response_ssh_worker import SSHResponseWorker
from test_response_ssh_worker import fixture_config, fixture_identity


@pytest.fixture
def scoped_target():
    fixture = WindowsProcessFixture(uuid4(), r"C:\ProgramData\IntelSOC-SSH-Acceptance\fixture.exe", "f" * 64)
    spec = validate_action(fixture.device_id, "kill_process", "manual", {
        "pid": 4132, "started_at": "2026-12-02T11:22:33.111111Z", "executable": fixture.executable,
    })
    return fixture, spec


def test_typed_operation_preserves_host_pin_and_supplies_fixed_script(scoped_target, tmp_path, monkeypatch):
    fixture, spec = scoped_target
    config = fixture_config()
    key = tmp_path / "client.pub"
    key.write_bytes(_key(b"b")[0])
    target = config.target(key)
    operation = ProcessOperation(ProcessPhase.OBSERVE, uuid4(), fixture, spec, config.expected_sid)

    def run(args, timeout, payload):
        assert "-n" not in args and "StrictHostKeyChecking=yes" in args
        identity = Path(args[args.index("-i") + 1])
        assert (identity.parent / "known_hosts").read_bytes().endswith(_key(b"a")[0] + b"\n")
        serialized, script = payload.split(b"\n", 1)
        request = json.loads(base64.b64decode(serialized))
        assert request["sid"] == config.expected_sid and request["phase"] == "observe"
        assert request["job"] == operation.job_id.hex and request["pid"] == 4132
        assert b"Assert-ProtectedItem $marker" in script and timeout == 4
        assert args[-1].startswith(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ")
        loader = base64.b64decode(args[-1].rsplit(" ", 1)[1]).decode("utf-16-le")
        assert sha256(script).hexdigest() in loader
        return _Capture(0, b'{"status":"absent"}', b"", False, False)

    with monkeypatch.context() as patch:
        patch.setattr("app.response.ssh_transport._execute", run)
        transport = SSHTransport()
        assert transport.windows_process(target, operation, budget_seconds=4) == {"status": "absent"}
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


def test_read_only_preparation_failure_prevents_mutation(scoped_target, tmp_path):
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
    transport.windows_process.side_effect = OSError("read-only preparation unavailable")
    worker = SSHResponseWorker(service, tmp_path, process_fixture=fixture, transport=transport)
    worker.process_once(action_id=action_id)
    service._finish.assert_called_once_with(claim, ExecutionState.FAILED, "preflight_denied")
    assert [call.args[1].phase for call in transport.windows_process.call_args_list] == [ProcessPhase.PREPARE]
