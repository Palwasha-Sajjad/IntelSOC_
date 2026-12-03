"""Exercise the disposable Defender path with inert events and a stub SSH transport."""

import base64
from contextlib import nullcontext
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.response.domain import ActionType, ExecutionState, validate_action
from app.response.lab_defender_receipt import DEFENDER_CHANNEL, WINDOWS_PILOT_FIXTURE_DIGEST, _PROVIDER
from app.response.service import ResponseConflict
from app.response.ssh_execution import SSHClaim, SSHDevice, SSHExecutionService, SSHJob
from app.response.ssh_transport import ProbeResult, ProbeStatus, SSHTransport, _Capture
from app.response.ssh_windows_process import ProcessPhase, ProcessTiming
from app.response.ssh_windows_scan import SCAN_OBSERVATION_LIMIT, WindowsDefenderAcceptance, WindowsScanOperation
from app.workers.response_ssh_worker import SSHResponseWorker
from test_response_ssh_transport import _key
from test_response_ssh_worker import fixture_config, fixture_identity


CREATED = datetime(2026, 6, 1, tzinfo=timezone.utc)


@pytest.fixture
def operation():
    scope = WindowsDefenderAcceptance(uuid4())
    spec = validate_action(scope.device_id, "scan_endpoint", "manual", {"profile": scope.profile})
    return WindowsScanOperation(ProcessPhase.OBSERVE, uuid4(), scope, spec, fixture_config().expected_sid)


def observation(operation, scan_id, *, end_kind=1001, other_scan=False, other_target=False,
                end_sid=None, end_record=102, start_offset=1):
    target = replace(operation, job_id=uuid4()).fixture if other_target else operation.fixture
    def event(kind, record, time, sid, identifier, **fields):
        return {"kind": str(kind), "record_id": record, "time": time.isoformat().replace("+00:00", ".0000000Z"),
                "provider": _PROVIDER, "channel": DEFENDER_CHANNEL,
                "data": {"Scan ID": "{" + str(identifier) + "}", "SID": sid, "Scan Parameters": "Custom Scan", **fields}}
    events = [
        event(1000, 101, CREATED + timedelta(seconds=start_offset), operation.expected_sid, scan_id,
              **{"Scan Resources": "file:_" + target}),
        event(end_kind, end_record, CREATED + timedelta(seconds=5), end_sid or operation.expected_sid,
              uuid4() if other_scan else scan_id),
    ]
    return {"events": events[::-1], "digest": WINDOWS_PILOT_FIXTURE_DIGEST,
            "source": "defender_operational",
            "created": "2026-06-01T00:00:00.0000000Z", "observed": "2026-06-01T00:00:06.0000000Z"}


def decode(operation, body):
    return operation.decode(json.dumps(body).encode(), hostname=fixture_config().expected_hostname)


@pytest.mark.parametrize("kind", [1001, 1002, 1005])
def test_terminal_events_are_bound_to_the_job_and_native_scan(operation, kind):
    scan_id = uuid4()
    proof = decode(operation, observation(operation, scan_id, end_kind=kind))
    assert proof.evidence_id == scan_id and proof.completed is (kind == 1001)
    assert proof.findings.duration_ms == 4000 and proof.findings.threat_count is None
    assert proof.findings.threats is None
    assert decode(operation, {"status": "pending"}) is None


@pytest.mark.parametrize("changes", [
    {"other_scan": True}, {"other_target": True}, {"end_record": 101}, {"start_offset": -1},
    {"end_sid": "S-1-5-21-1-2-3-1002"},
])
def test_unrelated_or_stale_terminal_events_are_rejected(operation, changes):
    with pytest.raises(ValueError):
        decode(operation, observation(operation, uuid4(), **changes))


def test_invocation_and_altered_fixture_cannot_be_verified(operation):
    with pytest.raises(ValueError):
        decode(operation, {"exit_code": 0})
    evidence = observation(operation, uuid4())
    with pytest.raises(ValueError):
        decode(operation, evidence | {"digest": "0" * 64})
    with pytest.raises(ValueError):
        decode(operation, evidence | {"events": evidence["events"][1:]})


def security_observation(operation, case="completed", version="4.18.26010.5-0"):
    image = rf"C:\ProgramData\Microsoft\Windows Defender\Platform\{version}\MpCmdRun.exe"
    parent = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    target = operation.fixture if case != "wrong_command" else operation.fixture + ".other"
    sid = operation.expected_sid
    launch = {
        "NewProcessId": "0x2e44", "SubjectLogonId": "0x555", "SubjectUserSid": sid,
        "ParentProcessName": parent, "NewProcessName": image,
        "CommandLine": f'"{image}" -Scan -ScanType 3 -File "{target}" -DisableRemediation',
    }
    end = {
        "ProcessId": "0x1234" if case == "wrong_pid" else "0x2e44", "ProcessName": image,
        "SubjectLogonId": "0x666" if case == "wrong_logon" else "0x555",
        "SubjectUserSid": "S-1-5-18" if case == "wrong_sid" else sid,
        "Status": "0x2" if case == "nonzero_exit" else "0x0",
    }

    def event(kind, record, time, data):
        provider = "Synthetic" if case == "wrong_provider" else "Microsoft-Windows-Security-Auditing"
        return {"kind": str(kind), "record_id": record, "time": time, "provider": provider,
                "channel": "Security", "data": data}

    started = "2026-05-31T23:59:59.0000000Z" if case == "stale_launch" else "2026-06-01T00:00:01.0000000Z"
    wire = observation(operation, uuid4()) | {
        "source": "windows_security", "events": [event(4688, 99, started, launch)],
    }
    if case != "missing_exit":
        wire["events"].append(event(4689, 100, "2026-06-01T00:00:01.1000000Z", end))
    return wire


@pytest.mark.parametrize("case", [
    "completed", "disabled_fallback", "wrong_command", "stale_launch", "wrong_sid",
    "wrong_pid", "wrong_logon", "nonzero_exit", "missing_exit", "wrong_provider",
])
def test_security_fallback_requires_independently_audited_exact_argv_and_zero_exit(operation, case):
    operation = replace(operation, security_fallback=case != "disabled_fallback")
    wire = security_observation(operation, case)
    if case == "completed":
        proof = decode(operation, wire)
        assert proof.completed and proof.findings.scan_id is None
        assert proof.evidence_id == decode(operation, wire).evidence_id
        assert proof.findings.duration_ms == 100 and proof.findings.evidence_source == "windows_security"
        assert proof.findings.threat_count is None and proof.findings.threats is None
    else:
        with pytest.raises(ValueError):
            decode(operation, wire)


def test_compact_security_observation_at_field_and_response_limits(operation):
    operation = replace(operation, security_fallback=True)
    version = ".".join(["9" * 10] * 14) + "-0"
    wire = security_observation(operation, version=version)
    launch, end = wire["events"]
    argv = launch["data"]["CommandLine"]
    remainder = 384 - len(argv)
    assert remainder >= 0 and decode(operation, wire).completed
    # The executable appears in argv and both records. Grow the version to
    # reach the largest accepted command-line field.
    wire = security_observation(operation, version=version + "9" * remainder)
    assert len(wire["events"][0]["data"]["CommandLine"]) == 384
    raw = json.dumps(wire, separators=(",", ":")).encode()
    assert len(raw) < SCAN_OBSERVATION_LIMIT
    bounded = raw.ljust(SCAN_OBSERVATION_LIMIT)
    assert operation.decode(bounded, hostname="TEST").completed
    with pytest.raises(ValueError, match="oversized"):
        operation.decode(bounded + b" ", hostname="TEST")
    wire["events"][0]["data"]["unexpected_field"] = "extra"
    with pytest.raises(ValueError, match="invalid scan event fields"):
        decode(operation, wire)

@pytest.mark.parametrize("case", [
    "completed", "stale_start", "tampered_fixture_hash", "wrong_fixture",
    "start_only", "pending", "client_diagnostic_only", "wrong_provider", "restart_after_deadline",
    "restart_before_deadline", "slow_restart", "restart_timeout", "uptime_unavailable",
    "security_recovery", "security_outside_claim",
])
def test_quiescence_review_requires_correlated_operational_evidence(operation, tmp_path, monkeypatch, caplog, case):
    config = fixture_config()
    (tmp_path / "fixture.pub").write_bytes(_key(b"c")[0])
    security_review = case.startswith("security_")
    claimed_at = CREATED + timedelta(seconds=2) if case == "security_outside_claim" else CREATED
    job = SSHJob(operation.job_id, uuid4(), operation.scope.device_id, 1, "UNKNOWN", uuid4(),
                 claimed_at, CREATED + timedelta(seconds=120),
                 "verification_unavailable" if security_review else "claim_expired", None, None, operation.scope.digest)
    claim = SSHClaim(job, SSHDevice(job.device_id, config, 1), operation.spec)
    action = SimpleNamespace(action_id=job.action_id, execution_state=ExecutionState.UNKNOWN)
    reviewed_at = job.claim_expires_at + timedelta(seconds=30)
    repo = Mock()
    repo.now.return_value = reviewed_at
    repo._one.return_value = asdict(replace(job, reconciled_at=reviewed_at))
    service = SSHExecutionService(connect=Mock(side_effect=AssertionError("fixture must stay offline")))
    monkeypatch.setattr(service, "_transaction", lambda: nullcontext((None, repo)))
    reviewer = uuid4()
    monkeypatch.setattr(service, "_require_reviewer", lambda _repo, _principal: reviewer)
    monkeypatch.setattr(service, "_reconciliation_claim", lambda *_: (action, claim))
    elapsed = 0
    monkeypatch.setattr("app.workers.response_ssh_worker.monotonic", lambda: elapsed)

    evidence = observation(operation, uuid4(), start_offset=-1 if case == "stale_start" else 1,
                           other_target=case == "wrong_fixture")
    if case == "tampered_fixture_hash":
        evidence["digest"] = "0" * 64
    elif case == "start_only":
        evidence["events"] = evidence["events"][1:]
    elif case in {"pending", "restart_after_deadline", "restart_before_deadline", "slow_restart",
                  "restart_timeout", "uptime_unavailable"}:
        evidence = {"status": "pending"}
    elif case == "client_diagnostic_only":
        evidence = {"source": "MpCmdRun.log", "fixture": operation.fixture, "status": "completed"}
    elif case == "wrong_provider":
        evidence["events"][0]["provider"] = "UntrustedProvider"
    elif security_review:
        evidence = security_observation(operation)

    def capture(target, budget, *, operation_payload, operation_command):
        nonlocal elapsed
        request = json.loads(base64.b64decode(operation_payload.splitlines()[0]))
        assert request["fixture"] == operation.fixture and request["securityFallback"] is security_review
        if request["phase"] == "restart-review":
            assert budget == target.probe_timeout == 20
            if case == "restart_timeout":
                elapsed += 20
                return ProbeResult(ProbeStatus.PROBE_TIMEOUT)
            if case == "uptime_unavailable":
                return _Capture(0, b'{"review_error":"uptime_unavailable"}', b"", False, False)
            if case == "slow_restart":
                elapsed += 12
            uptime = 5_000 if case in {"restart_after_deadline", "slow_restart"} else 60_000
            return _Capture(0, json.dumps({"uptime_ms": uptime}).encode(), b"", False, False)
        assert request["phase"] == "observe"
        assert budget == (20 if security_review else 8)
        if case in {"slow_restart", "restart_timeout"}:
            elapsed += 8
            return ProbeResult(ProbeStatus.PROBE_TIMEOUT)
        return _Capture(0, json.dumps(evidence).encode(), b"", False, False)

    transport = SSHTransport()
    monkeypatch.setattr(transport, "_capture", capture)
    worker = SSHResponseWorker(service, tmp_path, transport=transport, scan_scope=operation.scope)
    args = (object(), job.action_id, job.job_id, "Review independently retained Defender records")
    if case in {"completed", "restart_after_deadline", "slow_restart", "security_recovery"}:
        result = worker.reconcile_process(*args)
        assert (result.state, result.reconciled_at, result.evidence_id) == ("UNKNOWN", reviewed_at, None)
        repo._one.assert_called_once()
        repo.update_state.assert_not_called()
        repo.append_audit.assert_called_once()
        method = {"completed": "defender_terminal_event", "security_recovery": "security_terminal_event"}.get(
            case, "verified_restart",
        )
        assert repo.append_audit.call_args.kwargs["scan_quiescence_method"] == method
    else:
        with pytest.raises(ResponseConflict, match="quiescence evidence"):
            worker.reconcile_process(*args)
        repo._one.assert_not_called()
        repo.append_audit.assert_not_called()
        reasons = {"restart_timeout": "probe_timeout", "uptime_unavailable": "uptime_unavailable",
                   "restart_before_deadline": "boot_not_proven_after_claim"}
        if case in reasons:
            assert f"reason={reasons[case]}" in caplog.text


@pytest.mark.parametrize("expired", [False, True])
def test_findings_commit_only_with_the_verified_job_transition(operation, monkeypatch, expired):
    config = fixture_config()
    job = SSHJob(operation.job_id, uuid4(), operation.scope.device_id, 1, "CLAIMED", uuid4(),
                 CREATED, CREATED + timedelta(seconds=120), None, None, None, operation.scope.digest)
    claim = SSHClaim(job, SSHDevice(job.device_id, config, 1), operation.spec)
    action = SimpleNamespace(action_id=job.action_id, action_type=ActionType.SCAN_ENDPOINT,
                             execution_state=ExecutionState.EXECUTING)
    proof = decode(operation, observation(operation, uuid4()))
    repo = Mock()
    repo.now.return_value = job.claim_expires_at if expired else CREATED + timedelta(seconds=10)
    repo.ssh_job.return_value = job
    service = SSHExecutionService(connect=Mock(side_effect=AssertionError("fixture must stay offline")))
    monkeypatch.setattr(service, "_transaction", lambda: nullcontext((None, repo)))
    monkeypatch.setattr(service, "_reviewable_action", lambda *_: action)
    service._finish(claim, ExecutionState.SUCCEEDED, "postcondition_verified", proof.evidence_id,
                    scan_findings=proof.findings)
    assert repo.finish.call_args.args[1] == ("UNKNOWN" if expired else "SUCCEEDED")
    audit = repo.append_audit.call_args.kwargs
    if expired:
        assert "scan_findings" not in audit
    else:
        assert audit["attempt_id"] == job.job_id
        assert audit["scan_findings"] == proof.findings.model_dump(mode="json")


@pytest.mark.parametrize("phase", list(ProcessPhase))
def test_all_scan_phases_send_hash_checked_frames(operation, tmp_path, monkeypatch, phase):
    config = fixture_config()
    public_key = tmp_path / "fixture.pub"
    public_key.write_bytes(_key(b"c")[0])
    scan_id = uuid4()
    timing = ProcessTiming(1, 2, 10_000_000, 3)
    window = {"timing": timing, "cutoff": 5} if phase is ProcessPhase.EXECUTE else {}
    operation = replace(operation, phase=phase, **window)
    reply = {
        ProcessPhase.PREPARE: {"boot": 1, "counter": 2, "frequency": 10_000_000, "utc": 3},
        ProcessPhase.EXECUTE: {"exit_code": 0},
        ProcessPhase.OBSERVE: observation(operation, scan_id),
    }[phase]

    def capture(arguments, timeout, payload):
        request, frame, tail = payload.split(b"\n")
        assert tail == b""
        script = base64.b64decode(frame, validate=True)
        body = json.loads(base64.b64decode(request))
        assert (body["phase"], body["fixture"], body["sid"]) == (phase.value, operation.fixture, config.expected_sid)
        loader = base64.b64decode(arguments[-1].rsplit(" ", 1)[1]).decode("utf-16-le")
        assert "StrictHostKeyChecking=yes" in arguments
        assert sha256(script).hexdigest() in loader
        assert "[Console]::In.ReadToEnd()" not in loader
        assert timeout == 8
        return _Capture(0, json.dumps(reply).encode(), b"", False, False)

    monkeypatch.setattr("app.response.ssh_transport._execute", capture)
    assert SSHTransport().windows_scan(config.target(public_key), operation, budget_seconds=8) == decode(operation, reply)


def test_disposable_dispatch_requires_explicit_device_and_profile(operation, tmp_path, monkeypatch):
    values = {"POSTGRES_HOST": "127.0.0.1", "POSTGRES_PORT": "25433",
              "POSTGRES_DB": "intelsoc_response_acceptance", "INTELSOC_SSH_TEST_SCAN_PROFILE": "pilot-file",
              "INTELSOC_SSH_DISPOSABLE_DEVICE": str(operation.scope.device_id)}
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    for key in ("INTELSOC_SSH_TEST_ACCOUNT_SID", "INTELSOC_SSH_TEST_BLOCK_IP", "INTELSOC_SSH_TEST_DOMAIN"):
        monkeypatch.delenv(key, raising=False)
    service = Mock()
    worker = SSHResponseWorker.disposable_windows(service, tmp_path)
    principal, action_id = object(), uuid4()
    worker.enqueue(principal, action_id)
    service._enqueue.assert_called_once_with(principal, action_id, {ActionType.SCAN_ENDPOINT}, scope=operation.scope)
    with pytest.raises(ValueError):
        operation.scope.require_action(replace(operation.spec, device_id=uuid4()))
    with pytest.raises(ValueError):
        operation.scope.require_action(validate_action(operation.scope.device_id, "scan_endpoint",
                                                       "manual", {"profile": "full"}))
    with pytest.raises(ValueError):
        worker.process_once()
    monkeypatch.setenv("INTELSOC_SSH_TEST_ACCOUNT_SID", "configured")
    with pytest.raises(ValueError):
        SSHResponseWorker.disposable_windows(service, tmp_path)


@pytest.mark.parametrize("case, state, code, phases", [
    ("complete", ExecutionState.SUCCEEDED, "postcondition_verified", ["prepare", "execute", "observe", "observe"]),
    ("stopped", ExecutionState.FAILED, "execution_failed", ["prepare", "execute", "observe"]),
    ("no_events", ExecutionState.UNKNOWN, "verification_unavailable", ["prepare", "execute"] + ["observe"] * 7),
    ("scanner_timeout", ExecutionState.UNKNOWN, "executor_unavailable", ["prepare", "execute"]),
    ("scanner_nonzero", ExecutionState.UNKNOWN, "executor_unavailable", ["prepare", "execute"]),
    ("ssh_timeout", ExecutionState.UNKNOWN, "executor_unavailable", ["prepare", "execute"]),
    ("authority_revoked", ExecutionState.FAILED, "preflight_denied", ["prepare"]),
])
def test_worker_waits_for_independent_completion_within_existing_claim(
    operation, tmp_path, monkeypatch, caplog, case, state, code, phases,
):
    elapsed = 0.0

    def advance(seconds):
        nonlocal elapsed
        elapsed += seconds

    monkeypatch.setattr("app.workers.response_ssh_worker.monotonic", lambda: elapsed)
    monkeypatch.setattr("app.response.ssh_windows_process.monotonic", lambda: elapsed)
    monkeypatch.setattr("app.workers.response_ssh_worker.sleep", advance)
    config = fixture_config()
    (tmp_path / "fixture.pub").write_bytes(_key(b"c")[0])
    job = SSHJob(operation.job_id, uuid4(), operation.scope.device_id, 1, "CLAIMED", uuid4(),
                 CREATED, CREATED + timedelta(seconds=120), None, None, None, operation.scope.digest)
    claim = SSHClaim(job, SSHDevice(job.device_id, config, 1), operation.spec)
    service = Mock()
    service.reconcile_expired.return_value = None
    service._claim.return_value = claim
    service._may_start.side_effect = [True, case != "authority_revoked"]
    transport = Mock()
    transport.probe_windows.return_value = ProbeResult(ProbeStatus.VERIFIED, 0, fixture_identity(config))
    seen = []
    observation_times = []
    scanner_id = uuid4()
    proof = decode(operation, observation(operation, scanner_id, end_kind=1001 if case == "complete" else 1002))

    def scan(target, request, *, budget_seconds):
        assert budget_seconds > 0
        seen.append(request.phase.value)
        if request.phase is ProcessPhase.PREPARE:
            return ProcessTiming(1, 2, 10_000_000, 3)
        if request.phase is ProcessPhase.EXECUTE:
            assert target.probe_timeout == 120
            assert request.cutoff < request.timing.counter + 120 * request.timing.frequency
            advance(90)
            if case == "ssh_timeout":
                raise TimeoutError
            return {"scanner_timeout": None, "scanner_nonzero": 2}.get(case, 0)
        observation_times.append(elapsed)
        if case == "no_events":
            return None
        if case == "complete" and seen.count("observe") == 1:
            return None
        assert request.security_fallback
        return proof

    transport.windows_scan.side_effect = scan
    worker = SSHResponseWorker(service, tmp_path, transport=transport, scan_scope=operation.scope)
    worker.process_once(action_id=job.action_id)
    arguments = (claim, state, code)
    if case in {"complete", "stopped"}:
        arguments += (scanner_id,)
    metadata = {"scan_findings": proof.findings} if case in {"complete", "stopped"} else {}
    service._finish.assert_called_once_with(*arguments, **metadata)
    assert seen == phases
    if case == "no_events":
        assert elapsed == 117 and observation_times == [90, 91, 93, 97, 102, 107, 112]
        assert "exit_code=0 reason=no_matching_terminal_evidence" in caplog.text
    elif case == "scanner_nonzero":
        assert "stage=execute exit_code=2" in caplog.text
    elif case == "scanner_timeout":
        assert "stage=execute exit_code=wait_timeout" in caplog.text


@pytest.mark.parametrize("code", [None, 0, 2, -2147024891, True, "2", 2**31])
def test_execute_reply_preserves_only_native_exit_status(operation, code):
    execute = replace(operation, phase=ProcessPhase.EXECUTE,
                      timing=ProcessTiming(1, 2, 10_000_000, 3), cutoff=5)
    reply = {"exit_code": code}
    if code is None or type(code) is int and code < 2**31:
        assert decode(execute, reply) == code
    else:
        with pytest.raises(ValueError):
            decode(execute, reply)
