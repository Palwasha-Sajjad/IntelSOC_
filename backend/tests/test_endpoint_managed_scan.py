"""Verify the opt-in polling supervisor using inert transports and a disposable journal."""

from asyncio import Event, create_task, to_thread
from threading import Event as ThreadEvent
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.endpoint_agent.journal import JournalState
from app.endpoint_agent.lab_scan_runtime import LabScanRuntime, ScanStep
from app.endpoint_agent.managed_scan import ManagedObserverRuntime, ManagedScanRuntime
from app.endpoint_agent.runtime import AgentRuntime
from test_endpoint_agent import run
from test_endpoint_journal import persisted, profile, credential, setup, signing


def _compose(saved, *, enabled=False):
    client = SimpleNamespace(config=saved.config)
    credential = saved.credentials.current
    heartbeat = AgentRuntime(client, credential)
    heartbeat.run = AsyncMock()
    pilot = LabScanRuntime.__new__(LabScanRuntime)
    pilot._client = client
    pilot._journal = saved.reopen()
    pilot._approved_action = saved.ids[0]
    pilot._pilot_credential = credential.identifier
    pilot._defender_observer = None
    pilot._timing = None
    pilot.run_once = AsyncMock()
    return ManagedScanRuntime(pilot, heartbeat, credential, enabled=enabled), pilot, heartbeat


def test_disabled_managed_execution_uses_only_heartbeat(persisted):
    managed, pilot, heartbeat = _compose(persisted)
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_not_awaited()
    heartbeat.run.assert_awaited_once_with(stop)


@pytest.mark.parametrize("phase", [JournalState.ACK_PENDING, JournalState.EXECUTING, JournalState.REPORTED])
def test_restart_never_retries_unresolved_work(persisted, phase):
    persisted.establish(phase)
    saved = persisted.path.read_bytes()
    managed, pilot, heartbeat = _compose(persisted, enabled=True)
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_not_awaited()
    heartbeat.run.assert_awaited_once_with(stop)
    assert persisted.path.read_bytes() == saved


@pytest.mark.parametrize("result", [ScanStep.RECONCILIATION_REQUIRED, ScanStep.VERIFIED_REPORTED, ScanStep.UNAVAILABLE])
def test_supervisor_performs_no_further_poll_after_terminal_or_uncertain_result(persisted, result):
    managed, pilot, heartbeat = _compose(persisted, enabled=True)
    pilot.run_once.return_value = result
    stop = Event()
    run(managed.run(stop))
    pilot.run_once.assert_awaited_once_with(persisted.credentials.current, stop=stop)
    heartbeat.run.assert_awaited_once_with(stop)


def test_no_new_poll_after_supervisor_stop(persisted):
    managed, pilot, heartbeat = _compose(persisted, enabled=True)

    async def example():
        stop = Event()

        async def no_delivery(*args, **kwargs):
            stop.set()
            return ScanStep.NO_DELIVERY

        pilot.run_once.side_effect = no_delivery
        await managed.run(stop)

    run(example())
    pilot.run_once.assert_awaited_once()
    heartbeat.run.assert_not_awaited()


def test_empty_scan_poll_waits_for_heartbeat_interval(persisted, monkeypatch):
    managed, pilot, heartbeat = _compose(persisted, enabled=True)
    pilot.run_once.return_value = ScanStep.NO_DELIVERY
    stop = Event()

    async def wait_for(wait, *, timeout):
        assert timeout >= persisted.config.heartbeat_interval
        stop.set()
        await wait

    monkeypatch.setattr("app.endpoint_agent.managed_scan.asyncio.wait_for", wait_for)
    run(managed.run(stop))
    pilot.run_once.assert_awaited_once()
    heartbeat.run.assert_not_awaited()


def test_managed_observer_stop_drains_the_independent_listener():
    ready = ThreadEvent()
    drained = ThreadEvent()

    def listen(stop):
        ready.set()
        assert stop.wait(timeout=4)
        drained.set()

    async def drive():
        shutdown = Event()
        service = create_task(ManagedObserverRuntime(listen).run(shutdown))
        assert await to_thread(ready.wait, 3)
        shutdown.set()
        await service

    run(drive())
    assert drained.is_set()


def test_disabled_windows_managed_service_loads_credentials_inside_scm_without_defender(persisted, monkeypatch, tmp_path):
    from pathlib import Path
    import runpy
    from unittest.mock import Mock

    from app.endpoint_agent import __main__ as cli, client, native_scan, runtime, transport, windows_service
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN
    from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE

    launcher = Path(__file__).resolve().parents[2] / "deployment/response/lab-defender-pilot.py"
    main = runpy.run_path(str(launcher))["main"]
    (tmp_path / "dependencies").mkdir()
    executable = str(tmp_path / "python.exe")
    monkeypatch.setitem(main.__globals__, "__file__", str(tmp_path / launcher.name))
    monkeypatch.setitem(main.__globals__, "sys", SimpleNamespace(
        platform="win32", flags=SimpleNamespace(isolated=True, no_site=True), dont_write_bytecode=True,
        executable=executable, _base_executable=executable, path=[], argv=[launcher.name, "managed-scan-service"],
    ))
    monkeypatch.delenv("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT", raising=False)
    config = SimpleNamespace(server_url=LAB_ORIGIN, device_id=WINDOWS_PILOT_DEVICE)
    monkeypatch.setattr(cli, "_configuration", Mock(return_value=config))
    load = Mock(return_value=(None, persisted.credentials.current))
    monkeypatch.setattr(cli, "_load_credential", load)
    scanner = Mock(side_effect=AssertionError("scanner unavailable in heartbeat-only acceptance"))
    monkeypatch.setattr(native_scan, "DefenderScan", scanner)
    monkeypatch.setattr(transport, "HttpsTransport", Mock())
    monkeypatch.setattr(client, "AgentClient", Mock())
    agent_runtime = object()
    monkeypatch.setattr(runtime, "AgentRuntime", Mock(return_value=agent_runtime))

    def dispatch(factory, *, service_name):
        assert service_name == windows_service.MANAGED_SCAN_SERVICE_NAME
        load.assert_not_called()
        assert factory() is agent_runtime
        return 0

    monkeypatch.setattr(windows_service, "run_windows_service", dispatch)
    assert main() == 0
    load.assert_called_once_with(config)
    scanner.assert_not_called()


def test_systemd_pilot_restart_budget_preserves_separate_sandboxed_identities():
    from configparser import ConfigParser
    from pathlib import Path

    package = Path(__file__).resolve().parents[2] / "deployment/response"
    units = ("intelsoc-linux-scan-pilot.service", "intelsoc-linux-scan-observer.service")
    for unit, identity, role in zip(units, ("intelsoc-response", "intelsoc-scan-observer"), ("agent", "observer"), strict=True):
        parsed = ConfigParser(strict=False, interpolation=None)
        assert parsed.read(package / unit)
        assert parsed["Unit"]["StartLimitIntervalSec"] == "120s"
        assert parsed["Unit"]["StartLimitBurst"] == "3"
        service = parsed["Service"]
        assert service["User"] == service["Group"] == identity
        assert service["Restart"] == "on-abnormal" and service["RestartSec"] == "5s"
        assert service["KillMode"] == "mixed" and service["TimeoutStopSec"] == "150s"
        assert service["ExecStart"].endswith(f"/launch-managed-linux.py {role}")
        assert service["NoNewPrivileges"] == "yes" and service["ProtectSystem"] == "strict"
        assert service["CapabilityBoundingSet"] == ""
        if role == "observer":
            assert service["InaccessiblePaths"] == "/var/lib/intelsoc-response"
            assert service["RestrictAddressFamilies"] == "AF_UNIX"


@pytest.mark.parametrize("case,expected", [("valid", 0), ("enabled", 2), ("wrong_uid", 2),
                                           ("legacy", 2), ("shared_key", 2)])
@pytest.mark.parametrize("role", ["observer-pin", "observer-check"])
def test_explicit_linux_observer_check_never_starts_execution(monkeypatch, capsys, case, expected, role):
    import os
    from pathlib import Path
    import runpy
    import sys
    from unittest.mock import Mock
    from uuid import uuid4

    from app.endpoint_agent import __main__ as cli, lab_scan_observer as observer
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN

    launcher = Path(__file__).resolve().parents[2] / "deployment/response/launch-managed-linux.py"
    main = runpy.run_path(str(launcher))["main"]
    monkeypatch.setitem(main.__globals__, "sys", SimpleNamespace(
        platform="linux", flags=SimpleNamespace(isolated=True), dont_write_bytecode=True,
        path=[], argv=[launcher.name, role], stderr=sys.stderr,
    ))
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(
        getpwnam=lambda name: SimpleNamespace(pw_uid={"intelsoc-response": 1001,
                                                     "intelsoc-scan-observer": 1002}[name]),
    ))
    monkeypatch.setattr(os, "geteuid", lambda: 1001 if case == "wrong_uid" else 1002, raising=False)
    config = SimpleNamespace(server_url="https://disposable.fixture.invalid", device_id=uuid4(),
                             trusted_keys=Mock())
    config.trusted_keys.get.return_value = object() if case == "shared_key" else None
    monkeypatch.setenv("INTELSOC_RESPONSE_PILOT_ORIGIN", config.server_url)
    monkeypatch.setenv("INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID", str(uuid4()))
    monkeypatch.setenv("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT", "1" if case == "enabled" else "0")
    if case == "legacy":
        config.server_url, config.device_id = LAB_ORIGIN, observer.PILOT_DEVICE
        monkeypatch.delenv("INTELSOC_RESPONSE_PILOT_ORIGIN")
        monkeypatch.delenv("INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID")
    monkeypatch.setattr(cli, "_configuration", Mock(return_value=config))
    initialize = Mock(return_value=("a" * 64, "public-fixture-key"))
    monkeypatch.setattr(observer, "initialize_observer", initialize)
    inspect = Mock(return_value="a" * 64)
    if case == "shared_key":
        inspect.side_effect = observer.ScanUnavailable("observer key must be separate")
    monkeypatch.setattr(observer, "inspect_observer", inspect)
    load = Mock(side_effect=AssertionError("provisioning must not load agent credentials"))
    serve = Mock(side_effect=AssertionError("provisioning must not start observer"))
    monkeypatch.setattr(cli, "_load_credential", load)
    monkeypatch.setattr(observer, "serve_once", serve)
    assert main() == expected
    load.assert_not_called()
    serve.assert_not_called()
    runs = int(case in {"valid", "shared_key"})
    assert initialize.call_count == (runs if role == "observer-pin" else 0)
    assert inspect.call_count == (runs if role == "observer-check" else 0)
    assert ("a" * 64 in capsys.readouterr().out) == (expected == 0)


@pytest.mark.parametrize("fault", [None, "different_credential", "unresolved", "observer_unavailable"])
def test_linux_agent_check_checks_existing_journal_and_observer_without_polling(persisted, monkeypatch, fault):
    import os
    import runpy
    import sys
    from pathlib import Path
    from unittest.mock import Mock
    from uuid import uuid4

    from app.endpoint_agent import __main__ as cli, lab_scan_observer as observer, preflight, transport

    launcher = Path(__file__).resolve().parents[2] / "deployment/response/launch-managed-linux.py"
    main = runpy.run_path(str(launcher))["main"]
    monkeypatch.setitem(main.__globals__, "sys", SimpleNamespace(
        platform="linux", flags=SimpleNamespace(isolated=True), dont_write_bytecode=True,
        path=[], argv=[launcher.name, "agent-check"], stderr=sys.stderr,
    ))
    monkeypatch.setitem(sys.modules, "pwd", SimpleNamespace(getpwnam=lambda name: SimpleNamespace(
        pw_uid={"intelsoc-response": 1001, "intelsoc-scan-observer": 1002}[name])))
    monkeypatch.setattr(os, "geteuid", lambda: 1001, raising=False)
    monkeypatch.setattr(cli, "_configuration", lambda env: persisted.config)
    monkeypatch.setattr(cli, "_load_credential", lambda config: (persisted.credentials, persisted.credentials.current))
    for name in ("MANAGED_SCAN_PILOT", "SCAN_RELEASE_FILE", "SCAN_RECONCILIATION_FILE"):
        monkeypatch.delenv(f"INTELSOC_RESPONSE_{name}", raising=False)
    credential_id = uuid4() if fault == "different_credential" else persisted.credentials.current.identifier
    expected = {"PILOT_CREDENTIAL_ID": credential_id, "PILOT_ACTION": persisted.ids[0],
                "PILOT_ORIGIN": persisted.config.server_url, "JOURNAL_PATH": persisted.path,
                "JOURNAL_INSTANCE": persisted.journal.instance_id}
    for name, value in expected.items():
        monkeypatch.setenv(f"INTELSOC_RESPONSE_{name}", str(value))
    monkeypatch.setattr(observer, "_preflight", Mock())
    probe = Mock(side_effect=observer.ObserverReadinessError("observer_socket_missing")
                 if fault == "observer_unavailable" else None)
    monkeypatch.setattr(observer, "require_observer_ready", probe)
    monkeypatch.setattr(transport, "HttpsTransport", Mock())
    if fault == "unresolved":
        persisted.establish(JournalState.EXECUTING)
    before = persisted.path.read_bytes()
    heartbeat = AsyncMock()
    monkeypatch.setattr("app.endpoint_agent.client.AgentClient.heartbeat", heartbeat)
    monkeypatch.setattr(preflight.TimingTracker, "bounds", lambda tracker: SimpleNamespace(
        latest=persisted.at, earliest=persisted.at))
    assert main() == (0 if fault is None else 2)
    assert heartbeat.await_count == int(fault not in {"different_credential", "unresolved"})
    assert probe.call_count == int(fault not in {"different_credential", "unresolved"})
    assert persisted.path.read_bytes() == before


@pytest.mark.parametrize("fault", [None, "missing_key", "wrong_identity", "enabled", "fresh", "fresh_mismatched_action"])
def test_windows_observer_check_does_not_initialize_keys_or_start_service(tmp_path, monkeypatch, fault):
    import runpy
    import sys
    from hashlib import sha256
    from pathlib import Path
    from unittest.mock import Mock
    from uuid import uuid4

    from app.endpoint_agent import __main__ as cli, lab_defender_observer as observer, native_scan, protected_storage
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN, WINDOWS_PILOT_DEVICE

    launcher = Path(__file__).resolve().parents[2] / "deployment/response/lab-defender-pilot.py"
    main = runpy.run_path(str(launcher))["main"]
    (tmp_path / "dependencies").mkdir()
    interpreter = str(tmp_path / "python.exe")
    observer_sid, agent_sid = "S-1-5-21-100-200-300-1001", "S-1-5-21-100-200-300-1002"
    fresh = fault in {"fresh", "fresh_mismatched_action"}
    device, action, credential_id = (uuid4() for _ in range(3))
    url = "https://disposable.fixture.invalid" if fresh else LAB_ORIGIN
    monkeypatch.setenv("INTELSOC_RESPONSE_DISPOSABLE_WINDOWS_SCAN", "1" if fresh else "0")
    monkeypatch.setenv("INTELSOC_RESPONSE_PILOT_ORIGIN", url)
    monkeypatch.setenv("INTELSOC_RESPONSE_PILOT_ACTION", str(uuid4() if fault == "fresh_mismatched_action" else action))
    monkeypatch.setenv("INTELSOC_RESPONSE_PILOT_CREDENTIAL_ID", str(credential_id))
    monkeypatch.setitem(main.__globals__, "__file__", str(tmp_path / launcher.name))
    monkeypatch.setitem(main.__globals__, "CLAIMS", tmp_path)
    monkeypatch.setitem(main.__globals__, "sys", SimpleNamespace(
        platform="win32", flags=SimpleNamespace(isolated=True, no_site=True), dont_write_bytecode=True,
        executable=interpreter, _base_executable=interpreter, path=[], stderr=sys.stderr, argv=[
            launcher.name, "observer-check", "--observer-sid", observer_sid, "--agent-sid", agent_sid,
            "--defender", str(tmp_path / "inert-defender.exe"), "--action", str(action), "--credential-id", str(credential_id),
        ],
    ))
    monkeypatch.setenv("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT", "1" if fault == "enabled" else "0")
    handoff = tmp_path / "enroll-handoff.py"
    handoff.write_bytes(b"fixture")
    monkeypatch.setitem(main.__globals__, "HANDOFF_HASH", sha256(b"fixture").hexdigest())
    key = tmp_path / "observer-key.dpapi"
    if fault != "missing_key":
        key.write_bytes(b"fixture protected data")
    monkeypatch.setattr(runpy, "run_path", Mock(return_value={"dpapi": lambda *args: b"k" * 32}))
    monkeypatch.setattr(cli, "_configuration", Mock(return_value=SimpleNamespace(
        server_url=url, device_id=device if fresh else WINDOWS_PILOT_DEVICE, trusted_keys=SimpleNamespace(get=lambda _: None))))
    load = Mock(side_effect=AssertionError("observer must not access the endpoint credential store"))
    monkeypatch.setattr(cli, "_load_credential", load)
    monkeypatch.setattr(observer, "_system_directory", Mock(return_value=tmp_path))
    monkeypatch.setattr(observer, "_process_sid", Mock(return_value=agent_sid if fault == "wrong_identity" else observer_sid))
    monkeypatch.setattr(observer, "_fixture_digest", lambda path: main.__globals__["FIXTURE_SHA256"])
    monkeypatch.setattr(observer, "_latest_record_id", Mock(return_value=23))
    monkeypatch.setattr(native_scan.DefenderScan, "command", Mock())
    monkeypatch.setattr(native_scan, "_protected_path", lambda path, **opts: (path, None))
    acl = Mock()
    monkeypatch.setattr(protected_storage, "verify_windows_private_storage", acl)
    assert main() == (0 if fault in {None, "fresh"} else 2)
    assert key.exists() is (fault != "missing_key")
    assert acl.call_count == (2 if fault in {None, "missing_key", "fresh"} else 0)
    load.assert_not_called()


@pytest.mark.parametrize("unresolved", [False, True])
def test_windows_agent_check_preserves_journal_and_uses_timing_ready_probe(persisted, tmp_path, monkeypatch, unresolved):
    import runpy
    import sys
    from pathlib import Path
    from unittest.mock import Mock

    from app.endpoint_agent import __main__ as cli, client, lab_defender_observer, lab_defender_pipe, native_scan
    from app.endpoint_agent import preflight, transport, windows_service
    from app.endpoint_agent.lab_scan_runtime import LAB_ORIGIN, WINDOWS_PILOT_DEVICE

    launcher = Path(__file__).resolve().parents[2] / "deployment/response/lab-defender-pilot.py"
    main = runpy.run_path(str(launcher))["main"]
    (tmp_path / "dependencies").mkdir()
    interpreter = str(tmp_path / "python.exe")
    observer_sid, agent_sid = "S-1-5-21-100-200-300-1001", "S-1-5-21-100-200-300-1002"
    monkeypatch.setitem(main.__globals__, "__file__", str(tmp_path / launcher.name))
    monkeypatch.setitem(main.__globals__, "JOURNAL", persisted.path)
    monkeypatch.setitem(main.__globals__, "sys", SimpleNamespace(
        platform="win32", flags=SimpleNamespace(isolated=True, no_site=True), dont_write_bytecode=True,
        executable=interpreter, _base_executable=interpreter, path=[], stderr=sys.stderr, argv=[
            launcher.name, "agent-check", "--observer-sid", observer_sid, "--agent-sid", agent_sid,
            "--defender", str(tmp_path / "inert-defender.exe"), "--credential-id", str(persisted.credentials.current.identifier),
            "--action", str(persisted.ids[0]), "--journal-instance", str(persisted.journal.instance_id),
        ],
    ))
    monkeypatch.delenv("INTELSOC_RESPONSE_MANAGED_SCAN_PILOT", raising=False)
    monkeypatch.setattr(cli, "_configuration", lambda env: SimpleNamespace(server_url=LAB_ORIGIN, device_id=WINDOWS_PILOT_DEVICE))
    monkeypatch.setattr(cli, "_load_credential", lambda config: (persisted.credentials, persisted.credentials.current))
    monkeypatch.setattr(lab_defender_observer, "_system_directory", lambda: tmp_path)
    monkeypatch.setattr(lab_defender_observer, "_process_sid", lambda _: agent_sid)
    monkeypatch.setattr(windows_service, "_validate_identity", Mock())
    monkeypatch.setattr(native_scan.DefenderScan, "command", Mock())
    monkeypatch.setattr(transport, "HttpsTransport", Mock())
    heartbeat = AsyncMock()
    monkeypatch.setattr(client, "AgentClient", lambda *args: SimpleNamespace(config=persisted.config, heartbeat=heartbeat))
    monkeypatch.setattr(preflight.TimingTracker, "bounds",
                        lambda self: SimpleNamespace(earliest=persisted.at, latest=persisted.at))
    pipe = Mock()
    monkeypatch.setattr(lab_defender_pipe, "DefenderObserverPipe", pipe)
    if unresolved:
        persisted.establish(JournalState.EXECUTING)
    before = persisted.path.read_bytes()
    assert main() == (2 if unresolved else 0)
    assert heartbeat.await_count == (0 if unresolved else 1)
    if not unresolved:
        pipe.assert_called_once_with(persisted.ids[0], observer_sid)
        pipe.return_value.ready.assert_called_once_with(authenticated_timing=True)
    else:
        pipe.assert_not_called()
    assert persisted.path.read_bytes() == before
