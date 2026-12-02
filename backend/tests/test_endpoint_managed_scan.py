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
def test_explicit_linux_observer_pin_never_starts_execution(monkeypatch, capsys, case, expected):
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
        path=[], argv=[launcher.name, "observer-pin"], stderr=sys.stderr,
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
    load = Mock(side_effect=AssertionError("provisioning must not load agent credentials"))
    serve = Mock(side_effect=AssertionError("provisioning must not start observer"))
    monkeypatch.setattr(cli, "_load_credential", load)
    monkeypatch.setattr(observer, "serve_once", serve)
    assert main() == expected
    load.assert_not_called()
    serve.assert_not_called()
    if case in {"valid", "shared_key"}:
        initialize.assert_called_once_with(Path("/var/lib/intelsoc-scan-observer"), 1001)
    else:
        initialize.assert_not_called()
    assert ("public-fixture-key" in capsys.readouterr().out) == (expected == 0)
