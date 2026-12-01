"""Heartbeat service contracts with synthetic SCM, HTTPS and provisioning."""

import asyncio
from configparser import ConfigParser
import ctypes
import json
from pathlib import Path
import runpy
import sys
from threading import Thread
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from app.endpoint_agent import __main__ as cli, windows_service as win
from app.endpoint_agent.config import AgentConfig, ConfigurationError
from app.endpoint_agent.storage import BoundCredentialStore
from app.endpoint_agent.transport import HEARTBEAT
from test_endpoint_agent import Stream, credential, intercept_http, profile, signing, tls
from test_endpoint_journal import persisted
from test_endpoint_provisioning import Records, cli_setup
from test_response_service import setup


class _SyntheticWindowsApi:
    WinDLL = staticmethod(lambda *args, **kwargs: object())
    WINFUNCTYPE = staticmethod(ctypes.CFUNCTYPE)

    def __getattr__(self, name):
        return getattr(ctypes, name)


@pytest.mark.parametrize("mode", ["--heartbeat", "--enroll"])
def test_scm_mode_excludes_other_modes(monkeypatch, mode):
    launch = Mock()
    monkeypatch.setattr(win, "run_windows_service", launch)
    with pytest.raises(SystemExit) as error:
        cli.main(["--windows-service", mode])
    assert error.value.code == 2
    launch.assert_not_called()


def test_windows_service_mode_rejects_non_windows_before_provisioning(monkeypatch):
    monkeypatch.setattr(win, "sys", SimpleNamespace(platform="linux"))
    validate = Mock()
    monkeypatch.setattr(cli, "_configuration", validate)
    assert cli.main(["--windows-service"]) == 2
    validate.assert_not_called()


def test_managed_windows_service_uses_separate_scm_entrypoint(monkeypatch):
    run_service = Mock(return_value=0)
    monkeypatch.setattr(win, "run_windows_service", run_service)
    assert cli.main(["--managed-windows-service"]) == 0
    run_service.assert_called_once_with(cli._managed_heartbeat_runtime, service_name=win.COMMON_SERVICE_NAME)


def test_managed_heartbeat_reuses_credentials_and_inspects_unknown_read_only(persisted, monkeypatch, caplog):
    from app.endpoint_agent.journal import JournalState

    saved = persisted
    saved.establish(JournalState.EXECUTING)
    assert saved.journal.recover() == 1
    before = saved.path.read_bytes()
    def config(values):
        assert values["INTELSOC_RESPONSE_TIMING_HEALTH"] == "1"
        return AgentConfig(**(saved.profile | {"timing_health": True}))

    monkeypatch.setattr(cli, "_configuration", config)
    monkeypatch.setattr(cli, "_load_credential", lambda _: (saved.credentials, saved.credentials.current))
    monkeypatch.setattr(cli, "HttpsTransport", Mock(return_value=object()))
    monkeypatch.setenv("INTELSOC_RESPONSE_JOURNAL_PATH", str(saved.path))
    monkeypatch.setenv("INTELSOC_RESPONSE_JOURNAL_INSTANCE", str(saved.journal.instance_id))
    with caplog.at_level("INFO"):
        runtime = cli._managed_heartbeat_runtime()
    assert runtime._credential == saved.credentials.current
    assert runtime._timing is not None
    assert "journal_status=reconciliation_required" in caplog.text
    assert before == saved.path.read_bytes()


@pytest.mark.parametrize("account,admin,ok", [
    ("DISPOSABLE\\intelsoc-response", False, True),
    ("DOMAIN\\intelsoc-response", False, False),
    ("DISPOSABLE\\other", False, False),
    ("DISPOSABLE\\intelsoc-response", True, False),
])
def test_windows_service_requires_local_non_admin_identity(monkeypatch, account, admin, ok):
    monkeypatch.setattr(win, "c", _SyntheticWindowsApi())

    def computer(buffer, size):
        buffer.value = "DISPOSABLE"
        return 1

    def user(format_number, buffer, size):
        assert format_number == 2
        buffer.value = account
        return 1

    def membership(token, sid, member):
        member._obj.value = int(admin)
        return 1

    calls = {
        "GetComputerNameW": computer, "GetUserNameExW": user, "CreateWellKnownSid": lambda *a: 1,
        "CheckTokenMembership": membership,
    }
    monkeypatch.setattr(win, "_api", lambda library, name, *signature: calls[name])
    if ok:
        win._validate_identity()
    else:
        with pytest.raises(ConfigurationError):
            win._validate_identity()


@pytest.fixture
def scm(monkeypatch):
    statuses, handlers = [], []
    state = SimpleNamespace(available=True, statuses=statuses, handlers=handlers)

    def dispatch(table):
        assert table[0].name == win.SERVICE_NAME
        assert table[1].name is None and not table[1].main
        if not state.available:
            return 0
        table[0].main(0, None)
        return 1

    def register(name, handler, context):
        assert name == win.SERVICE_NAME and context is None
        handlers.append(handler)
        return 41

    def set_status(handle, pointer):
        assert handle == 41
        status = pointer._obj
        statuses.append((status.state, status.controls, status.win32_exit, status.service_exit, status.wait_hint))
        return 1

    calls = {
        "StartServiceCtrlDispatcherW": dispatch, "RegisterServiceCtrlHandlerExW": register,
        "SetServiceStatus": set_status,
    }
    monkeypatch.setattr(win, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setattr(win, "c", _SyntheticWindowsApi())
    monkeypatch.setattr(win, "_api", lambda library, name, *signature: calls[name])
    identity = Mock()
    monkeypatch.setattr(win, "_validate_identity", identity)
    state.identity = identity
    return state


def test_foreground_windows_invocation_never_prepares_runtime(scm):
    scm.available = False
    prepare = Mock()
    with pytest.raises(ConfigurationError, match="Service Control Manager"):
        win.run_windows_service(prepare)
    prepare.assert_not_called()
    scm.identity.assert_not_called()


@pytest.mark.parametrize("failure", ["identity", "missing", "bad_record", "bad_manifest"])
def test_scm_startup_fails_closed(scm, tls, profile, monkeypatch, failure):
    config, _, _ = tls
    records = Records()
    factory = cli_setup(monkeypatch, config, profile, BoundCredentialStore(config, records))
    send = Mock(side_effect=AssertionError("unexpected HTTP request"))
    intercept_http(monkeypatch, send)
    if failure == "identity":
        scm.identity.side_effect = ConfigurationError("synthetic identity rejection")
    elif failure == "bad_record":
        records.value = b"{}"
    elif failure == "bad_manifest":
        monkeypatch.setenv("INTELSOC_RESPONSE_TRUSTED_KEYS_SHA256", "0" * 64)
    assert cli.main(["--windows-service"]) == 2
    assert scm.statuses == [(win._START_PENDING, 0, 0, 0, 35000), (win._STOPPED, 0, 1066, 2, 0)]
    assert factory.call_count == (0 if failure in {"identity", "bad_manifest"} else 1)
    send.assert_not_called()


@pytest.mark.parametrize("status", [200, 401, 403])
def test_scm_heartbeat_uses_empty_capabilities_and_stops(scm, tls, profile, credential, monkeypatch, status):
    config, _, _ = tls
    store = BoundCredentialStore(config, Records())
    assert store.store_initial(config.device_id, credential)
    cli_setup(monkeypatch, config, profile, store)
    requests = []

    def respond(request):
        requests.append(request)
        assert request.url.path == HEARTBEAT
        assert request.headers["Authorization"] == "Bearer " + credential.value
        assert json.loads(request.content)["reported_capabilities"] == []
        if status == 200:
            handler, = scm.handlers
            results = []

            def stop():
                results.append(handler(win._STOP, 0, None, None))
                results.append(handler(win._STOP, 0, None, None))

            dispatch_control = Thread(target=stop)
            dispatch_control.start()
            dispatch_control.join(timeout=1)
            assert results == [0, 0]
            body = {"last_heartbeat_at": "2026-01-01T00:00:00Z", "heartbeat_interval_seconds": 30}
            return httpx.Response(200, headers={"Content-Type": "application/json"}, stream=Stream(json.dumps(body).encode()))
        return httpx.Response(status, stream=Stream())

    intercept_http(monkeypatch, respond)
    assert cli.main(["--windows-service"]) == 0
    assert len(requests) == 1
    expected = [(win._START_PENDING, 0, 0, 0, 35000), (win._RUNNING, 5, 0, 0, 0)]
    if status == 200:
        expected.append((win._STOP_PENDING, 0, 0, 0, 35000))
    assert scm.statuses == expected + [(win._STOPPED, 0, 0, 0, 0)]


def test_linux_units_run_only_the_heartbeat_under_a_dedicated_identity():
    root = Path(__file__).resolve().parents[2]
    parser = ConfigParser(interpolation=None)
    parser.read(root / "deployment/response/intelsoc-response-heartbeat.service", encoding="utf-8")
    service = parser["Service"]
    assert service["User"] == service["Group"] == "intelsoc-response"
    assert service["EnvironmentFile"] == "/etc/intelsoc-response/heartbeat.conf"
    assert service["ExecStart"].split()[1:] == ["-I", "-B", "/opt/intelsoc-response/launch.py", "--heartbeat"]
    assert service["Restart"] == "no" and not parser.has_section("Install")
    assert service["KillSignal"] == "SIGTERM" and service["TimeoutStopSec"] == "35s"
    assert service["ProtectSystem"] == "strict" and service["ProtectHome"] == "yes"
    assert service["NoNewPrivileges"] == "yes" and service["UMask"] == "0077"
    assert not service["CapabilityBoundingSet"]
    assert not ({"execstartpre", "execstoppost", "readwritepaths"} & set(service.keys()))

    windows = (root / "deployment/windows/Install-IntelSOC-Agent.ps1").read_text(encoding="utf-8-sig")
    linux = (root / "deployment/linux/install-intelsoc-agent.sh").read_text(encoding="utf-8")
    for telemetry in (windows, linux):
        assert win.SERVICE_NAME not in telemetry and "--windows-service" not in telemetry
        assert "app.endpoint_agent" not in telemetry
    assert "IntelSOC-FluentBit" in windows and "systemctl restart fluent-bit" in linux


def test_pilot_launcher_uses_its_release_directory_from_any_working_directory(monkeypatch, tmp_path):
    launcher = Path(__file__).resolve().parents[2] / "deployment/response/launch.py"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "path", list(sys.path))

    def entry():
        assert Path(sys.path[0]) == launcher.parent
        return 7

    monkeypatch.setattr(cli, "main", entry)
    with pytest.raises(SystemExit) as error:
        runpy.run_path(str(launcher), run_name="__main__")
    assert error.value.code == 7


def test_foreground_sigterm_wakes_heartbeat_and_restores_handler(monkeypatch):
    signal = cli.signal.SIGTERM
    previous = object()
    calls = []

    def install(number, handler):
        assert number == signal
        calls.append(handler)
        return previous

    async def serve(stop):
        assert not stop.is_set()
        calls[0](signal, None)
        await asyncio.wait_for(stop.wait(), timeout=1)

    async def check():
        with monkeypatch.context() as patch:
            patch.setattr(cli.signal, "signal", install)
            await cli._run(SimpleNamespace(run=serve))

    asyncio.run(check())
    assert calls[-1] is previous


@pytest.fixture
def windows_release(tmp_path):
    source = Path(__file__).resolve().parents[2] / "deployment/response/launch-windows.py"
    release = tmp_path / "release"
    package = release / "app" / "endpoint_agent"
    package.mkdir(parents=True)
    (package / "__main__.py").touch()
    (release / "dependencies").mkdir()
    launcher = release / source.name
    launcher.write_bytes(source.read_bytes())
    return launcher


def pilot_python(tmp_path):
    interpreter = str(tmp_path / "python.exe")
    return SimpleNamespace(
        platform="win32", flags=SimpleNamespace(isolated=1, no_site=1), dont_write_bytecode=True,
        executable=interpreter, _base_executable=interpreter, path=["trusted stdlib"], stderr=sys.stderr,
    )


@pytest.mark.parametrize("condition", ["redirector", "missing_base", "platform", "site", "isolation", "bytecode"])
def test_windows_pilot_rejects_unapproved_interpreter_before_import(windows_release, tmp_path, monkeypatch, condition):
    entry = runpy.run_path(str(windows_release))["main"]
    python = pilot_python(tmp_path)
    if condition == "redirector":
        python.executable = str(tmp_path / "venv" / "Scripts" / "python.exe")
    elif condition == "missing_base":
        del python._base_executable
    elif condition == "platform":
        python.platform = "linux"
    elif condition == "site":
        python.flags.no_site = 0
    elif condition == "isolation":
        python.flags.isolated = 0
    else:
        python.dont_write_bytecode = False
    monkeypatch.setitem(entry.__globals__, "sys", python)
    agent = Mock(side_effect=AssertionError("invalid launch reached the agent"))
    monkeypatch.setattr(cli, "main", agent)
    assert entry() == 2
    assert python.path == ["trusted stdlib"]
    agent.assert_not_called()


@pytest.mark.parametrize("missing", ["app/endpoint_agent/__main__.py", "dependencies"])
def test_windows_pilot_requires_a_complete_release(windows_release, tmp_path, monkeypatch, missing):
    entry = runpy.run_path(str(windows_release))["main"]
    python = pilot_python(tmp_path)
    monkeypatch.setitem(entry.__globals__, "sys", python)
    component = windows_release.parent / missing
    if component.is_dir():
        component.rmdir()
    else:
        component.unlink()
    agent = Mock()
    monkeypatch.setattr(cli, "main", agent)
    assert entry() == 2
    assert python.path == ["trusted stdlib"]
    agent.assert_not_called()


def test_windows_pilot_adds_only_protected_release_import_locations(windows_release, tmp_path, monkeypatch):
    entry = runpy.run_path(str(windows_release))["main"]
    python = pilot_python(tmp_path)
    monkeypatch.setitem(entry.__globals__, "sys", python)
    unrelated = tmp_path / "unrelated"
    unrelated.mkdir()
    monkeypatch.chdir(unrelated)
    monkeypatch.setenv("PYTHONPATH", str(unrelated))

    def agent():
        assert python.path[:2] == [str(windows_release.parent), str(windows_release.parent / "dependencies")]
        assert str(unrelated) not in python.path
        return 7

    monkeypatch.setattr(cli, "main", agent)
    assert entry() == 7
