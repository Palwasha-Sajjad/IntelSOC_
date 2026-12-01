"""Windows Service Control Manager host for the heartbeat-only runtime."""

import asyncio
import ctypes as c
from ctypes import wintypes as w
import logging
import sys
from threading import Lock

from .config import ConfigurationError
from .windows_vault import _api


SERVICE_NAME = "IntelSOC-ResponseHeartbeat"
COMMON_SERVICE_NAME = "IntelSOC-ResponseAgent"
MANAGED_SCAN_SERVICE_NAME = "IntelSOC-ResponseManagedPilot"
DEFENDER_OBSERVER_SERVICE_NAME = "IntelSOC-DefenderPilotObserver"
SERVICE_ACCOUNT = "intelsoc-response"
_STOPPED, _START_PENDING, _STOP_PENDING, _RUNNING = 1, 2, 3, 4
_STOP, _INTERROGATE, _SHUTDOWN = 1, 4, 5
_STOP_TIMEOUT_MS = 35_000  # HTTPS requests have a 30-second maximum.
log = logging.getLogger(__name__)


class _Status(c.Structure):
    _fields_ = [(name, w.DWORD) for name in (
        "service_type", "state", "controls", "win32_exit", "service_exit", "checkpoint", "wait_hint",
    )]


def _validate_identity() -> None:
    """Require the configured local pilot account and a non-administrator token."""
    kernel = c.WinDLL("kernel32", use_last_error=True)
    security = c.WinDLL("secur32", use_last_error=True)
    advapi = c.WinDLL("advapi32", use_last_error=True)
    get_computer = _api(kernel, "GetComputerNameW", w.BOOL, w.LPWSTR, c.POINTER(w.DWORD))
    get_account = _api(security, "GetUserNameExW", c.c_ubyte, c.c_int, w.LPWSTR, c.POINTER(w.ULONG))
    computer, account = c.create_unicode_buffer(256), c.create_unicode_buffer(512)
    if (not get_computer(computer, c.byref(w.DWORD(len(computer))))
            or not get_account(2, account, c.byref(w.ULONG(len(account))))
            or account.value.casefold() != f"{computer.value}\\{SERVICE_ACCOUNT}".casefold()):
        raise ConfigurationError("Windows heartbeat requires the dedicated local service account")

    make_sid = _api(advapi, "CreateWellKnownSid", w.BOOL, c.c_int, w.LPVOID, w.LPVOID, c.POINTER(w.DWORD))
    is_member = _api(advapi, "CheckTokenMembership", w.BOOL, w.HANDLE, w.LPVOID, c.POINTER(w.BOOL))
    sid, member = c.create_string_buffer(68), w.BOOL()
    if (not make_sid(26, None, sid, c.byref(w.DWORD(len(sid))))
            or not is_member(None, sid, c.byref(member)) or member.value):
        raise ConfigurationError("Windows heartbeat requires a non-administrator service token")


class _HeartbeatService:
    def __init__(self, make_runtime, publish):
        self._make_runtime = make_runtime
        self._publish = publish
        self._lock = Lock()
        self._phase = _START_PENDING
        self._loop = None
        self._stop = None

    def stop(self) -> None:
        with self._lock:
            if self._phase not in {_START_PENDING, _RUNNING}:
                return
            self._phase = _STOP_PENDING
            try:
                self._publish(_STOP_PENDING, 0)
            finally:
                if self._loop is not None:
                    self._loop.call_soon_threadsafe(self._stop.set)

    async def _run(self) -> None:
        runtime = self._make_runtime()
        with self._lock:
            if self._phase == _STOP_PENDING:
                return
            self._stop = asyncio.Event()
            self._loop = asyncio.get_running_loop()
            self._publish(_RUNNING, 0)
            self._phase = _RUNNING
        try:
            await runtime.run(self._stop)
        finally:
            with self._lock:
                self._loop = None

    def serve(self) -> int:
        result = 0
        try:
            with self._lock:
                if self._phase == _STOP_PENDING:
                    return result
                self._publish(_START_PENDING, 0)
            asyncio.run(self._run())
        except Exception:
            log.error("Windows heartbeat service failed")
            result = 2
        finally:
            with self._lock:
                self._phase = _STOPPED
                self._loop = None
                self._publish(_STOPPED, result)
        return result


def run_windows_service(make_runtime, *, service_name=SERVICE_NAME, observer_identity=None) -> int:
    """Enter the SCM dispatcher. Console invocations never send a heartbeat."""
    observer = service_name == DEFENDER_OBSERVER_SERVICE_NAME
    if (sys.platform != "win32"
            or service_name not in {SERVICE_NAME, COMMON_SERVICE_NAME, MANAGED_SCAN_SERVICE_NAME, DEFENDER_OBSERVER_SERVICE_NAME}
            or (not callable(observer_identity) if observer else observer_identity is not None)):
        raise ConfigurationError("Windows heartbeat service requires Windows")
    stop_hint = 150_000 if service_name in {MANAGED_SCAN_SERVICE_NAME, DEFENDER_OBSERVER_SERVICE_NAME} else _STOP_TIMEOUT_MS

    advapi = c.WinDLL("advapi32", use_last_error=True)
    main_type = c.WINFUNCTYPE(None, w.DWORD, c.POINTER(w.LPWSTR))
    handler_type = c.WINFUNCTYPE(w.DWORD, w.DWORD, w.DWORD, w.LPVOID, w.LPVOID)

    class _TableEntry(c.Structure):
        _fields_ = [("name", w.LPWSTR), ("main", main_type)]

    dispatch = _api(advapi, "StartServiceCtrlDispatcherW", w.BOOL, c.POINTER(_TableEntry))
    register = _api(advapi, "RegisterServiceCtrlHandlerExW", w.HANDLE, w.LPCWSTR, handler_type, w.LPVOID)
    set_status = _api(advapi, "SetServiceStatus", w.BOOL, w.HANDLE, c.POINTER(_Status))
    result = 2

    @main_type
    def service_main(_argc, _argv):
        nonlocal result
        handle = None

        def publish(state, exit_code):
            pending = state in {_START_PENDING, _STOP_PENDING}
            wait_hint = stop_hint if state == _STOP_PENDING else _STOP_TIMEOUT_MS
            status = _Status(
                0x10, state, 0x05 if state == _RUNNING else 0, 1066 if exit_code else 0,
                exit_code, int(pending), wait_hint if pending else 0,
            )
            if not set_status(handle, c.byref(status)):
                raise OSError("SCM status update failed")

        def prepare():
            if observer:
                observer_identity()
            else:
                _validate_identity()
            return make_runtime()

        service = _HeartbeatService(prepare, publish)

        @handler_type
        def handle_control(code, _event_type, _event_data, _context):
            if code in {_STOP, _SHUTDOWN}:
                try:
                    service.stop()
                except OSError:
                    return 1064  # ERROR_EXCEPTION_IN_SERVICE
            elif code != _INTERROGATE:
                return 120  # ERROR_CALL_NOT_IMPLEMENTED
            return 0

        try:
            handle = register(service_name, handle_control, None)
            if not handle:
                raise OSError("SCM control registration failed")
            result = service.serve()
        except (OSError, ValueError):
            log.error("Windows heartbeat service could not report its status")

    table = (_TableEntry * 2)(_TableEntry(service_name, service_main), _TableEntry())
    if not dispatch(table):
        raise ConfigurationError("Windows heartbeat service must be started by Service Control Manager")
    return result
