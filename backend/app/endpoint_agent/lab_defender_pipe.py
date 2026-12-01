"""Local, SID-restricted handoff for one Windows lab Defender scan."""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
from time import monotonic, sleep
from uuid import UUID

from app.response.action_protocol import MAX_ENVELOPE_BYTES
from app.response.agent_wire import valid_timing_nonce
from app.response.defender_timing import MAX_TIMED_ACK_BYTES
from app.response.lab_defender_receipt import _SID
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT

from .native_scan import ScanUnavailable, _MAX_SCAN_SECONDS, _protected_path


_AGENT_ACCESS = 0x120183  # Data and attributes, READ_CONTROL and SYNCHRONIZE. No create pipe instance.
_READY = b"ready"
_PROBE = b"ready?"
_TIMED_PROBE = b"ready-v2?"
_TIMING = b"timing?"
_RECEIVED = b"received"


class DefenderPipeError(ScanUnavailable):
    """Fixed transport diagnostic without any pipe payload data."""

    def __init__(self, code):
        super().__init__("Windows observer handoff could not be completed")
        self.code = code


def _address(action_id):
    if type(action_id) is not UUID or not action_id.int:
        raise ValueError
    return rf"\\.\pipe\IntelSOC-Defender-{action_id.hex}"


def _valid_sid(value):
    return type(value) is str and _SID.fullmatch(value) is not None


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]


def _windows_api(dll, name, result, *args):
    method = getattr(ctypes.WinDLL(dll, use_last_error=True), name)
    method.restype = result
    method.argtypes = args
    return method


def _free(memory):
    _windows_api("kernel32", "LocalFree", ctypes.c_void_p, ctypes.c_void_p)(memory)


def _owner(handle):
    get_security = _windows_api("advapi32", "GetSecurityInfo", wintypes.DWORD, wintypes.HANDLE,
                                wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    sid, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    if get_security(handle, 6, 1, ctypes.byref(sid), None, None, None, ctypes.byref(descriptor)):
        raise OSError("Cannot resolve local observer pipe owner")
    try:
        text = wintypes.LPWSTR()
        convert = _windows_api("advapi32", "ConvertSidToStringSidW", wintypes.BOOL, ctypes.c_void_p,
                               ctypes.POINTER(wintypes.LPWSTR))
        if not convert(sid, ctypes.byref(text)):
            raise OSError("Cannot read local observer SID")
        try:
            return text.value
        finally:
            _free(text)
    finally:
        _free(descriptor)


def _create_pipe(address, observer_sid, agent_sid):
    convert = _windows_api("advapi32", "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
                           wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    descriptor = ctypes.c_void_p()
    sddl = f"O:{observer_sid}D:P(A;;GA;;;SY)(A;;GA;;;{observer_sid})(A;;0x{_AGENT_ACCESS:x};;;{agent_sid})"
    if not convert(sddl, 1, ctypes.byref(descriptor), None):
        raise OSError("Cannot create a restricted observer pipe descriptor")
    try:
        security = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        create = _windows_api("kernel32", "CreateNamedPipeW", wintypes.HANDLE, wintypes.LPCWSTR,
                              *(wintypes.DWORD,) * 6, ctypes.POINTER(_SecurityAttributes))
        # Duplex, overlapped and first instance. Message framing and local clients only.
        handle = create(address, 0x40080003, 0xE, 1, 8192, 8192, 1000, ctypes.byref(security))
        if handle in {None, ctypes.c_void_p(-1).value}:
            raise OSError(ctypes.get_last_error(), "Cannot create the isolated observer pipe")
        return handle
    finally:
        _free(descriptor)


@contextmanager
def _client(action_id, observer_sid):
    with _local_pipe_client(_address(action_id), observer_sid) as channel:
        yield channel


@contextmanager
def _local_pipe_client(address, observer_sid, *, flags=0):
    import _winapi
    from multiprocessing.connection import PipeConnection

    cutoff = monotonic() + 2
    while True:
        try:
            handle = _winapi.CreateFile(address, _AGENT_ACCESS, 0, 0, _winapi.OPEN_EXISTING,
                                        _winapi.FILE_FLAG_OVERLAPPED | flags, 0)
            break
        except OSError as error:
            if error.winerror != _winapi.ERROR_PIPE_BUSY or monotonic() >= cutoff:
                raise
            sleep(0.02)
    with PipeConnection(handle) as channel:
        if _owner(handle) != observer_sid:
            raise OSError("Unexpected observer pipe owner")
        _winapi.SetNamedPipeHandleState(handle, _winapi.PIPE_READMODE_MESSAGE, None, None)
        yield channel


class DefenderObserverPipe:
    """Agent-side client. Kernel ownership is checked before any signed bytes are sent."""

    def __init__(self, action_id, observer_sid):
        if os.name != "nt" or not _valid_sid(observer_sid):
            raise ValueError("invalid Windows observer configuration")
        _address(action_id)
        self.action_id = action_id
        self.observer_sid = observer_sid

    def _exchange(self, message, timeout, limit):
        failure = "observer_pipe_connect_failed"
        try:
            with _client(self.action_id, self.observer_sid) as channel:
                failure = "observer_pipe_request_failed"
                channel.send_bytes(message)
                failure = "observer_pipe_reply_interrupted"
                if not channel.poll(timeout):
                    raise DefenderPipeError("observer_pipe_reply_timeout")
                reply = channel.recv_bytes(limit)
                failure = "observer_pipe_reply_ack_failed"
                channel.send_bytes(_RECEIVED)
                return reply
        except (EOFError, OSError, ValueError):
            raise DefenderPipeError(failure) from None

    def ready(self, *, authenticated_timing=False):
        if self._exchange(_TIMED_PROBE if authenticated_timing else _PROBE, 3, len(_READY)) != _READY:
            raise ScanUnavailable("Windows observer readiness rejected")

    def timing_nonce(self):
        nonce = self._exchange(_TIMING, 3, 32).decode("ascii", "replace")
        if not valid_timing_nonce(nonce):
            raise ScanUnavailable("Windows observer timing is unavailable")
        return nonce

    def receipt(self, wire, *, timing_proof=None):
        if type(wire) is not bytes or not 0 < len(wire) <= MAX_ENVELOPE_BYTES:
            raise DefenderPipeError("observer_request_envelope_rejected")
        message = wire
        if timing_proof is not None:
            if (type(timing_proof) is not str or not 0 < len(timing_proof) <= MAX_TIMED_ACK_BYTES
                    or not timing_proof.isascii() or "\n" in timing_proof):
                raise DefenderPipeError("observer_request_timing_rejected")
            message = timing_proof.encode("ascii") + b"\n" + wire
        receipt = self._exchange(message, _MAX_SCAN_SECONDS + 7, MAX_LIVE_RECEIPT)
        if not receipt:
            raise DefenderPipeError("observer_pipe_reply_empty")
        return receipt


def serve_defender_observer(action_id, observer_sid, agent_sid, observe, *, wait_seconds=90, timing_challenge=None,
                            stop=None):
    """Run one independent observation, with bounded ready-only connections."""
    import _winapi
    from multiprocessing.connection import PipeConnection

    if not _valid_sid(observer_sid) or not _valid_sid(agent_sid) or observer_sid == agent_sid:
        raise ValueError("separate Windows observer and agent identities are required")
    disconnect = _windows_api("kernel32", "DisconnectNamedPipe", wintypes.BOOL, wintypes.HANDLE)
    handle = _create_pipe(_address(action_id), observer_sid, agent_sid)
    deadline = monotonic() + wait_seconds
    with PipeConnection(handle) as channel:
        connections = 0
        while stop is not None or connections < 8:
            if stop is not None and stop.is_set():
                return
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            operation = _winapi.ConnectNamedPipe(handle, overlapped=True)
            while remaining > 0:
                if stop is not None and stop.is_set():
                    break
                interval = min(remaining, 0.25) if stop is not None else remaining
                if _winapi.WaitForSingleObject(operation.event, int(1000 * interval)) == _winapi.WAIT_OBJECT_0:
                    break
                remaining = deadline - monotonic()
            if remaining <= 0 or (stop is not None and stop.is_set()):
                operation.cancel()
                operation.GetOverlappedResult(True)
                if stop is not None and stop.is_set():
                    return
                break
            connections += 1
            if operation.GetOverlappedResult(True)[1] or not channel.poll(3):
                raise ScanUnavailable("Windows observer request unavailable")
            size_limit = MAX_ENVELOPE_BYTES + MAX_TIMED_ACK_BYTES + 1 if timing_challenge is not None else MAX_ENVELOPE_BYTES
            message = channel.recv_bytes(size_limit)
            if stop is not None and stop.is_set():
                return
            probe = message in {_PROBE, _TIMED_PROBE, _TIMING}
            if message in {_TIMED_PROBE, _TIMING} and timing_challenge is None:
                raise ScanUnavailable("Windows observer timing is unavailable")
            if message == _TIMING:
                reply = timing_challenge()
            else:
                reply = _READY if probe else observe(message)
            try:
                channel.send_bytes(reply)
            except (EOFError, OSError, ValueError):
                raise DefenderPipeError("observer_pipe_reply_send_failed") from None
            try:
                if not channel.poll(3) or channel.recv_bytes(len(_RECEIVED)) != _RECEIVED:
                    raise DefenderPipeError("observer_pipe_receipt_unacknowledged")
            except (EOFError, OSError, ValueError):
                raise DefenderPipeError("observer_pipe_receipt_unacknowledged") from None
            if not probe:
                return
            if not disconnect(handle):
                raise OSError("Cannot reset the local observer pipe")
    raise ScanUnavailable("Windows observer did not receive an authorized command")


def claim_once(directory: Path, action_id: UUID) -> bool:
    """Flush an exclusive marker in an operator-owned, pre-provisioned NTFS directory."""
    if type(action_id) is not UUID or not action_id.int:
        raise ValueError
    path, _ = _protected_path(str(directory), windows=True, directory=True)
    try:
        with (Path(path) / (action_id.hex + ".claimed")).open("xb") as marker:
            marker.write(str(action_id).encode("ascii"))
            marker.flush()
            os.fsync(marker.fileno())
    except FileExistsError:
        return False
    return True
