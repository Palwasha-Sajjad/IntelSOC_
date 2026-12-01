"""Windows kernel identity checks for the managed local pipe."""

import ctypes as c
from ctypes import wintypes as w

from .lab_defender_pipe import _create_pipe, _free, _owner, _valid_sid, _windows_api


def _token_sid(token):
    user = _windows_api("advapi32", "GetTokenInformation", w.BOOL, w.HANDLE, c.c_int,
                        w.LPVOID, w.DWORD, c.POINTER(w.DWORD))
    size = w.DWORD()
    user(token, 1, None, 0, c.byref(size))
    if not 0 < size.value <= 4096:
        raise OSError("Cannot read protected pipe identity")
    data = c.create_string_buffer(size.value)
    if not user(token, 1, data, size, c.byref(size)):
        raise OSError("Cannot read protected pipe identity")
    return _sid_text(c.cast(data, c.POINTER(c.c_void_p)).contents)


def _sid_text(sid):
    convert = _windows_api("advapi32", "ConvertSidToStringSidW", w.BOOL, w.LPVOID, c.POINTER(w.LPWSTR))
    text = w.LPWSTR()
    if not convert(sid, c.byref(text)):
        raise OSError("Cannot resolve protected pipe identity")
    try:
        return text.value
    finally:
        _free(text)


def _current_sid(*, thread=False):
    token = w.HANDLE()
    if thread:
        current = _windows_api("kernel32", "GetCurrentThread", w.HANDLE)
        open_token = _windows_api("advapi32", "OpenThreadToken", w.BOOL, w.HANDLE, w.DWORD,
                                  w.BOOL, c.POINTER(w.HANDLE))
        opened = open_token(current(), 8, True, c.byref(token))
    else:
        current = _windows_api("kernel32", "GetCurrentProcess", w.HANDLE)
        open_token = _windows_api("advapi32", "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, c.POINTER(w.HANDLE))
        opened = open_token(current(), 8, c.byref(token))
    if not opened:
        raise OSError("Cannot authenticate protected pipe identity")
    try:
        return _token_sid(token)
    finally:
        _windows_api("kernel32", "CloseHandle", w.BOOL, w.HANDLE)(token)


def _client_sid(handle):
    impersonate = _windows_api("advapi32", "ImpersonateNamedPipeClient", w.BOOL, w.HANDLE)
    revert = _windows_api("advapi32", "RevertToSelf", w.BOOL)
    if not impersonate(handle):
        raise OSError("Cannot authenticate local pipe client")
    try:
        return _current_sid(thread=True)
    finally:
        if not revert():
            raise RuntimeError("Cannot restore protected pipe service identity")


def serve_managed_pipe(name, service_sid, agent_sid, handler, stop):
    import _winapi
    from multiprocessing.connection import PipeConnection

    from .managed_peers import _DONE, _REQUEST_LIMIT, _handle

    if (not _valid_sid(service_sid) or not _valid_sid(agent_sid) or service_sid == agent_sid
            or _current_sid() != service_sid):
        raise ValueError("invalid managed pipe service identity")
    handle = _create_pipe("\\\\.\\pipe\\" + name, service_sid, agent_sid)
    disconnect = _windows_api("kernel32", "DisconnectNamedPipe", w.BOOL, w.HANDLE)
    with PipeConnection(handle) as channel:
        if _owner(handle) != service_sid:
            raise OSError("invalid protected named pipe owner")
        while not stop.is_set():
            connection = _winapi.ConnectNamedPipe(handle, overlapped=True)
            while not stop.is_set():
                if _winapi.WaitForSingleObject(connection.event, 250) == _winapi.WAIT_OBJECT_0:
                    break
            if stop.is_set():
                connection.cancel()
                connection.GetOverlappedResult(True)
                return
            try:
                if connection.GetOverlappedResult(True)[1] or not channel.poll(2):
                    continue
                message = channel.recv_bytes(_REQUEST_LIMIT)
                if _client_sid(handle) != agent_sid or stop.is_set():
                    continue
                channel.send_bytes(_handle(handler, message))
                if channel.poll(2):
                    channel.recv_bytes(len(_DONE))
            except (EOFError, OSError):
                pass
            finally:
                if not disconnect(handle) and c.get_last_error() != 233:  # Client already disconnected.
                    raise OSError("Cannot reset protected named pipe")
