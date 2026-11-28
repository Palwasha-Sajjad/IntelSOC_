"""Windows Credential Manager adapter using the running account's local vault."""

from contextlib import contextmanager
import ctypes as c
from ctypes import wintypes as w

from .config import AgentConfig
from .storage import MAX_RECORD_BYTES, credential_record_id


_GENERIC, _LOCAL_PERSISTENCE, _NOT_FOUND = 1, 2, 1168
_BYTE_POINTER = c.POINTER(w.BYTE)


class _Credential(c.Structure):
    _fields_ = [
        ("Flags", w.DWORD), ("Type", w.DWORD), ("TargetName", w.LPWSTR),
        ("Comment", w.LPWSTR), ("LastWritten", w.FILETIME), ("CredentialBlobSize", w.DWORD),
        ("CredentialBlob", _BYTE_POINTER), ("Persist", w.DWORD), ("AttributeCount", w.DWORD),
        ("Attributes", w.LPVOID), ("TargetAlias", w.LPWSTR), ("UserName", w.LPWSTR),
    ]


def _api(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


class WindowsRecords:
    def __init__(self, config: AgentConfig):
        identifier = credential_record_id(config)
        self._target = f"IntelSOC/ResponseAgent/v2/{identifier}"
        self._mutex = f"Global\\IntelSOC.ResponseAgent.v2.{identifier}"

    def read(self) -> bytes | None:
        vault = c.WinDLL("advapi32", use_last_error=True)
        pointer = c.POINTER(_Credential)()
        read = _api(vault, "CredReadW", w.BOOL, w.LPCWSTR, w.DWORD, w.DWORD, c.POINTER(type(pointer)))
        free = _api(vault, "CredFree", None, w.LPVOID)
        if not read(self._target, _GENERIC, 0, c.byref(pointer)):
            if c.get_last_error() == _NOT_FOUND:
                return None
            raise OSError
        try:
            entry = pointer.contents
            if (entry.Persist != _LOCAL_PERSISTENCE or not entry.CredentialBlob
                    or not 0 < entry.CredentialBlobSize <= MAX_RECORD_BYTES):
                raise ValueError
            return c.string_at(entry.CredentialBlob, entry.CredentialBlobSize)
        finally:
            free(pointer)

    @contextmanager
    def _exclusive(self):
        kernel = c.WinDLL("kernel32", use_last_error=True)
        create = _api(kernel, "CreateMutexW", w.HANDLE, w.LPVOID, w.BOOL, w.LPCWSTR)
        wait = _api(kernel, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        release = _api(kernel, "ReleaseMutex", w.BOOL, w.HANDLE)
        close = _api(kernel, "CloseHandle", w.BOOL, w.HANDLE)
        handle = create(None, False, self._mutex)
        if not handle:
            raise OSError
        try:
            if wait(handle, 5000) not in {0, 0x80}:  # An abandoned writer is rechecked under the lock.
                raise OSError
            try:
                yield
            finally:
                release(handle)
        finally:
            close(handle)

    def create(self, record: bytes) -> bool:
        with self._exclusive():
            if self.read() is not None:
                return False
            vault = c.WinDLL("advapi32", use_last_error=True)
            write = _api(vault, "CredWriteW", w.BOOL, c.POINTER(_Credential), w.DWORD)
            blob = (w.BYTE * len(record)).from_buffer_copy(record)
            entry = _Credential(Type=_GENERIC, TargetName=self._target, CredentialBlobSize=len(blob),
                                CredentialBlob=blob, Persist=_LOCAL_PERSISTENCE)
            try:
                if not write(c.byref(entry), 0):
                    raise OSError
            finally:
                c.memset(blob, 0, len(blob))
            return True
