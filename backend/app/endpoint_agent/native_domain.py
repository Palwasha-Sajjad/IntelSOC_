"""Local IPv4 and IPv6 hosts overrides for an exact, harmless test domain."""

import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import stat
from tempfile import NamedTemporaryFile
from uuid import UUID

from app.response.domain import canonical_domain

from .config import detect_platform
from .lab_defender_observer import _system_directory
from .native_scan import _protected_path


_MAX_HOSTS_BYTES = 128 * 1024


class NativeDomainError(RuntimeError):
    """A local test-domain override could not be safely established or removed."""


def _hosts_file(windows, *, write=True):
    path = _system_directory() / "drivers" / "etc" / "hosts" if windows else Path("/etc/hosts")
    location, info = _protected_path(str(path), windows=windows)
    if info.st_nlink != 1 or not windows and write and (os.geteuid() != 0 or os.listxattr(location)):
        raise NativeDomainError("unsupported hosts file ownership or metadata")
    return location, info


def _read_hosts(path):
    with open(path, "rb") as stream:
        contents = stream.read(_MAX_HOSTS_BYTES + 1)
    if len(contents) > _MAX_HOSTS_BYTES or b"\0" in contents or (contents and not contents.endswith(b"\n")):
        raise NativeDomainError("unsupported hosts file format")
    contents.decode("utf-8")
    return contents


def _replace_hosts(path, info, previous, contents, windows):
    if len(contents) > _MAX_HOSTS_BYTES:
        raise NativeDomainError("hosts file limit exceeded")
    with NamedTemporaryFile(dir=path.parent, prefix=".intelsoc-hosts-", delete=False) as stream:
        temporary = stream.name
        try:
            if not windows:
                os.fchown(stream.fileno(), info.st_uid, info.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            current, metadata = _hosts_file(windows)
            if (current != path or not os.path.samestat(info, metadata)
                    or info.st_mtime_ns != metadata.st_mtime_ns or info.st_ctime_ns != metadata.st_ctime_ns
                    or _read_hosts(path) != previous):
                raise NativeDomainError("hosts file changed during the operation")
            if windows:
                from ctypes import wintypes

                replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
                replace.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                    wintypes.LPVOID, wintypes.LPVOID)
                replace.restype = wintypes.BOOL
                if not replace(str(path), temporary, None, 0, None, None):
                    raise NativeDomainError("native Windows hosts replacement failed")
            else:
                os.replace(temporary, path)
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
        finally:
            stream.close()
            Path(temporary).unlink(missing_ok=True)


@dataclass(frozen=True)
class NativeTestDomain:
    domain: str

    def __post_init__(self):
        if self.domain != canonical_domain(self.domain) or not self.domain.endswith(".test"):
            raise ValueError("a canonical test-only domain is required")

    def _mapping(self, action_id, contents):
        if type(action_id) is not UUID or not action_id.int:
            raise NativeDomainError("invalid hosts rule owner")
        name = self.domain.encode("ascii")
        windows_eol = b"\r\n" in contents
        newline = b"\r\n" if windows_eol else b"\n"
        marker = b" # IntelSOC:" + action_id.hex.encode("ascii")
        expected = tuple(ip + b" " + name + marker + newline for ip in (b"127.0.0.1", b"::1"))
        matches = []
        owned_lines = []
        for line in contents.splitlines(keepends=True):
            tokens = line.removeprefix(b"\xef\xbb\xbf").split(b"#", 1)[0].split()
            if any(alias.rstrip(b".").lower() == name for alias in tokens[1:]):
                matches.append(line)
            if line.rstrip(b"\r\n").endswith(marker):
                owned_lines.append(line)
        if not matches and not owned_lines:
            return False, expected
        if tuple(matches) != expected or tuple(owned_lines) != expected:
            raise NativeDomainError("test domain has an unrelated or inconsistent hosts mapping")
        return True, expected

    def restricted(self, action_id: UUID) -> bool:
        return self._access(action_id)

    def observe_hosts(self, action_id: UUID):
        """Read exact ownership and unrelated hosts bytes under a read-only identity."""
        platform = detect_platform()
        if platform not in {"windows", "linux"}:
            raise NativeDomainError("unsupported native domain platform")
        path, before = _hosts_file(platform == "windows", write=False)
        contents = _read_hosts(path)
        _, after = _hosts_file(platform == "windows", write=False)
        if (not os.path.samestat(before, after) or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise NativeDomainError("hosts inventory changed during readback")
        present, rules = self._mapping(action_id, contents)
        unrelated = b"".join(line for line in contents.splitlines(keepends=True) if line not in rules)
        return present, unrelated

    def change(self, action_id: UUID, *, restricted: bool) -> None:
        if type(restricted) is not bool or self._access(action_id, restricted) is not restricted:
            raise NativeDomainError("native test domain state did not verify")

    def _access(self, action_id, desired=None):
        platform = detect_platform()
        if platform not in {"windows", "linux"}:
            raise NativeDomainError("unsupported native domain platform")
        windows = platform == "windows"
        try:
            path, info = _hosts_file(windows)
            original = _read_hosts(path)
            state, rules = self._mapping(action_id, original)
            if desired is None:
                return state
            if state is desired:
                raise NativeDomainError("test domain does not match the expected prior state")
            contents = original + b"".join(rules) if desired else b"".join(
                line for line in original.splitlines(keepends=True) if line not in rules)
            _replace_hosts(path, info, original, contents, windows)
            return self._mapping(action_id, _read_hosts(path))[0]
        except (OSError, ValueError):
            raise NativeDomainError("native test domain read or update unavailable") from None
