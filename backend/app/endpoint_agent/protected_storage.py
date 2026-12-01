"""Validate private Windows state for managed actuator and observer services."""

import ctypes as c
from ctypes import wintypes as w

from .lab_defender_pipe import _free, _windows_api
from .managed_windows_pipe import _current_sid, _sid_text


_TRUSTED_SYSTEM_OWNERS = {"S-1-5-18", "S-1-5-32-544"}


def _check_private_acl(owner, role_sid, entries):
    """Accept only ordinary allow entries for the role or trusted local administrators."""
    if owner != role_sid:
        raise ValueError("protected storage owner does not match the service")
    expected = _TRUSTED_SYSTEM_OWNERS | {role_sid}
    if not any(sid == role_sid and not flags & 8 for sid, flags in entries):
        raise ValueError("protected storage is not available to its service identity")
    if any(sid not in expected for sid, _ in entries):
        raise ValueError("protected storage grants another identity access")


def verify_windows_private_storage(path, *, directory=False):
    """Check owner and all DACL entries on already validated local state paths."""
    security = _windows_api("advapi32", "GetNamedSecurityInfoW", w.DWORD, w.LPWSTR, w.DWORD, w.DWORD,
                            c.POINTER(c.c_void_p), c.c_void_p, c.POINTER(c.c_void_p), c.c_void_p,
                            c.POINTER(c.c_void_p))
    owner, acl, descriptor = c.c_void_p(), c.c_void_p(), c.c_void_p()
    if security(str(path), 1, 5, c.byref(owner), None, c.byref(acl), None, c.byref(descriptor)):
        raise OSError("Cannot inspect protected storage permissions")
    try:
        control = _windows_api("advapi32", "GetSecurityDescriptorControl", w.BOOL, w.LPVOID,
                               c.POINTER(w.WORD), c.POINTER(w.DWORD))
        flags, revision = w.WORD(), w.DWORD()
        if (not owner or not acl or not control(descriptor, c.byref(flags), c.byref(revision))
                or directory and not flags.value & 0x1000):  # SE_DACL_PROTECTED
            raise ValueError("missing private storage permissions")
        class AclSize(c.Structure):
            _fields_ = [(name, w.DWORD) for name in ("count", "used", "free")]

        info = AclSize()
        acl_info = _windows_api("advapi32", "GetAclInformation", w.BOOL, w.LPVOID, w.LPVOID, w.DWORD, c.c_int)
        get_ace = _windows_api("advapi32", "GetAce", w.BOOL, w.LPVOID, w.DWORD, c.POINTER(c.c_void_p))
        if not acl_info(acl, c.byref(info), c.sizeof(info), 2) or not 0 < info.count <= 32:
            raise ValueError("invalid private storage access list")
        entries = []
        for index in range(info.count):
            entry = c.c_void_p()
            if not get_ace(acl, index, c.byref(entry)):
                raise OSError("Cannot inspect protected storage access entry")
            kind, ace_flags = c.string_at(entry, 2)
            if kind != 0:  # ACCESS_ALLOWED_ACE_TYPE
                raise ValueError("unsupported private storage access entry")
            entries.append((_sid_text(entry.value + 8), ace_flags))  # ACE_HEADER and access mask precede the SID.
        _check_private_acl(_sid_text(owner), _current_sid(), entries)
    finally:
        _free(descriptor)
