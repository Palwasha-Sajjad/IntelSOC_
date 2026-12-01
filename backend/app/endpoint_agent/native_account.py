"""Native login restriction for an explicitly provisioned disposable local user."""

from dataclasses import dataclass
import os
import re
import subprocess

from app.response.domain import canonical_account

from .config import detect_platform
from .lab_defender_observer import _system_directory
from .native_scan import _protected_path


_NAME = re.compile(r"intelsoc-t-[a-z0-9]{1,8}", re.ASCII)
_LOCAL_SID = re.compile(r"S-1-5-21-(?:[0-9]+-){3}[0-9]+", re.ASCII)


class NativeAccountError(RuntimeError):
    """Account identity, state or native operation could not be confirmed."""


def _run(args, cwd, env):
    try:
        return subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        raise NativeAccountError("native account operation unavailable") from None


def _local_accounts_module(powershell):
    root = powershell / "Modules" / "Microsoft.PowerShell.LocalAccounts"
    candidates = [root / "Microsoft.PowerShell.LocalAccounts.psd1"]
    candidates.extend(path / "Microsoft.PowerShell.LocalAccounts.psd1" for path in root.iterdir()
                      if re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", path.name))
    manifests = [path for path in candidates if path.is_file()]
    if len(manifests) != 1:
        raise NativeAccountError("inbox LocalAccounts module layout is ambiguous or unavailable")
    return _protected_path(str(manifests[0]), windows=True)[0]


@dataclass(frozen=True)
class NativeTestAccount:
    """The configured identity is local, unprivileged and reserved for this pilot."""

    account_id: str
    name: str

    def __post_init__(self):
        if self.account_id != canonical_account(self.account_id) or not _NAME.fullmatch(self.name):
            raise ValueError("invalid disposable local account")

    def restricted(self) -> bool:
        return self._access()

    def change(self, *, restricted: bool) -> None:
        if type(restricted) is not bool or self._access(restricted) is not restricted:
            raise NativeAccountError("native account state did not verify")

    def _access(self, desired=None):
        platform = detect_platform()
        if platform == "linux":
            return self._linux(desired)
        if platform == "windows":
            return self._windows(desired)
        raise NativeAccountError("unsupported native account platform")

    def _linux_state(self):
        if not self.account_id.startswith("uid:") or int(self.account_id[4:]) < 1000 or os.geteuid() != 0:
            raise NativeAccountError("disposable local account access unavailable")
        def local_records(path, *, account_only=False):
            file, _ = _protected_path(path, windows=False)
            with open(file, encoding="utf-8") as stream:
                return [line.rstrip("\n").split(":") for line in stream
                        if not account_only or line.startswith(self.name + ":")]

        uid = self.account_id[4:]
        entries = [row for row in local_records("/etc/passwd") if row[0] == self.name or row[2:3] == [uid]]
        if len(entries) != 1 or len(entries[0]) != 7 or entries[0][0] != self.name or entries[0][2] != uid:
            raise NativeAccountError("local account identity mismatch")
        gid = entries[0][3]
        groups = local_records("/etc/group")
        if (not gid.isdecimal() or int(gid) < 1000
                or [(row[0], row[3]) for row in groups if len(row) == 4 and row[2] == gid] != [(self.name, "")]
                or any(self.name in row[3].split(",") for row in groups if len(row) == 4)):
            raise NativeAccountError("disposable account lacks a private local group")
        records = local_records("/etc/shadow", account_only=True)
        if len(records) != 1 or len(records[0]) != 9 or records[0][7] not in {"", "1"}:
            raise NativeAccountError("local account expiry is unsupported")
        return records[0][7] == "1"

    def _linux(self, desired):
        state = self._linux_state()
        if desired is None:
            return state
        if state is desired:
            raise NativeAccountError("account does not match the expected prior state")
        tool, _ = _protected_path("/usr/bin/chage", windows=False)
        _run((str(tool), "--expiredate", "1970-01-02" if desired else "-1", "--", self.name), "/", {"LC_ALL": "C"})
        return self._linux_state()

    def _windows(self, desired):
        if not _LOCAL_SID.fullmatch(self.account_id) or int(self.account_id.rsplit("-", 1)[1]) < 1000:
            raise NativeAccountError("disposable local SID required")
        system = _system_directory()
        ps = system / "WindowsPowerShell" / "v1.0"
        try:
            manifest = str(_local_accounts_module(ps)).replace("'", "''")
        except (OSError, ValueError):
            raise NativeAccountError("inbox LocalAccounts module unavailable") from None
        command = (
            "$ErrorActionPreference='Stop';$PSModuleAutoLoadingPreference='None';"
            f"Import-Module -Name '{manifest}';"
            f"$sid=[System.Security.Principal.SecurityIdentifier]'{self.account_id}';"
            "$a=Microsoft.PowerShell.LocalAccounts\\Get-LocalUser -SID $sid;"
            f"if($a.Name -cne '{self.name}' -or $a.SID.Value -cne $sid.Value -or $a.PrincipalSource -ne 'Local'){{throw 'identity'}};"
            "foreach($g in (Microsoft.PowerShell.LocalAccounts\\Get-LocalGroup)){"
            "if($g.SID.Value -eq 'S-1-5-32-545'){continue};"
            "foreach($m in (Microsoft.PowerShell.LocalAccounts\\Get-LocalGroupMember -SID $g.SID)){"
            "if($m.SID.Value -eq $sid.Value){throw 'group'}}};"
        )
        if desired is not None:
            command += (
                f"if($a.Enabled -ne {'$true' if desired else '$false'}){{throw 'prior state'}};"
                "Microsoft.PowerShell.LocalAccounts\\"
                f"{'Disable' if desired else 'Enable'}-LocalUser -SID $sid;"
                "$a=Microsoft.PowerShell.LocalAccounts\\Get-LocalUser -SID $sid;"
            )
        command += "if($a.Enabled){[Console]::Write('open')}else{[Console]::Write('restricted')}"
        result = _run((str(ps / "powershell.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command),
                      str(system), {"SystemRoot": str(system.parent), "WINDIR": str(system.parent)})
        if result not in {b"open", b"restricted"}:
            raise NativeAccountError("native account state unavailable")
        return result == b"restricted"
