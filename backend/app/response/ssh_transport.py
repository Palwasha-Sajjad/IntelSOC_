"""Read-only Windows identity probing with the local OpenSSH client."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import ctypes
from dataclasses import asdict, dataclass
from enum import StrEnum
from hashlib import sha256
from hmac import compare_digest
from ipaddress import ip_address
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree


_OUTPUT_LIMIT = 4096
# Windows IP CIM operations can emit roughly 6 KiB of CLIXML progress even
# with local PowerShell output suppressed. This allowance is stderr-only.
_IP_STDERR_LIMIT = 8192
_CLIXML_NAMESPACE = "{http://schemas.microsoft.com/powershell/2004/04}"
_KEY_LIMIT = 4096
_ED25519_PREFIX = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
_WINDOWS_PROBE = (
    "$ErrorActionPreference='Stop';"
    "$ProgressPreference='SilentlyContinue';"
    "$identity=[Security.Principal.WindowsIdentity]::GetCurrent();"
    "$principal=[Security.Principal.WindowsPrincipal]::new($identity);"
    "$result=@{hostname=[Environment]::MachineName;account=$identity.Name;sid=$identity.User.Value;"
    "administrator=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)};"
    "[Console]::Out.WriteLine((ConvertTo-Json -InputObject $result -Compress))"
)
_PROBE_COMMAND = (
    "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand "
    + base64.b64encode(_WINDOWS_PROBE.encode("utf-16-le")).decode("ascii")
)


class ProbeStatus(StrEnum):
    VERIFIED = "verified"
    INVALID_CONFIGURATION = "invalid_configuration"
    HOST_KEY_REJECTED = "host_key_rejected"
    AUTHENTICATION_FAILED = "authentication_failed"
    CONNECTION_FAILED = "connection_failed"
    CONNECTION_TIMEOUT = "connection_timeout"
    PROBE_TIMEOUT = "probe_timeout"
    OUTPUT_LIMIT = "output_limit"
    CLIENT_UNAVAILABLE = "client_unavailable"
    REMOTE_ERROR = "remote_error"
    SSH_ERROR = "ssh_error"
    INVALID_REPLY = "invalid_reply"
    IDENTITY_MISMATCH = "identity_mismatch"


@dataclass(frozen=True)
class WindowsIdentity:
    hostname: str
    account: str
    sid: str
    administrator: bool


@dataclass(frozen=True)
class ProbeResult:
    status: ProbeStatus
    exit_code: int | None = None
    identity: WindowsIdentity | None = None


def _valid_host(value: str) -> bool:
    if type(value) is not str or not value or len(value) > 253 or "%" in value:
        return False
    try:
        ip_address(value)
        return True
    except ValueError:
        return all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                   for part in value.removesuffix(".").split("."))


@dataclass(frozen=True)
class WindowsSSHTarget:
    host: str
    port: int
    username: str
    expected_hostname: str
    host_public_key: Path | bytes
    host_fingerprint: str
    identity_public_key: Path
    connect_timeout: int = 5
    probe_timeout: int = 15

    def __post_init__(self) -> None:
        if (not _valid_host(self.host) or type(self.username) is not str
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", self.username)
                or type(self.expected_hostname) is not str
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", self.expected_hostname)
                or type(self.host_fingerprint) is not str
                or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", self.host_fingerprint)
                or type(self.port) is not int or not 1 <= self.port <= 65535
                or type(self.connect_timeout) is not int or not 1 <= self.connect_timeout <= 30
                or type(self.probe_timeout) is not int or not self.connect_timeout < self.probe_timeout <= 120):
            raise ValueError("invalid SSH probe configuration")


def _public_key(path: Path) -> tuple[bytes, bytes]:
    if not path.is_absolute() or not path.is_file():
        raise ValueError("a local public key file is required")
    with path.open("rb") as stream:
        data = stream.read(_KEY_LIMIT + 1)
    return decode_public_key(data)


def decode_public_key(data: bytes) -> tuple[bytes, bytes]:
    if type(data) is not bytes or len(data) > _KEY_LIMIT:
        raise ValueError("invalid SSH public key")
    lines = data.splitlines()
    if len(lines) != 1:
        raise ValueError("invalid SSH public key")
    fields = lines[0].split(maxsplit=2)
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise ValueError("an Ed25519 public key is required")
    binary = base64.b64decode(fields[1], validate=True)
    if len(binary) != len(_ED25519_PREFIX) + 32 or not binary.startswith(_ED25519_PREFIX):
        raise ValueError("invalid Ed25519 key encoding")
    return b"ssh-ed25519 " + base64.b64encode(binary), binary


def public_key_fingerprint(raw: bytes) -> str:
    return "SHA256:" + base64.b64encode(sha256(raw).digest()).decode("ascii").rstrip("=")


def _ssh_program() -> Path:
    if sys.platform == "win32":
        directory = ctypes.create_unicode_buffer(32768)
        count = ctypes.windll.kernel32.GetSystemDirectoryW(directory, len(directory))
        if not 0 < count < len(directory):
            raise OSError("system OpenSSH location unavailable")
        return Path(directory.value) / "OpenSSH" / "ssh.exe"
    return Path("/usr/bin/ssh")


def _openssh_arguments(target: WindowsSSHTarget, directory: Path) -> list[str]:
    # OpenSSH parses known-hosts paths as config values and expands tokens.
    location = directory.as_posix()
    if any(char in location for char in '%"$\r\n'):
        raise ValueError("unsupported local SSH probe directory")
    return [
        str(_ssh_program()), "-F", "none", "-T", "-n", "-x",
        "-o", "BatchMode=yes",
        "-o", "PubkeyAuthentication=yes",
        "-o", "PasswordAuthentication=no",
        "-o", "KbdInteractiveAuthentication=no",
        "-o", "PreferredAuthentications=publickey",
        "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=none",
        "-o", f'UserKnownHostsFile="{location}/known_hosts"',
        "-o", "HostKeyAlgorithms=ssh-ed25519",
        "-o", "UpdateHostKeys=no",
        "-o", "VerifyHostKeyDNS=no",
        "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no",
        "-o", "ConnectionAttempts=1",
        "-o", f"ConnectTimeout={target.connect_timeout}",
        "-i", str(directory / "identity.pub"),
        "-p", str(target.port), "-l", target.username, "--", target.host, _PROBE_COMMAND,
    ]


@dataclass(frozen=True)
class _Capture:
    exit_code: int
    stdout: bytes
    stderr: bytes
    timed_out: bool
    limited: bool


def _execute(arguments: list[str], timeout: float, payload: bytes | None = None, *,
             stderr_limit: int = _OUTPUT_LIMIT) -> _Capture:
    stdin = subprocess.PIPE if payload is not None else subprocess.DEVNULL
    with subprocess.Popen(arguments, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          shell=False, close_fds=True) as child, ThreadPoolExecutor(max_workers=3) as readers:
        def read_bounded(stream, limit):
            data = stream.read(limit + 1)
            if len(data) > limit:
                child.kill()
            return data

        stdout = readers.submit(read_bounded, child.stdout, _OUTPUT_LIMIT)
        stderr = readers.submit(read_bounded, child.stderr, stderr_limit)
        if payload is not None:
            def send():
                try:
                    with child.stdin:
                        child.stdin.write(payload)
                except OSError as error:
                    return error

            sent = readers.submit(send)
        timed_out = False
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            child.kill()
            child.wait()
        except BaseException:
            child.kill()
            raise
        out, err = stdout.result(), stderr.result()
        limited = len(out) > _OUTPUT_LIMIT or len(err) > stderr_limit
        if payload is not None:
            send_error = sent.result()
            if send_error is not None and child.returncode == 0 and not timed_out and not limited:
                raise send_error
        return _Capture(child.returncode, out, err, timed_out, limited)


def _clixml_progress_only(stderr: bytes) -> bool:
    header, separator, body = stderr.partition(b"\n")
    if not separator or header.rstrip(b"\r") != b"#< CLIXML" or b"<!" in body:
        return False
    try:
        root = ElementTree.fromstring(body.decode("utf-8"))
    except (ElementTree.ParseError, UnicodeError):
        return False
    ns = _CLIXML_NAMESPACE
    return (root.tag == ns + "Objs" and len(root) > 0 and not (root.text or "").strip()
            and all(record.tag == ns + "Obj" and record.get("S") == "progress"
                    and not (record.tail or "").strip()
                    and record.find(f"{ns}MS/{ns}PR[@N='Record']") is not None for record in root))


def _ssh_failure(stderr: bytes) -> ProbeStatus:
    diagnostic = stderr.lower()
    if any(word in diagnostic for word in (b"host key verification failed", b"host identification has changed",
                                           b"no matching host key type")):
        return ProbeStatus.HOST_KEY_REJECTED
    if any(word in diagnostic for word in (b"permission denied", b"no more authentication methods",
                                           b"agent refused operation")):
        return ProbeStatus.AUTHENTICATION_FAILED
    if b"timed out" in diagnostic or b"operation timeout" in diagnostic:
        return ProbeStatus.CONNECTION_TIMEOUT
    if any(word in diagnostic for word in (b"connection refused", b"could not resolve hostname",
                                           b"no route to host", b"network is unreachable")):
        return ProbeStatus.CONNECTION_FAILED
    return ProbeStatus.SSH_ERROR


def _identity(stdout: bytes) -> WindowsIdentity:
    data = json.loads(stdout.decode("utf-8"))
    if (type(data) is not dict or data.keys() != {"hostname", "account", "sid", "administrator"}
            or type(data["hostname"]) is not str or type(data["account"]) is not str
            or type(data["sid"]) is not str or type(data["administrator"]) is not bool
            or not re.fullmatch(r"S-1-(?:[0-9]{1,15}-){1,15}[0-9]{1,10}", data["sid"])):
        raise ValueError("invalid probe reply")
    return WindowsIdentity(**data)


class SSHTransport:
    """Run a fixed probe using public identity selection through the local SSH agent."""

    def _capture(self, target, budget_seconds, *, operation_payload=None, operation_command=None,
                 allow_ip_progress=False):
        timeout = target.probe_timeout if budget_seconds is None else min(target.probe_timeout, budget_seconds)
        if timeout <= 0:
            return ProbeResult(ProbeStatus.PROBE_TIMEOUT)
        try:
            source = target.host_public_key
            host_key, raw = _public_key(source) if isinstance(source, Path) else decode_public_key(source)
            fingerprint = public_key_fingerprint(raw)
            if not compare_digest(fingerprint, target.host_fingerprint):
                return ProbeResult(ProbeStatus.HOST_KEY_REJECTED)
            identity, _ = _public_key(target.identity_public_key)
            known_host = target.host if target.port == 22 else f"[{target.host}]:{target.port}"
            with TemporaryDirectory(prefix="intelsoc-ssh-") as temporary:
                directory = Path(temporary).resolve()
                (directory / "known_hosts").write_bytes(known_host.lower().encode("ascii") + b" " + host_key + b"\n")
                (directory / "identity.pub").write_bytes(identity + b"\n")
                arguments = _openssh_arguments(target, directory)
                try:
                    if operation_payload is None:
                        capture = _execute(arguments, timeout)
                    else:
                        arguments.remove("-n")
                        arguments[-1] = operation_command
                        if allow_ip_progress:
                            capture = _execute(arguments, timeout, operation_payload, stderr_limit=_IP_STDERR_LIMIT)
                        else:
                            capture = _execute(arguments, timeout, operation_payload)
                except OSError:
                    return ProbeResult(ProbeStatus.CLIENT_UNAVAILABLE)
        except (OSError, ValueError):
            return ProbeResult(ProbeStatus.INVALID_CONFIGURATION)
        if capture.timed_out:
            return ProbeResult(ProbeStatus.PROBE_TIMEOUT, capture.exit_code)
        stderr_limit = _IP_STDERR_LIMIT if allow_ip_progress else _OUTPUT_LIMIT
        if capture.limited:
            streams = [name for name, data, limit in (("stdout", capture.stdout, _OUTPUT_LIMIT),
                                                       ("stderr", capture.stderr, stderr_limit))
                       if len(data) > limit]
            logging.getLogger(__name__).warning("SSH output limit exceeded streams=%s", ",".join(streams))
            return ProbeResult(ProbeStatus.OUTPUT_LIMIT, capture.exit_code)
        if allow_ip_progress and len(capture.stderr) > _OUTPUT_LIMIT and not _clixml_progress_only(capture.stderr):
            logging.getLogger(__name__).warning("SSH output limit exceeded streams=stderr reason=not_progress_only")
            return ProbeResult(ProbeStatus.OUTPUT_LIMIT, capture.exit_code)
        if capture.exit_code == 255:
            return ProbeResult(_ssh_failure(capture.stderr), capture.exit_code)
        if capture.exit_code:
            return ProbeResult(ProbeStatus.REMOTE_ERROR, capture.exit_code)
        return capture

    def probe_windows(self, target: WindowsSSHTarget, *, budget_seconds: float | None = None) -> ProbeResult:
        capture = self._capture(target, budget_seconds)
        if isinstance(capture, ProbeResult):
            return capture
        try:
            observed = _identity(capture.stdout)
        except (ValueError, RecursionError):
            return ProbeResult(ProbeStatus.INVALID_REPLY, capture.exit_code)
        hostname = target.expected_hostname
        if (observed.hostname.casefold() != hostname.casefold()
                or observed.account.casefold() != f"{hostname}\\{target.username}".casefold()):
            return ProbeResult(ProbeStatus.IDENTITY_MISMATCH, capture.exit_code)
        return ProbeResult(ProbeStatus.VERIFIED, capture.exit_code, observed)

    def windows_process(self, target: WindowsSSHTarget, operation, *, budget_seconds: float) -> dict:
        """Only the fixed disposable-process operation can cross this boundary."""
        from app.response.ssh_windows_process import ProcessOperation, decode_reply

        if type(operation) is not ProcessOperation:
            raise ValueError("invalid Windows process operation")
        capture = self._capture(target, budget_seconds, operation_payload=operation.payload(target),
                                operation_command=_windows_process_command())
        if isinstance(capture, ProbeResult):
            raise OSError(capture.status.value)
        return decode_reply(capture.stdout, operation.phase)

    def windows_scan(self, target: WindowsSSHTarget, operation, *, budget_seconds: float):
        from app.response.ssh_windows_scan import WindowsScanOperation, fixed_script

        if type(operation) is not WindowsScanOperation:
            raise ValueError("invalid Windows Defender scan request")
        script = fixed_script()
        payload = _frame_windows_script(operation.payload(target), script)
        capture = self._capture(target, budget_seconds, operation_payload=payload,
                                operation_command=_windows_fixed_command(script, framed=True))
        if isinstance(capture, ProbeResult):
            raise OSError(capture.status.value)
        return operation.decode(capture.stdout, hostname=target.expected_hostname)

    def windows_mitigation_inventory(self, target: WindowsSSHTarget, request, *, budget_seconds: float):
        from app.response.ssh_windows_mitigation import WindowsMitigationInventoryRequest, fixed_inventory_script

        if type(request) is not WindowsMitigationInventoryRequest:
            raise ValueError("invalid Windows mitigation inventory request")
        script = fixed_inventory_script()
        framed = request.plan.is_ip
        payload = request.payload(target)
        if framed:
            payload = _frame_windows_script(payload, script)
        capture = self._capture(target, budget_seconds, operation_payload=payload,
                                operation_command=_windows_fixed_command(script, framed=framed), allow_ip_progress=framed)
        if isinstance(capture, ProbeResult):
            raise OSError(capture.status.value)
        return request.decode(capture.stdout)

    def windows_ip_operation(self, target: WindowsSSHTarget, request, *, budget_seconds: float):
        from app.response.ssh_windows_mitigation import (
            DomainObservationError, MitigationExecutionError, WindowsAccountOperation, WindowsDomainOperation,
            WindowsIPOperation, fixed_account_script,
        )

        scripts = {
            WindowsIPOperation: lambda: request.script(),
            WindowsDomainOperation: lambda: request.script(),
            WindowsAccountOperation: fixed_account_script,
        }
        if type(request) not in scripts:
            raise ValueError("invalid Windows mitigation operation request")
        script = scripts[type(request)]()
        payload = request.payload(target)
        is_ip = type(request) is WindowsIPOperation
        framed = is_ip or type(request) is WindowsAccountOperation
        if framed:
            # Windows OpenSSH may keep the remote stdin pipe open. The operation
            # can start as soon as it has one complete, hash-checked frame.
            payload = _frame_windows_script(payload, script)
        capture = self._capture(target, budget_seconds, operation_payload=payload,
                                operation_command=_windows_fixed_command(script, framed=framed),
                                allow_ip_progress=is_ip)
        if isinstance(capture, ProbeResult):
            if type(request) in (WindowsIPOperation, WindowsDomainOperation) and request.phase.value == "execute":
                raise MitigationExecutionError("ssh_" + capture.status.value)
            if type(request) is WindowsDomainOperation and request.phase.value == "observe":
                raise DomainObservationError("ssh_" + capture.status.value)
            raise OSError(capture.status.value)
        return request.decode(capture.stdout)


def _windows_process_command() -> str:
    from app.response.ssh_windows_process import fixed_script

    return _windows_fixed_command(fixed_script())


def _frame_windows_script(payload: bytes, script: bytes) -> bytes:
    request_line, _, _ = payload.partition(b"\n")
    return request_line + b"\n" + base64.b64encode(script) + b"\n"


def _windows_fixed_command(script: bytes, *, framed: bool = False) -> str:
    digest = sha256(script).hexdigest()
    read_body = ("$frame=[Console]::In.ReadLine();"
                 "$body=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($frame));"
                 if framed else "$body=[Console]::In.ReadToEnd();")
    loader = (
        "$ErrorActionPreference='Stop';"
        "$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules');"
        "$request=[Console]::In.ReadLine();"
        "if($request -cnotmatch '^[A-Za-z0-9+/]{1,4094}={0,2}$'){throw 'request'};"
        + read_body +
        "$hash=[Security.Cryptography.SHA256]::Create();"
        "try{$actual=[BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($body))).Replace('-','')}"
        "finally{$hash.Dispose()};"
        f"if($actual -ine '{digest}'){{throw 'script'}};"
        "& ([ScriptBlock]::Create($body))"
    )
    encoded = base64.b64encode(loader.encode("utf-16-le")).decode("ascii")
    executable = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    return f"{executable} -NoLogo -NoProfile -NonInteractive -EncodedCommand {encoded}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--username", required=True)
    parser.add_argument("--expected-hostname", required=True)
    parser.add_argument("--host-public-key", type=Path, required=True)
    parser.add_argument("--host-fingerprint", required=True)
    parser.add_argument("--identity-public-key", type=Path, required=True)
    parser.add_argument("--connect-timeout", type=int, default=5)
    parser.add_argument("--probe-timeout", type=int, default=15)
    try:
        target = WindowsSSHTarget(**vars(parser.parse_args()))
    except ValueError:
        result = ProbeResult(ProbeStatus.INVALID_CONFIGURATION)
    else:
        result = SSHTransport().probe_windows(target)
    print(json.dumps(asdict(result)))
    return 0 if result.status is ProbeStatus.VERIFIED else 2


if __name__ == "__main__":
    raise SystemExit(main())
