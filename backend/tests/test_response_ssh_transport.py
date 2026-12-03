"""Test SSH policy and bounded process handling without an endpoint connection."""

import base64
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from unittest.mock import MagicMock, Mock

import pytest

from app.response import ssh_transport as ssh


def test_windows_stdin_error_does_not_mask_detected_timeout(monkeypatch):
    child = MagicMock(returncode=1)
    child.__enter__.return_value = child
    child.stdout = BytesIO()
    child.stderr = BytesIO()
    child.stdin.__enter__.return_value.write.side_effect = OSError(22, "invalid pipe")
    child.wait.side_effect = [ssh.subprocess.TimeoutExpired("ssh", 1), 1]
    monkeypatch.setattr(ssh.subprocess, "Popen", lambda *args, **kwargs: child)
    assert ssh._execute(["synthetic"], 1, b"synthetic").timed_out
    child.kill.assert_called_once()


def _key(value: bytes) -> tuple[bytes, str]:
    key = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + value * 32
    public = b"ssh-ed25519 " + base64.b64encode(key)
    fingerprint = "SHA256:" + base64.b64encode(sha256(key).digest()).decode("ascii").rstrip("=")
    return public, fingerprint


@pytest.fixture
def target(tmp_path, monkeypatch):
    monkeypatch.setattr(ssh, "TemporaryDirectory", lambda **opts: _temporary(tmp_path, **opts))
    host_key, fingerprint = _key(b"a")
    host = tmp_path / "host.pub"
    host.write_bytes(host_key + b" hostname comment\n")
    identity = tmp_path / "user.pub"
    identity.write_bytes(_key(b"b")[0] + b" user comment\n")
    return ssh.WindowsSSHTarget("disposable.example", 2222, "lab-user", "TEST-WIN", host, fingerprint, identity)


def _temporary(path, **opts):
    from tempfile import TemporaryDirectory

    return TemporaryDirectory(dir=path, **opts)


@pytest.mark.parametrize("embedded_host_key", [False, True])
def test_probe_uses_only_pinned_host_and_selected_public_identity(target, monkeypatch, embedded_host_key):
    captured_dirs = []
    budget = 4.5 if embedded_host_key else None
    if embedded_host_key:
        target = replace(target, host_public_key=_key(b"a")[0])

    def invoke(args, timeout):
        identity = Path(args[args.index("-i") + 1])
        directory = identity.parent
        captured_dirs.append(directory)
        assert identity.read_bytes() == _key(b"b")[0] + b"\n"
        assert (directory / "known_hosts").read_bytes() == b"[disposable.example]:2222 " + _key(b"a")[0] + b"\n"
        assert sorted(item.name for item in directory.iterdir()) == ["identity.pub", "known_hosts"]
        assert args[1:7] == ["-F", "none", "-T", "-n", "-x", "-o"]
        for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=none", "UpdateHostKeys=no",
                       "HostKeyAlgorithms=ssh-ed25519", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no",
                       "ForwardAgent=no", "ClearAllForwardings=yes", "IdentitiesOnly=yes", "BatchMode=yes",
                       "ConnectTimeout=5"):
            assert option in args
        assert args[-3:-1] == ["--", target.host]
        command, encoded = args[-1].rsplit(" ", 1)
        assert command == "powershell.exe -NoLogo -NoProfile -NonInteractive -EncodedCommand"
        script = base64.b64decode(encoded).decode("utf-16-le")
        assert "WindowsIdentity]::GetCurrent()" in script and target.host not in script
        assert timeout == (budget or target.probe_timeout)
        output = {"hostname": "TEST-WIN", "account": "TEST-WIN\\lab-user",
                  "sid": "S-1-5-21-1-2-3-1234", "administrator": True}
        return ssh._Capture(0, json.dumps(output).encode(), b"", False, False)

    monkeypatch.setattr(ssh, "_execute", invoke)
    result = ssh.SSHTransport().probe_windows(target, budget_seconds=budget)
    assert result == ssh.ProbeResult(ssh.ProbeStatus.VERIFIED, 0,
                                    ssh.WindowsIdentity("TEST-WIN", "TEST-WIN\\lab-user", "S-1-5-21-1-2-3-1234", True))
    assert not captured_dirs[0].exists()


@pytest.mark.parametrize("stderr,status", [
    (b"Permission denied (publickey).", ssh.ProbeStatus.AUTHENTICATION_FAILED),
    (b"WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", ssh.ProbeStatus.HOST_KEY_REJECTED),
    (b"Host key verification failed.", ssh.ProbeStatus.HOST_KEY_REJECTED),
    (b"Connection timed out", ssh.ProbeStatus.CONNECTION_TIMEOUT),
    (b"Connection refused", ssh.ProbeStatus.CONNECTION_FAILED),
    (b"private runtime information", ssh.ProbeStatus.SSH_ERROR),
])
def test_sanitized_ssh_failures(target, monkeypatch, stderr, status):
    monkeypatch.setattr(ssh, "_execute", Mock(return_value=ssh._Capture(255, b"", stderr, False, False)))
    assert ssh.SSHTransport().probe_windows(target) == ssh.ProbeResult(status, 255)


@pytest.mark.parametrize("streams", [("stdout",), ("stderr",), ("stdout", "stderr")])
def test_output_limit_logs_only_overflowing_stream_names(target, monkeypatch, caplog, streams):
    oversized = b"private-runtime-output" * ssh._OUTPUT_LIMIT
    capture = ssh._Capture(1, oversized if "stdout" in streams else b"",
                           oversized if "stderr" in streams else b"", False, True)
    monkeypatch.setattr(ssh, "_execute", Mock(return_value=capture))

    assert ssh.SSHTransport().probe_windows(target) == ssh.ProbeResult(ssh.ProbeStatus.OUTPUT_LIMIT, 1)
    assert caplog.messages == ["SSH output limit exceeded streams=" + ",".join(streams)]


@pytest.mark.parametrize("changed,status", [
    ({"host_fingerprint": _key(b"z")[1]}, ssh.ProbeStatus.HOST_KEY_REJECTED),
    ({"identity_public_key": Path("relative")}, ssh.ProbeStatus.INVALID_CONFIGURATION),
])
def test_invalid_pin_or_file_prevents_process_start(target, monkeypatch, changed, status):
    invoke = Mock()
    monkeypatch.setattr(ssh, "_execute", invoke)
    assert ssh.SSHTransport().probe_windows(replace(target, **changed)) == ssh.ProbeResult(status)
    invoke.assert_not_called()


def test_refuses_private_key_contents(target, monkeypatch):
    target.identity_public_key.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\ninert\n")
    start = Mock()
    monkeypatch.setattr(ssh, "_execute", start)
    assert ssh.SSHTransport().probe_windows(target).status is ssh.ProbeStatus.INVALID_CONFIGURATION
    start.assert_not_called()


@pytest.mark.parametrize("changes", [
    {"host": "-oProxyCommand=command"}, {"host": "user@example"}, {"host": "192.0.2.2\nother"},
    {"port": True}, {"port": 65536}, {"username": "host\\user"}, {"connect_timeout": 1.5},
    {"probe_timeout": 5}, {"host_fingerprint": "unverified"},
])
def test_rejects_invalid_endpoint_config(target, changes):
    with pytest.raises(ValueError):
        replace(target, **changes)


@pytest.mark.parametrize("capture,status", [
    (ssh._Capture(-1, b"", b"", True, False), ssh.ProbeStatus.PROBE_TIMEOUT),
    (ssh._Capture(-1, b"", b"", False, True), ssh.ProbeStatus.OUTPUT_LIMIT),
    (ssh._Capture(1, b"", b"unexpected error details", False, False), ssh.ProbeStatus.REMOTE_ERROR),
    (ssh._Capture(0, b"not JSON", b"", False, False), ssh.ProbeStatus.INVALID_REPLY),
    (ssh._Capture(0, b'{"hostname":"OTHER","account":"OTHER\\\\lab-user","sid":"S-1-5-21-1","administrator":false}',
                  b"", False, False), ssh.ProbeStatus.IDENTITY_MISMATCH),
])
def test_probe_exit_status_and_identity(target, monkeypatch, capture, status):
    monkeypatch.setattr(ssh, "_execute", Mock(return_value=capture))
    assert ssh.SSHTransport().probe_windows(target) == ssh.ProbeResult(status, capture.exit_code)


def test_missing_openssh_cleans_public_files(target, monkeypatch):
    public_directories = []

    def missing(args, timeout):
        public_directories.append(Path(args[args.index("-i") + 1]).parent)
        raise FileNotFoundError

    monkeypatch.setattr(ssh, "_execute", missing)
    assert ssh.SSHTransport().probe_windows(target).status is ssh.ProbeStatus.CLIENT_UNAVAILABLE
    assert not public_directories[0].exists()


@pytest.mark.parametrize("script,timeout,timed_out,limited", [
    ("import sys; print('out'); print('err', file=sys.stderr)", 10, False, False),
    ("import time; time.sleep(30)", 1, True, False),
    ("import sys; sys.stderr.write('x' * 1000000)", 10, False, True),
])
def test_bounded_capture_with_inert_local_process(script, timeout, timed_out, limited):
    result = ssh._execute([sys.executable, "-I", "-B", "-c", script], timeout)
    assert (result.timed_out, result.limited) == (timed_out, limited)
    assert max(len(result.stdout), len(result.stderr)) <= ssh._OUTPUT_LIMIT + 1
    if not timed_out and not limited:
        assert result.exit_code == 0 and result.stdout.strip() == b"out" and result.stderr.strip() == b"err"


@pytest.mark.parametrize("case,expected", [
    ("progress", None),
    ("truncated", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("mixed", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("interleaved", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("mixed_text", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("xml_declaration", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("past_ip_limit", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("past_stdout_limit", ssh.ProbeStatus.OUTPUT_LIMIT),
    ("remote_error", ssh.ProbeStatus.REMOTE_ERROR),
])
def test_ip_progress_capture_does_not_admit_untrusted_output(target, monkeypatch, case, expected):
    record = b'<Obj S="progress"><MS><PR N="Record"><AV>' + b"p" * 5000 + b"</AV></PR></MS></Obj>"
    if case == "mixed":
        record += b'<S S="Error">fixture error</S>'
    stderr = (b'#< CLIXML\r\n<Objs xmlns="http://schemas.microsoft.com/powershell/2004/04">' + record + b"</Objs>")
    stdout = b'{"status":"invoked"}'
    if case == "truncated":
        stderr = stderr[:-8]
    elif case == "interleaved":
        stderr = b"foreign message\n" + stderr
    elif case == "mixed_text":
        stderr = stderr.replace(b"</Obj>", b"</Obj>foreign message", 1)
    elif case == "xml_declaration":
        stderr = stderr.replace(b"<Objs", b'<!DOCTYPE Objs [<!ENTITY x "fixture">]><Objs', 1)
    elif case == "past_ip_limit":
        stderr = b"z" * (ssh._IP_STDERR_LIMIT + 1)
    elif case == "past_stdout_limit":
        stdout = b"z" * (ssh._OUTPUT_LIMIT + 1)
    limited = case in {"past_ip_limit", "past_stdout_limit"}
    remote_error = case == "remote_error"
    capture = ssh._Capture(int(remote_error), stdout, stderr, False, limited)
    execute = Mock(return_value=capture)
    monkeypatch.setattr(ssh, "_execute", execute)
    transport = ssh.SSHTransport()
    result = transport._capture(target, 5, operation_payload=b"test", operation_command="fixture", allow_ip_progress=True)

    assert execute.call_args.kwargs == {"stderr_limit": 8192}
    if expected is None:
        assert result == capture
    else:
        assert result == ssh.ProbeResult(expected, int(remote_error))


def test_default_and_ip_output_caps_are_independent_for_inert_local_process():
    script = "import sys; sys.stderr.write('p' * 6000); print('fixture')"
    command = [sys.executable, "-I", "-B", "-c", script]
    assert ssh._execute(command, 10).limited
    capture = ssh._execute(command, 10, stderr_limit=ssh._IP_STDERR_LIMIT)
    assert not capture.limited and len(capture.stderr) == 6000
    assert capture.stdout.strip() == b"fixture"


@pytest.mark.parametrize("tampered", [False, True])
def test_framed_powershell_loader_consumes_complete_body_without_eof(tampered):
    import os
    import subprocess
    from concurrent.futures import ThreadPoolExecutor

    if os.name != "nt":
        pytest.skip("Windows PowerShell is required for the framed loader test")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    if not powershell.is_file():
        pytest.skip("Windows PowerShell is unavailable")
    body = b"[Console]::Out.WriteLine('verified_fixture')\n"
    encoded = ssh._windows_fixed_command(body, framed=True).split()[-1]
    arguments = [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    with subprocess.Popen(arguments, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        try:
            assert child.stdin is not None and child.stdout is not None
            child.stdin.write(b"e30=\n" + base64.b64encode(body + (b" " if tampered else b"")) + b"\n")
            child.stdin.flush()
            with ThreadPoolExecutor(max_workers=1) as pool:
                result = pool.submit(child.stdout.readline)
                try:
                    observed = result.result(timeout=10)
                finally:
                    if not result.done():
                        child.kill()
                        child.wait()
            assert not child.stdin.closed
            assert observed.strip() == (b"" if tampered else b"verified_fixture")
            assert (child.wait(timeout=5) != 0) == tampered
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
