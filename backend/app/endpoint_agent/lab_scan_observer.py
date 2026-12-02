"""One Linux ClamAV capture under an operator identity separate from the agent."""

from datetime import datetime, timezone
import argparse
from contextlib import contextmanager
import errno
from hashlib import sha256
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
from time import monotonic
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import UnsupportedAlgorithm

from app.response.action_protocol import (
    MAX_ENVELOPE_BYTES, TrustedActionKeys, _canonical_json, _encode_base64url, _parse_time, _wire_time,
    verify_action_envelope,
)
from app.response.domain import ProtectedTargets
from app.response.lab_scan_receipt import (
    LINUX_PILOT_CREDENTIAL as PILOT_CREDENTIAL, LINUX_PILOT_DEVICE as PILOT_DEVICE,
    LIVE_RECEIPT_DOMAIN, MAX_LIVE_RECEIPT, PILOT_FIXTURE, PILOT_FIXTURE_DIGEST, observed_clean_file,
)
from app.response.scan_recovery_protocol import QUIESCENCE_DOMAIN

from .native_scan import ClamAVScan, ScanUnavailable, _is_pilot_scan, _MAX_SCAN_SECONDS, _MAX_TARGET_BYTES, _REPORT_MARGIN_SECONDS
from .trust import load_public_keys


_MANIFEST_DIGEST = "1dda8aa4146c71c4c54126deb9619ec9d46ef3668d43494f2d87efecd1ae693b"
_SIGNING_PINS = '["349b620b8110b8d7c3416161aad13f06691c4c1a0c33149c00132271a6984f08","b8fb8bc76ce852f5a083f56e2e613fb39812a51c916765e7d6aa60391f564ee3"]'


def _now():
    return datetime.now(timezone.utc)


def _address(action_id: UUID) -> str:
    return "\x00intelsoc-clamav-" + action_id.hex


def _peer_uid(sock: socket.socket) -> int:
    fmt = "3i"
    return struct.unpack(fmt, sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(fmt)))[1]


def _receive(sock: socket.socket, limit: int, seconds: float) -> bytes:
    cutoff = monotonic() + seconds
    output = bytearray()
    while len(output) <= limit:
        remaining = cutoff - monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        chunk = sock.recv(limit + 1 - len(output))
        if not chunk:
            return bytes(output)
        output.extend(chunk)
    raise ScanUnavailable("invalid pilot observer message size")


def request_receipt(action_id: UUID, wire: bytes, *, observer_uid: int) -> bytes:
    if (sys.platform != "linux" or type(observer_uid) is not int or observer_uid <= 0
            or observer_uid == os.geteuid()):
        raise ScanUnavailable("the pilot observer must use a separate Linux account")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(_address(action_id))
            if _peer_uid(client) != observer_uid:
                raise ScanUnavailable("unexpected pilot observer identity")
            client.sendall(wire)
            client.shutdown(socket.SHUT_WR)
            receipt = _receive(client, MAX_LIVE_RECEIPT, _MAX_SCAN_SECONDS + 3)
            if not receipt:
                raise ScanUnavailable("independent scan completion was not established")
            return receipt
    except OSError:
        raise ScanUnavailable("pilot observer unavailable or interrupted") from None


class ObserverReadinessError(ScanUnavailable):
    def __init__(self, code: str):
        super().__init__("pilot observer is not ready")
        self.code = code


class ObserverStageError(ScanUnavailable):
    """A bounded, printable diagnostic with no command, output or key data."""

    def __init__(self, stage: str, code: str, *, scanner_exit: int | None = None):
        super().__init__("pilot observer could not confirm completion")
        self.stage = stage
        self.code = code
        self.scanner_exit = scanner_exit if type(scanner_exit) is int and -128 <= scanner_exit <= 255 else None


@contextmanager
def _observer_stage(stage: str):
    try:
        yield
    except ObserverStageError:
        raise
    except subprocess.TimeoutExpired:
        raise ObserverStageError(stage, "scanner_timeout") from None
    except TimeoutError:
        raise ObserverStageError(stage, "io_timeout") from None
    except OSError as error:
        code = {
            errno.EACCES: "permission_denied", errno.EPERM: "permission_denied",
            errno.ENOENT: "path_missing", errno.ENOEXEC: "executable_invalid",
            errno.ENOSPC: "storage_full", errno.EROFS: "read_only_storage",
            errno.EEXIST: "already_claimed", errno.EPIPE: "peer_closed",
            errno.ECONNRESET: "peer_reset",
        }.get(error.errno, "os_error")
        raise ObserverStageError(stage, code) from None
    except (ScanUnavailable, ValueError, TypeError, OverflowError, UnsupportedAlgorithm):
        raise ObserverStageError(stage, "validation_failed") from None


def require_observer_ready(action_id: UUID, observer_uid: int) -> None:
    if (sys.platform != "linux" or type(observer_uid) is not int or observer_uid <= 0
            or observer_uid == os.geteuid()):
        raise ObserverReadinessError("observer_identity_invalid")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(_address(action_id))
            if _peer_uid(client) != observer_uid:
                raise ObserverReadinessError("observer_peer_mismatch")
    except OSError as error:
        if isinstance(error, TimeoutError):
            reason = "observer_socket_timeout"
        else:
            reason = {
                errno.EACCES: "observer_socket_denied",
                errno.EPERM: "observer_socket_denied",
                errno.ECONNREFUSED: "observer_socket_refused",
                errno.ENOENT: "observer_socket_missing",
            }.get(error.errno, "observer_socket_failed")
        raise ObserverReadinessError(reason) from None


def _verify_fixture() -> None:
    # ClamAVScan.command validates the root-owned directory chain and fixture.
    fd = os.open(PILOT_FIXTURE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fixture:
        info = os.fstat(fixture.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & 0o022 or not 0 < info.st_size <= _MAX_TARGET_BYTES
                or sha256(fixture.read(_MAX_TARGET_BYTES + 1)).hexdigest() != PILOT_FIXTURE_DIGEST):
            raise ScanUnavailable("protected pilot fixture integrity check failed")


def _observe(wire: bytes, action_id: UUID, trust: TrustedActionKeys, key: Ed25519PrivateKey, directory: int, *,
             device_id: UUID | None = None, credential_id: UUID | None = None) -> bytes:
    device_id = PILOT_DEVICE if device_id is None else device_id
    credential_id = PILOT_CREDENTIAL if credential_id is None else credential_id
    with _observer_stage("authorization"):
        authorization = verify_action_envelope(
            wire, trusted_keys=trust, expected_device_id=device_id, expected_credential_id=credential_id,
            now=_now(), protected_targets=ProtectedTargets(),
        )
        if authorization.action_id != action_id or not _is_pilot_scan(authorization.action):
            raise ObserverStageError("authorization", "scope_mismatch")
    with _observer_stage("scanner_preflight"):
        command = ClamAVScan("/usr/bin/clamscan", PILOT_FIXTURE, "/var/lib/intelsoc-clamav").command()
    with _observer_stage("fixture_before"):
        _verify_fixture()
    deadline = authorization.expires_at
    ready_at = _now()
    if ready_at < authorization.issued_at:
        raise ObserverStageError("start_window", "clock_before_issuance")
    if (deadline - ready_at).total_seconds() <= _REPORT_MARGIN_SECONDS:
        raise ObserverStageError("start_window", "insufficient_time")
    # Create the durable, action-scoped marker before starting ClamAV. A crash or
    # failed report leaves the marker in place for explicit reconciliation.
    with _observer_stage("claim_open"):
        marker = os.open(action_id.hex + ".claimed", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                         0o600, dir_fd=directory)
    try:
        with _observer_stage("claim_file_sync"):
            os.fsync(marker)
        with _observer_stage("claim_directory_sync"):
            os.fsync(directory)
    finally:
        with _observer_stage("claim_close"):
            os.close(marker)
    started = _now()
    if started < ready_at:
        raise ObserverStageError("start_window", "clock_moved_backwards")
    seconds = min(_MAX_SCAN_SECONDS, (deadline - started).total_seconds() - _REPORT_MARGIN_SECONDS)
    if seconds <= 0:
        raise ObserverStageError("start_window", "insufficient_time")
    with _observer_stage("scanner_process"):
        result = subprocess.run(command, cwd="/usr/bin", env={"LANG": "C", "LC_ALL": "C"}, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=seconds, check=False)
    completed = _now()
    if not authorization.issued_at <= started < completed < deadline:
        raise ObserverStageError("completion_window", "timestamp_outside_authorization")
    with _observer_stage("fixture_after"):
        _verify_fixture()
    if result.returncode != 0:
        raise ObserverStageError("scanner_output", "scanner_exit_nonzero", scanner_exit=result.returncode)
    if result.stderr:
        raise ObserverStageError("scanner_output", "scanner_stderr_present", scanner_exit=result.returncode)
    if not observed_clean_file(result.stdout, result.stderr, result.returncode):
        raise ObserverStageError("scanner_output", "clean_summary_invalid", scanner_exit=result.returncode)
    with _observer_stage("receipt_signing"):
        observation = {
            "action_id": str(action_id), "attempt_id": str(authorization.attempt_id), "device_id": str(authorization.action.device_id),
            "credential_id": str(authorization.credential_id), "authorization_digest": sha256(wire).hexdigest(),
            "dispatched_at": _wire_time(authorization.issued_at), "authorization_expires_at": _wire_time(deadline),
            "started_at": _wire_time(started), "completed_at": _wire_time(completed), "profile": "pilot-file",
            "scanner": "clamav", "fixture_sha256": PILOT_FIXTURE_DIGEST, "finding": "one_clean_file",
            "outcome": "postcondition_verified",
        }
        signature = key.sign(LIVE_RECEIPT_DOMAIN + _canonical_json(observation))
        return _canonical_json({"observation": observation, "signature": _encode_base64url(signature)})


def _private_directory(private_dir: Path, agent_uid: int) -> int:
    if (sys.platform != "linux" or os.geteuid() in {0, agent_uid} or type(agent_uid) is not int or agent_uid <= 0):
        raise ScanUnavailable("invalid pilot observer configuration")
    if not private_dir.is_absolute() or private_dir.resolve(strict=True) != private_dir:
        raise ScanUnavailable("observer requires a protected private directory")
    directory = os.open(private_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(directory)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        os.close(directory)
        raise ScanUnavailable("observer requires a protected private directory")
    return directory


def _key_at(directory: int) -> Ed25519PrivateKey:
    fd = os.open("ed25519.seed", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as seed:
        info = os.fstat(seed.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size != 32):
            raise ScanUnavailable("invalid observer key storage")
        return Ed25519PrivateKey.from_private_bytes(seed.read(33))


def _preflight() -> None:
    ClamAVScan("/usr/bin/clamscan", PILOT_FIXTURE, "/var/lib/intelsoc-clamav").command()
    _verify_fixture()


def inspect_observer(private_dir: Path, agent_uid: int, trust: TrustedActionKeys) -> str:
    """Check the existing observer key and scanner inputs without serving or creating a key."""
    directory = _private_directory(private_dir, agent_uid)
    try:
        pin = _observer_pin(_key_at(directory), trust)
        _preflight()
        return pin
    finally:
        os.close(directory)


def _observer_pin(key: Ed25519PrivateKey, trust: TrustedActionKeys) -> str:
    pin = sha256(key.public_key().public_bytes_raw()).hexdigest()
    if trust.get(pin) is not None:
        raise ScanUnavailable("observer key must be separate from the dispatch signer")
    return pin


def initialize_observer(private_dir: Path, agent_uid: int) -> tuple[str, str]:
    """Check the fixture as the observer, then provision a key or reuse the existing one."""
    directory = _private_directory(private_dir, agent_uid)
    try:
        _preflight()
        try:
            fd = os.open("ed25519.seed", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as seed:
                seed.write(Ed25519PrivateKey.generate().private_bytes_raw())
                seed.flush()
                os.fsync(seed.fileno())
            os.fsync(directory)
        public = _key_at(directory).public_key().public_bytes_raw()
        return sha256(public).hexdigest(), _encode_base64url(public)
    finally:
        os.close(directory)


def serve_once(action_id: UUID, agent_uid: int, trust: TrustedActionKeys, private_dir: Path, *, ready=print,
               stop=None, device_id: UUID | None = None, credential_id: UUID | None = None) -> None:
    """Serve a single approved action. Read the observer-only 32-byte Ed25519 seed."""
    if (type(action_id) is not UUID or not action_id.int or type(trust) is not TrustedActionKeys
            or (device_id is None) != (credential_id is None)
            or (device_id is not None and (type(device_id) is not UUID or not device_id.int
                or type(credential_id) is not UUID or not credential_id.int))):
        raise ScanUnavailable("invalid pilot observer configuration")
    directory = _private_directory(private_dir, agent_uid)
    try:
        key = _key_at(directory)
        _observer_pin(key, trust)
        _preflight()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(_address(action_id))
            listener.listen(1)
            ready("Independent pilot observer ready")
            cutoff = monotonic() + 120
            while (remaining := cutoff - monotonic()) > 0:
                if stop is not None and stop.is_set():
                    return
                listener.settimeout(min(remaining, 0.25) if stop is not None else remaining)
                try:
                    connection, _ = listener.accept()
                except TimeoutError:
                    if stop is None:
                        raise
                    continue
                with connection:
                    if _peer_uid(connection) != agent_uid:
                        continue
                    with _observer_stage("authorization_ipc"):
                        wire = _receive(connection, MAX_ENVELOPE_BYTES, 2)
                    if not wire:
                        continue  # Authenticated local readiness probe, with no action data.
                    if stop is not None and stop.is_set():
                        return
                    receipt = _observe(wire, action_id, trust, key, directory, device_id=device_id, credential_id=credential_id)
                    with _observer_stage("receipt_ipc"):
                        connection.settimeout(2)
                        connection.sendall(receipt)
                    return
            raise TimeoutError
    finally:
        os.close(directory)


def _observer_scanner_active() -> bool:
    """Check kernel process identity without reading any process arguments."""
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            if (process / "comm").read_bytes().strip() != b"clamscan":
                continue
            status = (process / "status").read_bytes().splitlines()
            uids, = (line.split()[1:] for line in status if line.startswith(b"Uid:"))
            if str(os.geteuid()).encode("ascii") in uids:
                return True
        except (FileNotFoundError, ProcessLookupError):
            continue  # The process exited while being inspected.
    return False


def prove_quiescence(wire, *, action_id, attempt_id, successor_id, issued_at, lease_end, agent_uid, trust, private_dir):
    """Prove present quiescence of the expired pilot; never run a scanner."""
    if action_id == successor_id:
        raise ScanUnavailable("successor must have a new action identifier")
    authorization = verify_action_envelope(
        wire, trusted_keys=trust, expected_device_id=PILOT_DEVICE, expected_credential_id=PILOT_CREDENTIAL,
        now=issued_at, protected_targets=ProtectedTargets(),
    )
    if ((authorization.action_id, authorization.attempt_id, authorization.issued_at) != (action_id, attempt_id, issued_at)
            or not _is_pilot_scan(authorization.action) or not authorization.expires_at <= lease_end <= _now()):
        raise ScanUnavailable("historical pilot authorization is outside the expired scope")
    directory = _private_directory(private_dir, agent_uid)
    try:
        claim = os.stat(action_id.hex + ".claimed", dir_fd=directory, follow_symlinks=False)
        if (not stat.S_ISREG(claim.st_mode) or claim.st_uid != os.geteuid() or claim.st_nlink != 1
                or stat.S_IMODE(claim.st_mode) != 0o600 or claim.st_size != 0):
            raise ScanUnavailable("historical observer claim is missing or unsafe")
        fd = os.open("journal-instance", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as pin:
            info = os.fstat(pin.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o600 or not 36 <= info.st_size <= 37):
                raise ScanUnavailable("journal instance pin is unsafe")
            journal_id = UUID(pin.read(38).strip().decode("ascii"))
        key = _key_at(directory)
        if trust.get(sha256(key.public_key().public_bytes_raw()).hexdigest()) is not None:
            raise ScanUnavailable("observer key must be separate from the dispatch signer")
        # A running observer retains this address throughout its subprocess and
        # receipt handling. Bind exclusively before checking for an orphaned child.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard:
            guard.bind(_address(action_id))
            if _observer_scanner_active():
                raise ScanUnavailable("observer still owns a ClamAV process")
            checked = _now()
            if checked < lease_end:
                raise ScanUnavailable("the historical lease has not expired")
            observation = {"action_id": str(action_id), "attempt_id": str(attempt_id),
                           "device_id": str(PILOT_DEVICE), "credential_id": str(PILOT_CREDENTIAL),
                           "journal_id": str(journal_id), "successor_id": str(successor_id),
                           "evidence_reference": str(uuid4()), "authorization_digest": sha256(wire).hexdigest(),
                           "checked_at": _wire_time(checked)}
            signature = key.sign(QUIESCENCE_DOMAIN + _canonical_json(observation))
            return _canonical_json({"quiescence": observation, "signature": _encode_base64url(signature)})
    finally:
        os.close(directory)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--private-dir", type=Path, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("initialize")
    modes.add_parser("once").add_argument("action_id", type=UUID)
    proof = modes.add_parser("quiescence")
    proof.add_argument("action_id", type=UUID)
    proof.add_argument("attempt_id", type=UUID)
    proof.add_argument("successor_id", type=UUID)
    proof.add_argument("issued_at", type=_parse_time)
    proof.add_argument("lease_end", type=_parse_time)
    args = parser.parse_args()
    if sys.platform != "linux" or not sys.flags.isolated or not sys.dont_write_bytecode:
        return 2
    import pwd

    from .config import AgentError

    try:
        trust = TrustedActionKeys(load_public_keys(args.manifest, _MANIFEST_DIGEST, _SIGNING_PINS))
        agent_uid = pwd.getpwnam("intelsoc-response").pw_uid
        if args.mode == "initialize":
            pin, public = initialize_observer(args.private_dir, agent_uid)
            if trust.get(pin) is not None:
                raise ScanUnavailable("observer key must be separate from the dispatch signer")
            print(f"Observer UID {os.geteuid()}\nObserver public pin {pin}\nObserver public key {public}")
        elif args.mode == "once":
            serve_once(args.action_id, agent_uid, trust, args.private_dir, ready=lambda text: print(text, flush=True))
        else:
            wire = sys.stdin.buffer.read(MAX_ENVELOPE_BYTES + 1)
            evidence = prove_quiescence(wire, action_id=args.action_id, attempt_id=args.attempt_id,
                                         successor_id=args.successor_id, issued_at=args.issued_at, lease_end=args.lease_end,
                                         agent_uid=agent_uid, trust=trust, private_dir=args.private_dir)
            print(_encode_base64url(evidence))
    except ObserverStageError as error:
        print(f"pilot_observer stage={error.stage} reason={error.code} scanner_exit={error.scanner_exit}",
              file=sys.stderr)
        return 2
    except (AgentError, KeyError, OSError, ScanUnavailable, ValueError, subprocess.TimeoutExpired):
        print("Pilot observer stopped without confirming completion", file=sys.stderr)
        return 2
    return 0
