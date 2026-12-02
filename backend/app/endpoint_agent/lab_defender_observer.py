"""Collect Defender completion evidence under the separate Windows pilot observer identity."""

import ctypes
from datetime import datetime, timedelta, timezone
from time import sleep
from hashlib import sha256
from pathlib import Path
import subprocess
from uuid import UUID
from xml.etree import ElementTree

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.response.action_protocol import TrustedActionKeys, _is_digest, verify_action_envelope
from app.response.defender_timing import MAX_TIMED_ACK_BYTES, parse_signed_acknowledgement
from app.response.domain import ProtectedTargets
from app.response.lab_scan_receipt import DISPOSABLE_SCAN_DENIED_DEVICES
from app.response.lab_defender_receipt import (
    DEFENDER_CHANNEL, WINDOWS_PILOT_DEVICE, DefenderReceiptRejected, _NAMESPACE, _SID, issue_defender_receipt,
)

from .native_scan import (
    DefenderScan, ScanUnavailable, _is_pilot_scan, _MAX_SCAN_SECONDS, _MAX_TARGET_BYTES, _REPORT_MARGIN_SECONDS,
    detect_platform,
)
from .timing import TimingTracker


_EVENT_SCAN_IDS = "(EventID=1000 or EventID=1001 or EventID=1002 or EventID=1005)"
_LOG_QUERY_TIMEOUT = 3


class DefenderObservationError(ScanUnavailable):
    """Expose only local stage codes and numeric process metadata."""

    def __init__(self, stage, reason, *, scanner_exit=None, event_count=None, system_code=None):
        super().__init__("independent Defender pilot scan completion was not established")
        self.stage = stage
        self.reason = reason
        self.scanner_exit = scanner_exit
        self.event_count = event_count
        self.system_code = system_code


def _now():
    return datetime.now(timezone.utc)


def _system_directory():
    buffer = ctypes.create_unicode_buffer(32768)
    length = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW(buffer, len(buffer))
    if not 0 < length < len(buffer):
        raise OSError("Windows System32 path unavailable")
    return Path(buffer.value)


def _read_events(system: Path, query: str, limit: int, *, channel=DEFENDER_CHANNEL) -> tuple[ElementTree.Element, ...]:
    result = subprocess.run(
        (str(system / "wevtutil.exe"), "qe", channel, f"/q:{query}", "/rd:true", f"/c:{limit}",
         "/f:xml", "/e:Events", "/uni:true"),
        cwd=system, env={"SystemRoot": str(system.parent)}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=True, timeout=_LOG_QUERY_TIMEOUT, shell=False,
    )
    if not 0 < len(result.stdout) <= 2 * 1024 * 1024:
        raise ValueError
    xml = result.stdout.decode("utf-16-le").lstrip("\ufeff")
    if "<!" in xml:
        raise ValueError
    root = ElementTree.fromstring(xml)
    if root.tag != "Events" or len(root) > limit or any(item.tag != _NAMESPACE + "Event" for item in root):
        raise ValueError
    return tuple(root)


def _latest_record_id(system: Path) -> int:
    events = _read_events(system, "*", 1)
    if not events:
        return 0
    field = events[0].find(f"{_NAMESPACE}System/{_NAMESPACE}EventRecordID")
    if field is None or field.text is None or not field.text.isascii() or not field.text.isdecimal():
        raise ValueError
    return int(field.text)


def _process_sid(system: Path) -> str:
    result = subprocess.run(
        (str(system / "whoami.exe"), "/user", "/fo", "csv", "/nh"), cwd=system,
        env={"SystemRoot": str(system.parent)}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=True, timeout=_LOG_QUERY_TIMEOUT, shell=False,
    )
    sid = result.stdout.strip().rsplit(b',"', 1)[-1].removesuffix(b'"').decode("ascii")
    if not _SID.fullmatch(sid):
        raise ValueError
    return sid


def _fixture_digest(path: Path) -> str:
    with path.open("rb") as handle:
        data = handle.read(_MAX_TARGET_BYTES + 1)
    if not 0 < len(data) <= _MAX_TARGET_BYTES:
        raise ValueError
    return sha256(data).hexdigest()


class DefenderObserverTiming:
    """The independent observer measures its own nonce exchange on this process's clocks."""

    def __init__(self, credential_id: UUID, *, tracker=None):
        self.credential_id = credential_id
        self.tracker = tracker if tracker is not None else TimingTracker()
        self.challenge = None
        self.used = False

    def begin(self) -> bytes:
        if self.challenge is not None or self.used:
            raise ScanUnavailable("Windows observer timing challenge already issued")
        self.challenge = self.tracker.begin(self.credential_id)
        return self.challenge.nonce.encode("ascii")

    def accept(self, message, trust):
        if self.challenge is None or self.used:
            raise ValueError
        self.used = True
        proof, _, wire = message.partition(b"\n")
        if not 0 < len(proof) <= MAX_TIMED_ACK_BYTES or not wire:
            raise ValueError
        ack, signature = parse_signed_acknowledgement(proof.decode("ascii"), trust)
        self.tracker.receive(self.challenge, ack.nonce, ack.sampled_at.isoformat(timespec="microseconds"))
        bounds = self.tracker.bounds()
        if bounds is None or bounds.latest >= ack.expires_at:
            raise ValueError
        return wire, ack, signature, bounds


def observe_defender_scan(wire: bytes, *, action_id: UUID, credential_id: UUID, action_trust, observer_key,
                          observer_sid: str, agent_sid: str, adapter: DefenderScan, fixture_sha256: str,
                          claim_once, timing: DefenderObserverTiming | None = None,
                          device_id: UUID = WINDOWS_PILOT_DEVICE) -> bytes:
    """Run one scan after the caller's durable, observer-owned claim succeeds.

    The trusted host supplies pins and the key from protected storage and calls this only after the agent's
    durable claim. The observer must have an administrator-protected executable, fixture and claim store.
    """
    stage = "observer_configuration"
    scanner_exit = event_count = None
    try:
        if (detect_platform() != "windows" or type(adapter) is not DefenderScan or not _is_digest(fixture_sha256)
                or type(agent_sid) is not str or not _SID.fullmatch(agent_sid) or agent_sid == observer_sid
                or type(action_trust) is not TrustedActionKeys or not isinstance(observer_key, Ed25519PrivateKey)
                or action_trust.get(sha256(observer_key.public_key().public_bytes_raw()).hexdigest()) is not None
                or type(device_id) is not UUID or not device_id.int
                or device_id != WINDOWS_PILOT_DEVICE and (
                    device_id in DISPOSABLE_SCAN_DENIED_DEVICES or type(timing) is not DefenderObserverTiming
                )
                or not callable(claim_once)):
            raise ValueError
        ack = signature = start_bounds = None
        if timing is not None:
            stage = "acknowledgement_timing"
            wire, ack, signature, initial_bounds = timing.accept(wire, action_trust)
        stage = "signed_authorization"
        command = verify_action_envelope(wire, trusted_keys=action_trust, expected_device_id=device_id,
                                         expected_credential_id=credential_id,
                                         now=initial_bounds.latest if timing is not None else _now(),
                                         protected_targets=ProtectedTargets())
        if (command.action_id != action_id or not _is_pilot_scan(command.action)
                or (ack is not None and not ack.matches(command, wire))):
            raise ValueError
        stage = "observer_identity"
        system = _system_directory()
        actual_sid = _process_sid(system)
        if actual_sid != observer_sid:
            raise ValueError
        stage = "scanner_paths_before"
        args = adapter.command()
        fixture = Path(args[5])
        stage = "fixture_before"
        digest_before = _fixture_digest(fixture)
        if digest_before != fixture_sha256:
            raise ValueError
        stage = "event_log_baseline"
        baseline = _latest_record_id(system)
        margin = _REPORT_MARGIN_SECONDS + _LOG_QUERY_TIMEOUT
        if timing is not None:
            stage = "preclaim_timing"
            bounds = timing.tracker.bounds()
            if bounds is None:
                raise ValueError
            if bounds.earliest < ack.acknowledged_at:
                sleep((ack.acknowledged_at - bounds.earliest).total_seconds() + 0.005)
            bounds = timing.tracker.bounds()
            if (bounds is None or not bounds.fits_window(ack.acknowledged_at, command.expires_at,
                                                        budget=timedelta(seconds=margin))):
                raise ValueError
        # As on Linux, leave the marker in place even when execution cannot be confirmed.
        stage = "observer_claim"
        if claim_once(action_id) is not True:
            raise ValueError
        stage = "launch_timing"
        launched = _now()
        if timing is not None:
            start_bounds = timing.tracker.bounds()
            if start_bounds is None or not start_bounds.fits_window(ack.acknowledged_at, command.expires_at,
                                                                    budget=timedelta(seconds=margin)):
                raise ValueError
        remaining = command.expires_at - (start_bounds.latest if start_bounds is not None else launched)
        seconds = min(_MAX_SCAN_SECONDS, remaining.total_seconds() - margin)
        if seconds <= 0:
            raise ValueError
        stage = "scanner_process"
        result = subprocess.run(args, cwd=Path(args[0]).parent, env={"SystemRoot": str(system.parent)},
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                timeout=seconds, check=False, shell=False)
        scanner_exit = result.returncode
        if not adapter.completed(scanner_exit):
            raise DefenderObservationError(stage, "scanner_exit_rejected", scanner_exit=scanner_exit)
        stage = "scanner_paths_after"
        if adapter.command() != args:
            raise ValueError
        stage = "fixture_after"
        digest_after = _fixture_digest(fixture)
        if digest_after != fixture_sha256:
            raise ValueError
        query = f"*[System[{_EVENT_SCAN_IDS} and (EventRecordID>{baseline})]]"
        stage = "event_log_query"
        records = _read_events(system, query, 65)
        event_count = len(records)
        stage = "completion_timing"
        finish_bounds = timing.tracker.bounds() if timing is not None else None
        if timing is not None and (finish_bounds is None or not finish_bounds.fits_window(
            ack.acknowledged_at, command.expires_at,
        )):
            raise ValueError
        stage = "receipt_generation"
        return issue_defender_receipt(
            wire, action_trust=action_trust, observer_key=observer_key, action_id=action_id,
            device_id=device_id, credential_id=credential_id, fixture=str(fixture),
            fixture_digest=fixture_sha256, fixture_digest_before=digest_before, fixture_digest_after=digest_after,
            scanner_sid=actual_sid, launched_at=launched, observed_at=_now(), launch_record_id=baseline,
            event_xml=tuple(ElementTree.tostring(event, encoding="unicode") for event in records),
            returncode=scanner_exit, acknowledgement=ack, acknowledgement_signature=signature,
            server_started_earliest=start_bounds.earliest if start_bounds is not None else None,
            server_observed_latest=finish_bounds.latest if finish_bounds is not None else None,
        )
    except DefenderObservationError:
        raise
    except (AttributeError, ElementTree.ParseError, OSError, OverflowError, ScanUnavailable,
            subprocess.SubprocessError, TypeError, ValueError) as error:
        system_code = None
        if isinstance(error, DefenderReceiptRejected):
            reason = error.code
        elif isinstance(error, subprocess.TimeoutExpired):
            reason = "process_timeout"
        elif isinstance(error, subprocess.CalledProcessError):
            reason, system_code = "process_exit_rejected", error.returncode
        elif isinstance(error, OSError):
            reason, system_code = "os_error", getattr(error, "winerror", None)
        elif isinstance(error, ElementTree.ParseError):
            reason = "invalid_event_xml"
        else:
            reason = "validation_rejected"
        raise DefenderObservationError(stage, reason, scanner_exit=scanner_exit, event_count=event_count,
                                       system_code=system_code) from None
