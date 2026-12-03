"""Fixed SSH Defender scan scope and independent Event Log verification."""

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path, PureWindowsPath
import re
from uuid import UUID, uuid5

from app.endpoint_agent.native_scan import PILOT_PROFILE, _is_pilot_scan
from app.response.action_protocol import _unique_object
from app.response.domain import ActionSpec, normalize_device_id
from app.response.lab_defender_receipt import DEFENDER_CHANNEL, WINDOWS_PILOT_FIXTURE_DIGEST, _PROVIDER, _SCAN_ID
from app.response.scan_findings import ScanFindings
from app.response.ssh_windows_process import ProcessPhase, ProcessTiming


_ROOT = PureWindowsPath(r"C:\ProgramData\IntelSOC-SSH-Scan")
_SCRIPT = Path(__file__).with_suffix(".ps1")
_SID = re.compile(r"S-1-5-21(?:-[0-9]{1,10}){4}")
_EVENT_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}Z")
_SECURITY_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,9}Z")
_SCANNER = re.compile(
    r"C:\\(?:Program Files\\Windows Defender|ProgramData\\Microsoft\\Windows Defender\\Platform\\[0-9.]+-[0-9]+)"
    r"\\MpCmdRun\.exe", re.IGNORECASE,
)
_PARENT = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_HEX = re.compile(r"0x[0-9a-fA-F]{1,16}")
RESTART_REVIEW_ERRORS = ("fixture_storage", "fixture_integrity", "uptime_unavailable")
SCAN_OBSERVATION_LIMIT = 3072
_DEFENDER_FIELDS = {"Scan ID", "SID", "Scan Parameters"}
_SECURITY_COMMON = {"SubjectLogonId", "SubjectUserSid"}
_SECURITY_START = _SECURITY_COMMON | {"NewProcessName", "CommandLine", "NewProcessId", "ParentProcessName"}
_SECURITY_TARGET = {"TargetUserSid", "TargetLogonId"}
_SECURITY_EXIT = _SECURITY_COMMON | {"ProcessId", "ProcessName", "Status"}


def fixed_script() -> bytes:
    script = _SCRIPT.read_bytes()
    if not script.isascii() or len(script) > 16_384:
        raise ValueError("invalid packaged Windows Defender operation")
    return script


@dataclass(frozen=True)
class WindowsDefenderAcceptance:
    device_id: UUID
    profile: str = PILOT_PROFILE

    def __post_init__(self):
        if type(self.device_id) is not UUID or not self.device_id.int or self.profile != PILOT_PROFILE:
            raise ValueError("invalid Windows Defender acceptance scope")

    @property
    def digest(self) -> str:
        binding = f"windows-defender-v1:{self.device_id}:{self.profile}:{WINDOWS_PILOT_FIXTURE_DIGEST}"
        return sha256(binding.encode("ascii")).hexdigest()

    @classmethod
    def from_environment(cls):
        return cls(normalize_device_id(os.environ["INTELSOC_SSH_DISPOSABLE_DEVICE"]),
                   os.environ["INTELSOC_SSH_TEST_SCAN_PROFILE"])

    def require_action(self, spec: ActionSpec) -> None:
        if spec.device_id != self.device_id or not _is_pilot_scan(spec):
            raise ValueError("action is outside the Windows Defender acceptance scope")


@dataclass(frozen=True)
class WindowsScanObservation:
    evidence_id: UUID
    completed: bool
    findings: ScanFindings


def _scan_event(event, provider, channel, kinds, fields, optional=()):
    if (type(event) is not dict or event.keys() != {"kind", "record_id", "provider", "channel", "time", "data"}
            or event["provider"] != provider or event["channel"] != channel or event["kind"] not in kinds
            or type(event["record_id"]) is not int or not 0 < event["record_id"] < 2**63
            or type(event["time"]) is not str or not _SECURITY_TIME.fullmatch(event["time"])):
        raise ValueError("invalid scan event provenance")
    data = event["data"]
    if (type(data) is not dict or not fields <= data.keys() <= fields.union(optional)
            or any(type(value) is not str or len(value) > 384 for value in data.values())):
        raise ValueError("invalid scan event fields")
    return event["record_id"], datetime.fromisoformat(event["time"]), data


def _event_time(value: str) -> datetime:
    if type(value) is not str or not _EVENT_TIME.fullmatch(value):
        raise ValueError("invalid Windows Defender observation time")
    return datetime.fromisoformat(value).astimezone(timezone.utc)


@dataclass(frozen=True)
class WindowsScanOperation:
    phase: ProcessPhase
    job_id: UUID
    scope: WindowsDefenderAcceptance
    spec: ActionSpec
    expected_sid: str
    timing: ProcessTiming | None = None
    cutoff: int | None = None
    restart_review: bool = False
    security_fallback: bool = False

    def __post_init__(self):
        if (type(self.phase) is not ProcessPhase or type(self.job_id) is not UUID or not self.job_id.int
                or type(self.scope) is not WindowsDefenderAcceptance or type(self.spec) is not ActionSpec
                or type(self.expected_sid) is not str or not _SID.fullmatch(self.expected_sid)):
            raise ValueError("invalid Windows Defender request")
        self.scope.require_action(self.spec)
        if type(self.restart_review) is not bool or self.restart_review and self.phase is not ProcessPhase.OBSERVE:
            raise ValueError("restart review requires a read-only operation")
        if (type(self.security_fallback) is not bool or self.security_fallback
                and (self.phase is not ProcessPhase.OBSERVE or self.restart_review)):
            raise ValueError("Security scan auditing requires a scan observation")
        if self.phase is ProcessPhase.EXECUTE:
            if (type(self.timing) is not ProcessTiming or type(self.cutoff) is not int
                    or not 0 < self.cutoff - self.timing.counter <= 120 * self.timing.frequency
                    or self.cutoff >= 2**63):
                raise ValueError("invalid Windows Defender execution cutoff")
        elif self.timing is not None or self.cutoff is not None:
            raise ValueError("read-only Windows Defender operations do not carry an execution window")

    @property
    def fixture(self) -> str:
        return str(_ROOT / f"{self.job_id.hex}.txt")

    def payload(self, target) -> bytes:
        data = {
            "phase": "restart-review" if self.restart_review else self.phase.value,
            "fixture": self.fixture, "digest": WINDOWS_PILOT_FIXTURE_DIGEST,
            "channel": DEFENDER_CHANNEL, "machine": target.expected_hostname, "securityFallback": self.security_fallback,
            "account": f"{target.expected_hostname}\\{target.username}", "sid": self.expected_sid,
        }
        if self.timing is not None:
            data.update(asdict(self.timing), cutoff=self.cutoff)
        return base64.b64encode(json.dumps(data).encode("ascii"))

    def decode(self, raw: bytes, *, hostname: str) -> ProcessTiming | WindowsScanObservation | int | None:
        if self.phase is ProcessPhase.OBSERVE and len(raw) > SCAN_OBSERVATION_LIMIT:
            raise ValueError("oversized Windows scan observation")
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
        if type(result) is not dict:
            raise ValueError("invalid Windows Defender reply")
        if self.restart_review:
            if result.keys() == {"review_error"} and result["review_error"] in RESTART_REVIEW_ERRORS:
                raise ValueError(result["review_error"])
            if (result.keys() == {"uptime_ms"} and type(result["uptime_ms"]) is int
                    and 0 < result["uptime_ms"] <= 10 * 366 * 86_400_000):
                return result["uptime_ms"]
            raise ValueError("invalid Windows restart evidence")
        if self.phase is ProcessPhase.PREPARE and result.keys() == {"boot", "counter", "frequency", "utc"}:
            return ProcessTiming(**result)
        if self.phase is ProcessPhase.EXECUTE and result.keys() == {"exit_code"}:
            code = result["exit_code"]
            if code is None or (type(code) is int and -(2**31) <= code < 2**31):
                return code
        if self.phase is ProcessPhase.OBSERVE:
            if result == {"status": "pending"}:
                return None
            return self._terminal_scan(result, hostname)
        raise ValueError("invalid Windows Defender reply")

    def _terminal_scan(self, result: dict, hostname: str) -> WindowsScanObservation:
        if (result.keys() != {"events", "created", "observed", "digest", "source"}
                or result["digest"] != WINDOWS_PILOT_FIXTURE_DIGEST
                or type(result["events"]) is not list or len(result["events"]) != 2):
            raise ValueError("invalid Windows Defender observation")
        created, observed = (_event_time(result[field]) for field in ("created", "observed"))
        if result["source"] == "windows_security" and self.security_fallback:
            return self._security_scan(result["events"], created, observed, hostname)
        if result["source"] != "defender_operational":
            raise ValueError("invalid Windows Defender observation source")
        start, end = result["events"]
        if type(end) is dict and end.get("kind") == "1000":
            start, end = end, start
        first, started, launch = _scan_event(start, _PROVIDER, DEFENDER_CHANNEL, ("1000",),
                                             _DEFENDER_FIELDS | {"Scan Resources"})
        last, finished, terminal = _scan_event(end, _PROVIDER, DEFENDER_CHANNEL, ("1001", "1002", "1005"),
                                               _DEFENDER_FIELDS)
        resource = launch["Scan Resources"]
        match = _SCAN_ID.fullmatch(launch["Scan ID"])
        parameters = launch["Scan Parameters"].casefold()
        if (not match or launch["Scan ID"].casefold() != terminal["Scan ID"].casefold()
                or not first < last or launch["SID"] != self.expected_sid or terminal["SID"] != launch["SID"]
                or parameters not in {"custom scan", "resource scan"}
                or terminal["Scan Parameters"].casefold() != parameters
                or not resource.isascii() or resource.lower().removeprefix("file:_") != self.fixture.lower()
                or not created <= started <= finished <= observed
                or started >= created + timedelta(seconds=120)):
            raise ValueError("Windows Defender events do not match this scan")
        scan_id = UUID(match[1])
        if not scan_id.int:
            raise ValueError("invalid Defender scan ID")
        return self._scan_observation(hostname, started, finished, first, last,
                                      "defender_operational", end["kind"] == "1001", scan_id)

    def _security_scan(self, events, created, observed, hostname):
        provider = "Microsoft-Windows-Security-Auditing"
        first, started, launch = _scan_event(events[0], provider, "Security", ("4688",),
                                              _SECURITY_START, _SECURITY_TARGET)
        last, finished, exit_event = _scan_event(events[1], provider, "Security", ("4689",), _SECURITY_EXIT)
        image = launch.get("NewProcessName", "")
        args = f'-Scan -ScanType 3 -File "{self.fixture}" -DisableRemediation'
        command = launch.get("CommandLine", "")
        pid = launch.get("NewProcessId", "")
        logon = launch.get("SubjectLogonId", "")
        target_sid = launch.get("TargetUserSid", "S-1-0-0")
        target_logon = launch.get("TargetLogonId", "0x0")
        if (not 0 < first < last or not created <= started <= finished <= observed
                or started >= created + timedelta(seconds=120)
                or not _SCANNER.fullmatch(image)
                or command.casefold() not in {f'"{image}" {args}'.casefold(), f'{image} {args}'.casefold()}
                or launch.get("ParentProcessName", "").casefold() != _PARENT.casefold()
                or launch.get("SubjectUserSid") != self.expected_sid
                or target_sid not in {"S-1-0-0", self.expected_sid}
                or target_logon not in {"0x0", logon}
                or not _HEX.fullmatch(pid) or int(pid, 16) == 0 or not _HEX.fullmatch(logon) or int(logon, 16) == 0
                or exit_event.get("ProcessId") != pid or exit_event.get("SubjectLogonId") != logon
                or exit_event.get("SubjectUserSid") != self.expected_sid
                or exit_event.get("ProcessName", "").casefold() != image.casefold()
                or not _HEX.fullmatch(exit_event.get("Status", "")) or int(exit_event["Status"], 16) != 0):
            raise ValueError("Security events do not verify the exact Defender invocation and successful exit")
        return self._scan_observation(hostname, started, finished, first, last, "windows_security", True)

    def _scan_observation(self, hostname, started, finished, first, last, source, completed, scan_id=None):
        evidence_id = scan_id or uuid5(self.job_id, f"{source}:{first}:{last}")
        return WindowsScanObservation(evidence_id, completed, ScanFindings(
            endpoint=hostname, target=self.fixture, fixture_sha256=WINDOWS_PILOT_FIXTURE_DIGEST,
            started_at=started, finished_at=finished,
            duration_ms=(finished - started) // timedelta(milliseconds=1),
            completion_status="completed" if completed else "stopped", evidence_source=source,
            scan_id=scan_id, start_record_id=first, terminal_record_id=last,
        ))
