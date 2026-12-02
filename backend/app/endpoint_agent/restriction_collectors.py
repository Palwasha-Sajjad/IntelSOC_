"""Bounded native resolver and account readbacks for the protected observer."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
import json
import re
import shlex
import subprocess
import sys
from uuid import UUID
from xml.etree.ElementTree import ParseError

from app.response.action_protocol import _canonical_json, _is_digest, _utc, verify_action_envelope, TrustedActionKeys
from app.response.defender_timing import parse_signed_restriction_acknowledgement
from app.response.domain import ActionType, AuthorizationMode, ProtectedTargets
from app.response.restriction_evidence import RestrictionReadback
from app.response.reversal_protocol import domain_effect_digest

from .config import detect_platform
from .native_account import NativeTestAccount
from .native_domain import NativeTestDomain
from .native_scan import _protected_path
from .timing import TimeBounds


_RESOLVE = (
    "import json,socket,sys; print(json.dumps([sorted({item[4][0] for item in "
    "socket.getaddrinfo(name, None, family, socket.SOCK_STREAM)}) "
    "for name in sys.argv[1:] for family in (socket.AF_INET,socket.AF_INET6)]))"
)
_EVENT = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SID = re.compile(r"S-1-(?:[0-9]+-){1,14}[0-9]+", re.ASCII)
_AUDIT_LINE = re.compile(r"type=([A-Z_0-9]+) msg=audit\(([0-9]{1,12})\.([0-9]{3}):([0-9]{1,19})\): (.*)", re.ASCII)
_AUDIT_TAIL = 128 * 1024


def _native_resolve(first, control):
    platform = detect_platform()
    if platform not in {"windows", "linux"}:
        raise ValueError("unsupported native resolver platform")
    try:
        executable = Path(sys._base_executable).resolve(strict=True)
        binary, _ = _protected_path(str(executable), windows=platform == "windows")
        env = {"LC_ALL": "C"}
        if platform == "windows":
            from .lab_defender_observer import _system_directory

            env["SystemRoot"] = str(_system_directory().parent)
        result = subprocess.run((str(binary), "-I", "-S", "-B", "-c", _RESOLVE, first, control), cwd=binary.parent,
                                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=3, check=True, shell=False)
        if not 0 < len(result.stdout) <= 1024:
            raise ValueError
        rows = json.loads(result.stdout)
        if type(rows) is not list or len(rows) != 4:
            raise ValueError
        normalized = []
        for family, records in zip((4, 6, 4, 6), rows):
            if (type(records) is not list or not 1 <= len(records) <= 2
                    or any(type(record) is not str or "%" in record or ip_address(record).version != family for record in records)):
                raise ValueError
            normalized.append(tuple(sorted({str(ip_address(record)) for record in records})))
        return tuple(sorted(normalized[0] + normalized[1])), tuple(sorted(normalized[2] + normalized[3]))
    except (OSError, subprocess.SubprocessError, TypeError, ValueError):
        raise ValueError("bounded client resolver observation is unavailable") from None


def _capture_time(timing):
    bounds = timing()
    if type(bounds) is not TimeBounds or _utc(bounds.earliest) > _utc(bounds.latest):
        raise ValueError("authenticated native collector timing is unavailable")
    return _utc(bounds.latest)


class DomainCollector:
    """Use the host client resolver and an unrelated control from the same resolver."""

    def __init__(self, fixture: NativeTestDomain, control: str, *, timing, read_envelope, trust, resolve=_native_resolve):
        if (type(fixture) is not NativeTestDomain or NativeTestDomain(control) == fixture
                or type(trust) is not TrustedActionKeys or not all(callable(fn) for fn in (timing, read_envelope, resolve))):
            raise ValueError("invalid protected domain observation configuration")
        self._fixture, self._control, self._timing = fixture, control, timing
        self._envelope, self._trust, self._resolve = read_envelope, trust, resolve

    def __call__(self, signed):
        if (signed.action.action_type is not ActionType.SINKHOLE_DOMAIN or signed.action.mode is not AuthorizationMode.MANUAL
                or signed.action.parameters.domain != self._fixture.domain or signed.action.parameters.profile != "pilot-hosts"):
            raise ValueError("domain observer fixture differs from authorization")
        before = self._fixture.observe_hosts(signed.action_id)
        addresses, control = self._resolve(self._fixture.domain, self._control)
        if (before != self._fixture.observe_hosts(signed.action_id) or not control
                or any(ip_address(value).is_loopback or ip_address(value).is_unspecified for value in control)):
            raise ValueError("domain mapping or unrelated control is inconsistent")
        present, unrelated = before
        owner = None
        if present:
            wire = self._envelope(signed.attempt_id)
            if verify_action_envelope(wire, trusted_keys=self._trust, expected_device_id=signed.action.device_id,
                    expected_credential_id=signed.credential_id, now=signed.issued_at,
                    protected_targets=ProtectedTargets()) != signed:
                raise ValueError("domain observer authorization bytes differ from the original")
            owner = domain_effect_digest(signed, sha256(wire).hexdigest())
        record = RestrictionReadback(_capture_time(self._timing), signed.action.target_key, present,
            sha256(_canonical_json(addresses)).hexdigest(),
            sha256(_canonical_json([sha256(unrelated).hexdigest(), control])).hexdigest(),
            owner, signed.attempt_id if present else None, addresses)
        record.payload(ActionType.SINKHOLE_DOMAIN)
        return record


@dataclass(frozen=True)
class AccountGeneration:
    """Sanitized native audit generation, supplied by the protected account reader."""

    account_id: str
    attempt_id: UUID
    digest: str


class WindowsAccountAuditCollector:
    """Require a fresh, exact account change since an independently retained Security cursor."""

    def __init__(self, fixture, *, actuator_sid, read_authority, trust):
        if (type(fixture) is not NativeTestAccount or not _SID.fullmatch(fixture.account_id)
                or not _SID.fullmatch(actuator_sid) or actuator_sid == fixture.account_id
                or type(trust) is not TrustedActionKeys or not callable(read_authority)):
            raise ValueError("invalid Windows account audit scope")
        self._fixture, self._actor, self._authority, self._trust = fixture, actuator_sid, read_authority, trust

    def __call__(self, signed):
        from .lab_defender_observer import _read_events, _system_directory

        if (detect_platform() != "windows" or signed.action.action_type is not ActionType.LOCK_USER
                or signed.action.parameters.account_id != self._fixture.account_id):
            raise ValueError("Windows audit observation is outside the configured account scope")
        cursor, authorization, permit = self._authority(signed.attempt_id)
        ack = parse_signed_restriction_acknowledgement(permit, self._trust)
        if type(cursor) is not int or not 0 < cursor < 2**63 or not ack.matches(signed, authorization):
            raise ValueError("Windows account audit baseline or permit is unavailable")
        query = (f"*[System[EventRecordID > {cursor} and (EventID=4720 or EventID=4722 or EventID=4725 or "
                 "EventID=4726 or EventID=4738 or EventID=4781)] and EventData[Data[@Name='TargetSid']='"
                 f"{self._fixture.account_id}']]")
        try:
            system_path = _system_directory()
            events = _read_events(system_path, query, 2, channel="Security")
            cleared = _read_events(system_path, f"*[System[EventRecordID > {cursor} and EventID=1102]]", 1, channel="Security")
        except (OSError, subprocess.SubprocessError, ParseError, ValueError):
            raise ValueError("protected Windows account audit observation is unavailable") from None
        if len(events) != 1 or cleared:
            raise ValueError("Windows account audit generation is missing or ambiguous")
        system = events[0].find(_EVENT + "System")
        if system is None:
            raise ValueError("malformed Windows account audit event")
        node = system.find(_EVENT + "TimeCreated")
        source = system.find(_EVENT + "Provider")
        who = events[0].find(f"{_EVENT}EventData/{_EVENT}Data[@Name='SubjectUserSid']")
        target = events[0].find(f"{_EVENT}EventData/{_EVENT}Data[@Name='TargetSid']")
        record_id = system.findtext(_EVENT + "EventRecordID", default="")
        at = datetime.fromisoformat(node.get("SystemTime", "")) if node is not None else None
        if (system.findtext(_EVENT + "EventID") != "4725" or system.findtext(_EVENT + "Channel") != "Security"
                or source is None or source.get("Name") != "Microsoft-Windows-Security-Auditing"
                or who is None or who.text != self._actor or target is None or target.text != self._fixture.account_id
                or not record_id.isascii() or not record_id.isdecimal() or not cursor < int(record_id) < 2**63
                or at is None or not ack.acknowledged_at <= _utc(at) < ack.expires_at
                or _utc(at) - ack.acknowledged_at > timedelta(seconds=10)):
            raise ValueError("Windows account change does not match the protected actuator attempt")
        digest = sha256(_canonical_json([ack.authorization_digest, self._fixture.account_id, record_id, at.isoformat()])).hexdigest()
        return AccountGeneration(self._fixture.account_id, signed.attempt_id, digest)


def _read_linux_audit(path):
    source, _ = _protected_path(str(path), windows=False)
    with open(source, "rb") as stream:
        stream.seek(0, 2)
        start = max(0, stream.tell() - _AUDIT_TAIL)
        stream.seek(start)
        tail = stream.read(_AUDIT_TAIL + 1)
    if not tail.endswith(b"\n") or len(tail) > _AUDIT_TAIL:
        raise ValueError("Linux audit tail is incomplete")
    return (tail.split(b"\n", 1)[1] if start else tail).decode("ascii").splitlines()


def _boot_id():
    with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
        return UUID(stream.read(40).strip())


class LinuxAccountAuditCollector:
    """Bind shadow-utils's exact audited expiry change to a retained boot and cursor."""

    def __init__(self, fixture, *, audit_path, read_authority, trust, read_audit=_read_linux_audit, boot_id=_boot_id):
        if (type(fixture) is not NativeTestAccount or not fixture.account_id.startswith("uid:")
                or type(trust) is not TrustedActionKeys or not all(callable(fn) for fn in (read_authority, read_audit, boot_id))):
            raise ValueError("invalid Linux account audit scope")
        self._fixture, self._path, self._authority, self._trust = fixture, audit_path, read_authority, trust
        self._read, self._boot = read_audit, boot_id

    def __call__(self, signed):
        if (detect_platform() != "linux" or signed.action.action_type is not ActionType.LOCK_USER
                or signed.action.parameters.account_id != self._fixture.account_id):
            raise ValueError("Linux audit observation is outside the configured account scope")
        boot, cursor, authorization, permit = self._authority(signed.attempt_id)
        ack = parse_signed_restriction_acknowledgement(permit, self._trust)
        if (type(boot) is not UUID or boot != self._boot() or type(cursor) is not int
                or not 0 < cursor < 2**63 or not ack.matches(signed, authorization)):
            raise ValueError("Linux account audit baseline or permit is unavailable")
        retained, changes = False, []
        for line in self._read(self._path):
            match = _AUDIT_LINE.fullmatch(line)
            if match is None:
                raise ValueError("native audit continuity is unproven")
            kind, seconds, fraction, serial, fields = match.groups()
            serial = int(serial)
            retained |= serial == cursor
            if serial <= cursor:
                continue
            if kind in {"CONFIG_CHANGE", "DAEMON_END", "DAEMON_START", "DAEMON_ABORT", "ANOM_ABEND"}:
                raise ValueError("native audit continuity changed")
            if kind not in {"USER_MGMT", "ADD_USER", "DEL_USER"}:
                continue
            outer = _audit_fields(fields)
            inner = _audit_fields(outer.get("msg", ""))
            if inner.get("acct") != self._fixture.name and inner.get("id") != self._fixture.account_id[4:]:
                continue
            at = datetime.fromtimestamp(int(seconds), timezone.utc) + timedelta(milliseconds=int(fraction))
            changes.append((kind, serial, at, outer, inner))
        if not retained or boot != self._boot() or len(changes) != 1:
            raise ValueError("Linux account audit generation is missing or ambiguous")
        kind, serial, at, outer, inner = changes[0]
        if (kind != "USER_MGMT" or outer.get("uid") != "0" or inner.get("exe") != "/usr/bin/chage"
                or inner.get("op") != "change-passwd-expiration" or inner.get("res") != "success"
                or not ack.acknowledged_at <= at < ack.expires_at or at - ack.acknowledged_at > timedelta(seconds=10)):
            raise ValueError("Linux account change does not match the protected actuator attempt")
        digest = sha256(_canonical_json([ack.authorization_digest, self._fixture.account_id, str(boot), serial, at.isoformat()])).hexdigest()
        return AccountGeneration(self._fixture.account_id, signed.attempt_id, digest)


def _audit_fields(raw):
    fields = {}
    for field in shlex.split(raw):
        key, separator, value = field.partition("=")
        if not separator or key in fields:
            raise ValueError("invalid scoped native audit fields")
        fields[key] = value
    return fields


class AccountCollector:
    """Read a scoped native account, independently correlate the owned change, and omit credentials."""

    def __init__(self, fixture, *, timing, audit_generation, controls, read_state=None):
        if (type(fixture) is not NativeTestAccount or not all(callable(fn) for fn in (timing, audit_generation, controls))
                or read_state is not None and not callable(read_state)):
            raise ValueError("invalid protected account observation configuration")
        self._fixture, self._timing, self._audit, self._controls = fixture, timing, audit_generation, controls
        self._state = fixture.restricted if read_state is None else read_state

    def __call__(self, signed):
        if (signed.action.action_type is not ActionType.LOCK_USER or signed.action.mode is not AuthorizationMode.MANUAL
                or signed.action.parameters.account_id != self._fixture.account_id
                or signed.action.parameters.restriction != "pilot-account"):
            raise ValueError("account observer fixture differs from authorization")
        restricted = self._state()
        if type(restricted) is not bool:
            raise ValueError("scoped account state is unavailable")
        owner = self._audit(signed) if restricted else None
        if restricted and (type(owner) is not AccountGeneration or not _is_digest(owner.digest)
                           or (owner.account_id, owner.attempt_id) != (self._fixture.account_id, signed.attempt_id)):
            raise ValueError("current native account generation is unproven")
        controls = self._controls()
        if self._state() is not restricted or restricted and self._audit(signed) != owner or not _is_digest(controls):
            raise ValueError("account state changed during independent readback")
        return RestrictionReadback(_capture_time(self._timing), signed.action.target_key, restricted,
            sha256(_canonical_json([self._fixture.account_id, restricted])).hexdigest(), controls,
            owner.digest if restricted else None, owner.attempt_id if restricted else None)
