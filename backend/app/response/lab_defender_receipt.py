"""Event correlation and receipt format for the fixed Windows lab scan pilot."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import re
from uuid import UUID
from xml.etree import ElementTree

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _encode_base64url, _is_digest, _parse_uuid, _utc, _wire_time, verify_action_envelope,
)
from .domain import ActionType, AuthorizationMode, ProtectedTargets, ScanParameters
from .defender_timing import DefenderAcknowledgement, verify_ack_signature
from .lab_scan_receipt import WINDOWS_PILOT_DEVICE as WINDOWS_PILOT_DEVICE


DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
WINDOWS_PILOT_FIXTURE_DIGEST = sha256(b"IntelSOC Windows Defender pilot fixture.\r\n").hexdigest()
_PROVIDER = "Microsoft-Windows-Windows Defender"
_NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_DOMAIN = b"IntelSOC:lab-defender-observation:v1\x00"
_TIMED_DOMAIN = b"IntelSOC:lab-defender-observation:v2\x00"
_MAX_EVENT_BYTES = 16384
_MAX_EVENTS = 64
_EVENT_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{1,7}Z")
_SID = re.compile(r"S-1-5-21(?:-[0-9]{1,10}){4}")
_FIXTURE = re.compile(r"[A-Z]:(?:\\[a-zA-Z0-9_. -]+)+\.txt", re.IGNORECASE)
_RECORD_ID = re.compile(r"[0-9]{1,19}")
_SCAN_ID = re.compile(r"\{([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\}")


class DefenderReceiptRejected(ValueError):
    """A fixed diagnostic code for the local observer, separate from receipt contents."""

    def __init__(self, code: str):
        super().__init__("independent Defender pilot scan completion was not established")
        self.code = code


@dataclass(frozen=True)
class _ScanEvent:
    kind: str
    record_id: int
    scan_id: UUID
    time: datetime
    sid: str
    parameters: str
    resource: str | None


def _field(node, name):
    children = node.findall(_NAMESPACE + name)
    if len(children) != 1:
        raise ValueError
    return children[0]


def _event(wire: str) -> _ScanEvent:
    # Accept only the bounded XML submitted by the trusted local Event Log reader.
    if type(wire) is not str or not 0 < len(wire.encode("utf-8")) <= _MAX_EVENT_BYTES or "<!" in wire:
        raise ValueError
    root = ElementTree.fromstring(wire)
    if root.tag != _NAMESPACE + "Event":
        raise ValueError
    system = _field(root, "System")
    kind = _field(system, "EventID").text
    record = _field(system, "EventRecordID").text
    time = _field(system, "TimeCreated").get("SystemTime")
    if (_field(system, "Provider").get("Name") != _PROVIDER or _field(system, "Channel").text != DEFENDER_CHANNEL
            or kind not in {"1000", "1001", "1002", "1005"}
            or not _RECORD_ID.fullmatch(record or "") or not _EVENT_TIME.fullmatch(time or "")):
        raise ValueError
    data = {}
    for field in _field(root, "EventData").findall(_NAMESPACE + "Data"):
        name = field.get("Name")
        if not name or name in data or len(field):
            raise ValueError
        data[name] = field.text
    match = _SCAN_ID.fullmatch(data.get("Scan ID") or "")
    if match is None:
        raise ValueError
    return _ScanEvent(kind, int(record), _parse_uuid(match[1].lower()), datetime.fromisoformat(time),
                      data.get("SID") or "", (data.get("Scan Parameters") or "").casefold(),
                      data.get("Scan Resources"))


def _observation(action_id, attempt_id, device_id, credential_id, digest, dispatched, expires, started, completed,
                 fixture, scan_id):
    return {
        "action_id": str(action_id), "attempt_id": str(attempt_id),
        "device_id": str(device_id), "credential_id": str(credential_id),
        "authorization_digest": digest, "dispatched_at": _wire_time(dispatched),
        "authorization_expires_at": _wire_time(expires), "started_at": _wire_time(started),
        "completed_at": _wire_time(completed), "profile": "pilot-file", "scanner": "defender",
        "fixture_sha256": fixture, "scan_id": str(scan_id), "finding": "custom_scan_completed",
        "outcome": "postcondition_verified",
    }


def issue_defender_receipt(
    wire: bytes, *, action_trust: TrustedActionKeys, observer_key: Ed25519PrivateKey,
    action_id: UUID, device_id: UUID, credential_id: UUID, fixture: str, fixture_digest: str,
    fixture_digest_before: str, fixture_digest_after: str, scanner_sid: str, launched_at: datetime,
    observed_at: datetime, launch_record_id: int, event_xml: tuple[str, ...], returncode: int,
    acknowledgement: DefenderAcknowledgement | None = None, acknowledgement_signature: str | None = None,
    server_started_earliest: datetime | None = None, server_observed_latest: datetime | None = None,
) -> bytes:
    """Use only direct scanner capture and Event Log reads from the protected observer process."""
    failure = "receipt_inputs_rejected"
    try:
        if (not isinstance(observer_key, Ed25519PrivateKey) or type(action_trust) is not TrustedActionKeys
                or type(fixture) is not str or not _FIXTURE.fullmatch(fixture)
                or not _is_digest(fixture_digest) or fixture_digest_before != fixture_digest
                or fixture_digest_after != fixture_digest or type(scanner_sid) is not str
                or not _SID.fullmatch(scanner_sid) or type(returncode) is not int or returncode != 0
                or type(launch_record_id) is not int or launch_record_id < 0
                or type(event_xml) is not tuple
                or action_trust.get(sha256(observer_key.public_key().public_bytes_raw()).hexdigest()) is not None):
            raise ValueError
        if not 2 <= len(event_xml) <= _MAX_EVENTS:
            raise DefenderReceiptRejected("event_count_out_of_range")
        failure = "receipt_timing_rejected"
        launched_at, observed_at = _utc(launched_at), _utc(observed_at)
        timing_fields = (acknowledgement, acknowledgement_signature, server_started_earliest, server_observed_latest)
        timed = all(value is not None for value in timing_fields)
        if not timed and any(value is not None for value in timing_fields):
            raise ValueError
        failure = "receipt_authorization_rejected"
        command = verify_action_envelope(wire, trusted_keys=action_trust, expected_device_id=device_id,
                                         expected_credential_id=credential_id,
                                         now=server_observed_latest if timed else launched_at,
                                         protected_targets=ProtectedTargets())
        if (command.action_id != action_id or command.action.action_type is not ActionType.SCAN_ENDPOINT
                or command.action.mode is not AuthorizationMode.MANUAL
                or command.action.parameters != ScanParameters(profile="pilot-file")):
            raise ValueError
        failure = "receipt_timing_rejected"
        if timed:
            verify_ack_signature(acknowledgement, acknowledgement_signature, action_trust)
            if (not acknowledgement.matches(command, wire)
                    or not acknowledgement.acknowledged_at <= _utc(server_started_earliest)
                    < _utc(server_observed_latest) < command.expires_at):
                raise ValueError
        elif not command.issued_at <= launched_at <= observed_at < command.expires_at:
            raise ValueError
        failure = "event_schema_rejected"
        events = tuple(_event(raw) for raw in event_xml)
        failure = "event_record_order_rejected"
        if (any(event.record_id <= launch_record_id for event in events)
                or len({event.record_id for event in events}) != len(events)):
            raise ValueError
        starts = [event for event in events if event.kind == "1000" and event.sid == scanner_sid
                  and event.parameters in {"custom scan", "resource scan"}]
        if len(starts) != 1:
            raise DefenderReceiptRejected("scan_start_missing" if not starts else "scan_start_ambiguous")
        start = starts[0]
        resource = (start.resource or "").removeprefix("file:_")
        terminal = [event for event in events if event.scan_id == start.scan_id and event.kind != "1000"]
        if not resource.isascii() or resource.lower() != fixture.lower():
            raise DefenderReceiptRejected("scan_fixture_mismatch")
        if not terminal:
            raise DefenderReceiptRejected("scan_terminal_missing")
        if len(terminal) != 1 or sum(event.scan_id == start.scan_id and event.kind == "1000" for event in events) != 1:
            raise DefenderReceiptRejected("scan_events_ambiguous")
        end = terminal[0]
        if end.kind != "1001":
            raise DefenderReceiptRejected("scan_terminal_not_completed")
        if end.record_id <= start.record_id or end.sid != start.sid or end.parameters != start.parameters:
            raise DefenderReceiptRejected("scan_completion_identity_rejected")
        if not launched_at <= start.time < end.time <= observed_at:
            raise DefenderReceiptRejected("scan_event_time_rejected")
        failure = "receipt_encoding_failed"
        observation = _observation(command.action_id, command.attempt_id, command.action.device_id, command.credential_id,
                                   sha256(wire).hexdigest(), command.issued_at, command.expires_at,
                                   server_started_earliest if timed else start.time,
                                   server_observed_latest if timed else end.time,
                                   fixture_digest, start.scan_id)
        if timed:
            observation["timing"] = {
                "nonce": acknowledgement.nonce, "key_id": acknowledgement.key_id,
                "sampled_at": _wire_time(acknowledgement.sampled_at), "signature": acknowledgement_signature,
            }
        failure = "receipt_signing_failed"
        signature = observer_key.sign((_TIMED_DOMAIN if timed else _DOMAIN) + _canonical_json(observation))
        failure = "receipt_encoding_failed"
        return _canonical_json({"observation": observation, "signature": _encode_base64url(signature)})
    except DefenderReceiptRejected:
        raise
    except (AttributeError, ElementTree.ParseError, OverflowError, RecursionError, TypeError, ValueError):
        raise DefenderReceiptRejected(failure) from None
