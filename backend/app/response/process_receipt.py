"""Signed exit observation from a separately provisioned process observer."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from .action_protocol import _canonical_json, _encode_base64url, _is_digest, _parse_time, _parse_uuid, _wire_time
from .lab_scan_receipt import MAX_LIVE_RECEIPT
from .reversal_protocol import _read_signed


_DOMAIN = b"IntelSOC:process-exit-observation:v1\x00"


@dataclass(frozen=True)
class ProcessExitObservation:
    attempt_id: UUID
    authorization_digest: str
    pid: int
    started_at: datetime
    executable: str
    exited_at: datetime


def _payload(observed, key_id):
    if (type(observed) is not ProcessExitObservation or type(observed.attempt_id) is not UUID
            or not observed.attempt_id.int or not _is_digest(observed.authorization_digest)
            or type(observed.pid) is not int or not 0 < observed.pid < 2**32
            or type(observed.executable) is not str or not 0 < len(observed.executable) <= 1024):
        raise ValueError("invalid process observation")
    return dict(key_id=key_id, attempt_id=str(observed.attempt_id), authorization_digest=observed.authorization_digest,
                pid=observed.pid, started_at=_wire_time(observed.started_at), executable=observed.executable,
                exited_at=_wire_time(observed.exited_at))


def sign_process_exit(observed, observer_key):
    payload = _payload(observed, observer_key.key_id)
    signature = observer_key._private_key.sign(_DOMAIN + _canonical_json(payload))
    wire = _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})
    if len(wire) > MAX_LIVE_RECEIPT:
        raise ValueError("process observation exceeds result size")
    return wire


def read_process_exit(wire, trust, *, observer_key_id):
    if type(wire) is not bytes or not 0 < len(wire) <= MAX_LIVE_RECEIPT:
        raise ValueError("invalid process observation size")
    payload = _read_signed(wire, trust, _DOMAIN)
    observed = ProcessExitObservation(_parse_uuid(payload["attempt_id"]), payload["authorization_digest"], payload["pid"],
        _parse_time(payload["started_at"]), payload["executable"], _parse_time(payload["exited_at"]))
    if payload != _payload(observed, observer_key_id):
        raise ValueError("invalid process observation signer or fields")
    return observed
