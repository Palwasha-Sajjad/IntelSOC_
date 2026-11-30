"""Defender completion tests with ephemeral signing keys and inert Event Log fixtures."""

from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path, PurePath
import subprocess
from types import SimpleNamespace
from uuid import uuid4
from xml.etree import ElementTree
from xml.sax.saxutils import escape

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.endpoint_agent import lab_defender_observer as observer
from app.endpoint_agent import lab_defender_pipe
from app.endpoint_agent.lab_scan_runtime import _failure_code
from app.endpoint_agent.native_scan import DefenderScan, ScanUnavailable
from app.response.action_protocol import TrustedActionKeys, _canonical_json, _encode_base64url, _wire_time
from app.response.domain import ActionType, ScanParameters
from app.response.execution import OutcomeBinding
from app.response.execution_persistence import AttemptIdentity, OutcomeCode
from app.response.lab_defender_evidence import LabDefenderVerifier
from app.response.lab_defender_receipt import DEFENDER_CHANNEL, WINDOWS_PILOT_DEVICE, DefenderReceiptRejected, issue_defender_receipt
from app.response.lab_scan_evidence import LabScanExecutionService
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT
from test_response_signed_actions import setup, signing


SID = "S-1-5-21-1020-3040-5060-1001"
FIXTURE = r"C:\ProgramData\IntelSOC-Response-Pilot\fixture.txt"
DIGEST = sha256(b"synthetic pilot fixture\n").hexdigest()


def defender_event(kind, record, timestamp, scan_id, *, sid=SID, target=None, parameters="Custom Scan",
                   provider="Microsoft-Windows-Windows Defender"):
    resource = "" if target is None else f'<Data Name="Scan Resources">{escape(target)}</Data>'
    timestamp = _wire_time(timestamp).removesuffix("Z") + "0Z"
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><Provider Name="{provider}"/><EventID>{kind}</EventID><Channel>{DEFENDER_CHANNEL}</Channel>
    <EventRecordID>{record}</EventRecordID><TimeCreated SystemTime="{timestamp}"/></System>
    <EventData><Data Name="Scan ID">{{{str(scan_id).upper()}}}</Data>
    <Data Name="Scan Parameters">{parameters}</Data><Data Name="SID">{sid}</Data>{resource}</EventData></Event>'''


@pytest.fixture
def observation(signing):
    action = replace(signing.action, action_type=ActionType.SCAN_ENDPOINT, device_id=WINDOWS_PILOT_DEVICE,
                     target_key="scan:pilot-file", parameters=ScanParameters(profile="pilot-file").model_dump())
    wire = signing.sign(candidate=action)
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    key_id = sha256(raw).hexdigest()
    trust = TrustedActionKeys({key_id: _encode_base64url(raw)})
    identity = AttemptIdentity(action.action_id, signing.opts["attempt_id"], action.device_id,
                               signing.opts["credential_id"], uuid4())
    issued = signing.opts["now"]
    scan_id = uuid4()
    now = issued + timedelta(seconds=8)
    binding = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, sha256(wire).hexdigest(),
                             issued, signing.opts["expires_at"], issued + timedelta(seconds=1))
    started, completed = issued + timedelta(seconds=3), issued + timedelta(seconds=7)
    start = defender_event(1000, 101, started, scan_id, target="file:_" + FIXTURE)
    end = defender_event(1001, 108, completed, scan_id)
    params = dict(action_trust=signing.trusted, observer_key=key, action_id=identity.action_id,
                  device_id=identity.device_id, credential_id=identity.credential_id, fixture=FIXTURE,
                  fixture_digest=DIGEST, fixture_digest_before=DIGEST, fixture_digest_after=DIGEST,
                  scanner_sid=SID, launched_at=issued + timedelta(seconds=2), observed_at=now,
                  launch_record_id=100, event_xml=(start, end), returncode=0)

    def verifier(receipt, *, clock=lambda: now):
        return LabDefenderVerifier(trust, key_id, identity.action_id, identity.device_id, identity.credential_id, DIGEST,
                                   lambda attempt: receipt if attempt == identity.attempt_id else None, clock=clock)

    return wire, params, start, end, binding, verifier, trust, key_id, now


def test_complete_defender_receipt_fits_existing_route_and_excludes_raw_event_data(observation):
    wire, params, start, end, binding, verifier, *_ = observation
    # Windows event queries may return the newest record first.
    receipt = issue_defender_receipt(wire, **(params | {"event_xml": (end, start)}))
    assert len(receipt) <= MAX_LIVE_RECEIPT
    assert verifier(receipt)(binding) is OutcomeCode.POSTCONDITION_VERIFIED
    assert json.loads(receipt)["observation"]["finding"] == "custom_scan_completed"
    assert all(item not in receipt for item in (SID.encode(), FIXTURE.encode(), b"<Event", b"one_clean_file"))


@pytest.mark.parametrize("case", ["cancelled", "failed", "unrelated_finish", "different_account", "unrelated_target",
                                  "multiple_resources", "duplicated_xml_data", "wrong_provider", "missing_finish",
                                  "duplicate_start", "error_after_completion", "prior_record", "early_start",
                                  "vanished_fixture", "runner_error", "wrong_device", "wrong_credential",
                                  "wrong_action", "signer_key_reuse", "late_capture"])
def test_observer_rejects_unmatched_or_incomplete_completion(observation, signing, case):
    wire, params, start, end, binding, *_, now = observation
    event_patches = {
        "cancelled": (start, end.replace(">1001<", ">1002<")),
        "failed": (start, end.replace(">1001<", ">1005<")),
        "unrelated_finish": (start, defender_event(1001, 108, now, uuid4())),
        "different_account": (start, end.replace(SID, SID + "4")),
        "unrelated_target": (start.replace("fixture.txt", "other.txt"), end),
        "multiple_resources": (start.replace(FIXTURE, FIXTURE + ";" + FIXTURE), end),
        "duplicated_xml_data": (start.replace("</EventData>", '<Data Name="SID">other</Data></EventData>'), end),
        "wrong_provider": (start.replace('Provider Name="Microsoft', 'Provider Name="Other'), end),
        "missing_finish": (start,),
        "duplicate_start": (start, start.replace(">101<", ">102<"), end),
        "error_after_completion": (start, end, end.replace(">108<", ">109<").replace(">1001<", ">1005<")),
    }
    overrides = {"prior_record": {"launch_record_id": 101}, "early_start": {"launched_at": now},
                 "vanished_fixture": {"fixture_digest_after": "a" * 64}, "runner_error": {"returncode": 2},
                 "wrong_device": {"device_id": uuid4()}, "wrong_credential": {"credential_id": uuid4()},
                 "wrong_action": {"action_id": uuid4()}, "signer_key_reuse": {"observer_key": signing.material},
                 "late_capture": {"observed_at": binding.authorization_expires_at}}
    if case in event_patches:
        params["event_xml"] = event_patches[case]
    else:
        params.update(overrides[case])
    with pytest.raises(DefenderReceiptRejected, match="^independent Defender pilot scan completion was not established$") as error:
        issue_defender_receipt(wire, **params)
    expected = {
        "cancelled": "scan_terminal_not_completed", "failed": "scan_terminal_not_completed",
        "unrelated_finish": "scan_terminal_missing", "different_account": "scan_completion_identity_rejected",
        "unrelated_target": "scan_fixture_mismatch", "multiple_resources": "scan_fixture_mismatch",
        "duplicated_xml_data": "event_schema_rejected", "wrong_provider": "event_schema_rejected",
        "missing_finish": "event_count_out_of_range", "duplicate_start": "scan_start_ambiguous",
        "error_after_completion": "scan_events_ambiguous", "prior_record": "event_record_order_rejected",
        "early_start": "scan_event_time_rejected", "vanished_fixture": "receipt_inputs_rejected",
        "runner_error": "receipt_inputs_rejected", "wrong_device": "receipt_authorization_rejected",
        "wrong_credential": "receipt_authorization_rejected", "wrong_action": "receipt_authorization_rejected",
        "signer_key_reuse": "receipt_inputs_rejected", "late_capture": "receipt_timing_rejected",
    }
    assert error.value.code == expected[case]


def test_backend_rejects_forgery_wrong_binding_early_completion_and_stale_capture(observation):
    wire, params, _, _, binding, verifier, *_, now = observation
    receipt = issue_defender_receipt(wire, **params)
    verified = verifier(receipt)
    assert verified(replace(binding, authorization_digest="a" * 64)) is None
    assert verified(replace(binding, identity=replace(binding.identity, attempt_id=uuid4()))) is None
    assert verified(replace(binding, acknowledged_at=now)) is None
    assert verified(replace(binding, authorization_expires_at=now)) is None
    assert verifier(receipt, clock=lambda: now + timedelta(seconds=30))(binding) is None
    tampered = json.loads(receipt)
    tampered["observation"]["fixture_sha256"] = "a" * 64
    assert verifier(_canonical_json(tampered))(binding) is None
    forged = issue_defender_receipt(wire, **(params | {"observer_key": Ed25519PrivateKey.generate()}))
    assert verifier(forged)(binding) is None


def test_observer_claim_survives_a_second_open(monkeypatch, tmp_path):
    action = uuid4()
    marker = tmp_path / (action.hex + ".claimed")
    monkeypatch.setattr(lab_defender_pipe, "_protected_path", lambda *_args, **_kwargs: (PurePath(tmp_path), None))
    assert lab_defender_pipe.claim_once(tmp_path, action)
    assert not lab_defender_pipe.claim_once(tmp_path, action)
    assert marker.read_text("ascii") == str(action)


def test_windows_verifier_has_no_default_and_can_use_existing_result_service(observation):
    wire, params, _, _, binding, _, trust, key_id, now = observation
    ident = binding.identity
    with pytest.raises(ValueError, match="invalid lab Defender verifier configuration"):
        LabScanExecutionService.live_pilot(trust, key_id, ident.action_id, ident.device_id, ident.credential_id)
    service = LabScanExecutionService.live_pilot(trust, key_id, ident.action_id, ident.device_id, ident.credential_id,
                                               defender_fixture_digest=DIGEST)
    verifier = service._outcome_verifier
    verifier._clock = lambda: now
    assert verifier(binding) is None
    token = service._live_receipt.set(issue_defender_receipt(wire, **params))
    try:
        assert verifier(binding) is OutcomeCode.POSTCONDITION_VERIFIED
    finally:
        service._live_receipt.reset(token)
    assert verifier(binding) is None


@pytest.mark.parametrize("case", ["ok", "same_identity", "wrong_observer", "already_claimed", "fixture_modified",
                                  "too_late", "scanner_timeout", "scanner_error", "event_log_denied", "missing_events"])
def test_observer_runs_only_after_a_durable_claim_with_fixed_nonremediating_arguments(monkeypatch, observation, case):
    wire, params, start, end, binding, verifier, *_, now = observation
    adapter = DefenderScan(r"C:\Program Files\Windows Defender\MpCmdRun.exe", FIXTURE)
    args = (adapter.executable, "-Scan", "-ScanType", "3", "-File", FIXTURE, "-DisableRemediation")
    monkeypatch.setattr(DefenderScan, "command", lambda self: args)
    monkeypatch.setattr(observer, "detect_platform", lambda: "windows")
    monkeypatch.setattr(observer, "_system_directory", lambda: Path(r"C:\Windows\System32"))
    monkeypatch.setattr(observer, "_process_sid", lambda _: SID if case != "wrong_observer" else SID + "9")
    monkeypatch.setattr(observer, "_latest_record_id", lambda _: 100)
    timestamps = iter((binding.dispatched_at + timedelta(seconds=2),
                       params["launched_at"] if case != "too_late" else binding.authorization_expires_at,
                       now))
    monkeypatch.setattr(observer, "_now", lambda: next(timestamps))
    digests = iter((DIGEST, DIGEST if case != "fixture_modified" else "a" * 64))
    monkeypatch.setattr(observer, "_fixture_digest", lambda _: next(digests))
    def read_events(*_):
        if case == "event_log_denied":
            raise subprocess.CalledProcessError(5, ["wevtutil", "private output"], stderr=b"private output")
        return tuple(map(ElementTree.fromstring, (start, end) if case != "missing_events" else ()))

    monkeypatch.setattr(observer, "_read_events", read_events)
    steps = []

    def claim(action_id):
        assert action_id == binding.identity.action_id
        steps.append("claim")
        return case != "already_claimed"

    def scan(command, **kwargs):
        assert steps == ["claim"]
        assert command == args and kwargs["shell"] is False and 0 < kwargs["timeout"] <= 45
        steps.append("scan")
        if case == "scanner_timeout":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return SimpleNamespace(returncode=2 if case == "scanner_error" else 0)

    monkeypatch.setattr(observer.subprocess, "run", scan)

    def run():
        return observer.observe_defender_scan(wire, action_id=binding.identity.action_id,
                                             credential_id=binding.identity.credential_id,
                                             action_trust=params["action_trust"], observer_key=params["observer_key"],
                                             observer_sid=SID, agent_sid=SID if case == "same_identity" else SID + "5",
                                             adapter=adapter, fixture_sha256=DIGEST, claim_once=claim)

    if case == "ok":
        assert verifier(run())(binding) is OutcomeCode.POSTCONDITION_VERIFIED
    else:
        with pytest.raises(observer.DefenderObservationError, match="^independent Defender pilot scan completion was not established$") as error:
            run()
        expected = {
            "same_identity": ("observer_configuration", "validation_rejected", None, None, None),
            "wrong_observer": ("observer_identity", "validation_rejected", None, None, None),
            "already_claimed": ("observer_claim", "validation_rejected", None, None, None),
            "fixture_modified": ("fixture_after", "validation_rejected", 0, None, None),
            "too_late": ("launch_timing", "validation_rejected", None, None, None),
            "scanner_timeout": ("scanner_process", "process_timeout", None, None, None),
            "scanner_error": ("scanner_process", "scanner_exit_rejected", 2, None, None),
            "event_log_denied": ("event_log_query", "process_exit_rejected", 0, None, 5),
            "missing_events": ("receipt_generation", "event_count_out_of_range", 0, 0, None),
        }
        failure = error.value
        assert (failure.stage, failure.reason, failure.scanner_exit, failure.event_count, failure.system_code) == expected[case]
        assert "private output" not in str(failure)
    if case in {"same_identity", "wrong_observer"}:
        assert steps == []
    elif case in {"already_claimed", "too_late"}:
        assert steps == ["claim"]
    else:
        assert steps == ["claim", "scan"]


@pytest.mark.parametrize(("mode", "expected"), [
    ("timeout", "observer_pipe_reply_timeout"), ("close", "observer_pipe_reply_interrupted"),
    ("empty", "observer_pipe_reply_empty"), ("ack_error", "observer_pipe_reply_ack_failed"),
])
def test_defender_pipe_reports_sanitized_transport_failure(monkeypatch, mode, expected):
    def send_bytes(data):
        if data == lab_defender_pipe._RECEIVED and mode == "ack_error":
            raise OSError("private pipe contents")

    def recv_bytes(_):
        if mode == "close":
            raise EOFError("private pipe contents")
        return b"" if mode == "empty" else b"receipt"

    channel = SimpleNamespace(send_bytes=send_bytes, poll=lambda _: mode != "timeout", recv_bytes=recv_bytes)
    monkeypatch.setattr(lab_defender_pipe, "_client", lambda *_: nullcontext(channel))
    pipe = lab_defender_pipe.DefenderObserverPipe.__new__(lab_defender_pipe.DefenderObserverPipe)
    pipe.action_id, pipe.observer_sid = uuid4(), SID
    with pytest.raises(ScanUnavailable) as error:
        pipe.receipt(b"protected envelope")
    assert _failure_code(error.value) == expected
    assert "private pipe contents" not in str(error.value)
