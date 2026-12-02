"""Coordinated timing tests using a disposable journal and inert Defender evidence."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4
from xml.etree import ElementTree

import pytest

from app.endpoint_agent import journal as local, lab_defender_observer as observer, lab_scan_runtime as runtime
from app.endpoint_agent.lab_defender_pipe import DefenderObserverPipe
from app.endpoint_agent.journal import JournalAuthorizationError, JournalConflict, JournalState
from app.endpoint_agent.native_scan import DefenderScan, ScanUnavailable
from app.endpoint_agent.timing import TimeBounds, TimingTracker
from app.response.defender_timing import DefenderAcknowledgement, parse_signed_acknowledgement, signed_acknowledgement
from app.response.domain import ActionType, ScanParameters
from app.response.execution import OutcomeBinding
from app.response.execution_persistence import AttemptIdentity, OutcomeCode
from app.response.action_protocol import verify_action_envelope
from app.response.lab_defender_evidence import LabDefenderVerifier
from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE, issue_defender_receipt
from app.response.lab_scan_evidence import LabScanExecutionService
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT
from test_endpoint_agent import credential, profile, run, setup, signing
from test_endpoint_journal import Fixture
from test_endpoint_timing import FakeClock, NONCE, NS
from test_response_lab_defender_evidence import DIGEST, FIXTURE, SID, defender_event, observation


def staged_ack(binding, signing, *, nonce=NONCE):
    identity = binding.identity
    ack = DefenderAcknowledgement(identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id,
                                  binding.authorization_digest, binding.dispatched_at, binding.authorization_expires_at,
                                  binding.acknowledged_at, binding.dispatched_at + timedelta(seconds=2), nonce,
                                  signing.key_id)
    encoded = signed_acknowledgement(ack, signing.key)
    assert parse_signed_acknowledgement(encoded, signing.trusted)[0] == ack
    return encoded


@pytest.mark.parametrize("case", ["valid", "nonce", "signature", "cross_attempt", "late", "clock_step",
                                  "fresh_windows", "wrong_windows_device"])
def test_independent_observer_executes_only_with_fresh_signed_ack_and_signs_bounded_receipt(
    observation, signing, monkeypatch, case,
):
    wire, params, _, _, binding, legacy, trust, key_id, now = observation
    device = WINDOWS_PILOT_DEVICE
    if case in {"fresh_windows", "wrong_windows_device"}:
        device = uuid4()
        wire = signing.sign(candidate=replace(signing.action, device_id=device, target_key="scan:pilot-file",
                    parameters={"profile": "pilot-file"}))
        binding = replace(binding, identity=replace(binding.identity, device_id=device),
                          authorization_digest=sha256(wire).hexdigest())
    clock = FakeClock(wall_offset=-3600)
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    timing = observer.DefenderObserverTiming(binding.identity.credential_id, tracker=tracker)
    assert timing.begin() == NONCE.encode()
    proof_binding = (replace(binding, identity=replace(binding.identity, attempt_id=uuid4()))
                     if case == "cross_attempt" else binding)
    proof = staged_ack(proof_binding, signing, nonce="b" * 32 if case == "nonce" else NONCE)
    if case == "signature":
        proof = proof[:30] + ("b" if proof[30] == "a" else "a") + proof[31:]
    clock.advance(3 * NS if case == "late" else 150_000_000)
    offset = timedelta(hours=-1)
    launched, observed = params["launched_at"] + offset, params["observed_at"] + offset
    timestamps = iter((launched, observed))
    scan_id = uuid4()
    events = (defender_event(1000, 101, launched + timedelta(seconds=1), scan_id, target=FIXTURE),
              defender_event(1001, 108, launched + timedelta(seconds=3), scan_id))
    binary = r"C:\Program Files\Windows Defender\MpCmdRun.exe"
    adapter = DefenderScan(binary, FIXTURE)
    monkeypatch.setattr(observer, "detect_platform", lambda: "windows")
    monkeypatch.setattr(observer, "_system_directory", lambda: Path(r"C:\Windows\System32"))
    monkeypatch.setattr(observer, "_process_sid", lambda _: SID)
    monkeypatch.setattr(observer, "_latest_record_id", lambda _: 100)
    monkeypatch.setattr(observer, "_fixture_digest", lambda _: DIGEST)
    monkeypatch.setattr(observer, "_now", lambda: next(timestamps))
    monkeypatch.setattr(DefenderScan, "command", lambda _: (binary, "-Scan", "-ScanType", "3", "-File", FIXTURE,
                                                           "-DisableRemediation"))
    monkeypatch.setattr(observer, "_read_events", lambda *_: tuple(map(ElementTree.fromstring, events)))
    claim = Mock(return_value=True)

    def scan(*args, **kwargs):
        claim.assert_called_once_with(binding.identity.action_id)
        assert 0 < kwargs["timeout"] <= 45 and kwargs["shell"] is False
        clock.advance(4 * NS, step=NS if case == "clock_step" else 0)
        return SimpleNamespace(returncode=0)

    native = Mock(side_effect=scan)
    monkeypatch.setattr(observer.subprocess, "run", native)

    def execute():
        return observer.observe_defender_scan(
            proof.encode("ascii") + b"\n" + wire, action_id=params["action_id"], credential_id=params["credential_id"],
            action_trust=params["action_trust"], observer_key=params["observer_key"], observer_sid=SID,
            agent_sid=SID + "5", adapter=adapter, fixture_sha256=DIGEST, claim_once=claim, timing=timing,
            device_id=uuid4() if case == "wrong_windows_device" else device,
        )

    if case not in {"valid", "fresh_windows"}:
        with pytest.raises(ScanUnavailable):
            execute()
        if case != "clock_step":
            native.assert_not_called()
            claim.assert_not_called()
        return

    receipt = execute()
    ident = binding.identity
    assert len(receipt) <= MAX_LIVE_RECEIPT
    verifier = LabDefenderVerifier(trust, key_id, ident.action_id, ident.device_id, ident.credential_id, DIGEST,
                                  lambda _: receipt, timing_trust=signing.trusted, timing_key_id=signing.key_id)
    assert verifier.verify_at(binding, now) is OutcomeCode.POSTCONDITION_VERIFIED
    assert verifier.verify_at(replace(binding, acknowledged_at=binding.acknowledged_at + timedelta(microseconds=1)), now) is None
    assert verifier.verify_at(binding, now + timedelta(seconds=31)) is None
    assert verifier.verify_at(binding, binding.acknowledged_at) is None
    assert legacy(receipt)(binding) is None
    with pytest.raises(ScanUnavailable):
        execute()
    native.assert_called_once()


def test_timed_service_disallows_legacy_proof_and_caps_verification_to_original_expiry(observation, signing):
    wire, params, _, _, binding, _, trust, key_id, now = observation
    ident = binding.identity
    service = LabScanExecutionService.live_pilot(trust, key_id, ident.action_id, ident.device_id, ident.credential_id,
                                               defender_fixture_digest=DIGEST, defender_timing_signer=signing.key)
    assert service.requires_defender_timing is True
    assert service._verification_expiry(binding, binding.authorization_expires_at + timedelta(seconds=60),
                                        binding.authorization_expires_at) == binding.authorization_expires_at
    token = service._live_receipt.set(issue_defender_receipt(wire, **params))
    try:
        assert service._evaluate_outcome_verifier(service._outcome_verifier, binding, now) is None
    finally:
        service._live_receipt.reset(token)


@pytest.mark.parametrize("case", ["valid", "premature", "expired", "unavailable"])
def test_timed_journal_checks_window_at_durable_claim_without_wall_clock(tmp_path, profile, signing, credential,
                                                                          monkeypatch, case):
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    saved = Fixture(folder / "journal.sqlite3", profile | {"device_id": WINDOWS_PILOT_DEVICE}, signing, credential)
    candidate = replace(signing.action, device_id=WINDOWS_PILOT_DEVICE, action_type=ActionType.SCAN_ENDPOINT,
                        target_key="scan:pilot-file", parameters=ScanParameters(profile="pilot-file").model_dump())
    wire = saved.wire(candidate=candidate)
    monkeypatch.setattr(local, "detect_platform", lambda: "windows")
    issued, expires = signing.opts["now"], signing.opts["expires_at"]
    bounds = TimeBounds(issued + timedelta(seconds=1), issued + timedelta(seconds=2))
    journal = saved.reopen(timing=lambda: bounds, clock=lambda: issued - timedelta(hours=1))
    assert journal.receive(wire)
    assert journal.begin_acknowledgement(*saved.ids)
    assert journal.confirm_acknowledgement(*saved.ids)
    if case == "valid":
        assert journal.claim_instruction(*saved.ids, expected_digest=sha256(wire).hexdigest())
        assert journal.get(saved.ids[0]).state is JournalState.EXECUTING
        assert journal.claim_instruction(*saved.ids, expected_digest=sha256(wire).hexdigest()) is None
    else:
        bounds = {"premature": TimeBounds(issued - timedelta(microseconds=1), issued + timedelta(seconds=2)),
                  "expired": TimeBounds(expires - timedelta(milliseconds=1), expires), "unavailable": None}[case]
        with pytest.raises((JournalAuthorizationError, JournalConflict)):
            journal.claim_instruction(*saved.ids, expected_digest=sha256(wire).hexdigest())
        assert journal.get(saved.ids[0]).state is JournalState.ACKNOWLEDGED


def test_one_shot_timing_path_runs_from_signed_ack_to_durable_claim_and_verified_receipt(
    tmp_path, profile, signing, credential, monkeypatch, observation,
):
    _, params, _, _, _, _, observer_trust, observer_pin, _ = observation
    folder = tmp_path / "private"
    folder.mkdir(mode=0o700)
    saved = Fixture(folder / "journal.sqlite3", profile | {"device_id": WINDOWS_PILOT_DEVICE,
                                                           "server_url": runtime.LAB_ORIGIN}, signing, credential)
    candidate = replace(signing.action, device_id=WINDOWS_PILOT_DEVICE, action_type=ActionType.SCAN_ENDPOINT,
                        target_key="scan:pilot-file", parameters=ScanParameters(profile="pilot-file").model_dump())
    wire = saved.wire(candidate=candidate)
    issued, expires = signing.opts["now"], signing.opts["expires_at"]
    identity = AttemptIdentity(candidate.action_id, saved.ids[1], WINDOWS_PILOT_DEVICE, credential.identifier, uuid4())
    binding = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, sha256(wire).hexdigest(), issued, expires,
                             issued + timedelta(seconds=1))
    proof = staged_ack(binding, signing)
    ack, signature = parse_signed_acknowledgement(proof, signing.trusted)
    authorization = verify_action_envelope(wire, trusted_keys=saved.config.trusted_keys,
                                           expected_device_id=WINDOWS_PILOT_DEVICE,
                                           expected_credential_id=credential.identifier, now=issued,
                                           protected_targets=saved.config.protected_targets)
    clock = FakeClock(wall_offset=-3600)
    tracker = TimingTracker(clock=clock, nonce_factory=lambda: NONCE)
    journal = saved.reopen(timing=tracker.bounds)
    monkeypatch.setattr(local, "detect_platform", lambda: "windows")
    monkeypatch.setattr(runtime.HttpsTransport, "__init__", lambda self, cfg: object.__setattr__(self, "profile", cfg.connection_profile))
    monkeypatch.setattr(runtime, "_PilotHeartbeatTransport", Mock())

    async def heartbeat(_, *, timing=None):
        if timing is not None:
            challenge = timing.begin(credential.identifier)
            clock.advance(150_000_000)
            timing.receive(challenge, challenge.nonce, ack.sampled_at.isoformat(timespec="microseconds"))
        return ack.sampled_at

    async def delay(seconds):
        clock.advance(round(seconds * NS))

    monkeypatch.setattr(runtime, "AgentClient", Mock(return_value=SimpleNamespace(config=saved.config, heartbeat=heartbeat)))
    monkeypatch.setattr(runtime, "sleep", delay)
    monkeypatch.setattr(runtime, "_clock_delays", Mock(side_effect=AssertionError("legacy gate invoked")))
    monkeypatch.setattr(runtime.LabScanRuntime, "_advertise", AsyncMock())
    pipe = DefenderObserverPipe.__new__(DefenderObserverPipe)
    pipe.action_id = identity.action_id
    pipe.ready = Mock()
    pipe.timing_nonce = Mock(return_value=NONCE)

    def observe(offered, *, timing_proof):
        assert offered == wire and timing_proof == proof
        assert journal.get(identity.action_id).state is JournalState.EXECUTING
        clock.advance(5 * NS)
        return issue_defender_receipt(
            wire, **(params | {"action_id": identity.action_id, "credential_id": identity.credential_id}),
            acknowledgement=ack, acknowledgement_signature=signature,
            server_started_earliest=issued + timedelta(seconds=2), server_observed_latest=issued + timedelta(seconds=7),
        )

    pipe.receipt = Mock(side_effect=observe)
    staged = runtime.LabScanRuntime(saved.config, journal, DefenderScan(r"C:\Defender\MpCmdRun.exe", FIXTURE),
                                    defender_observer=pipe, approved_action=identity.action_id,
                                    defender_credential_id=credential.identifier, timing=tracker)
    staged._client.poll_delivery = AsyncMock(return_value=SimpleNamespace(wire=wire, authorization=authorization))
    staged._client.acknowledge_scan = AsyncMock(return_value=proof)

    async def verify(action_id, attempt_id, principal, receipt):
        assert (action_id, attempt_id, principal) == (*saved.ids, credential)
        verifier = LabDefenderVerifier(observer_trust, observer_pin, identity.action_id, identity.device_id,
                                       identity.credential_id, DIGEST, lambda _: receipt,
                                       timing_trust=signing.trusted, timing_key_id=signing.key_id)
        assert verifier.verify_at(binding, issued + timedelta(seconds=9)) is OutcomeCode.POSTCONDITION_VERIFIED

    staged._client.report_observed = AsyncMock(side_effect=verify)
    assert run(staged.run_once(credential)) is runtime.ScanStep.VERIFIED_REPORTED
    assert journal.get(identity.action_id).state is JournalState.REPORTED
    pipe.ready.assert_called_once_with(authenticated_timing=True)
    pipe.receipt.assert_called_once()
    staged._client.report_observed.assert_awaited_once()
