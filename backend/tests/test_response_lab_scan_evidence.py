from dataclasses import replace
from datetime import datetime, timedelta, timezone
import errno
from hashlib import sha256
from types import SimpleNamespace
from unittest.mock import Mock, call
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.endpoint_agent import lab_scan_observer as observer
from app.api.routes.response_agents import get_execution_service, get_poll_service
from app.response import lab_scan_evidence as lab
from app.response.action_protocol import TrustedActionKeys, _canonical_json, _encode_base64url, _wire_time
from app.response.dispatch import ResponseDispatchService
from app.response.domain import ActionType, AuthorizationMode, ProtectedTargets, ScanParameters
from app.response.execution import OutcomeBinding, ResponseExecutionService
from app.response.execution_persistence import AttemptIdentity, AttemptState, OutcomeCode
from app.response.lab_scan_evidence import (
    LabClamAVVerifier, LabScanExecutionService, PILOT_FIXTURE, RECEIPT_DOMAIN, issue_observed_clamav_receipt,
)
from app.response.lab_scan_receipt import PILOT_FIXTURE_DIGEST
from app.response.service import ResponseForbidden
from test_response_signed_actions import setup, signing


@pytest.mark.parametrize("change", [None, "missing", "foreign_key", "digest", "attempt_id", "owner_id",
                                     "fixture_sha256", "stale", "late", "finding"])
def test_receipt_requires_trusted_exact_and_timely_scan_completion(change):
    now = datetime(2026, 11, 30, tzinfo=timezone.utc)
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    key_id = sha256(raw).hexdigest()
    identity = AttemptIdentity(*(uuid4() for _ in range(5)))
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    binding = OutcomeBinding(identity, outcome, "a" * 64, now - timedelta(seconds=23), now + timedelta(seconds=20),
                             now - timedelta(seconds=22))
    observation = {
        **{name: str(getattr(identity, name)) for name in AttemptIdentity.__dataclass_fields__},
        "authorization_digest": binding.authorization_digest, "dispatched_at": _wire_time(binding.dispatched_at),
        "authorization_expires_at": _wire_time(binding.authorization_expires_at),
        "acknowledged_at": _wire_time(binding.acknowledged_at), "started_at": _wire_time(now - timedelta(seconds=21)),
        "completed_at": _wire_time(now - timedelta(seconds=3)), "outcome": outcome.value,
        "profile": "pilot-file", "scanner": "clamav", "fixture_sha256": "b" * 64, "finding": "one_clean_file",
    }
    if change in {"attempt_id", "owner_id", "fixture_sha256", "finding"}:
        observation[change] = "c" * 64
    if change == "digest":
        observation["authorization_digest"] = "c" * 64
    if change == "late":
        observation["completed_at"] = observation["authorization_expires_at"]
        now += timedelta(seconds=25)
    if change == "stale":
        now += timedelta(seconds=31)
    signing = Ed25519PrivateKey.generate() if change == "foreign_key" else key
    signature = _encode_base64url(signing.sign(RECEIPT_DOMAIN + _canonical_json(observation)))
    wire = _canonical_json({"observation": observation, "signature": signature})

    def read(attempt_id):
        assert attempt_id == identity.attempt_id
        return None if change == "missing" else wire

    verifier = LabClamAVVerifier(TrustedActionKeys({key_id: _encode_base64url(raw)}), key_id,
                                identity.action_id, identity.device_id, identity.credential_id,
                                "b" * 64, read, clock=lambda: now)
    assert verifier(binding) is (outcome if change is None else None)


@pytest.mark.parametrize("trusted", [True, False])
def test_lab_result_only_finalizes_after_independent_verification(monkeypatch, trusted):
    identity, principal, verification = object(), object(), object()
    outcome = OutcomeCode.POSTCONDITION_VERIFIED
    reported = SimpleNamespace(state=AttemptState.EXECUTING)
    monkeypatch.setattr(ResponseExecutionService, "report_outcome", Mock(return_value=reported))
    service = LabScanExecutionService.__new__(LabScanExecutionService)
    service.verify_reported_outcome = Mock(return_value=verification) if trusted else Mock(side_effect=ResponseForbidden)
    service.finalize_outcome = Mock()
    result = service.report_outcome(identity, principal, outcome)
    service.verify_reported_outcome.assert_called_once_with(identity, principal, outcome)
    if trusted:
        service.finalize_outcome.assert_called_once_with(identity, principal, outcome, verification=verification)
        assert result is service.finalize_outcome.return_value
    else:
        service.finalize_outcome.assert_not_called()
        assert result is reported


@pytest.fixture
def observation(signing):
    action = replace(signing.action, action_type=ActionType.SCAN_ENDPOINT,
                     parameters=ScanParameters(profile="pilot-file").model_dump(), target_key="scan:pilot-file")
    wire = signing.sign(candidate=action)
    identity = AttemptIdentity(action.action_id, signing.opts["attempt_id"], action.device_id,
                               signing.opts["credential_id"], uuid4())
    issued = signing.opts["now"]
    binding = OutcomeBinding(identity, OutcomeCode.POSTCONDITION_VERIFIED, sha256(wire).hexdigest(), issued,
                             signing.opts["expires_at"], issued + timedelta(seconds=1))
    observer_key = Ed25519PrivateKey.generate()
    raw = observer_key.public_key().public_bytes_raw()
    pin = sha256(raw).hexdigest()
    trust = TrustedActionKeys({pin: _encode_base64url(raw)})
    digest = sha256(b"synthetic fixture").hexdigest()
    output = (f"{PILOT_FIXTURE}: OK\n\n----------- SCAN SUMMARY -----------\n"
              "Scanned files: 1\nInfected files: 0\nTotal errors: 0\n").encode("ascii")
    config = dict(wire=wire, action_trust=signing.trusted, observer_key=observer_key,
                  protected_targets=ProtectedTargets(), expected_fixture_digest=digest,
                  fixture_digest_before=digest, fixture_digest_after=digest, started=issued + timedelta(seconds=2),
                  completed=issued + timedelta(seconds=9), stdout=output, stderr=b"", returncode=0)
    return binding, config, trust, pin


def test_observer_receipt_is_valid_for_exact_attempt_but_not_replay_or_tampering(observation):
    binding, config, trust, pin = observation
    receipt = issue_observed_clamav_receipt(binding, **config)
    identity = binding.identity
    supplied = receipt
    verifier = LabClamAVVerifier(trust, pin, identity.action_id, identity.device_id, identity.credential_id,
                                config["expected_fixture_digest"], lambda _: supplied,
                                clock=lambda: config["completed"] + timedelta(seconds=1))
    assert verifier(binding) is OutcomeCode.POSTCONDITION_VERIFIED
    assert verifier(replace(binding, identity=replace(identity, attempt_id=uuid4()))) is None
    assert verifier(replace(binding, identity=replace(identity, credential_id=uuid4()))) is None
    assert verifier(replace(binding, identity=replace(identity, device_id=uuid4()))) is None
    assert verifier(replace(binding, acknowledged_at=binding.acknowledged_at + timedelta(microseconds=1))) is None
    supplied = receipt.replace(b"one_clean_file", b"another_file__")
    assert verifier(binding) is None


@pytest.mark.parametrize("case", [
    "exit_only", "wrong_path", "extra_file", "infected", "scan_error", "missing_count", "duplicate_count",
    "stderr", "nonzero_exit", "changed_fixture", "early", "late", "wrong_attempt", "altered_wire", "shared_key",
    "protected_device", "unapproved_profile",
])
def test_observer_rejects_incomplete_or_unbound_evidence(observation, signing, case):
    binding, config, _, _ = observation
    if case == "early":
        config["started"] = binding.dispatched_at
    elif case == "late":
        config["completed"] = binding.authorization_expires_at
    elif case == "wrong_attempt":
        binding = replace(binding, identity=replace(binding.identity, attempt_id=uuid4()))
    elif case == "altered_wire":
        config["wire"] += b" "
        binding = replace(binding, authorization_digest=sha256(config["wire"]).hexdigest())
    elif case == "shared_key":
        config["observer_key"] = signing.material
    elif case == "protected_device":
        config["protected_targets"] = ProtectedTargets(devices=frozenset({binding.identity.device_id}))
    elif case == "unapproved_profile":
        alternate = replace(signing.action, action_type=ActionType.SCAN_ENDPOINT,
                            parameters=ScanParameters(profile="other-file").model_dump(),
                            target_key="scan:other-file")
        config["wire"] = signing.sign(candidate=alternate)
        binding = replace(binding, authorization_digest=sha256(config["wire"]).hexdigest())
    else:
        output = config["stdout"]
        config.update({
            "exit_only": {"stdout": b""},
            "wrong_path": {"stdout": output.replace(PILOT_FIXTURE.encode(), b"/tmp/substitute")},
            "extra_file": {"stdout": output.replace(b"Scanned files: 1", b"Scanned files: 2")},
            "infected": {"stdout": output.replace(b"Infected files: 0", b"Infected files: 1")},
            "scan_error": {"stdout": output.replace(b"Total errors: 0", b"Total errors: 1")},
            "missing_count": {"stdout": output.replace(b"Scanned files: 1\n", b"")},
            "duplicate_count": {"stdout": output + b"Scanned files: 1\n"},
            "stderr": {"stderr": b"scanner warning"},
            "nonzero_exit": {"returncode": 1},
            "changed_fixture": {"fixture_digest_after": "c" * 64},
        }[case])
    with pytest.raises(ValueError, match="independent pilot scan completion was not established"):
        issue_observed_clamav_receipt(binding, **config)


@pytest.mark.parametrize("explicit_scope", [False, True])
def test_live_observer_capture_validates_against_backend_and_cannot_rescan(observation, monkeypatch, explicit_scope):
    binding, config, trust, pin = observation
    identity = binding.identity
    if explicit_scope:
        scope = {"device_id": identity.device_id, "credential_id": identity.credential_id}
    else:
        monkeypatch.setattr(observer, "PILOT_DEVICE", identity.device_id)
        monkeypatch.setattr(observer, "PILOT_CREDENTIAL", identity.credential_id)
        scope = {}
    monkeypatch.setattr(observer, "_now", Mock(side_effect=[config["started"]] * 3 + [config["completed"]]
                                                         + [config["started"]] * 2))
    monkeypatch.setattr(observer, "_verify_fixture", Mock())
    command = Mock(return_value=("/usr/bin/clamscan", PILOT_FIXTURE))
    monkeypatch.setattr(observer.ClamAVScan, "command", command)
    seen = set()

    def claim(name, flags, mode, *, dir_fd):
        assert mode == 0o600 and dir_fd == 3
        if name in seen:
            raise FileExistsError(errno.EEXIST, "synthetic filesystem message")
        seen.add(name)
        return 4

    mock_os = SimpleNamespace(**{name: i for i, name in enumerate(("O_CREAT", "O_EXCL", "O_WRONLY", "O_NOFOLLOW"), 1)},
                              open=Mock(side_effect=claim), fsync=Mock(), close=Mock())
    monkeypatch.setattr(observer, "os", mock_os)
    run = Mock(return_value=SimpleNamespace(stdout=config["stdout"], stderr=b"", returncode=0))
    monkeypatch.setattr(observer.subprocess, "run", run)
    wire = observer._observe(config["wire"], identity.action_id, config["action_trust"], config["observer_key"], 3, **scope)
    observer._verify_fixture.assert_has_calls([call(), call()])
    assert mock_os.fsync.call_count == 2
    assert run.call_args.args == (("/usr/bin/clamscan", PILOT_FIXTURE),)
    assert run.call_args.kwargs["env"] == {"LANG": "C", "LC_ALL": "C"}
    assert run.call_args.kwargs["capture_output"] is True
    with pytest.raises(observer.ObserverStageError) as duplicate:
        observer._observe(config["wire"], identity.action_id, config["action_trust"], config["observer_key"], 3, **scope)
    assert (duplicate.value.stage, duplicate.value.code) == ("claim_open", "already_claimed")
    run.assert_called_once()
    verifier = LabClamAVVerifier(trust, pin, identity.action_id, identity.device_id, identity.credential_id,
                                PILOT_FIXTURE_DIGEST, lambda _: wire, live=True,
                                clock=lambda: config["completed"] + timedelta(seconds=1))
    assert len(wire) < 1000
    assert verifier(binding) is OutcomeCode.POSTCONDITION_VERIFIED
    assert verifier(replace(binding, acknowledged_at=config["started"] + timedelta(microseconds=1))) is None
    assert verifier(replace(binding, identity=replace(identity, attempt_id=uuid4()))) is None


def test_observer_rejects_original_clock_lag_before_claim_or_scan(observation, monkeypatch):
    binding, config, _, _ = observation
    identity = binding.identity
    monkeypatch.setattr(observer, "PILOT_DEVICE", identity.device_id)
    monkeypatch.setattr(observer, "PILOT_CREDENTIAL", identity.credential_id)
    monkeypatch.setattr(observer, "_now", lambda: binding.dispatched_at - timedelta(seconds=3))
    monkeypatch.setattr(observer, "_verify_fixture", Mock())
    monkeypatch.setattr(observer.ClamAVScan, "command", Mock(return_value=("/usr/bin/clamscan", PILOT_FIXTURE)))
    calls = SimpleNamespace(open=Mock())
    monkeypatch.setattr(observer, "os", calls)
    run = Mock()
    monkeypatch.setattr(observer.subprocess, "run", run)
    with pytest.raises(observer.ObserverStageError) as rejected:
        observer._observe(config["wire"], identity.action_id, config["action_trust"], config["observer_key"], 3)
    assert (rejected.value.stage, rejected.value.code) == ("start_window", "clock_before_issuance")
    calls.open.assert_not_called()
    run.assert_not_called()


@pytest.mark.parametrize(("stage", "failure", "expected"), [
    ("claim_file_sync", OSError(errno.EIO, "do not log"), "os_error"),
    ("claim_directory_sync", OSError(errno.EROFS, "do not log"), "read_only_storage"),
    ("scanner_process", PermissionError(errno.EACCES, "do not log"), "permission_denied"),
    ("scanner_process", observer.subprocess.TimeoutExpired("do not log", 10), "scanner_timeout"),
    ("receipt_ipc", BrokenPipeError(errno.EPIPE, "do not log"), "peer_closed"),
])
def test_observer_failure_label_omits_sensitive_exception_data(stage, failure, expected):
    with pytest.raises(observer.ObserverStageError) as reported:
        with observer._observer_stage(stage):
            raise failure
    assert (reported.value.stage, reported.value.code) == (stage, expected)
    assert "do not log" not in str(reported.value)


def test_lab_dispatch_scope_requires_pinned_key_action_and_administrator(observation, signing, monkeypatch):
    binding, _, trust, pin = observation
    identity = binding.identity
    app = SimpleNamespace(dependency_overrides={})
    config = dict(observer_trust=trust, observer_key_id=pin, signing_key=signing.key, action_id=identity.action_id,
                  device_id=identity.device_id, credential_id=identity.credential_id)
    with pytest.raises(ValueError, match="deployed trust pin"):
        lab.configure_live_scan_pilot(app, **config)
    assert app.dependency_overrides == {}
    monkeypatch.setattr(lab, "_PILOT_SIGNING_PIN", signing.key.key_id)
    lab.configure_live_scan_pilot(app, **config)
    assert type(app.dependency_overrides[get_execution_service]()) is LabScanExecutionService
    dispatch = app.dependency_overrides[get_poll_service]()
    issue = Mock(return_value=object())
    monkeypatch.setattr(ResponseDispatchService, "_issue_locked", issue)
    action = replace(signing.action, action_type=ActionType.SCAN_ENDPOINT, authorization_mode=AuthorizationMode.MANUAL,
                     parameters={"profile": "pilot-file"})
    repo = Mock()
    repo.execution_approval.return_value = {"decision": "approved", "actor_type": "analyst", "actor_user_id": uuid4()}
    attempt = SimpleNamespace(identity=identity)
    with pytest.raises(ResponseForbidden, match="recorded administrator"):
        dispatch._issue_locked(repo, action, attempt, binding.dispatched_at)
    repo.execution_approval.return_value["actor_type"] = "administrator"
    with pytest.raises(ResponseForbidden, match="outside the approved scan pilot"):
        dispatch._issue_locked(repo, replace(action, action_id=uuid4()), attempt, binding.dispatched_at)
    with pytest.raises(ResponseForbidden, match="outside the approved scan pilot"):
        dispatch._issue_locked(repo, replace(action, parameters={"profile": "other-file"}), attempt, binding.dispatched_at)
    assert dispatch._issue_locked(repo, action, attempt, binding.dispatched_at) is issue.return_value
    issue.assert_called_once()
@pytest.mark.parametrize("fault", [None, "missing_key", "shared_key", "fixture_changed"])
def test_observer_static_preflight_reads_existing_key_and_refuses_unsafe_inputs(monkeypatch, fault):
    from pathlib import Path
    from unittest.mock import Mock

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.endpoint_agent import lab_scan_observer as observer
    from app.response.action_protocol import TrustedActionKeys, _encode_base64url

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    pin = sha256(public).hexdigest()
    trust = TrustedActionKeys({pin: _encode_base64url(public)} if fault == "shared_key" else {})
    folder = Path("/private-fixture")
    monkeypatch.setattr(observer, "_private_directory", Mock(return_value=50))
    monkeypatch.setattr(observer, "_key_at",
                        Mock(side_effect=FileNotFoundError() if fault == "missing_key" else None, return_value=key))
    monkeypatch.setattr(observer, "_preflight", Mock(
        side_effect=observer.ScanUnavailable("fixture mismatch") if fault == "fixture_changed" else None))
    close = Mock()
    with monkeypatch.context() as isolated:
        isolated.setattr(observer, "os", SimpleNamespace(close=close))
        if fault is None:
            assert observer.inspect_observer(folder, 1001, trust) == pin
        else:
            with pytest.raises((FileNotFoundError, observer.ScanUnavailable)):
                observer.inspect_observer(folder, 1001, trust)
    close.assert_called_once_with(50)
