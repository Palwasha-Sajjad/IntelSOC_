"""Verify a detached completion receipt from the isolated scan pilot's trusted observer."""

from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _decode_base64url, _encode_base64url, _parse_time, _unique_object,
    _utc, _wire_time, verify_action_envelope,
)
from .action_signing_keys import ActionSigningKey
from .agent_wire import valid_timing_nonce
from .defender_timing import DefenderAcknowledgement, signed_acknowledgement, signed_restriction_acknowledgement
from .domain import ActionType, Actor, AuthorizationMode, ExecutionState, ProtectedTargets, ScanParameters
from .execution import OutcomeBinding, ResponseExecutionService, _require_agent, _require_identity
from .execution_persistence import AttemptIdentity, AttemptState, OutcomeCode
from .lab_defender_evidence import LabDefenderVerifier
from .lab_defender_receipt import WINDOWS_PILOT_DEVICE, WINDOWS_PILOT_FIXTURE_DIGEST
from .lab_scan_receipt import (
    DISPOSABLE_SCAN_DENIED_DEVICES, LINUX_PILOT_CREDENTIAL, LINUX_PILOT_DEVICE, LIVE_RECEIPT_DOMAIN, MAX_LIVE_RECEIPT,
    PILOT_FIXTURE as PILOT_FIXTURE, PILOT_FIXTURE_DIGEST,
    observed_clean_file as _observed_clean_file,
)
from .process_verification import ProcessExitVerifier
from .primary_completion import MAX_PRIMARY_OBSERVATION
from .restriction_evidence import RESTRICTION_PRIMARIES, RestrictionVerifier
from .service import ResponseConflict, ResponseForbidden


RECEIPT_DOMAIN = b"IntelSOC:lab-clamav-observation:v1\x00"
_DIGEST = re.compile(r"[0-9a-f]{64}")
_MAX_RECEIPT_BYTES = 4096
_MAX_RECEIPT_AGE = timedelta(seconds=30)
_PILOT_SIGNING_PIN = "b8fb8bc76ce852f5a083f56e2e613fb39812a51c916765e7d6aa60391f564ee3"
_PRIMARY_RECEIPT_AUDIT = {
    ActionType.KILL_PROCESS: "execution_process_exit_verified",
    ActionType.LOCK_USER: "execution_account_restriction_verified",
    ActionType.SINKHOLE_DOMAIN: "execution_domain_sinkhole_verified",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _observation(binding: OutcomeBinding, fixture_digest: str, started: datetime, completed: datetime) -> dict:
    identity = binding.identity
    return {
        "action_id": str(identity.action_id), "attempt_id": str(identity.attempt_id),
        "device_id": str(identity.device_id), "credential_id": str(identity.credential_id),
        "owner_id": str(identity.owner_id), "authorization_digest": binding.authorization_digest,
        "dispatched_at": _wire_time(binding.dispatched_at),
        "authorization_expires_at": _wire_time(binding.authorization_expires_at),
        "acknowledged_at": _wire_time(binding.acknowledged_at),
        "started_at": _wire_time(started), "completed_at": _wire_time(completed),
        "profile": "pilot-file", "scanner": "clamav", "fixture_sha256": fixture_digest,
        "finding": "one_clean_file", "outcome": OutcomeCode.POSTCONDITION_VERIFIED.value,
    }


def _inside_authorization(binding: OutcomeBinding, started: datetime, completed: datetime) -> bool:
    return (_utc(binding.dispatched_at) <= _utc(binding.acknowledged_at) <= _utc(started)
            < _utc(completed) < _utc(binding.authorization_expires_at))


def issue_observed_clamav_receipt(
    binding: OutcomeBinding, wire: bytes, *, action_trust: TrustedActionKeys, observer_key: Ed25519PrivateKey,
    protected_targets: ProtectedTargets, expected_fixture_digest: str, fixture_digest_before: str,
    fixture_digest_after: str,
    started: datetime, completed: datetime, stdout: bytes, stderr: bytes, returncode: int,
) -> bytes:
    """Sign only direct capture from the operator-controlled observer process.

    The supervisor must supply its own timestamps, digests and scanner capture.
    Agent-submitted output must never be passed to this function.
    """
    try:
        if (type(binding) is not OutcomeBinding or binding.outcome is not OutcomeCode.POSTCONDITION_VERIFIED
                or type(action_trust) is not TrustedActionKeys or not isinstance(observer_key, Ed25519PrivateKey)
                or type(protected_targets) is not ProtectedTargets):
            raise ValueError
        identity = binding.identity
        observer_fingerprint = sha256(observer_key.public_key().public_bytes_raw()).hexdigest()
        if (type(identity) is not AttemptIdentity or action_trust.get(observer_fingerprint) is not None
                or type(expected_fixture_digest) is not str or not _DIGEST.fullmatch(expected_fixture_digest)
                or fixture_digest_before != expected_fixture_digest or fixture_digest_after != expected_fixture_digest
                or not _inside_authorization(binding, started, completed)):
            raise ValueError
        command = verify_action_envelope(
            wire, trusted_keys=action_trust, expected_device_id=identity.device_id,
            expected_credential_id=identity.credential_id, now=started, protected_targets=protected_targets,
        )
        if ((command.action_id, command.attempt_id) != (identity.action_id, identity.attempt_id)
                or (command.issued_at, command.expires_at) != (binding.dispatched_at, binding.authorization_expires_at)
                or sha256(wire).hexdigest() != binding.authorization_digest
                or command.action.action_type is not ActionType.SCAN_ENDPOINT
                or command.action.mode is not AuthorizationMode.MANUAL
                or command.action.parameters != ScanParameters(profile="pilot-file")
                or not _observed_clean_file(stdout, stderr, returncode)):
            raise ValueError
    except (AttributeError, OverflowError, TypeError, ValueError):
        raise ValueError("independent pilot scan completion was not established") from None
    observation = _observation(binding, expected_fixture_digest, started, completed)
    signature = observer_key.sign(RECEIPT_DOMAIN + _canonical_json(observation))
    return _canonical_json({"observation": observation, "signature": _encode_base64url(signature)})


class LabClamAVVerifier:
    """Use a pinned observer key. Agent acknowledgements and scanner exit claims confer no trust."""

    def __init__(self, trust: TrustedActionKeys, key_id: str, action_id: UUID, device_id: UUID, credential_id: UUID,
                 fixture_digest: str, read_receipt: Callable[[UUID], bytes | None], *, clock=_now, live=False):
        self._key = trust.get(key_id) if type(trust) is TrustedActionKeys and type(key_id) is str else None
        if (self._key is None or any(type(item) is not UUID or not item.int for item in (action_id, device_id, credential_id))
                or type(fixture_digest) is not str or not _DIGEST.fullmatch(fixture_digest)
                or not callable(read_receipt) or not callable(clock)
                or type(live) is not bool or (live and fixture_digest != PILOT_FIXTURE_DIGEST)):
            raise ValueError("invalid lab ClamAV verifier configuration")
        self._action = action_id
        self._device = device_id
        self._credential = credential_id
        self._fixture = fixture_digest
        self._read = read_receipt
        self._clock = clock
        self._live = live

    def __call__(self, binding: OutcomeBinding) -> OutcomeCode | None:
        return self._verify(binding, self._clock)

    def verify_at(self, binding: OutcomeBinding, now: datetime) -> OutcomeCode | None:
        return self._verify(binding, lambda: now)

    def _verify(self, binding: OutcomeBinding, clock: Callable[[], datetime]) -> OutcomeCode | None:
        if type(binding) is not OutcomeBinding or binding.outcome is not OutcomeCode.POSTCONDITION_VERIFIED:
            return None
        identity = binding.identity
        if (type(identity) is not AttemptIdentity or type(binding.authorization_digest) is not str
                or not _DIGEST.fullmatch(binding.authorization_digest)
                or (identity.action_id, identity.device_id, identity.credential_id)
                != (self._action, self._device, self._credential)):
            return None
        try:
            wire = self._read(identity.attempt_id)
            limit = MAX_LIVE_RECEIPT if self._live else _MAX_RECEIPT_BYTES
            if type(wire) is not bytes or not 0 < len(wire) <= limit:
                return None
            receipt = json.loads(wire, object_pairs_hook=_unique_object)
            if type(receipt) is not dict or receipt.keys() != {"observation", "signature"}:
                return None
            observation = receipt["observation"]
            if type(observation) is not dict or _canonical_json(receipt) != wire:
                return None
            domain = LIVE_RECEIPT_DOMAIN if self._live else RECEIPT_DOMAIN
            self._key.verify(_decode_base64url(receipt["signature"], 64), domain + _canonical_json(observation))
            started = _parse_time(observation["started_at"])
            completed = _parse_time(observation["completed_at"])
            now = _utc(clock())
            if (not _inside_authorization(binding, started, completed)
                    or not timedelta(0) <= now - completed <= _MAX_RECEIPT_AGE):
                return None
            expected = _observation(binding, self._fixture, started, completed)
            if self._live:
                # The observer only knows the signed command. The service independently
                # checks the authoritative owner and requires start after acknowledgement.
                del expected["owner_id"], expected["acknowledged_at"]
            return binding.outcome if observation == expected else None
        except (InvalidSignature, KeyError, OSError, OverflowError, RecursionError, TypeError, ValueError):
            return None


class LabScanExecutionService(ResponseExecutionService):
    """Lab composition for the existing result route, with no default verifier."""

    requires_defender_timing = False
    _disposable_scope = None
    _primary_completion_signer = None

    def __init__(self, verifier: LabClamAVVerifier | LabDefenderVerifier | ProcessExitVerifier | RestrictionVerifier, **kwargs):
        if type(verifier) not in (LabClamAVVerifier, LabDefenderVerifier, ProcessExitVerifier, RestrictionVerifier):
            raise ValueError("a pinned lab outcome verifier is required")
        super().__init__(outcome_verifier=verifier, **kwargs)

    def agent_attempt_identity(self, action_id, attempt_id, principal):
        if self._disposable_scope is not None:
            self._disposable_scope.require_identity(action_id, principal)
        return super().agent_attempt_identity(action_id, attempt_id, principal)

    def _bound_device(self, repo, identity, *, exclusive=False):
        device = super()._bound_device(repo, identity, exclusive=exclusive)
        if self._disposable_scope is not None:
            self._disposable_scope.require_platform(device.platform)
        return device

    def _lock_attempt(self, repo, identity):
        if self._disposable_scope is not None:
            self._disposable_scope.require_identity(identity.action_id, identity)
        action, attempt = super()._lock_attempt(repo, identity)
        if self._disposable_scope is not None:
            self._disposable_scope.require_scan(action)
        if self.primary_completion_enabled and (
                (identity.action_id, identity.device_id, identity.credential_id) != self._primary_scope
                or action.action_type is not self._primary_action
                or action.authorization_mode is not AuthorizationMode.MANUAL):
            raise ResponseForbidden("attempt is outside the configured observer scope")
        return action, attempt

    @classmethod
    def live_pilot(cls, trust, key_id, action_id, device_id, credential_id, *, defender_fixture_digest=None,
                   defender_timing_signer=None, disposable_windows=False, **kwargs):
        receipt = ContextVar("pilot_scan_receipt", default=None)
        read = lambda _: receipt.get()
        if disposable_windows and (device_id in DISPOSABLE_SCAN_DENIED_DEVICES or defender_timing_signer is None
                                   or defender_fixture_digest != WINDOWS_PILOT_FIXTURE_DIGEST):
            raise ValueError("a fresh Defender scope requires the pinned fixture and authenticated timing")
        if device_id == WINDOWS_PILOT_DEVICE or disposable_windows:
            verifier_kwargs = {}
            if defender_timing_signer is not None:
                if type(defender_timing_signer) is not ActionSigningKey or defender_timing_signer.key_id == key_id:
                    raise ValueError("a distinct Defender timing signer is required")
                signer_pin = defender_timing_signer.key_id
                signer_public = _encode_base64url(defender_timing_signer._private_key.public_key().public_bytes_raw())
                verifier_kwargs = {"timing_trust": TrustedActionKeys({signer_pin: signer_public}), "timing_key_id": signer_pin}
            verifier = LabDefenderVerifier(trust, key_id, action_id, device_id, credential_id, defender_fixture_digest,
                                           read, **verifier_kwargs)
        else:
            if defender_fixture_digest is not None or defender_timing_signer is not None:
                raise ValueError("a Defender fixture is only valid for the Windows pilot device")
            verifier = LabClamAVVerifier(trust, key_id, action_id, device_id, credential_id, PILOT_FIXTURE_DIGEST,
                                        read, live=True)
        service = cls(verifier, **kwargs)
        service._live_receipt = receipt
        if defender_timing_signer is not None:
            service.requires_defender_timing = True
            service._timing_signer = defender_timing_signer
            service._timing_scope = (action_id, device_id, credential_id)
        return service

    @classmethod
    def live_process(cls, *, scope, authorization_trust, observer_trust, observer_key_id, read_envelope,
                     completion_signer=None, **kwargs):
        receipt = ContextVar("pilot_process_receipt", default=None)
        verifier = ProcessExitVerifier(scope=scope, authorization_trust=authorization_trust,
            observer_trust=observer_trust, observer_key_id=observer_key_id, read_envelope=read_envelope,
            read_receipt=lambda _: receipt.get())
        service = cls(verifier, **kwargs)
        service._live_receipt = receipt
        if completion_signer is not None:
            service._configure_primary_completion(ActionType.KILL_PROCESS, scope, completion_signer,
                                                  authorization_trust, observer_trust)
        return service

    @classmethod
    def live_restriction(cls, *, action_type, scope, authorization_trust, observer_trust, observer_key_id,
                         read_envelope, completion_signer, protected_start=False, **kwargs):
        """Explicit composition for one observed disposable account or domain primary action."""
        if type(action_type) is not ActionType or action_type not in RESTRICTION_PRIMARIES or type(protected_start) is not bool:
            raise ValueError("unsupported restriction action scope")
        receipt = ContextVar("pilot_restriction_receipt", default=None)
        verifier = RestrictionVerifier(scope=scope, authorization_trust=authorization_trust, observer_trust=observer_trust,
            observer_key_id=observer_key_id, read_envelope=read_envelope, read_receipt=lambda _: receipt.get())
        service = cls(verifier, **kwargs)
        service._live_receipt = receipt
        service._configure_primary_completion(action_type, scope, completion_signer, authorization_trust, observer_trust)
        service.requires_restriction_start = protected_start
        return service

    requires_restriction_start = False

    def acknowledge_restriction(self, identity, principal, nonce):
        if not self.requires_restriction_start or not valid_timing_nonce(nonce):
            raise ResponseForbidden("protected restriction start permit is unavailable")
        _require_identity(identity)
        _require_agent(identity, principal)
        with self._transaction() as (_, repo):
            policy = self._current_policy(repo)
            action, attempt = self._lock_attempt(repo, identity)
            device = self._bound_device(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            if (attempt.state not in {AttemptState.DISPATCHED, AttemptState.EXECUTING}
                    or attempt.authorization_expires_at is None or now >= attempt.authorization_expires_at):
                raise ResponseForbidden("restriction start is outside its original window")
            approval = self._require_execution_approval(repo, action)
            self._validate_execution_authority(repo, action, approval, device, policy)
            self._require_approval_time(action, approval, now)
            if attempt.state is AttemptState.DISPATCHED:
                attempt = self._transition(repo, action, attempt, ExecutionState.EXECUTING, Actor.AGENT_GATEWAY,
                                           "execution_acknowledged", now, acknowledged_at=now)
            binding = self._outcome_binding(attempt, OutcomeCode.POSTCONDITION_VERIFIED)
            signer = self._primary_completion_signer
            proof = signed_restriction_acknowledgement(DefenderAcknowledgement(
                identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id,
                binding.authorization_digest, binding.dispatched_at, binding.authorization_expires_at,
                binding.acknowledged_at, now, nonce, signer.key_id), signer)
        return attempt, proof

    def _configure_primary_completion(self, action_type, scope, signer, authorization_trust, observer_trust):
        if (type(signer) is not ActionSigningKey or authorization_trust.get(signer.key_id) is None
                or observer_trust.get(signer.key_id) is not None):
            raise ValueError("primary completion requires the pinned server signing identity")
        self._primary_completion_signer = signer
        self._primary_scope, self._primary_action = scope, action_type

    @property
    def primary_completion_enabled(self) -> bool:
        return self._primary_completion_signer is not None

    def finalize_observed_primary(self, identity, principal, wire: bytes, *, confirmation_only=False):
        """Commit independently verified evidence or read an exact committed confirmation."""
        _require_identity(identity)
        _require_agent(identity, principal)
        if (not self.primary_completion_enabled or type(confirmation_only) is not bool
                or type(wire) is not bytes or not 0 < len(wire) <= MAX_PRIMARY_OBSERVATION):
            raise ResponseForbidden("independent primary completion is unavailable")
        event = _PRIMARY_RECEIPT_AUDIT[self._primary_action]
        with self._transaction() as (_, repo):
            _, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            if attempt.state is AttemptState.SUCCEEDED:
                return self._committed_primary(repo, attempt, wire, event)
            if confirmation_only:
                raise ResponseConflict("no committed primary confirmation")

        outcome = OutcomeCode.POSTCONDITION_VERIFIED
        token = self._live_receipt.set(wire)
        try:
            verification = self.verify_reported_outcome(identity, principal, outcome)
        finally:
            self._live_receipt.reset(token)
        with self._transaction() as (_, repo):
            action, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            if attempt.state is AttemptState.SUCCEEDED:
                return self._committed_primary(repo, attempt, wire, event)
            now = repo.now()
            self._require_live(attempt, now)
            if (attempt.state is not AttemptState.EXECUTING
                    or verification.binding != self._outcome_binding(attempt, outcome)
                    or not verification.checked_at <= now < verification.expires_at):
                raise ResponseConflict("independent primary verification is no longer eligible")
            return self._commit_primary(repo, action, attempt, now, wire, self._primary_completion_signer, event)

    def acknowledge_with_timing(self, identity, principal, nonce):
        if (not self.requires_defender_timing or not valid_timing_nonce(nonce)
                or (identity.action_id, identity.device_id, identity.credential_id) != self._timing_scope):
            raise ResponseForbidden("independent timing acknowledgement unavailable")
        self.acknowledge(identity, principal)
        with self._transaction() as (_, repo):
            _, attempt = self._lock_attempt(repo, identity)
            self._bound_device(repo, identity)
            now = repo.now()
            self._require_live(attempt, now)
            if attempt.state is not AttemptState.EXECUTING:
                raise ResponseForbidden("attempt cannot obtain a timing acknowledgement")
            binding = self._outcome_binding(attempt, OutcomeCode.POSTCONDITION_VERIFIED)
            ack = DefenderAcknowledgement(identity.action_id, identity.attempt_id, identity.device_id,
                                          identity.credential_id, binding.authorization_digest, binding.dispatched_at,
                                          binding.authorization_expires_at, binding.acknowledged_at, now, nonce,
                                          self._timing_signer.key_id)
            try:
                proof = signed_acknowledgement(ack, self._timing_signer)
            except ValueError:
                raise ResponseForbidden("independent timing acknowledgement is stale") from None
        return attempt, proof

    def _verification_expiry(self, binding, lease_expires_at, now):
        expires = super()._verification_expiry(binding, lease_expires_at, now)
        if (self._disposable_scope is not None or self.requires_defender_timing
                or type(self._outcome_verifier) in (ProcessExitVerifier, RestrictionVerifier)):
            return min(expires, binding.authorization_expires_at)
        return expires

    def _evaluate_outcome_verifier(self, verifier, binding, now):
        if (self._disposable_scope is not None or self.requires_defender_timing
                or type(verifier) in (ProcessExitVerifier, RestrictionVerifier)):
            return verifier.verify_at(binding, now)
        return super()._evaluate_outcome_verifier(verifier, binding, now)

    def report_observed_outcome(self, identity, principal, outcome, wire: bytes):
        receipt = getattr(self, "_live_receipt", None)
        if (receipt is None or outcome is not OutcomeCode.POSTCONDITION_VERIFIED
                or type(wire) is not bytes or not 0 < len(wire) <= MAX_LIVE_RECEIPT):
            raise ResponseForbidden("independent pilot evidence is unavailable")
        token = receipt.set(wire)
        try:
            attempt = super().report_outcome(identity, principal, outcome)
            if attempt.state is AttemptState.SUCCEEDED:
                binding = self._outcome_binding(attempt, outcome)
                accepted = (self._outcome_verifier.verify_at(binding, attempt.completed_at)
                            if self._disposable_scope is not None else self._outcome_verifier(binding))
                if accepted is not outcome:
                    raise ResponseForbidden("independent pilot evidence does not match the completed attempt")
                return attempt
            return self._verify_if_executing(identity, principal, outcome, attempt)
        finally:
            receipt.reset(token)

    def report_outcome(self, identity, principal, outcome):
        attempt = super().report_outcome(identity, principal, outcome)
        return self._verify_if_executing(identity, principal, outcome, attempt)

    def _verify_if_executing(self, identity, principal, outcome, attempt):
        if outcome is not OutcomeCode.POSTCONDITION_VERIFIED or attempt.state is not AttemptState.EXECUTING:
            return attempt
        try:
            verification = self.verify_reported_outcome(identity, principal, outcome)
        except ResponseForbidden:
            return attempt
        return self.finalize_outcome(identity, principal, outcome, verification=verification)


@dataclass(frozen=True)
class _DisposableScanScope:
    action_id: UUID
    device_id: UUID
    credential_id: UUID
    approver_id: UUID
    platform: str

    def require_platform(self, platform):
        if self.platform != platform:
            raise ResponseForbidden("device platform does not match the disposable scan")

    def require_identity(self, action_id, identity):
        if (action_id, identity.device_id, identity.credential_id) != (self.action_id, self.device_id, self.credential_id):
            raise ResponseForbidden("action is outside the disposable scan scope")

    def require_scan(self, action):
        if (action.action_id, action.device_id, action.action_type, action.authorization_mode, action.parameters,
                action.target_key) != (self.action_id, self.device_id, ActionType.SCAN_ENDPOINT, AuthorizationMode.MANUAL,
                                       {"profile": "pilot-file"}, "scan:pilot-file"):
            raise ResponseForbidden("action is outside the disposable scan scope")


def configure_disposable_scan(app, *, observer_trust, observer_key_id, signing_key, authorization_trust,
                              signing_key_id, action_id, device_id, credential_id, approver_id, connect,
                              platform="linux"):
    """Explicitly compose one independently pinned scan on a disposable app and database."""
    from app.api.routes.response import get_response_service
    from app.api.routes.response_agents import get_agent_service, get_execution_service, get_poll_service, get_reversal_exchange

    if (any(type(value) is not UUID or not value.int for value in (action_id, device_id, credential_id, approver_id))
            or platform not in {"linux", "windows"} or device_id in DISPOSABLE_SCAN_DENIED_DEVICES
            or credential_id == LINUX_PILOT_CREDENTIAL
            or not callable(connect) or type(signing_key) is not ActionSigningKey
            or signing_key_id != signing_key.key_id or signing_key_id == _PILOT_SIGNING_PIN
            or type(authorization_trust) is not TrustedActionKeys or authorization_trust.get(signing_key_id) is None
            or authorization_trust.get(observer_key_id) is not None
            or type(observer_trust) is not TrustedActionKeys or observer_trust.get(signing_key_id) is not None
            or any(key in app.dependency_overrides
                   for key in (get_response_service, get_agent_service, get_poll_service, get_execution_service,
                               get_reversal_exchange))):
        raise ValueError("invalid disposable scan trust, scope or database configuration")
    windows = platform == "windows"
    _configure_scan_routes(app, observer_trust=observer_trust, observer_key_id=observer_key_id, signing_key=signing_key,
                           action_id=action_id, device_id=device_id, credential_id=credential_id,
                           disposable_scope=_DisposableScanScope(action_id, device_id, credential_id, approver_id, platform),
                           authenticated_defender_timing=windows,
                           defender_fixture_digest=WINDOWS_PILOT_FIXTURE_DIGEST if windows else None,
                           connect=connect)


def configure_disposable_linux_scan(app, **scope):
    return configure_disposable_scan(app, platform="linux", **scope)


def configure_live_scan_pilot(app, *, observer_trust, observer_key_id, signing_key, action_id, device_id, credential_id,
                              release_wire=None, release_trust=None, defender_fixture_digest=None,
                              authenticated_defender_timing=False, reconciliation_wire=None):
    """Explicit opt-in for the isolated lab application instance only."""
    if type(signing_key) is not ActionSigningKey or signing_key.key_id != _PILOT_SIGNING_PIN:
        raise ValueError("the pilot dispatch key must match the deployed trust pin")
    if (type(authenticated_defender_timing) is not bool
            or (authenticated_defender_timing and device_id != WINDOWS_PILOT_DEVICE)):
        raise ValueError("authenticated Defender timing requires the isolated Windows pilot")
    if observer_key_id == signing_key.key_id:
        raise ValueError("the observer and dispatch signer must use distinct keys")
    if device_id == WINDOWS_PILOT_DEVICE and (release_wire is not None or release_trust is not None
                                             or reconciliation_wire is not None):
        raise ValueError("Linux scan recovery grants cannot be used for the Windows pilot")
    if release_wire is not None and (
        type(release_wire) is not bytes or type(release_trust) is not TrustedActionKeys
        or release_trust.get(signing_key.key_id) is None or release_trust.get(observer_key_id) is not None
    ):
        raise ValueError("the successor grant requires separate dispatch signing trust")
    if reconciliation_wire is not None and (release_wire is not None or type(reconciliation_wire) is not bytes
            or not 0 < len(reconciliation_wire) <= 2048 or type(release_trust) is not TrustedActionKeys
            or release_trust.get(signing_key.key_id) is None or release_trust.get(observer_key_id) is not None):
        raise ValueError("the reconciled scan requires separate dispatch signing trust")
    _configure_scan_routes(app, observer_trust=observer_trust, observer_key_id=observer_key_id, signing_key=signing_key,
                           action_id=action_id, device_id=device_id, credential_id=credential_id, release_wire=release_wire,
                           release_trust=release_trust, defender_fixture_digest=defender_fixture_digest,
                           authenticated_defender_timing=authenticated_defender_timing, reconciliation_wire=reconciliation_wire)


def _configure_scan_routes(app, *, observer_trust, observer_key_id, signing_key, action_id, device_id, credential_id,
                           release_wire=None, release_trust=None, defender_fixture_digest=None,
                           authenticated_defender_timing=False, reconciliation_wire=None, disposable_scope=None,
                           connect=None):
    from app.api.routes.response_agents import get_agent_service, get_execution_service, get_poll_service, get_reversal_exchange

    from .agent_service import ResponseAgentService
    from .dispatch import ResponseDispatchService
    from .scan_recovery import admitted_predecessor, admitted_reconciled_predecessor
    from .service import ResponseService

    connections = {} if connect is None else {"connect": connect}

    class SingleScanDispatch(ResponseDispatchService):
        def _current_policy(self, repo, *, write=False):
            # Acquire the configured operator before the policy, action and device rows.
            if (disposable_scope is not None
                    and self._active_operator(repo, disposable_scope.approver_id) is not Actor.ADMINISTRATOR):
                raise ResponseForbidden("the disposable scan approver must be a current administrator")
            return super()._current_policy(repo, write=write)

        def _bound_device(self, repo, identity, *, exclusive=False):
            if disposable_scope is not None:
                disposable_scope.require_identity(action_id, identity)
            device = super()._bound_device(repo, identity, exclusive=exclusive)
            if disposable_scope is not None:
                disposable_scope.require_platform(device.platform)
            return device

        def dispatch(self, identity):
            if disposable_scope is not None:
                raise ResponseForbidden("disposable scan dispatch requires authenticated polling")
            return super().dispatch(identity)

        def _validate_execution_authority(self, repo, action, approval, device, policy):
            if disposable_scope is not None:
                disposable_scope.require_scan(action)
                approver = approval["actor_user_id"]
                if (approval["actor_type"] != "administrator" or type(action.requested_by) is not UUID
                        or not action.requested_by.int or approver == action.requested_by
                        or approver != disposable_scope.approver_id):
                    raise ResponseForbidden("a separate current administrator must approve the disposable scan")
            return super()._validate_execution_authority(repo, action, approval, device, policy)

        def _reconciled_predecessor(self, repo, identity, now):
            return admitted_reconciled_predecessor(repo, reconciliation_wire, release_trust,
                device_id=identity.device_id, credential_id=identity.credential_id, next_action=action_id,
                now=now, key_id=signing_key.key_id)

        def _poll_device_busy(self, repo, identity, now):
            if reconciliation_wire is not None:
                prior = self._reconciled_predecessor(repo, identity, now)
                return prior is None or repo.device_has_unresolved_except(identity.device_id, prior)
            if release_wire is None:
                return super()._poll_device_busy(repo, identity, now)
            prior = admitted_predecessor(repo, release_wire, release_trust, device_id=identity.device_id,
                                         credential_id=identity.credential_id, successor_id=action_id, now=now,
                                         key_id=signing_key.key_id)
            return prior is None or repo.device_has_unresolved_except(identity.device_id, prior)

        def _issue_on_poll(self, principal, candidate_id):
            if candidate_id != action_id or (principal.device_id, principal.credential_id) != (device_id, credential_id):
                raise ResponseForbidden("action is outside the approved scan pilot")
            return super()._issue_on_poll(principal, candidate_id)

        def _issue_locked(self, repo, action, attempt, now):
            if (action.action_id != action_id or action.device_id != device_id
                    or attempt.identity.credential_id != credential_id
                    or action.action_type is not ActionType.SCAN_ENDPOINT
                    or action.authorization_mode is not AuthorizationMode.MANUAL
                    or action.parameters != {"profile": "pilot-file"}):
                raise ResponseForbidden("action is outside the approved scan pilot")
            if reconciliation_wire is not None and self._reconciled_predecessor(repo, attempt.identity, now) is None:
                raise ResponseForbidden("audited scan reconciliation is unavailable")
            approval = self._require_execution_approval(repo, action)
            if approval["actor_type"] != "administrator":
                raise ResponseForbidden("the scan pilot requires recorded administrator approval")
            return super()._issue_locked(repo, action, attempt, now)

    service = LabScanExecutionService.live_pilot(observer_trust, observer_key_id, action_id, device_id, credential_id,
                                               defender_fixture_digest=defender_fixture_digest,
                                               defender_timing_signer=signing_key if authenticated_defender_timing else None,
                                               disposable_windows=disposable_scope is not None and disposable_scope.platform == "windows",
                                               **connections)
    service._disposable_scope = disposable_scope
    app.dependency_overrides[get_execution_service] = lambda: service
    app.dependency_overrides[get_poll_service] = lambda: SingleScanDispatch(signing_key=signing_key, **connections)
    if disposable_scope is not None:
        from app.api.routes.response import get_response_service

        app.dependency_overrides[get_agent_service] = lambda: ResponseAgentService(connect=connect)
        app.dependency_overrides[get_response_service] = lambda: ResponseService(connect=connect)
        app.dependency_overrides[get_reversal_exchange] = lambda: None
