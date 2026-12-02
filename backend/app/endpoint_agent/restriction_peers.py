"""Separate actuator and observer providers for disposable account and domain fixtures."""

from asyncio import to_thread, wait_for
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
import logging
import os
from threading import Lock
from time import sleep
from uuid import UUID

from app.response.action_protocol import (
    MAX_ENVELOPE_BYTES, TrustedActionKeys, _canonical_json, _is_digest, _unique_object, _utc, _wire_time,
    verify_action_envelope,
)
from app.response.action_signing_keys import ActionSigningKey
from app.response.defender_timing import MAX_TIMED_ACK_BYTES, parse_signed_restriction_acknowledgement
from app.response.domain import ActionType, ProtectedTargets
from app.response.primary_completion import MAX_PRIMARY_OBSERVATION
from app.response.restriction_evidence import (
    RESTRICTION_PRIMARIES, RestrictionReadback, _authorization, _original_restriction,
    observe_restriction_ownership, observe_restriction_restoration, sign_restriction_baseline,
    sign_restriction_outcome, verify_restriction_baseline,
)
from app.response.reversal_protocol import domain_effect_digest, read_reversal_authorization, verify_reversal_ownership

from .ip_block_ledger import NativeIPLedger, NativeIPLedgerError
from .journal import ClaimedInstruction, _check_file, _journal_path
from .managed_peers import ProtectedPeerAdapter, ProtectedPeerError, _DONE, _READY, _REQUEST_LIMIT
from .native_account import NativeAccountError, NativeTestAccount
from .native_domain import NativeDomainError, NativeTestDomain
from .native_restrictions import NativeRestrictionError, NativeTestRestrictions, restriction_fixture
from .protected_storage import verify_windows_private_storage
from .timing import TimeBounds, TimingTracker, execution_window_wait


_REVERSALS = {ActionType.UNLOCK_USER, ActionType.UNSINKHOLE_DOMAIN}
_FRESH = timedelta(seconds=3)
_NATIVE_BUDGET = timedelta(seconds=6)
log = logging.getLogger(__name__)


def _request(operation, wire, *, permit=None, proof=None):
    if (type(wire) is not bytes or not wire.isascii() or not 0 < len(wire) <= MAX_ENVELOPE_BYTES
            or permit is not None and (type(permit) is not str or not permit.isascii() or not 0 < len(permit) <= MAX_TIMED_ACK_BYTES)
            or proof is not None and (type(proof) is not bytes or not proof.isascii() or not 0 < len(proof) <= MAX_PRIMARY_OBSERVATION)):
        raise ProtectedPeerError("invalid protected restriction request")
    raw = _canonical_json({"operation": operation, "authorization": wire.decode("ascii"), "permit": permit,
                           "proof": None if proof is None else proof.decode("ascii")})
    if len(raw) > _REQUEST_LIMIT:
        raise ProtectedPeerError("protected restriction request exceeds its limit")
    return raw


def _bounds(timing):
    value = timing()
    if type(value) is not TimeBounds or _utc(value.earliest) > _utc(value.latest):
        raise ProtectedPeerError("protected restriction timing unavailable")
    return value


def _fresh(snapshot, latest):
    return latest - _FRESH <= _utc(snapshot.captured_at) <= latest


def _reversal(wire, trust, identity, timing, *, offer=False):
    binding = read_reversal_authorization(wire, trust, offer=offer)
    if ((binding.action.device_id, binding.credential_id, binding.journal_id) != identity
            or binding.action.action_type not in _REVERSALS
            or not _bounds(timing).fits_window(binding.issued_at, binding.expires_at)):
        raise ProtectedPeerError("restriction reversal is outside its signed scope or window")
    return binding


class ProtectedRestrictionActuator:
    """The privileged peer owns only its ledger and exact fixture operations."""

    role = "actuator"

    def __init__(self, *, device, credential, journal, trust, observer_trust, observer_key_id, ledger, timing,
                 start_clock, readiness, account=None, domain=None, account_readback=None, enabled=False):
        if (any(type(value) is not UUID or not value.int for value in (device, credential, journal))
                or type(trust) is not TrustedActionKeys or type(observer_trust) is not TrustedActionKeys
                or not _is_digest(observer_key_id) or observer_trust.get(observer_key_id) is None
                or trust.get(observer_key_id) is not None or type(ledger) is not NativeIPLedger
                or not ledger.matches(device, journal) or type(start_clock) is not TimingTracker
                or not callable(readiness) or not callable(timing) or type(enabled) is not bool
                or (account is None) == (domain is None)
                or account is not None and (type(account) is not NativeTestAccount or not callable(account_readback))
                or domain is not None and (type(domain) is not NativeTestDomain or account_readback is not None)):
            raise ValueError("invalid protected restriction actuator configuration")
        self._identity, self._trust, self._ledger = (device, credential, journal), trust, ledger
        self._observer = {"observer_trust": observer_trust, "observer_key_id": observer_key_id}
        self._timing, self._start_clock, self._ready, self._enabled = timing, start_clock, readiness, enabled
        self._account, self._domain, self._read_account = account, domain, account_readback
        self._challenge, self._lock = None, Lock()

    def ready(self):
        self._ledger.check_managed_storage()
        return self._enabled and self._ready() is True and _bounds(self._timing) is not None

    def begin(self):
        if not self._enabled:
            raise ProtectedPeerError("protected restriction actuator is disabled")
        with self._lock:
            if self._challenge is not None:
                self._start_clock.fail(self._challenge)
            self._challenge = self._start_clock.begin(self._identity[1])
            return self._challenge.nonce.encode("ascii")

    def _primary(self, wire, permit):
        ack = parse_signed_restriction_acknowledgement(permit, self._trust)
        signed = _authorization(ack, wire, self._trust)
        if signed.action.device_id != self._identity[0]:
            raise ProtectedPeerError("protected restriction targets a different device")
        return ack, signed, restriction_fixture(signed.action, self._account, self._domain)

    @staticmethod
    def _restricted(fixture, action_id):
        return fixture.restricted(action_id) if type(fixture) is NativeTestDomain else fixture.restricted()

    def _ownership(self, signed, fixture, wire):
        if not self._restricted(fixture, signed.action_id):
            return None
        if type(fixture) is NativeTestDomain:
            return domain_effect_digest(signed, sha256(wire).hexdigest())
        current = self._read_account(signed)
        latest = _bounds(self._timing).latest
        if (type(current) is not RestrictionReadback or current.target_key != signed.action.target_key
                or current.owner_attempt_id != signed.attempt_id or not _fresh(current, latest)):
            raise ProtectedPeerError("protected account change generation is unproven")
        current.payload(signed.action.action_type)
        return current.owned_effect_digest

    def apply(self, wire, permit, baseline_proof):
        if not self._enabled:
            raise ProtectedPeerError("protected restriction actuator is disabled")
        with self._lock:
            challenge, self._challenge = self._challenge, None
            if challenge is None:
                raise ProtectedPeerError("protected restriction start challenge is unavailable")
            try:
                ack, signed, fixture = self._primary(wire, permit)
                if ack.credential_id != self._identity[1] or ack.nonce != challenge.nonce:
                    raise ValueError
                before = verify_restriction_baseline(baseline_proof, signed, wire, **self._observer)
                if not timedelta(0) < ack.acknowledged_at - before.captured_at <= _FRESH:
                    raise ValueError
                self._start_clock.receive(challenge, ack.nonce, _utc(ack.sampled_at).isoformat(timespec="microseconds"))
            except (OSError, ValueError, ProtectedPeerError):
                self._start_clock.fail(challenge)
                raise ProtectedPeerError("protected restriction authorization or baseline did not verify") from None
            expiry = signed.issued_at + timedelta(seconds=signed.action.duration_seconds)
            cutoff = min(expiry, ack.expires_at)
            delay = execution_window_wait(self._start_clock.bounds(), ack.acknowledged_at, cutoff, budget=_NATIVE_BUDGET)
            if delay:
                sleep(delay)
            if self._restricted(fixture, signed.action_id):
                raise ProtectedPeerError("restriction would overwrite an existing native state")
            if not _bounds(self._start_clock.bounds).fits_window(ack.acknowledged_at, cutoff, budget=_NATIVE_BUDGET):
                raise ProtectedPeerError("restriction start window elapsed")
            if not self._ledger.arm(attempt=signed.attempt_id, action=signed.action_id, target=signed.action.target_key,
                                    expires=expiry, wire=wire, permit=permit):
                raise ProtectedPeerError("protected restriction is already claimed")
            if not _bounds(self._start_clock.bounds).fits_window(ack.acknowledged_at, cutoff, budget=_NATIVE_BUDGET):
                raise ProtectedPeerError("restriction start window elapsed after claim")
            NativeTestRestrictions._change(fixture, signed.action_id, restricted=True)

    def _record(self, record):
        _, signed, fixture = self._primary(record.authorization, record.permit)
        expiry = signed.issued_at + timedelta(seconds=signed.action.duration_seconds)
        if (record.attempt, record.action, record.target, record.expires) != (
                str(signed.attempt_id), str(signed.action_id), signed.action.target_key, _wire_time(expiry)):
            raise ProtectedPeerError("protected restriction ledger scope changed")
        return signed, fixture, expiry

    def restore(self, wire, proof):
        if not self._enabled:
            raise ProtectedPeerError("protected restriction actuator is disabled")
        with self._lock:
            grant = _reversal(wire, self._trust, self._identity, self._timing)
            checked = verify_reversal_ownership(proof, binding=grant, trusted=self._observer["observer_trust"],
                                                observer_key_id=self._observer["observer_key_id"])
            now = _bounds(self._timing).latest
            record = self._ledger.mitigation(grant.original_action_id)
            if record is None or not max(grant.acknowledged_at, now - _FRESH) <= checked <= now:
                raise ProtectedPeerError("current reversal ownership is unavailable")
            signed, fixture, _ = self._record(record)
            effect = self._ownership(signed, fixture, record.authorization)
            grant.match_original(signed, record.authorization, effect)
            if not _bounds(self._timing).fits_window(grant.issued_at, grant.expires_at, budget=_NATIVE_BUDGET):
                raise ProtectedPeerError("restriction reversal window elapsed")
            if not self._ledger.consume_reversal(grant.reversal_attempt_id, grant.original_action_id, record.authorization):
                raise ProtectedPeerError("restriction reversal is already claimed")
            if (self._ownership(signed, fixture, record.authorization) != effect
                    or not _bounds(self._timing).fits_window(grant.issued_at, grant.expires_at, budget=_NATIVE_BUDGET)):
                raise ProtectedPeerError("restriction reversal window elapsed after claim")
            NativeTestRestrictions._change(fixture, signed.action_id, restricted=False)
            if not self._ledger.mark_restored(signed.action_id):
                raise ProtectedPeerError("restriction reversal needs reconciliation")

    def restore_due(self):
        if not self.ready():
            return 0

        def restore(record, *, claim_cleanup):
            try:
                signed, fixture, expiry = self._record(record)
                if _bounds(self._timing).earliest < expiry:
                    return False
                owned = self._ownership(signed, fixture, record.authorization)
                if owned is None:
                    return True  # No owned effect is present. This does not report an execution outcome.
                if _bounds(self._timing).earliest < expiry or not claim_cleanup():
                    return False
                if self._ownership(signed, fixture, record.authorization) != owned or _bounds(self._timing).earliest < expiry:
                    return False
                NativeTestRestrictions._change(fixture, signed.action_id, restricted=False)
                return not self._restricted(fixture, signed.action_id)
            except (ProtectedPeerError, NativeRestrictionError, NativeAccountError, NativeDomainError, OSError, ValueError):
                log.warning("Protected restriction expiry requires reconciliation")
                return False

        with self._lock:
            return self._ledger.restore_due(_bounds(self._timing).earliest, restore)

    async def supervise_expiry(self, stop):
        while not stop.is_set():
            try:
                await to_thread(self.restore_due)
            except (ProtectedPeerError, NativeIPLedgerError, OSError, ValueError):
                log.warning("Protected restriction expiry unavailable")
            try:
                await wait_for(stop.wait(), timeout=5)
            except TimeoutError:
                continue


@dataclass(frozen=True)
class CommittedRestriction:
    authorization: bytes
    permit: str
    receipt: bytes
    completion: bytes
    completed_at: datetime


class ProtectedRestrictionObserver:
    """The read-only peer owns the signer and obtains its own native observations."""

    role = "observer"

    def __init__(self, *, device, credential, journal, trust, key, observer_trust, key_path, timing, capture, read_committed,
                 readiness, account=None, domain=None, enabled=False):
        if (any(type(value) is not UUID or not value.int for value in (device, credential, journal))
                or type(trust) is not TrustedActionKeys or type(observer_trust) is not TrustedActionKeys
                or type(key) is not ActionSigningKey or observer_trust.get(key.key_id) is None or trust.get(key.key_id) is not None
                or (account is None) == (domain is None) or account is not None and type(account) is not NativeTestAccount
                or domain is not None and type(domain) is not NativeTestDomain
                or not all(callable(fn) for fn in (timing, capture, read_committed, readiness)) or type(enabled) is not bool):
            raise ValueError("invalid protected restriction observer configuration")
        self._identity, self._trust, self._path = (device, credential, journal), trust, key_path
        self._key, self._observer_trust, self._enabled = key, observer_trust, enabled
        self._timing, self._capture, self._read_committed, self._ready = timing, capture, read_committed, readiness
        self._account, self._domain = account, domain

    def ready(self):
        path = _journal_path(self._path)
        _check_file(path)
        if os.name == "nt":
            verify_windows_private_storage(path.parent, directory=True)
            verify_windows_private_storage(path)
        return self._enabled and self._ready() is True and _bounds(self._timing) is not None

    def _read(self, signed):
        restriction_fixture(signed.action, self._account, self._domain)
        current = self._capture(signed)
        if type(current) is not RestrictionReadback or not _fresh(current, _bounds(self._timing).latest):
            raise ProtectedPeerError("independent restriction readback is unavailable or stale")
        return current

    def baseline(self, wire):
        now = _bounds(self._timing)
        signed = verify_action_envelope(wire, trusted_keys=self._trust, expected_device_id=self._identity[0],
            expected_credential_id=self._identity[1], now=now.latest, protected_targets=ProtectedTargets())
        if signed.action.action_type not in RESTRICTION_PRIMARIES or not now.fits_window(signed.issued_at, signed.expires_at):
            raise ProtectedPeerError("restriction baseline is outside its authorization window")
        return sign_restriction_baseline(signed, wire, self._read(signed), self._key)

    def observe(self, wire, permit, proof):
        ack = parse_signed_restriction_acknowledgement(permit, self._trust)
        signed = _authorization(ack, wire, self._trust)
        if ((ack.device_id, ack.credential_id) != self._identity[:2]
                or not _bounds(self._timing).fits_window(ack.acknowledged_at, ack.expires_at)):
            raise ProtectedPeerError("independent restriction observation is outside its window")
        before = verify_restriction_baseline(proof, signed, wire, observer_trust=self._observer_trust,
                                             observer_key_id=self._key.key_id)
        after = self._read(signed)
        if not _bounds(self._timing).fits_window(ack.acknowledged_at, ack.expires_at):
            raise ProtectedPeerError("independent restriction observation expired")
        return sign_restriction_outcome(ack, wire, before, after, authorization_trust=self._trust, observer_key=self._key)

    def reversal(self, wire, *, offer=False, proof=None):
        binding = _reversal(wire, self._trust, self._identity, self._timing, offer=offer)
        record = self._read_committed(binding.original_action_id)
        if type(record) is not CommittedRestriction:
            raise ProtectedPeerError("committed primary evidence is unavailable")
        ack = parse_signed_restriction_acknowledgement(record.permit, self._trust)
        signed = _authorization(ack, record.authorization, self._trust)
        arguments = (ack, record.authorization, record.receipt, record.completion, record.completed_at)
        trust = {"authorization_trust": self._trust, "observer_trust": self._observer_trust, "observer_key": self._key}
        current = self._read(signed)
        now = _bounds(self._timing).latest
        if proof is None:
            return observe_restriction_ownership(binding, *arguments, current, now=now, **trust)
        checked = verify_reversal_ownership(proof, self._observer_trust, binding=binding, observer_key_id=self._key.key_id)
        _, _, applied = _original_restriction(binding, *arguments, **trust)
        before = replace(applied, captured_at=checked)
        return observe_restriction_restoration(wire, *arguments, before, current, now=now, **trust)


class RestrictionPeerHandler:
    """One allowlisted role on the existing UID/SID-authenticated transport."""

    def __init__(self, provider):
        if type(provider) not in (ProtectedRestrictionActuator, ProtectedRestrictionObserver):
            raise ValueError("invalid protected restriction provider")
        self._provider, self.role = provider, provider.role

    async def supervise_expiry(self, stop):
        await self._provider.supervise_expiry(stop)

    def __call__(self, raw):
        provider = self._provider
        if not provider.ready():
            raise ProtectedPeerError("protected restriction peer is disabled or unavailable")
        if raw == b"ready?":
            return _READY
        if raw == b"begin" and self.role == "actuator":
            return provider.begin()
        try:
            body = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object)
            op, auth, permit, proof = (body[name] for name in ("operation", "authorization", "permit", "proof"))
            wire = auth.encode("ascii")
            proof = None if proof is None else proof.encode("ascii")
            if raw != _request(op, wire, permit=permit, proof=proof):
                raise ValueError
            if self.role == "actuator":
                if op == "restrict" and permit is not None and proof is not None:
                    provider.apply(wire, permit, proof)
                    return _DONE
                if op == "restore" and permit is None and proof is not None:
                    provider.restore(wire, proof)
                    return _DONE
            elif op == "baseline" and permit is None and proof is None:
                return provider.baseline(wire)
            elif op == "observe" and permit is not None and proof is not None:
                return provider.observe(wire, permit, proof)
            elif permit is None and (op, proof is None) in {("ownership", True), ("before_restore", True), ("restored", False)}:
                return provider.reversal(wire, offer=op == "ownership", proof=proof)
        except (AttributeError, KeyError, NativeAccountError, NativeDomainError, RecursionError, TypeError, ValueError):
            raise ProtectedPeerError("protected restriction request or evidence rejected") from None
        raise ProtectedPeerError("operation is unavailable for the protected restriction role")


class RestrictionPeerAdapter(ProtectedPeerAdapter):
    """Run only exact signed operations through the existing managed peer clients."""

    async def baseline(self, wire):
        return await to_thread(self.observer.call, _request("baseline", wire), timeout=8)

    async def execute(self, claim, wire, permit, baseline):
        if type(claim) is not ClaimedInstruction or claim.digest != sha256(wire).hexdigest():
            raise ProtectedPeerError("restriction differs from the durable agent claim")
        if await to_thread(self.actuator.call, _request("restrict", wire, permit=permit, proof=baseline), timeout=15) != _DONE:
            raise ProtectedPeerError("protected restriction invocation did not complete")

    async def observe(self, wire, permit, baseline):
        return await to_thread(self.observer.call, _request("observe", wire, permit=permit, proof=baseline), timeout=12)

    async def inspect_ownership(self, _offer, wire):
        return await to_thread(self.observer.call, _request("ownership", wire), timeout=8)

    async def restore(self, claim, _grant, wire):
        if type(claim) is not ClaimedInstruction or claim.digest != sha256(wire).hexdigest():
            raise ProtectedPeerError("restoration differs from the durable agent claim")
        before = await to_thread(self.observer.call, _request("before_restore", wire), timeout=8)
        if await to_thread(self.actuator.call, _request("restore", wire, proof=before), timeout=15) != _DONE:
            raise ProtectedPeerError("protected restoration invocation did not complete")
        return before

    async def observe_restoration(self, _grant, wire, before):
        return await to_thread(self.observer.call, _request("restored", wire, proof=before), timeout=12)
