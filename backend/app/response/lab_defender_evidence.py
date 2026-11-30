"""Backend verification for detached Windows Defender pilot receipts."""

from datetime import datetime, timedelta, timezone
import json
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from .action_protocol import (
    TrustedActionKeys, _canonical_json, _decode_base64url, _is_digest, _parse_time, _parse_uuid, _unique_object, _utc,
)
from .execution import OutcomeBinding
from .execution_persistence import AttemptIdentity, OutcomeCode
from .defender_timing import DefenderAcknowledgement, verify_ack_signature
from .lab_defender_receipt import _DOMAIN, _TIMED_DOMAIN, _observation
from .lab_scan_receipt import MAX_LIVE_RECEIPT


_MAX_RECEIPT_AGE = timedelta(seconds=30)


class LabDefenderVerifier:
    """Accept only the pinned observer receipt for the selected Windows pilot action."""

    def __init__(self, trust, key_id, action_id, device_id, credential_id, fixture_digest, read_receipt, *, clock=None,
                 timing_trust=None, timing_key_id=None):
        self._key = trust.get(key_id) if type(trust) is TrustedActionKeys and type(key_id) is str else None
        if (self._key is None or any(type(item) is not UUID or not item.int for item in (action_id, device_id, credential_id))
                or not _is_digest(fixture_digest) or not callable(read_receipt)
                or (clock is not None and not callable(clock))
                or (timing_trust is None) != (timing_key_id is None)
                or (timing_trust is not None and (type(timing_trust) is not TrustedActionKeys
                                                 or timing_key_id == key_id or timing_trust.get(timing_key_id) is None))):
            raise ValueError("invalid lab Defender verifier configuration")
        self._scope = (action_id, device_id, credential_id)
        self._fixture = fixture_digest
        self._read_receipt = read_receipt
        self._clock = clock if clock is not None else lambda: datetime.now(timezone.utc)
        self._timing_trust = timing_trust
        self._timing_key_id = timing_key_id

    def __call__(self, binding: OutcomeBinding) -> OutcomeCode | None:
        return self.verify_at(binding, self._clock())

    def verify_at(self, binding: OutcomeBinding, now: datetime) -> OutcomeCode | None:
        if type(binding) is not OutcomeBinding or binding.outcome is not OutcomeCode.POSTCONDITION_VERIFIED:
            return None
        identity = binding.identity
        if (type(identity) is not AttemptIdentity or not _is_digest(binding.authorization_digest)
                or (identity.action_id, identity.device_id, identity.credential_id) != self._scope):
            return None
        try:
            wire = self._read_receipt(identity.attempt_id)
            if type(wire) is not bytes or not 0 < len(wire) <= MAX_LIVE_RECEIPT:
                return None
            body = json.loads(wire, object_pairs_hook=_unique_object)
            if type(body) is not dict or body.keys() != {"observation", "signature"} or wire != _canonical_json(body):
                return None
            observation = body["observation"]
            timed = self._timing_trust is not None
            self._key.verify(_decode_base64url(body["signature"], 64),
                             (_TIMED_DOMAIN if timed else _DOMAIN) + _canonical_json(observation))
            started, completed = _parse_time(observation["started_at"]), _parse_time(observation["completed_at"])
            now = _utc(now)
            if (not _utc(binding.dispatched_at) <= _utc(binding.acknowledged_at) <= started < completed
                    < _utc(binding.authorization_expires_at)
                    or completed > now or now - (started if timed else completed) > _MAX_RECEIPT_AGE):
                return None
            expected = _observation(identity.action_id, identity.attempt_id, identity.device_id, identity.credential_id,
                                    binding.authorization_digest, binding.dispatched_at, binding.authorization_expires_at,
                                    started, completed, self._fixture, _parse_uuid(observation["scan_id"]))
            if timed:
                timing = observation["timing"]
                if type(timing) is not dict or timing.keys() != {"nonce", "key_id", "sampled_at", "signature"}:
                    return None
                sampled = _parse_time(timing["sampled_at"])
                if timing["key_id"] != self._timing_key_id or sampled > completed:
                    return None
                ack = DefenderAcknowledgement(identity.action_id, identity.attempt_id, identity.device_id,
                                              identity.credential_id, binding.authorization_digest, binding.dispatched_at,
                                              binding.authorization_expires_at, binding.acknowledged_at, sampled,
                                              timing["nonce"], timing["key_id"])
                verify_ack_signature(ack, timing["signature"], self._timing_trust)
                expected["timing"] = timing
            return binding.outcome if observation == expected else None
        except (InvalidSignature, KeyError, OSError, OverflowError, RecursionError, TypeError, ValueError):
            return None
