"""Independent path evidence and narrowly scoped native isolation for lab hosts."""

from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from uuid import UUID

from cryptography.exceptions import InvalidSignature

from app.response.action_protocol import (
    TrustedActionKeys, _canonical_json, _encode_base64url, _is_digest, _parse_time, _utc, _wire_time, _wire_uuid,
)
from app.response.action_signing_keys import ActionSigningKey
from app.response.restriction_evidence import RestrictionReadback
from app.response.reversal_protocol import _read_signed

from .host_isolation_native import (
    IsolationError, IsolationInterfaces, add_isolation_plan, isolation_inventory, read_isolation_inventory,
    read_isolation_routes, submit_isolation_plan,
)
from .timing import TimeBounds


_PATH_DOMAIN = b"IntelSOC:isolation-path-witness:v1\x00"
_FRESH = timedelta(seconds=5)
_REACHABLE = ("delivered",) * 4
_ISOLATED = ("owned_drop",) * 4


@dataclass(frozen=True)
class IsolationPathObservation:
    """A separate test peer measures IPv4 and IPv6 in both data directions."""

    action_id: UUID
    scope_digest: str
    observed_at: datetime
    management: bool
    recovery: bool
    data: tuple[str, str, str, str]

    def payload(self, key_id):
        if (not _is_digest(self.scope_digest) or type(self.management) is not bool or type(self.recovery) is not bool
                or type(self.data) is not tuple or len(self.data) != 4
                or any(value not in {"delivered", "owned_drop", "unknown"} for value in self.data)):
            raise IsolationError("invalid independent isolation path observation")
        return {"key_id": key_id, "action": _wire_uuid(self.action_id), "scope": self.scope_digest,
                "at": _wire_time(self.observed_at), "management": self.management, "recovery": self.recovery,
                "data": list(self.data)}


def sign_isolation_path_observation(observed, key):
    """Serialize independently measured paths under a separate witness identity."""
    if type(observed) is not IsolationPathObservation or type(key) is not ActionSigningKey:
        raise IsolationError("invalid isolation witness")
    payload = observed.payload(key.key_id)
    signature = key._private_key.sign(_PATH_DOMAIN + _canonical_json(payload))
    return _canonical_json({"payload": payload, "signature": _encode_base64url(signature)})


class NativeHostIsolation:
    """Block only the configured disposable data interface. Keep recovery interfaces separate."""

    def __init__(self, *, platform, interfaces, timing, witness, witness_trust, witness_key_id,
                 read_routes=read_isolation_routes, read_inventory=read_isolation_inventory, submit=submit_isolation_plan):
        if (platform not in {"windows", "linux"} or type(interfaces) is not IsolationInterfaces
                or type(witness_trust) is not TrustedActionKeys or witness_trust.get(witness_key_id) is None
                or not all(callable(value) for value in (timing, witness, read_routes, read_inventory, submit))):
            raise IsolationError("invalid protected host isolation configuration")
        self.platform, self.interfaces = platform, interfaces
        self._timing, self._witness = timing, witness
        self.witness_key_id, self._trust = witness_key_id, witness_trust
        self._routes, self._inventory, self._submit = read_routes, read_inventory, submit
        self.scope_digest = sha256(_canonical_json({"platform": platform, **asdict(interfaces)})).hexdigest()

    def _native(self, action_id):
        return isolation_inventory(self.platform, action_id, self.interfaces, self._inventory(self.platform, action_id))

    def _read_paths(self, action_id):
        try:
            raw = self._witness(action_id, self.scope_digest)
            if type(raw) is not bytes or not 0 < len(raw) <= 1200:
                raise ValueError
            seen = _read_signed(raw, self._trust, _PATH_DOMAIN)
            bounds = self._timing()
            at = _parse_time(seen["at"])
            observed = IsolationPathObservation(action_id, self.scope_digest, at, seen["management"], seen["recovery"],
                                                tuple(seen["data"]))
            if (seen != observed.payload(self.witness_key_id) or type(bounds) is not TimeBounds
                    or not _utc(bounds.latest) - _FRESH <= at <= _utc(bounds.latest)
                    or not self._routes(self.platform, self.interfaces).matches(self.interfaces)
                    or not observed.management or not observed.recovery):
                raise ValueError
            return observed
        except (AttributeError, InvalidSignature, KeyError, OSError, RecursionError, TypeError, ValueError):
            raise IsolationError("independent management or recovery path is unproven") from None

    def observation(self, action_id, *, restricted):
        """Correlate native inventory with protected paths and positive traffic observations."""
        active, removal = self._native(action_id)
        observed = self._read_paths(action_id)
        if (active is not restricted or (removal is not None) is not restricted
                or observed.data != (_ISOLATED if restricted else _REACHABLE)):
            raise IsolationError("independent data-path isolation or restoration is unproven")
        return observed

    def ready_to_isolate(self, action_id):
        self.observation(action_id, restricted=False)

    def paths_survive(self, action_id):
        self._read_paths(action_id)

    def change(self, action_id, *, restricted, before_mutation=None):
        if restricted is True:
            if not callable(before_mutation):
                raise IsolationError("a protected native start check is required")
            self.ready_to_isolate(action_id)
            plan = add_isolation_plan(self.platform, action_id, self.interfaces)
            before_mutation()
            self._submit(self.platform, plan)
            if not self._native(action_id)[0]:
                raise IsolationError("native isolation is incomplete")
            return
        if restricted is not False:
            raise IsolationError("invalid isolation transition")
        _, removal = self._native(action_id)
        if removal is not None:
            if before_mutation is not None:
                before_mutation()
            self._submit(self.platform, removal)
        if self._native(action_id)[1] is not None:
            raise IsolationError("owned native isolation remains")

    def restricted(self, action_id) -> bool:
        """Treat an exact partial Windows change as a recovery obligation."""
        return self._native(action_id)[1] is not None

    def effect_digest(self, signed, authorization_digest):
        return sha256(_canonical_json({"action": str(signed.action_id), "attempt": str(signed.attempt_id),
            "authorization": authorization_digest, "scope": self.scope_digest})).hexdigest()

    def readback(self, signed, wire):
        state = self.restricted(signed.action_id)
        seen = self.observation(signed.action_id, restricted=state)
        return RestrictionReadback(seen.observed_at, signed.action.target_key, state,
            sha256(_canonical_json([self.scope_digest, state])).hexdigest(), self.scope_digest,
            self.effect_digest(signed, sha256(wire).hexdigest()) if state else None,
            signed.attempt_id if state else None)
