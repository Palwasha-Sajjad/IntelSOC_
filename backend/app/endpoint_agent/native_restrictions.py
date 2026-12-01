"""Apply one local account or domain change through existing journal claims."""

from hashlib import sha256
from threading import Lock
from uuid import UUID

from app.response.action_protocol import _canonical_json
from app.response.domain import AccountParameters, ActionType, AuthorizationMode, DomainParameters
from app.response.reversal_protocol import read_reversal_authorization

from .config import AgentError
from .journal import ClaimedInstruction, ExecutionJournal, JournalError, JournalState, LocalObservation
from .native_account import NativeAccountError, NativeTestAccount
from .native_domain import NativeDomainError, NativeTestDomain


class NativeRestrictionError(AgentError):
    """The exact fixture, claim or native restriction could not be established."""


class NativeTestRestrictions:
    """Native callbacks for a protected caller. Nothing registers these as capabilities."""

    def __init__(self, journal: ExecutionJournal, *, account: NativeTestAccount | None = None,
                 domain: NativeTestDomain | None = None):
        if (type(journal) is not ExecutionJournal or (account is None and domain is None)
                or (account is not None and type(account) is not NativeTestAccount)
                or (domain is not None and type(domain) is not NativeTestDomain)):
            raise ValueError("invalid native test restriction configuration")
        self._journal = journal
        self._account = account
        self._domain = domain
        self._lock = Lock()

    def _fixture(self, action):
        if action.mode is AuthorizationMode.MANUAL:
            parameters = action.parameters
            if (action.action_type in {ActionType.LOCK_USER, ActionType.UNLOCK_USER}
                    and type(parameters) is AccountParameters and self._account is not None
                    and parameters.account_id == self._account.account_id and parameters.restriction == "pilot-account"):
                return self._account
            if (action.action_type in {ActionType.SINKHOLE_DOMAIN, ActionType.UNSINKHOLE_DOMAIN}
                    and type(parameters) is DomainParameters and self._domain is not None
                    and parameters.domain == self._domain.domain and parameters.profile == "pilot-hosts"):
                return self._domain
        raise NativeRestrictionError("outside the configured native test fixture")

    @staticmethod
    def _change(fixture, action_id, *, restricted):
        try:
            if type(fixture) is NativeTestDomain:
                fixture.change(action_id, restricted=restricted)
            else:
                fixture.change(restricted=restricted)
        except (NativeAccountError, NativeDomainError, OSError, ValueError):
            raise NativeRestrictionError("native state change was not confirmed") from None

    def apply(self, action_id: UUID, attempt_id: UUID, *, expected_digest: str) -> LocalObservation:
        """The claim is persisted before the native change. Local readback remains unverified."""
        with self._lock:
            entry = self._journal.get(action_id)
            if (entry is None or entry.state is not JournalState.ACKNOWLEDGED or entry.digest != expected_digest
                    or entry.authorization.attempt_id != attempt_id
                    or entry.authorization.action.action_type not in {ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN}):
                raise NativeRestrictionError("no eligible primary attempt")
            fixture = self._fixture(entry.authorization.action)
            if not self._journal.claim_instruction(action_id, attempt_id, expected_digest=expected_digest):
                raise NativeRestrictionError("native claim was not acquired")
            self._change(fixture, action_id, restricted=True)
            observation = LocalObservation.EFFECT_UNVERIFIED
            if not self._journal.record_outcome(action_id, attempt_id, observation):
                raise NativeRestrictionError("native outcome requires reconciliation")
            return observation

    def ownership_digest(self, original):
        """Called by the independent observer after exact native readback of the fixture."""
        auth = original.authorization
        if auth.action.action_type not in {ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN}:
            raise NativeRestrictionError("historical action does not establish a restriction")
        fixture = self._fixture(auth.action)
        if type(fixture) is NativeTestDomain:
            restricted = fixture.restricted(auth.action_id)
            local_identity = fixture.domain
        else:
            restricted = fixture.restricted()
            local_identity = fixture.name
        if not restricted:
            raise NativeRestrictionError("native restriction is absent")
        return sha256(_canonical_json({"attempt_id": str(auth.attempt_id), "authorization_digest": original.digest,
                                      "target": auth.action.target_key, "local_identity": local_identity})).hexdigest()

    def restore(self, claim: ClaimedInstruction, grant, wire: bytes) -> None:
        """Use the existing signed reversal and exact owned-effect linkage."""
        with self._lock:
            try:
                binding = read_reversal_authorization(wire, self._journal._config.trusted_keys)
                if (binding != grant or type(claim) is not ClaimedInstruction
                        or binding.action.action_type not in {ActionType.UNLOCK_USER, ActionType.UNSINKHOLE_DOMAIN}
                        or binding.journal_id != self._journal.instance_id
                        or (claim.action_id, claim.attempt_id, claim.action, claim.digest) != (
                            binding.reversal_action_id, binding.reversal_attempt_id, binding.action, sha256(wire).hexdigest())):
                    raise ValueError
                with self._journal._transaction(read_only=True) as db:
                    durable = db.execute("SELECT digest, envelope FROM reversal_claims WHERE attempt_id=? AND action_id=?",
                                         (str(claim.attempt_id), str(claim.action_id))).fetchone()
                if durable != (claim.digest, wire):
                    raise ValueError
                original = self._journal.get(binding.original_action_id)
                if original is None or original.state is not JournalState.REPORTED:
                    raise ValueError
                effect = self.ownership_digest(original)
                binding.match_original(original.authorization, original._wire, effect)
                self._journal._verify_reversal_claim(wire, binding, effect)
            except (AttributeError, JournalError, OSError, ValueError, NativeAccountError, NativeDomainError,
                    NativeRestrictionError):
                raise NativeRestrictionError("native reversal scope or ownership did not verify") from None
            self._change(self._fixture(binding.action), binding.original_action_id, restricted=False)
