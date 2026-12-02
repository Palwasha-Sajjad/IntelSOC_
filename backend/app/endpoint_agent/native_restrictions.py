"""Apply one local account or domain change through existing journal claims."""

from datetime import timedelta
from hashlib import sha256
from threading import Lock
from uuid import UUID

from app.response.action_protocol import TrustedActionKeys
from app.response.domain import AccountParameters, ActionType, AuthorizationMode, DomainParameters, IsolationParameters
from app.response.reversal_protocol import domain_effect_digest, read_reversal_authorization, verify_reversal_ownership

from .config import AgentError
from .host_isolation import NativeHostIsolation
from .journal import ClaimedInstruction, ExecutionJournal, JournalError, JournalState, LocalObservation
from .native_account import NativeAccountError, NativeTestAccount
from .native_domain import NativeDomainError, NativeTestDomain


class NativeRestrictionError(AgentError):
    """The exact fixture, claim or native restriction could not be established."""


def restriction_fixture(action, account, domain, host=None):
    if action.mode is AuthorizationMode.MANUAL:
        params = action.parameters
        if (action.action_type in {ActionType.LOCK_USER, ActionType.UNLOCK_USER}
                and type(params) is AccountParameters and type(account) is NativeTestAccount
                and params.account_id == account.account_id and params.restriction == "pilot-account"):
            return account
        if (action.action_type in {ActionType.SINKHOLE_DOMAIN, ActionType.UNSINKHOLE_DOMAIN}
                and type(params) is DomainParameters and type(domain) is NativeTestDomain
                and params.domain == domain.domain and params.profile == "pilot-hosts"):
            return domain
        if (action.action_type in {ActionType.ISOLATE_HOST, ActionType.UNISOLATE_HOST}
                and type(params) is IsolationParameters and type(host) is NativeHostIsolation
                and params.profile == "pilot-isolation"):
            return host
    raise NativeRestrictionError("outside the configured native test fixture")


class NativeTestRestrictions:
    """Native callbacks for a protected caller. Nothing registers these as capabilities."""

    def __init__(self, journal: ExecutionJournal, *, account: NativeTestAccount | None = None,
                 domain: NativeTestDomain | None = None, account_ownership=None,
                 observer_trust: TrustedActionKeys | None = None, observer_key_id: str | None = None):
        if (type(journal) is not ExecutionJournal or (account is None and domain is None)
                or (account is not None and type(account) is not NativeTestAccount)
                or (domain is not None and type(domain) is not NativeTestDomain)):
            raise ValueError("invalid native test restriction configuration")
        self._journal = journal
        self._account = account
        self._domain = domain
        self._lock = Lock()
        if (account_ownership is not None or observer_trust is not None or observer_key_id is not None) and (
                account is None or not callable(account_ownership) or type(observer_trust) is not TrustedActionKeys
                or observer_trust.get(observer_key_id) is None or journal._config.trusted_keys.get(observer_key_id) is not None):
            raise ValueError("account reversal requires a separate pinned ownership observer")
        self._account_ownership, self._observer_trust, self._observer_key_id = account_ownership, observer_trust, observer_key_id

    def _fixture(self, action):
        return restriction_fixture(action, self._account, self._domain)

    @staticmethod
    def _change(fixture, action_id, *, restricted):
        try:
            if type(fixture) in {NativeTestDomain, NativeHostIsolation}:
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
        if type(fixture) is not NativeTestDomain:
            raise NativeRestrictionError("account state alone does not establish ownership")
        if not fixture.restricted(auth.action_id):
            raise NativeRestrictionError("native restriction is absent")
        return domain_effect_digest(auth, original.digest)

    def _reversal_ownership(self, binding, original):
        if binding.action.action_type is not ActionType.UNLOCK_USER:
            return self.ownership_digest(original)
        if self._account_ownership is None or type(self._fixture(original.authorization.action)) is not NativeTestAccount:
            raise NativeRestrictionError("protected account ownership is unavailable")
        checked = verify_reversal_ownership(self._account_ownership(binding, original), self._observer_trust,
                                            binding=binding, observer_key_id=self._observer_key_id)
        latest = self._journal._authenticated_bounds().latest
        if (not max(binding.acknowledged_at, latest - timedelta(seconds=30)) <= checked <= latest
                or self._account.restricted() is not True):
            raise NativeRestrictionError("protected account ownership is stale or absent")
        return binding.owned_effect_digest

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
                effect = self._reversal_ownership(binding, original)
                binding.match_original(original.authorization, original._wire, effect)
                self._journal._verify_reversal_claim(wire, binding, effect)
            except (AttributeError, JournalError, OSError, ValueError, NativeAccountError, NativeDomainError,
                    NativeRestrictionError):
                raise NativeRestrictionError("native reversal scope or ownership did not verify") from None
            self._change(self._fixture(binding.action), binding.original_action_id, restricted=False)
