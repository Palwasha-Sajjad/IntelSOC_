"""Exercise claim linkage and failure behavior without modifying operating system state."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from uuid import uuid4

import pytest

from app.endpoint_agent import native_account
from app.endpoint_agent.journal import ClaimedInstruction, JournalState, LocalObservation
from app.endpoint_agent.native_domain import NativeDomainError, NativeTestDomain
from app.endpoint_agent.native_restrictions import NativeRestrictionError, NativeTestRestrictions
from app.endpoint_agent.timing import TimeBounds
from app.response.domain import ActionType, AuthorizationMode, validate_action
from app.response.reversal_protocol import ReversalBinding, sign_reversal_binding
from test_endpoint_journal import credential, persisted, profile, setup, signing


@pytest.mark.parametrize("failure", ["foreign_mapping", "partial_mapping", "wrong_owner"])
def test_sinkhole_ownership_rejects_ambiguous_native_lines(failure):
    fixture = NativeTestDomain("fixture.test")
    owner = uuid4()
    baseline = b"127.0.0.1 localhost\r\n# Keep this comment.\r\n"
    state, rules = fixture._mapping(owner, baseline)
    assert not state and fixture._mapping(owner, baseline + b"".join(rules))[0]
    variant = {
        "foreign_mapping": baseline + b"127.0.0.2 other FIXTURE.TEST.\r\n",
        "partial_mapping": baseline + rules[0],
        "wrong_owner": baseline + b"".join(rules).replace(owner.hex.encode(), uuid4().hex.encode()),
    }[failure]
    with pytest.raises(NativeDomainError):
        fixture._mapping(owner, variant)


def test_domain_changes_require_new_primary_claim_and_exact_durable_reversal(monkeypatch, persisted):
    saved = persisted
    target = NativeTestDomain("fixture.test")
    state = []

    def change(self, action_id, *, restricted):
        assert action_id == saved.ids[0]
        assert self == target
        assert restricted != bool(state and state[-1])
        state.append(restricted)

    monkeypatch.setattr(NativeTestDomain, "change", change)
    monkeypatch.setattr(NativeTestDomain, "restricted", lambda self, owner: bool(state and state[-1]))
    params = {"domain": target.domain, "profile": "pilot-hosts"}
    device = saved.config.device_id
    action = validate_action(device, ActionType.SINKHOLE_DOMAIN, AuthorizationMode.MANUAL, params, duration_seconds=60)
    record = replace(saved.signing.action, action_type=action.action_type, target_key=action.target_key, parameters=params,
                     mitigation_duration_seconds=60)
    wire = saved.wire(candidate=record)
    digest = sha256(wire).hexdigest()
    assert saved.journal.receive(wire)
    native = NativeTestRestrictions(saved.journal, domain=target)
    with pytest.raises(NativeRestrictionError):
        native.apply(*saved.ids, expected_digest=digest)
    assert saved.journal.begin_acknowledgement(*saved.ids)
    assert saved.journal.confirm_acknowledgement(*saved.ids)
    with pytest.raises(NativeRestrictionError):
        native.apply(*saved.ids, expected_digest="0" * 64)
    assert native.apply(*saved.ids, expected_digest=digest) is LocalObservation.EFFECT_UNVERIFIED
    assert saved.journal.get(saved.ids[0]).state is JournalState.OUTCOME_RECORDED
    with pytest.raises(NativeRestrictionError):
        native.apply(*saved.ids, expected_digest=digest)
    assert saved.journal.mark_reported(*saved.ids)  # Model an independently accepted result.
    saved.journal.enable_reversal_claims()
    saved.at += timedelta(seconds=2)
    journal = saved.reopen(timing=lambda: TimeBounds(saved.at, saved.at + timedelta(milliseconds=20)))
    native = NativeTestRestrictions(journal, domain=target)
    original = journal.get(saved.ids[0])
    past = native.ownership_digest(original)
    rollback = validate_action(device, ActionType.UNSINKHOLE_DOMAIN, AuthorizationMode.MANUAL, params)
    grant = ReversalBinding(*saved.ids, uuid4(), uuid4(), saved.credentials.current.identifier, journal.instance_id,
                            uuid4(), digest, past, rollback, saved.at, saved.at, *(
                                saved.at + timedelta(seconds=s) for s in (20, 25, 30)))
    authority = sign_reversal_binding(grant, saved.signing.key)
    fabricated = ClaimedInstruction(grant.reversal_action_id, grant.reversal_attempt_id,
                                    sha256(authority).hexdigest(), grant.action)
    with pytest.raises(NativeRestrictionError):
        native.restore(fabricated, grant, authority)
    claim = journal.claim_reversal(authority, grant, observed_effect_digest=past)
    with pytest.raises(NativeRestrictionError):
        native.restore(claim, grant, authority + b" ")
    native.restore(claim, grant, authority)
    with pytest.raises(NativeRestrictionError):
        native.restore(claim, grant, authority)
    assert state == [True, False] and journal.get(saved.ids[0]) == original


@pytest.mark.parametrize("restricted,verb,state", [(True, "Disable", b"restricted"), (False, "Enable", b"open")])
def test_windows_account_invocation_is_local_sid_scoped(monkeypatch, restricted, verb, state):
    from pathlib import PureWindowsPath

    sid = "S-1-5-21-10-20-30-1000"
    monkeypatch.setattr(native_account, "detect_platform", lambda: "windows")
    monkeypatch.setattr(native_account, "_system_directory", lambda: PureWindowsPath(r"C:\Windows\System32"))
    monkeypatch.setattr(native_account, "_local_accounts_module", lambda ps: ps / "Modules" / "inbox.psd1")

    def run(args, cwd, env):
        assert args[0].endswith(r"System32\WindowsPowerShell\v1.0\powershell.exe")
        assert "-NoProfile" in args and "-NonInteractive" in args
        assert f"{verb}-LocalUser -SID $sid" in args[-1]
        assert f"'{sid}'" in args[-1]
        assert "Get-LocalGroupMember -SID" in args[-1]
        assert cwd == r"C:\Windows\System32" and "PSModulePath" not in env
        return state

    monkeypatch.setattr(native_account, "_run", run)
    native_account.NativeTestAccount(sid, "intelsoc-t-alpha").change(restricted=restricted)
