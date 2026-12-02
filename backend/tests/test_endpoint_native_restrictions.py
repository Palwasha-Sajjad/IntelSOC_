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
from app.response.reversal_protocol import ReversalBinding, sign_reversal_binding, sign_reversal_ownership
from test_response_execution import ephemeral_dispatch_key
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


@pytest.mark.parametrize("mode", ["unconfigured", "forged", "stale", "valid"])
def test_unlock_requires_fresh_independent_ownership_before_local_state_change(persisted, monkeypatch, mode):
    import os

    s = persisted
    account_id = "S-1-5-21-10-20-30-1550" if os.name == "nt" else "uid:1550"
    account = native_account.NativeTestAccount(account_id, "intelsoc-t-alpha")
    params = {"account_id": account_id, "restriction": "pilot-account"}
    spec = validate_action(s.config.device_id, ActionType.LOCK_USER, AuthorizationMode.MANUAL, params, duration_seconds=60)
    wire = s.wire(candidate=replace(s.signing.action, action_type=spec.action_type, target_key=spec.target_key,
        parameters=spec.parameters.model_dump(), mitigation_duration_seconds=60))
    journal = s.journal
    assert journal.receive(wire) and journal.begin_acknowledgement(*s.ids) and journal.confirm_acknowledgement(*s.ids)
    assert journal.claim_execution(*s.ids) and journal.record_outcome(*s.ids, LocalObservation.EFFECT_UNVERIFIED)
    assert journal.mark_reported(*s.ids)
    journal.enable_reversal_claims()
    s.at += timedelta(seconds=4)
    journal = s.reopen(timing=lambda: TimeBounds(s.at, s.at + timedelta(milliseconds=20)))
    digest = "e" * 64
    rollback = validate_action(s.config.device_id, ActionType.UNLOCK_USER, AuthorizationMode.MANUAL, params)
    grant = ReversalBinding(*s.ids, uuid4(), uuid4(), s.credentials.current.identifier, journal.instance_id,
        uuid4(), sha256(wire).hexdigest(), digest, rollback, s.at, s.at,
        *(s.at + timedelta(seconds=n) for n in (10, 20, 30)))
    grant_wire = sign_reversal_binding(grant, s.signing.key)
    claim = journal.claim_reversal(grant_wire, grant, observed_effect_digest=digest)
    observer, trust = ephemeral_dispatch_key()
    proof = sign_reversal_ownership(grant, s.at - timedelta(seconds=1) if mode == "stale" else s.at,
                                    s.signing.key if mode == "forged" else observer)
    changes = []
    monkeypatch.setattr(type(account), "restricted", lambda _: True)
    monkeypatch.setattr(type(account), "change", lambda _, *, restricted: changes.append(restricted))
    options = {} if mode == "unconfigured" else {"account_ownership": lambda *_: proof,
        "observer_trust": trust, "observer_key_id": observer.key_id}
    native = NativeTestRestrictions(journal, account=account, **options)
    with pytest.raises(NativeRestrictionError, match="state alone"):
        native.ownership_digest(journal.get(s.ids[0]))
    if mode == "valid":
        native.restore(claim, grant, grant_wire)
        assert changes == [False]
    else:
        with pytest.raises(NativeRestrictionError, match="did not verify"):
            native.restore(claim, grant, grant_wire)
        assert not changes
    assert journal.has_unresolved_work()


@pytest.mark.parametrize("kind", [ActionType.LOCK_USER, ActionType.SINKHOLE_DOMAIN])
def test_restriction_relay_recovers_exact_signed_result_without_another_native_change(persisted, monkeypatch, kind):
    from asyncio import run
    import os
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from app.endpoint_agent.lab_scan_runtime import LabScanClient
    from app.endpoint_agent.transport import ProtocolError
    from app.response.primary_completion import sign_primary_completion

    s = persisted
    if kind is ActionType.LOCK_USER:
        account_id = "S-1-5-21-10-20-30-1550" if os.name == "nt" else "uid:1550"
        fixture = {"account": native_account.NativeTestAccount(account_id, "intelsoc-t-alpha")}
        params = {"account_id": account_id, "restriction": "pilot-account"}
    else:
        fixture = {"domain": NativeTestDomain("fixture.test")}
        params = {"domain": "fixture.test", "profile": "pilot-hosts"}
    spec = validate_action(s.config.device_id, kind, AuthorizationMode.MANUAL, params, duration_seconds=60)
    wire = s.wire(candidate=replace(s.signing.action, action_type=kind, target_key=spec.target_key,
        parameters=spec.parameters.model_dump(), mitigation_duration_seconds=60))
    journal = s.journal
    journal.enable_primary_completion()
    assert journal.receive(wire) and journal.begin_acknowledgement(*s.ids) and journal.confirm_acknowledgement(*s.ids)
    action, attempt = s.ids
    digest = sha256(wire).hexdigest()
    credential = s.credentials.current
    changes = []
    monkeypatch.setattr(NativeTestRestrictions, "_change", staticmethod(lambda *_, restricted: changes.append(restricted)))
    assert NativeTestRestrictions(journal, **fixture).apply(*s.ids, expected_digest=digest) is LocalObservation.EFFECT_UNVERIFIED
    receipt = b"independent fixture receipt"
    identity = SimpleNamespace(action_id=action, attempt_id=attempt, credential_id=credential.identifier,
                               device_id=s.config.device_id)
    confirmation = sign_primary_completion(identity, digest, sha256(receipt).hexdigest(), s.signing.key)
    client = object.__new__(LabScanClient)
    client._config = s.config
    send = AsyncMock(side_effect=[ProtocolError("synthetic lost response"), confirmation])
    monkeypatch.setattr(client, "report_observed", send)
    with pytest.raises(ProtocolError):
        run(client.report_durable_primary(journal, credential, action, attempt, receipt))
    assert journal.has_unresolved_work()
    reopened = s.reopen()
    assert run(client.confirm_durable_primary(reopened, credential, approved_action=action, action_type=kind))
    send.assert_awaited_with(action, attempt, credential, receipt, signed_completion=True, confirmation_only=True)
    assert changes == [True] and not reopened.has_unresolved_work()
