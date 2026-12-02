"""Exercise bounded native observation adapters with intercepted OS reads."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4
from xml.etree import ElementTree

import pytest

from app.endpoint_agent.native_account import NativeTestAccount
from app.endpoint_agent.native_domain import NativeTestDomain
from app.endpoint_agent.restriction_collectors import (
    AccountCollector, AccountGeneration, DomainCollector, LinuxAccountAuditCollector, WindowsAccountAuditCollector, _native_resolve,
)
from app.endpoint_agent.timing import TimeBounds
from app.response.defender_timing import ExecutionAcknowledgement, signed_restriction_acknowledgement
from app.response.domain import ActionType, AuthorizationMode, validate_action
from test_response_signed_actions import setup, signing


def authorization(signing, kind, params):
    action = validate_action(signing.action.device_id, kind, AuthorizationMode.MANUAL, params, duration_seconds=60)
    row = replace(signing.action, action_type=kind, parameters=action.parameters.model_dump(), target_key=action.target_key,
                  mitigation_duration_seconds=60)
    wire = signing.sign(candidate=row)
    return wire, signing.verify(wire)


@pytest.mark.parametrize("fault", [None, "control_changed", "hosts_race", "resolver_not_isolated"])
def test_independent_domain_collector_checks_effective_resolution_and_unrelated_hosts(signing, monkeypatch, fault):
    wire, signed = authorization(signing, ActionType.SINKHOLE_DOMAIN, {"domain": "target.test", "profile": "pilot-hosts"})
    state = False
    current = signed.issued_at + timedelta(seconds=1)
    calls = []

    def hosts(self, action):
        assert action == signed.action_id and self.domain == "target.test"
        calls.append("hosts")
        return state, b"unrelated content" if fault != "hosts_race" or len(calls) != 4 else b"different content"

    def resolve(name, control):
        assert (name, control) == ("target.test", "control.test")
        return (("127.0.0.1", "::1") if state and fault != "resolver_not_isolated" else ("192.0.2.10", "2001:db8::10"),
                ("192.0.2.20", "2001:db8::20") if fault != "control_changed" or not state else ("127.0.0.1", "::1"))

    monkeypatch.setattr(NativeTestDomain, "observe_hosts", hosts)
    collector = DomainCollector(NativeTestDomain("target.test"), "control.test", timing=lambda: TimeBounds(current, current),
                                read_envelope=lambda _: wire, trust=signing.trusted, resolve=resolve)
    before = collector(signed)
    state = True
    if fault:
        with pytest.raises(ValueError):
            collector(signed)
    else:
        after = collector(signed)
        assert after.restricted and after.owner_attempt_id == signed.attempt_id
        assert after.addresses == ("127.0.0.1", "::1") and after.controls_digest == before.controls_digest
        state = False
        assert collector(signed) == before


@pytest.mark.parametrize("fault", [None, "wrong_actor", "cleared", "second_generation", "wrong_target"])
def test_windows_account_collector_corroborates_exact_native_generation(signing, monkeypatch, fault):
    sid, actor = "S-1-5-21-1-2-3-1550", "S-1-5-21-1-2-3-1700"
    wire, signed = authorization(signing, ActionType.LOCK_USER, {"account_id": sid, "restriction": "pilot-account"})
    now = signed.issued_at + timedelta(seconds=1)
    ack = ExecutionAcknowledgement(signed.action_id, signed.attempt_id, signed.action.device_id, signed.credential_id,
        sha256(wire).hexdigest(), signed.issued_at, signed.expires_at, now, now, "a" * 32, signing.key.key_id)
    permit = signed_restriction_acknowledgement(ack, signing.key)
    xml = ElementTree.fromstring(f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="Microsoft-Windows-Security-Auditing"/><Channel>Security</Channel><EventID>4725</EventID>
      <EventRecordID>52</EventRecordID><TimeCreated SystemTime="{now.isoformat()}"/></System><EventData>
      <Data Name="TargetSid">{sid if fault != 'wrong_target' else actor}</Data>
      <Data Name="SubjectUserSid">{actor if fault != 'wrong_actor' else sid}</Data></EventData></Event>""")
    monkeypatch.setattr("app.endpoint_agent.restriction_collectors.detect_platform", lambda: "windows")
    monkeypatch.setattr("app.endpoint_agent.lab_defender_observer._system_directory", lambda: Path("C:/Windows/System32"))

    def events(_root, query, limit, *, channel):
        assert channel == "Security" and limit <= 2 and "EventRecordID > 51" in query
        if "1102" in query:
            return (xml,) if fault == "cleared" else ()
        return (xml, xml) if fault == "second_generation" else (xml,)

    monkeypatch.setattr("app.endpoint_agent.lab_defender_observer._read_events", events)
    target = NativeTestAccount(sid, "intelsoc-t-alpha")
    audit = WindowsAccountAuditCollector(target, actuator_sid=actor, read_authority=lambda _: (51, wire, permit), trust=signing.trusted)
    collector = AccountCollector(target, timing=lambda: TimeBounds(now, now), audit_generation=audit,
                                 controls=lambda: "b" * 64, read_state=lambda: True)
    if fault:
        with pytest.raises(ValueError):
            collector(signed)
    else:
        sample = collector(signed)
        assert sample.restricted and sample.owner_attempt_id == signed.attempt_id
        assert type(audit(signed)) is AccountGeneration and sample.owned_effect_digest == audit(signed).digest


def test_linux_client_resolver_runs_in_bounded_isolated_child(monkeypatch):
    monkeypatch.setattr("app.endpoint_agent.restriction_collectors.detect_platform", lambda: "linux")
    monkeypatch.setattr("app.endpoint_agent.restriction_collectors._protected_path", lambda path, **_: (Path(path), None))

    def resolve(command, **kwargs):
        assert command[1:5] == ("-I", "-S", "-B", "-c") and command[-2:] == ("target.test", "control.test")
        assert kwargs["shell"] is False and kwargs["timeout"] == 3
        return SimpleNamespace(stdout=b'[["192.0.2.10"],["2001:db8::10"],["192.0.2.20"],["2001:db8::20"]]')

    monkeypatch.setattr("app.endpoint_agent.restriction_collectors.subprocess.run", resolve)
    assert _native_resolve("target.test", "control.test") == (("192.0.2.10", "2001:db8::10"), ("192.0.2.20", "2001:db8::20"))


@pytest.mark.parametrize("fault", [None, "changed_boot", "lost_cursor", "unknown_executable", "later_edit"])
def test_linux_account_native_generation_requires_exact_retained_audit_record(signing, monkeypatch, fault):
    target = NativeTestAccount("uid:1550", "intelsoc-t-alpha")
    wire, signed = authorization(signing, ActionType.LOCK_USER, {"account_id": target.account_id, "restriction": "pilot-account"})
    now = signed.issued_at + timedelta(seconds=1)
    ack = ExecutionAcknowledgement(signed.action_id, signed.attempt_id, signed.action.device_id, signed.credential_id,
        sha256(wire).hexdigest(), signed.issued_at, signed.expires_at, now, now, "b" * 32, signing.key.key_id)
    permit = signed_restriction_acknowledgement(ack, signing.key)
    boot = uuid4()
    cursor = f"type=SYSCALL msg=audit({int(now.timestamp())}.000:51): key=baseline"
    program = "/usr/sbin/usermod" if fault == "unknown_executable" else "/usr/bin/chage"
    row = (f"type=USER_MGMT msg=audit({int(now.timestamp())}.100:52): pid=101 uid=0 auid=0 ses=1 "
           f"msg='op=change-passwd-expiration acct=\"{target.name}\" exe=\"{program}\" res=success'")
    rows = [row] if fault == "lost_cursor" else [cursor, row]
    if fault == "later_edit":
        rows.append(row.replace(":52", ":53"))
    monkeypatch.setattr("app.endpoint_agent.restriction_collectors.detect_platform", lambda: "linux")
    collect = LinuxAccountAuditCollector(target, audit_path=Path("/var/log/audit/audit.log"), trust=signing.trusted,
        read_authority=lambda _: (boot, 51, wire, permit), read_audit=lambda _: rows,
        boot_id=lambda: uuid4() if fault == "changed_boot" else boot)
    if fault:
        with pytest.raises(ValueError):
            collect(signed)
    else:
        generation = collect(signed)
        assert type(generation) is AccountGeneration and generation.attempt_id == signed.attempt_id
