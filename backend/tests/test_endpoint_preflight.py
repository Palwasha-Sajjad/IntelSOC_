"""Exercise managed readiness without polling, recovery, or a network connection."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from app.endpoint_agent import __main__ as cli, preflight, windows_service
from app.endpoint_agent.client import CredentialRejected, RetryLater
from app.endpoint_agent.journal import JournalState
from app.endpoint_agent.timing import TimingTracker
from app.response.agent_wire import TimingHealth
from test_endpoint_agent import run
from test_endpoint_journal import credential, persisted, profile, signing, setup
from test_endpoint_timing import FakeClock, NONCE


@pytest.mark.parametrize(("case", "status"), [
    ("healthy", preflight.PreflightStatus.CHECKS_PASSED),
    ("missing", preflight.PreflightStatus.CREDENTIAL_MISSING),
    ("wrong_journal", preflight.PreflightStatus.JOURNAL_UNAVAILABLE),
    ("rollback_sidecar", preflight.PreflightStatus.JOURNAL_UNAVAILABLE),
    ("uncertain", preflight.PreflightStatus.RECONCILIATION_REQUIRED),
    ("reported", preflight.PreflightStatus.RECONCILIATION_REQUIRED),
    ("rejected", preflight.PreflightStatus.CREDENTIAL_REJECTED),
    ("unavailable", preflight.PreflightStatus.HEARTBEAT_UNAVAILABLE),
    ("legacy", preflight.PreflightStatus.TIMING_UNAVAILABLE),
])
def test_execution_preflight_checks_existing_records_without_mutation(persisted, monkeypatch, case, status):
    if case == "uncertain":
        persisted.establish(JournalState.EXECUTING)
    if case == "reported":
        persisted.establish(JournalState.REPORTED)
    sidecar = persisted.path.with_name(persisted.path.name + "-journal")
    if case == "rollback_sidecar":
        sidecar.write_bytes(b"synthetic rollback sidecar")
    before = persisted.path.read_bytes()
    tracker = TimingTracker(clock=FakeClock(), nonce_factory=lambda: NONCE)
    monkeypatch.setattr(preflight, "TimingTracker", lambda: tracker)

    async def heartbeat(credential, *, timing):
        assert credential == persisted.credentials.current and timing is tracker
        if case == "rejected":
            raise CredentialRejected("synthetic secret")
        if case == "unavailable":
            raise RetryLater()
        challenge = timing.begin(credential.identifier)
        if case != "legacy":
            timing.receive(challenge, NONCE, persisted.at.isoformat(timespec="microseconds"))

    check = AsyncMock(side_effect=heartbeat)
    client = SimpleNamespace(config=persisted.config, heartbeat=check)
    instance_id = uuid4() if case == "wrong_journal" else persisted.journal.instance_id
    credential = None if case == "missing" else persisted.credentials.current
    result = run(preflight.execution_preflight(client, persisted.credentials, credential, str(persisted.path), instance_id))
    assert result.status is status
    assert persisted.path.read_bytes() == before
    if case == "rollback_sidecar":
        assert sidecar.read_bytes() == b"synthetic rollback sidecar"
    assert "synthetic secret" not in repr(result)
    if case in {"missing", "wrong_journal", "rollback_sidecar", "uncertain", "reported"}:
        check.assert_not_awaited()
    else:
        check.assert_awaited_once()
    if case == "healthy":
        assert result.timing is TimingHealth.READY and result.uncertainty_ms == 40


def test_cli_checks_service_identity_before_reading_profile_credential(monkeypatch, capsys):
    instance = uuid4()
    monkeypatch.setenv("INTELSOC_RESPONSE_JOURNAL_PATH", "synthetic-journal.sqlite3")
    monkeypatch.setenv("INTELSOC_RESPONSE_JOURNAL_INSTANCE", str(instance))
    identity = Mock()
    monkeypatch.setattr(cli, "detect_platform", lambda: "windows")
    monkeypatch.setattr(windows_service, "_validate_identity", identity)
    monkeypatch.setattr(cli, "_configuration", Mock())
    monkeypatch.setattr(cli, "HttpsTransport", Mock())
    monkeypatch.setattr(cli, "AgentClient", Mock())

    def load_credential(_):
        identity.assert_called_once_with()
        return None, None

    monkeypatch.setattr(cli, "_load_credential", load_credential)
    assert cli.main(["--execution-preflight"]) == 2
    assert '"status": "credential_missing"' in capsys.readouterr().out
