from pathlib import Path
import re

import pytest

from app.response.domain import ActionType, AuthorizationMode, ExecutionState


MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "015_create_response_foundation.sql"


@pytest.fixture
def sql():
    return MIGRATION.read_text(encoding="utf-8")


def test_migration_creates_only_foundation_tables(sql):
    assert re.findall(r"CREATE TABLE IF NOT EXISTS (\w+)", sql) == [
        "response_actions", "response_approvals", "response_audit_logs",
    ]
    assert "ON DELETE CASCADE" not in sql


@pytest.mark.parametrize("column,enum", [
    ("action_type", ActionType),
    ("authorization_mode", AuthorizationMode),
    ("execution_state", ExecutionState),
])
def test_sql_enum_checks_match_execution_domain(sql, column, enum):
    allowed = re.search(rf"\b{column}\s+IN\s*\(([^)]+)\)", sql)
    assert allowed is not None
    assert set(re.findall(r"'([^']+)'", allowed[1])) == {member.value for member in enum}


def test_migration_references_existing_entities_and_scopes_rollback_to_device(sql):
    for reference in (
        "registered_devices(device_id)", "incidents(incident_id)",
        "security_alerts(alert_id)", "incident_alerts(incident_id, alert_id)",
        "users(user_id)", "response_actions(action_id)", "response_actions(action_id, device_id)",
    ):
        assert f"REFERENCES {reference}" in sql
    assert "FOREIGN KEY (original_action_id, device_id)" in sql
    assert "original_action_id <> action_id" in sql
    assert "UNIQUE (action_id, device_id)" in sql
    assert "(original_action_id IS NOT NULL) = (action_type IN (" in sql


def test_migration_enforces_structured_parameters_and_queue_fields(sql):
    assert "jsonb_typeof(parameters) = 'object'" in sql
    for fields in (
        "'ip'", "'pid', 'started_at', 'executable'", "'account_id', 'restriction'",
        "'profile'", "'domain', 'profile'",
    ):
        assert f"parameters ?& ARRAY[{fields}]" in sql
        assert f"parameters - ARRAY[{fields}] = '{{}}'::jsonb" in sql
    for key in ("ip", "pid", "started_at", "executable", "account_id", "restriction", "profile", "domain"):
        kind = "number" if key == "pid" else "string"
        assert f"jsonb_typeof(parameters -> '{key}') = '{kind}'" in sql
    assert "execution_deadline > created_at" in sql
    assert "mitigation_duration_seconds IS NOT NULL AND mitigation_duration_seconds > 0" in sql
    assert "authorization_mode <> 'automatic' OR action_type = 'block_ip'" in sql
    assert "authorization_mode <> 'manual' OR requested_by IS NOT NULL" in sql
    for column in ("evidence_snapshot", "policy_snapshot"):
        assert f"jsonb_typeof({column}) = 'object'" in sql


def test_migration_has_idempotency_recommendation_and_lookup_constraints(sql):
    assert "UNIQUE (idempotency_scope, idempotency_key)" in sql
    assert "request_digest ~ '^[0-9a-f]{64}$'" in sql
    assert "CREATE UNIQUE INDEX IF NOT EXISTS idx_response_actions_recommendation" in sql
    assert "(incident_id, device_id, action_type, target_key)" in sql
    assert "WHERE is_recommendation AND execution_state IN" in sql
    for index in (
        "idx_response_actions_claim", "idx_response_actions_deadline",
        "idx_response_actions_incident", "idx_response_actions_original",
        "idx_response_audit_logs_action",
    ):
        assert f"CREATE INDEX IF NOT EXISTS {index}" in sql


def test_migration_constrains_approval_decisions_and_audit_actors(sql):
    assert "action_id UUID NOT NULL UNIQUE REFERENCES response_actions(action_id)" in sql
    assert "decision IN ('approved', 'rejected')" in sql
    assert "actor_type = 'administrator' AND actor_user_id IS NOT NULL" in sql
    assert "actor_type = 'policy' AND actor_user_id IS NULL AND policy_revision IS NOT NULL" in sql
    assert "(actor_type IN ('analyst', 'administrator')) = (actor_user_id IS NOT NULL)" in sql


def test_migration_requires_finite_response_timestamps(sql):
    assert "isfinite(execution_deadline) AND execution_deadline > created_at" in sql
    assert sql.count("CHECK (isfinite(created_at))") == 2
    assert "CHECK (isfinite(updated_at))" in sql
    assert "CHECK (isfinite(decided_at))" in sql


@pytest.mark.parametrize("reason,meaningful", [
    ("", False), ("   ", False), ("\t", False), ("\n", False),
    (" \t\r\n ", False), (" \tVerified event\n", True),
])
def test_migration_reason_predicate_requires_non_whitespace(sql, reason, meaningful):
    # Check both SQL declarations and model the ASCII cases in Python.
    # This is a static check; PostgreSQL does not run in this test.
    checks = re.findall(r"reason VARCHAR\(4000\) NOT NULL CHECK \(reason ~ '([^']+)'\)", sql)
    assert checks == ["[^[:space:]]", "[^[:space:]]"]
    for pattern in checks:
        assert bool(re.search(pattern.replace("[:space:]", r"\s"), reason, re.ASCII)) is meaningful



def test_approval_actor_type_capacity_fits_every_allowed_value(sql):
    approval_schema = sql.split("CREATE TABLE IF NOT EXISTS response_approvals (", 1)[1]
    approval_schema = approval_schema.split("CREATE TABLE IF NOT EXISTS response_audit_logs (", 1)[0]
    declaration = re.search(
        r"actor_type\s+VARCHAR\((\d+)\)\s+NOT NULL\s+CHECK\s*\(\s*actor_type\s+IN\s*\(([^)]+)\)",
        approval_schema,
    )
    assert declaration is not None
    allowed_values = re.findall(r"'([^']+)'", declaration[2])
    assert set(allowed_values) == {"administrator", "policy"}
    assert all(len(value) <= int(declaration[1]) for value in allowed_values)
