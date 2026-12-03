from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app.api import rbac
from app.api.routes import response as routes
from app.api.routes.auth import SESSION_COOKIE
from app.main import app
from app.response.agent_secrets import CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, generate_agent_secret
from app.response.domain import ActionType, ExecutionState
from app.response.persistence import RegisteredDevice
from app.response.service import ResponseStorageError
from app.response.ssh_execution import SSHExecutionService
from app.services import auth_rate_limit_service as rate_limit

from test_response_service import NOW, default_policy, setup, to_result
from test_response_ssh_worker import fixture_config


BASE = "/api/v1/response"
ORIGIN = "https://dashboard.example.invalid"


@pytest.fixture
def api(monkeypatch, setup):
    user = {"user_id": setup.principal.user_id, "status": "active", "role": "analyst"}
    actions, keys = {}, {}
    charged = []

    def session(token):
        if token != "synthetic":
            raise rbac.InvalidSession
        return user.copy()

    def insert(entry):
        result = to_result(entry)
        actions[result.action_id] = result
        keys[(entry.scope, entry.key)] = (entry.digest, result.action_id)
        return result

    def find_key(scope, key):
        found = keys.get((scope, key))
        return (found[0], actions[found[1]]) if found else None

    def update(action, state, now):
        result = replace(action, execution_state=state, updated_at=now)
        actions[action.action_id] = result
        return result

    def listing(limit, offset, **filters):
        data = list(actions.values())
        for name, value in filters.items():
            name = "execution_state" if name == "state" else name
            data = [item for item in data if getattr(item, name) == value]
        return data[offset:offset + limit]

    def send(method, path, *, key="request-1", origin=ORIGIN, token="synthetic", **kwargs):
        headers = kwargs.pop("headers", {})
        if token:
            headers["Cookie"] = f"{SESSION_COOKIE}={token}"
        if origin:
            headers["Origin"] = origin
        if key is not None:
            headers["Idempotency-Key"] = key
        return client.request(method, BASE + path, headers=headers, **kwargs)

    def create(**changes):
        return send("POST", "/actions", json={**payload, **changes})

    repo = setup.repo
    repo.operator.side_effect = lambda user_id: (user["role"], user["status"]) if user_id == user["user_id"] else None
    repo.insert_action.side_effect = insert
    repo.find_by_key.side_effect = find_key
    repo.get.side_effect = lambda action_id, **_: actions.get(action_id)
    repo.action_exists.side_effect = actions.__contains__
    repo.update_state.side_effect = update
    repo.list.side_effect = listing
    monkeypatch.setenv("INTELSOC_DASHBOARD_ORIGIN", ORIGIN)
    monkeypatch.setattr(rbac, "validate_session", session)
    monkeypatch.setattr(routes, "enforce_response_mutation_rate_limit", lambda *, user_id: charged.append(user_id))
    monkeypatch.setitem(app.dependency_overrides, routes.get_response_service, lambda: setup.service)
    client = TestClient(app)
    payload = {
        "device_id": str(setup.request.device_id), "action_type": "scan_endpoint",
        "parameters": {"profile": "quick"}, "reason": "Approved investigation",
        "execution_deadline": (NOW + timedelta(hours=1)).isoformat(),
    }
    return SimpleNamespace(**locals())


@pytest.mark.parametrize("token", [None, "invalid", "expired", "revoked"])
def test_missing_invalid_and_ended_sessions_cannot_read(api, token):
    result = api.send("GET", "/actions", token=token)
    assert result.status_code == 401
    assert result.json()["detail"]["code"] == "authentication_required"
    api.repo.list.assert_not_called()


def test_viewer_denied_on_all_response_endpoints_and_monitoring_still_available(api, monkeypatch):
    from app.api.routes import monitoring

    api.user["role"] = "viewer"
    paths = [
        ("GET", "/actions"), ("GET", f"/actions/{uuid4()}"), ("GET", f"/actions/{uuid4()}/attempts"),
        ("POST", "/actions"),
        ("POST", f"/actions/{uuid4()}/approve"), ("POST", f"/actions/{uuid4()}/reject"),
        ("POST", f"/actions/{uuid4()}/cancel"), ("GET", "/policies"), ("PATCH", "/policies"), ("GET", "/audit"),
    ]
    for method, path in paths:
        assert api.send(method, path, json={}).status_code == 403
    assert api.charged == []
    monkeypatch.setattr(monitoring, "list_alerts", lambda **_: [{"title": "Visible", "sensitive": "hidden"}])
    monitoring_result = api.client.get("/api/v1/alerts", headers={"Cookie": f"{SESSION_COOKIE}=synthetic"})
    assert monitoring_result.status_code == 200 and monitoring_result.json() == [{"title": "Visible"}]


@pytest.mark.parametrize("origin", [None, "https://untrusted.example.invalid"])
def test_all_mutations_require_trusted_origin_before_rate_limit(api, origin):
    for method, path in [
        ("POST", "/actions"), ("POST", f"/actions/{uuid4()}/approve"), ("POST", f"/actions/{uuid4()}/reject"),
        ("POST", f"/actions/{uuid4()}/cancel"), ("PATCH", "/policies"),
    ]:
        assert api.send(method, path, origin=origin, json={}).status_code == 403
    assert api.charged == []
    api.repo.insert_action.assert_not_called()


@pytest.mark.parametrize("fields", [
    {"user_id": str(uuid4())}, {"operator_id": str(uuid4())}, {"role": "administrator"}, {"actor_type": "service"},
    {"authorization_mode": "automatic"}, {"execution_state": "SUCCEEDED"}, {"ownership_verified": True},
    {"evidence_snapshot": {"secret": "synthetic"}}, {"policy_snapshot": {}}, {"is_recommendation": True},
    {"action_type": "unblock_ip", "parameters": {"ip": "8.8.8.8"}}, {"directly_authorized": "true"},
    {"parameters": {"profile": "quick", "extra": "untrusted"}}, {"parameters": {"profile": True}},
    {"execution_deadline": "2026-11-25T12:00:00"}, {"execution_deadline": 1800000000},
    {"device_id": "invalid"}, {"reason": " "},
])
def test_invalid_or_untrusted_creation_input_is_safe(api, fields):
    result = api.create(**fields)
    assert result.status_code == 422
    assert "synthetic" not in result.text
    assert result.headers["Cache-Control"] == "no-store"
    api.repo.insert_action.assert_not_called()


def test_credential_reason_is_rejected_without_echo(api):
    result = api.create(reason="Review\nAuthorization: Bearer SYNTHETIC-SECRET")
    assert result.status_code == 422 and "SYNTHETIC-SECRET" not in result.text
    api.repo.insert_action.assert_not_called()


@pytest.mark.parametrize("role,direct,expected", [
    ("analyst", False, "PENDING_APPROVAL"), ("administrator", False, "PENDING_APPROVAL"),
    ("administrator", True, "APPROVED"), ("analyst", True, None),
])
def test_creation_authorization_and_read_contract(api, role, direct, expected):
    api.user["role"] = role
    result = api.create(directly_authorized=direct)
    if expected is None:
        assert result.status_code == 403
        api.repo.insert_action.assert_not_called()
        return
    assert result.status_code == 200
    action = result.json()
    assert action["execution_state"] == expected and action["requested_by"] == str(api.user["user_id"])
    assert not {"evidence_snapshot", "policy_snapshot", "request_digest", "reason", "original_action_id"} & action.keys()
    assert api.send("GET", f"/actions/{action['action_id']}").json() == action
    assert api.send("GET", "/actions", params={
        "state": expected, "device_id": action["device_id"], "action_type": action["action_type"],
    }).json() == [action]
    assert api.send("GET", "/actions", params={"state": "REJECTED"}).json() == []


def test_protected_target_and_idempotency(api):
    first = api.create()
    assert first.status_code == 200
    assert api.create().json() == first.json()
    duplicate = api.create(reason="Different intent")
    assert duplicate.status_code == 409 and duplicate.json()["detail"]["code"] == "idempotency_conflict"
    assert api.send("POST", "/actions", key=None, json=api.payload).status_code == 422
    assert api.send("POST", "/actions", key="bad key", json=api.payload).status_code == 422
    raw = api.client.post(BASE + "/actions", json=api.payload, headers=[
        ("Cookie", f"{SESSION_COOKIE}=synthetic"), ("Origin", ORIGIN),
        ("Idempotency-Key", "first"), ("Idempotency-Key", "second"),
    ])
    assert raw.status_code == 422
    api.repo.policy.return_value["settings"]["protected_device_ids"] = [api.payload["device_id"]]
    assert api.send("POST", "/actions", key="new", json=api.payload).status_code == 422
    api.repo.insert_action.assert_called_once()


def prepare_block(api):
    result = api.create(
        action_type="block_ip", parameters={"ip": "8.8.8.8"}, mitigation_duration_seconds=600,
        incident_id=str(uuid4()), alert_id=str(uuid4()),
    )
    assert result.status_code == 200
    action = api.actions[next(iter(api.actions))]
    policy = api.repo.policy.return_value["settings"]
    policy.update(delegated_analyst_approval=True, analyst_allowed_actions=["block_ip"])
    api.user["user_id"] = uuid4()
    return action


@pytest.mark.parametrize("operation,expected", [("approve", "APPROVED"), ("reject", "REJECTED")])
@pytest.mark.parametrize("role", ["administrator", "analyst"])
def test_authorized_human_decision_and_repeated_transition(api, operation, expected, role):
    action = prepare_block(api)
    api.user["role"] = role
    target = f"/actions/{action.action_id}/{operation}"
    result = api.send("POST", target, json={"reason": "Verified investigation"})
    assert result.status_code == 200 and result.json()["execution_state"] == expected
    assert api.repo.insert_decision.call_args.kwargs["actor"] == role
    assert api.repo.append_audit.call_args.args[1] == role
    assert api.send("POST", target, json={"reason": "Repeated decision"}).status_code == 409
    api.repo.insert_decision.assert_called_once()


@pytest.mark.parametrize("operation", ["approve", "reject"])
@pytest.mark.parametrize("case", ["disabled", "self", "higher-impact", "high", "inactive", "missing", "mismatch",
                                  "duration", "protected", "expired", "terminal"])
def test_unsafe_delegated_decisions_leave_state_unchanged(api, operation, case):
    action = prepare_block(api)
    policy = api.repo.policy.return_value["settings"]
    if case == "disabled":
        policy["delegated_analyst_approval"] = False
    elif case == "self":
        api.user["user_id"] = action.requested_by
    elif case == "higher-impact":
        from app.response.domain import ActionType
        action = replace(action, action_type=ActionType.ISOLATE_HOST, parameters={"profile": "quick"}, target_key="host")
    elif case in {"high", "inactive"}:
        api.repo.device.return_value = RegisteredDevice(
            "windows", "revoked" if case == "inactive" else "active", "high" if case == "high" else "medium",
        )
    elif case in {"missing", "mismatch"}:
        ip = None if case == "missing" else "1.1.1.1"
        api.repo.alert_source_evidence.return_value.update(alert_source_ip=ip, detection_source_ip=ip)
    elif case == "duration":
        policy["analyst_max_block_seconds"] = 599
    elif case == "protected":
        policy["protected_networks"] = ["8.8.8.8"]
    elif case == "expired":
        api.repo.now.return_value = action.execution_deadline
    else:
        action = replace(action, execution_state=ExecutionState.SUCCEEDED)
    api.actions[action.action_id] = action
    result = api.send("POST", f"/actions/{action.action_id}/{operation}", json={"reason": "Synthetic review"})
    assert result.status_code == (409 if case in {"expired", "terminal"} else 403)
    api.repo.update_state.assert_not_called()
    api.repo.insert_decision.assert_not_called()
    assert api.repo.append_audit.call_count == 1


@pytest.mark.parametrize("role,own,state,expected", [
    ("analyst", True, ExecutionState.PENDING_APPROVAL, 200),
    ("analyst", False, ExecutionState.PENDING_APPROVAL, 403),
    ("administrator", False, ExecutionState.QUEUED, 200),
    ("administrator", False, ExecutionState.DISPATCHED, 409),
    ("administrator", False, ExecutionState.SUCCEEDED, 409),
])
def test_cancellation_permissions(api, role, own, state, expected):
    assert api.create().status_code == 200
    action = next(iter(api.actions.values()))
    api.actions[action.action_id] = replace(action, execution_state=state)
    if not own:
        api.user["user_id"] = uuid4()
    api.user["role"] = role
    result = api.send("POST", f"/actions/{action.action_id}/cancel", json={"reason": "Cancel test"})
    assert result.status_code == expected
    if expected == 200:
        assert result.json()["execution_state"] == "CANCELLED"
    else:
        api.repo.update_state.assert_not_called()


def policy_body(settings=None, revision=1):
    return {
        "expected_revision": revision, "reason": "Synthetic policy review",
        "settings": default_policy() if settings is None else settings,
    }


def test_policy_access_validation_revision_and_recovery(api):
    assert api.send("GET", "/policies").status_code == 403
    assert api.send("PATCH", "/policies", json=policy_body()).status_code == 403
    api.user["role"] = "administrator"
    result = api.send("GET", "/policies")
    assert result.status_code == 200 and result.json()["settings"]["automatic_response_enabled"] is False
    api.repo.policy.return_value["settings"] = {"sensitive": "synthetic malformed", "automatic_response_enabled": False}
    result = api.send("GET", "/policies")
    assert result.json() == {"revision": 1, "recovery_required": True, "settings": None}
    assert api.send("PATCH", "/policies", json=policy_body(revision=2)).json()["detail"]["code"] == "policy_revision_conflict"
    assert api.send("PATCH", "/policies", json=policy_body(settings={})).status_code == 422
    assert api.send("PATCH", "/policies", json=policy_body(
        settings={**default_policy(), "automatic_response_enabled": True},
    )).status_code == 422
    result = api.send("PATCH", "/policies", json=policy_body())
    assert result.status_code == 200 and result.json()["revision"] == 2
    api.repo.update_policy.assert_called_once()


def test_safe_admin_audit_and_pagination(api):
    assert api.send("GET", "/audit").status_code == 403
    api.user["role"] = "administrator"
    assert api.create().status_code == 200
    identifier = next(iter(api.actions))
    base = {"audit_id": uuid4(), "actor_user_id": api.user["user_id"], "created_at": NOW}
    api.repo.action_audit.return_value = [{
        **base, "action_id": identifier, "event_type": "approved", "actor_type": "administrator",
        "from_state": "PENDING_APPROVAL", "to_state": "APPROVED", "metadata": {"policy_revision": 1, "secret": "TEST-SECRET"},
        "decision_reason": "TEST-SECRET",
    }]
    api.repo.policy_audit.return_value = [{
        **base, "event_type": "response_policy_updated", "policy_revision": 2, "previous_revision": 1,
        "details": {"settings": "TEST-SECRET"},
    }]
    action_audit = api.send("GET", "/audit", params={"action_id": str(identifier), "limit": 1, "offset": 2})
    api.repo.action_audit.assert_called_once_with(identifier, 1, 2)
    policy_audit = api.send("GET", "/audit", params={"scope": "policies"})
    for result in [action_audit, policy_audit]:
        assert result.status_code == 200 and "TEST-SECRET" not in result.text
    assert policy_audit.json()["items"][0]["previous_revision"] == 1
    for path, params in [
        ("/audit", {"limit": 101}), ("/audit", {"scope": "policies", "action_id": str(identifier)}),
        ("/actions", {"offset": -1}), ("/actions", {"state": "invalid"}),
        ("/actions", {"device_id": "invalid"}), ("/actions", {"role": "administrator"}),
    ]:
        assert api.send("GET", path, params=params).status_code == 422


@pytest.mark.parametrize(("token", "session_role", "database_role", "database_status", "status"), [
    (None, "administrator", "administrator", "active", 401),
    ("revoked", "administrator", "administrator", "active", 401),
    ("synthetic", "analyst", "analyst", "active", 403),
    ("synthetic", "administrator", "analyst", "active", 403),
    ("synthetic", "administrator", "administrator", "disabled", 403),
])
def test_attempt_reads_enforce_current_administrator(api, token, session_role, database_role, database_status, status):
    api.user["role"] = session_role
    api.repo.operator.side_effect = lambda _: (database_role, database_status)
    action, attempt = uuid4(), uuid4()

    assert api.send("GET", f"/actions/{action}/attempts", token=token).status_code == status
    assert api.send("GET", "/audit", token=token, params={
        "action_id": str(action), "attempt_id": str(attempt),
    }).status_code == status
    api.repo.action_exists.assert_not_called()
    api.repo.attempt_history.assert_not_called()
    api.repo.attempt_exists.assert_not_called()
    api.repo.attempt_audit.assert_not_called()


def test_attempt_history_and_audit_projections_are_read_only(api):
    api.user["role"] = "administrator"
    action = api.create().json()
    attempt_id = uuid4()
    assert api.send("GET", f"/actions/{uuid4()}/attempts").status_code == 404
    action_id = next(iter(api.actions))
    attempts = f"/actions/{action_id}/attempts"
    audit_query = {"action_id": str(action_id), "attempt_id": str(attempt_id)}
    api.repo.attempt_history.return_value = []
    assert api.send("GET", attempts).json() == []
    api.repo.attempt_exists.return_value = False
    missing = api.send("GET", "/audit", params=audit_query)
    assert missing.status_code == 404 and missing.json()["detail"]["code"] == "attempt_not_found"
    api.repo.attempt_audit.assert_not_called()

    api.repo.attempt_history.return_value = [{
        "action_id": action_id, "attempt_id": attempt_id, "device_id": action["device_id"],
        "state": "UNKNOWN", "uncertainty_reason": "inconclusive", "created_at": NOW, "updated_at": NOW,
        "lease_started_at": NOW, "lease_expires_at": NOW + timedelta(seconds=60), "dispatched_at": NOW,
        "authorization_expires_at": NOW + timedelta(seconds=30), "acknowledged_at": None, "completed_at": None,
        "credential_id": "TEST-SECRET", "owner_id": "TEST-SECRET", "authorization_digest": "TEST-SECRET",
        "parameters": {"profile": "TEST-SECRET"},
    }]
    api.repo.attempt_exists.return_value = True
    api.repo.attempt_audit.return_value = [{
        "audit_id": uuid4(), "action_id": action_id, "actor_type": "agent_gateway", "actor_user_id": None,
        "event_type": "execution_outcome", "from_state": "DISPATCHED", "to_state": "UNKNOWN", "created_at": NOW,
        "metadata": {"reason": "TEST-SECRET"}, "reason_code": "TEST-SECRET",
    }]
    api.repo.reset_mock()
    api.charged.clear()

    history = api.send("GET", attempts, params={"limit": 1, "offset": 2})
    audit = api.send("GET", "/audit", params=audit_query | {"limit": 1, "offset": 3})
    for result in (history, audit):
        assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
        assert "TEST-SECRET" not in result.text
    item, = history.json()
    assert set(item) == {
        "action_id", "attempt_id", "device_id", "state", "uncertainty_reason", "created_at", "updated_at",
        "lease_started_at", "lease_expires_at", "dispatched_at", "authorization_expires_at", "acknowledged_at",
        "completed_at",
    }
    assert (item["action_id"], item["attempt_id"], item["device_id"]) == (
        str(action_id), str(attempt_id), action["device_id"],
    )
    assert (item["state"], item["uncertainty_reason"], item["acknowledged_at"], item["completed_at"]) == (
        "UNKNOWN", "inconclusive", None, None,
    )
    event, = audit.json()["items"]
    assert (event["action_id"], event["event_type"], event["to_state"]) == (
        str(action_id), "execution_outcome", "UNKNOWN",
    )
    assert "metadata" not in event and "reason_code" not in event
    api.repo.attempt_history.assert_called_once_with(action_id, 1, 2, include_adjudication=False)
    api.repo.attempt_audit.assert_called_once_with(action_id, attempt_id, 1, 3)
    api.repo.update_state.assert_not_called()
    api.repo.append_audit.assert_not_called()
    assert api.actions[action_id].execution_state.value == action["execution_state"]
    assert api.charged == []


def test_opt_in_reversal_history_identifies_original_for_current_administrator(api):
    api.user.update(role="administrator", session_id=uuid4())
    api.repo.active_operator_session.return_value = True
    assert api.create().status_code == 200
    action_id = next(iter(api.actions))
    action = api.actions[action_id]
    original_id = uuid4()
    api.actions[action_id] = replace(action, action_type=ActionType.UNBLOCK_IP, original_action_id=original_id)
    api.repo.attempt_history.return_value = [{
        "action_id": action_id, "attempt_id": uuid4(), "device_id": action.device_id,
        "state": "DISPATCHED", "uncertainty_reason": None, "created_at": NOW, "updated_at": NOW,
        "lease_started_at": NOW, "lease_expires_at": NOW + timedelta(seconds=60), "dispatched_at": NOW,
        "authorization_expires_at": NOW + timedelta(seconds=30), "acknowledged_at": None, "completed_at": None,
    }]
    path = f"/actions/{action_id}/attempts"
    api.repo.reset_mock()
    included = api.send("GET", path, params={"include_reversal": True})
    assert included.status_code == 200 and included.json()[0]["original_action_id"] == str(original_id)
    assert "original_action_id" not in api.send("GET", path).json()[0]
    api.repo.active_operator_session.return_value = False
    assert api.send("GET", path, params={"include_reversal": True}).status_code == 403
    api.repo.update_state.assert_not_called()
    api.repo.append_audit.assert_not_called()


@pytest.mark.parametrize(("path", "params"), [
    ("/actions/{action}/attempts", {"limit": 0}),
    ("/actions/{action}/attempts", {"limit": 101}),
    ("/actions/{action}/attempts", {"offset": 100001}),
    ("/actions/{action}/attempts", {"role": "administrator"}),
    ("/audit", {"attempt_id": "{attempt}"}),
    ("/audit", {"scope": "policies", "action_id": "{action}", "attempt_id": "{attempt}"}),
    ("/audit", {"action_id": "{action}", "attempt_id": "synthetic-invalid"}),
])
def test_invalid_attempt_history_or_audit_query_is_rejected(api, path, params):
    api.user["role"] = "administrator"
    ids = {"action": str(uuid4()), "attempt": str(uuid4())}
    result = api.send("GET", path.format(**ids), params={
        key: value.format(**ids) if isinstance(value, str) else value for key, value in params.items()
    })
    assert result.status_code == 422 and "synthetic-invalid" not in result.text
    api.repo.attempt_history.assert_not_called()
    api.repo.attempt_audit.assert_not_called()


@pytest.mark.parametrize(("token", "current_role", "session_valid", "status"), [
    (None, "administrator", True, 401),
    ("revoked", "administrator", True, 401),
    ("synthetic", "analyst", True, 403),
    ("synthetic", "administrator", False, 403),
])
def test_adjudication_history_checks_session_and_current_role_before_lookup(api, token, current_role, session_valid, status):
    api.user.update(role="administrator", session_id=uuid4())
    api.repo.operator.side_effect = lambda _: (current_role, "active")
    api.repo.active_operator_session.return_value = session_valid
    response = api.send("GET", f"/actions/{uuid4()}/attempts", token=token, params={"include_adjudication": True})
    assert response.status_code == status and response.headers["Cache-Control"] == "no-store"
    api.repo.action_exists.assert_not_called()
    api.repo.attempt_history.assert_not_called()


@pytest.fixture
def evidence_review_api(api):
    api.user["role"] = "administrator"
    assert api.create().status_code == 200
    action_id = next(iter(api.actions))
    api.actions[action_id] = replace(api.actions[action_id], execution_state=ExecutionState.UNKNOWN)
    attempt_id, key = uuid4(), str(uuid4())
    path = f"/actions/{action_id}/attempts/{attempt_id}/reviews"
    body = {"disposition": "recorded", "evidence_reference": str(uuid4())}
    reviews = {}

    def match(action, attempt):
        return (action, attempt) == (action_id, attempt_id)

    def insert(review_id, attempt, reviewer, request, reviewed_at, disposition, reference):
        row = {
            "review_id": review_id, "attempt_id": attempt, "reviewer_user_id": reviewer,
            "reviewed_at": reviewed_at, "disposition": disposition.value, "evidence_reference": reference,
        }
        reviews[(attempt, reviewer, request)] = row
        return row

    api.repo.attempt_exists.side_effect = match
    api.repo.locked_attempt_state.side_effect = lambda action, attempt: "UNKNOWN" if match(action, attempt) else None
    api.repo.evidence_review_by_request.side_effect = lambda *scope: reviews.get(scope)
    api.repo.insert_evidence_review.side_effect = insert
    api.repo.evidence_reviews.side_effect = lambda _, limit, offset: list(reversed(reviews.values()))[offset:offset + limit]
    api.repo.reset_mock()
    return SimpleNamespace(**locals())


def test_evidence_review_records_operator_report_and_audit_without_advancing_state(evidence_review_api):
    fixture = evidence_review_api
    api, path, key, body = fixture.api, fixture.path, fixture.key, fixture.body
    assert api.send("GET", path).json() == []
    first = api.send("POST", path, key=key, json=body)
    assert first.status_code == 200
    row = first.json()
    assert set(row) == {
        "review_id", "action_id", "attempt_id", "reviewer_user_id", "reviewed_at", "disposition",
        "evidence_reference", "source",
    }
    assert row["action_id"] == str(fixture.action_id) and row["attempt_id"] == str(fixture.attempt_id)
    assert row["reviewer_user_id"] == str(api.user["user_id"])
    assert row["source"] == "operator_reported" and row["evidence_reference"] == body["evidence_reference"]
    assert key not in first.text
    assert api.send("POST", path, key=key, json=body).json() == row
    assert api.send("POST", path, key=key, json=body | {"disposition": "conflicting"}).json()["detail"]["code"] == (
        "idempotency_conflict"
    )
    listing = api.send("GET", path, params={"limit": 1, "offset": 0})
    assert listing.status_code == 200 and listing.headers["Cache-Control"] == "no-store" and listing.json() == [row]
    api.repo.evidence_reviews.assert_called_with(fixture.attempt_id, 1, 0)
    api.repo.insert_evidence_review.assert_called_once()
    api.repo.append_audit.assert_called_once()
    event = api.repo.append_audit.call_args
    assert event.args[2:5] == (api.user["user_id"], "execution_review_recorded", ExecutionState.UNKNOWN)
    assert str(event.kwargs["audit_id"]) == row["review_id"] and event.kwargs["attempt_id"] == fixture.attempt_id
    assert api.actions[fixture.action_id].execution_state is ExecutionState.UNKNOWN
    api.repo.update_state.assert_not_called()


@pytest.mark.parametrize(("token", "session_role", "stored_actor", "status"), [
    (None, "administrator", ("administrator", "active"), 401),
    ("revoked", "administrator", ("administrator", "active"), 401),
    ("synthetic", "analyst", ("analyst", "active"), 403),
    ("synthetic", "administrator", ("analyst", "active"), 403),
    ("synthetic", "administrator", ("administrator", "disabled"), 403),
])
def test_evidence_review_requires_current_administrator(evidence_review_api, token, session_role, stored_actor, status):
    fixture = evidence_review_api
    api = fixture.api
    api.user["role"] = session_role
    api.repo.operator.side_effect = lambda _: stored_actor
    assert api.send("GET", fixture.path, token=token).status_code == status
    assert api.send("POST", fixture.path, token=token, key=fixture.key, json=fixture.body).status_code == status
    api.repo.evidence_reviews.assert_not_called()
    api.repo.insert_evidence_review.assert_not_called()
    api.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("case", ["unknown_action", "foreign_attempt", "action_live", "attempt_live", "untrusted_origin"])
def test_evidence_review_rejects_wrong_scope_and_non_uncertain_execution(evidence_review_api, case):
    fixture = evidence_review_api
    api, path, origin = fixture.api, fixture.path, ORIGIN
    if case == "unknown_action":
        path = path.replace(str(fixture.action_id), str(uuid4()))
    elif case == "foreign_attempt":
        path = path.replace(str(fixture.attempt_id), str(uuid4()))
    elif case == "action_live":
        api.actions[fixture.action_id] = replace(api.actions[fixture.action_id], execution_state=ExecutionState.EXECUTING)
    elif case == "attempt_live":
        api.repo.locked_attempt_state.side_effect = None
        api.repo.locked_attempt_state.return_value = "EXECUTING"
    else:
        origin = "https://untrusted.example.invalid"
    response = api.send("POST", path, key=fixture.key, json=fixture.body, origin=origin)
    if case in {"unknown_action", "foreign_attempt"}:
        assert response.status_code == 404
        assert api.send("GET", path).status_code == 404
    else:
        assert response.status_code == (403 if case == "untrusted_origin" else 409)
    api.repo.insert_evidence_review.assert_not_called()
    api.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("changes", [
    {"disposition": "SUCCEEDED"}, {"evidence_reference": "Bearer TEST-SECRET"},
    {"evidence_reference": "00000000-0000-0000-0000-000000000000"},
    {"authorization": "TEST-SECRET"}, {"notes": "TEST-SECRET"}, {"verified": True},
    {"reviewer_user_id": "TEST-SECRET"}, {"reviewed_at": "TEST-SECRET"},
])
def test_evidence_review_validates_only_bounded_operator_metadata(evidence_review_api, changes):
    fixture = evidence_review_api
    result = fixture.api.send("POST", fixture.path, key=fixture.key, json=fixture.body | changes)
    assert result.status_code == 422 and "TEST-SECRET" not in result.text
    fixture.api.repo.insert_evidence_review.assert_not_called()


@pytest.mark.parametrize("key", [None, "TEST-SECRET", "00000000-0000-0000-0000-000000000000"])
def test_evidence_review_rejects_invalid_idempotency_keys(evidence_review_api, key):
    fixture = evidence_review_api
    result = fixture.api.send("POST", fixture.path, key=key, json=fixture.body)
    assert result.status_code == 422 and "TEST-SECRET" not in result.text
    fixture.api.repo.insert_evidence_review.assert_not_called()


def test_evidence_review_rejects_duplicate_header_and_unbounded_pages(evidence_review_api):
    fixture = evidence_review_api
    api = fixture.api
    duplicate = api.client.post(BASE + fixture.path, headers=[
        ("Cookie", f"{SESSION_COOKIE}=synthetic"), ("Origin", ORIGIN),
        ("Idempotency-Key", fixture.key), ("Idempotency-Key", str(uuid4())),
    ], json=fixture.body)
    assert duplicate.status_code == 422
    for params in ({"limit": 101}, {"offset": -1}, {"offset": 100001}):
        assert api.send("GET", fixture.path, params=params).status_code == 422
    api.repo.insert_evidence_review.assert_not_called()
    api.repo.evidence_reviews.assert_not_called()


def test_safe_error_and_router_inventory(api):
    assert api.send("GET", f"/actions/{uuid4()}").status_code == 404
    api.repo.list.side_effect = ResponseStorageError("SQL private TEST-SECRET")
    result = api.send("GET", "/actions")
    assert result.status_code == 503 and "TEST-SECRET" not in result.text
    routes_in_app = {
        (method.upper(), path.removeprefix(BASE))
        for path, methods in app.openapi()["paths"].items()
        if path.startswith(BASE + "/") and not path.startswith((BASE + "/agent/", BASE + "/agent-admin/"))
        for method in methods
    }
    assert routes_in_app == {
        ("PUT", "/ssh/devices/{device_id}"),
        ("POST", "/ssh/actions/{action_id}/assign"),
        ("POST", "/ssh/actions/{action_id}/jobs/{job_id}/quiescence-review"),
        ("POST", "/ssh/actions/{action_id}/jobs/{job_id}/reverse-ip"),
        ("POST", "/ssh/actions/{action_id}/jobs/{job_id}/reverse-domain"),
        ("POST", "/ssh/actions/{action_id}/jobs/{job_id}/reverse-account"),
        ("POST", "/actions/{action_id}/attempts/{attempt_id}/reversal"),
        ("GET", "/actions/{action_id}/attempts/{attempt_id}/reviews"),
        ("POST", "/actions/{action_id}/attempts/{attempt_id}/reviews"),
        ("GET", "/actions"), ("GET", "/actions/{action_id}"), ("GET", "/actions/{action_id}/attempts"),
        ("POST", "/actions"),
        ("POST", "/actions/{action_id}/approve"), ("POST", "/actions/{action_id}/reject"),
        ("POST", "/actions/{action_id}/cancel"), ("GET", "/policies"), ("PATCH", "/policies"), ("GET", "/audit"),
    }


def test_scan_findings_are_operator_scoped_and_preserve_unknown_threat_count(api):
    created = api.create()
    assert created.status_code == 200
    action_id = created.json()["action_id"]
    path = f"/actions/{action_id}"
    api.repo.scan_findings.return_value = None
    assert api.send("GET", path, token=None).status_code == 401
    api.repo.scan_findings.assert_not_called()
    assert api.send("GET", path).json()["scan_findings"] is None
    api.repo.scan_findings.return_value = {
        "endpoint": "LAPTOP-B", "target": r"C:\ProgramData\IntelSOC-SSH-Scan\fixture.txt", "fixture_sha256": "a" * 64,
        "started_at": NOW.isoformat(), "finished_at": (NOW + timedelta(seconds=1)).isoformat(),
        "duration_ms": 1000, "completion_status": "completed", "evidence_source": "windows_security",
        "start_record_id": 100, "terminal_record_id": 101,
    }
    result = api.send("GET", path)
    assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
    findings = result.json()["scan_findings"]
    assert findings["completion_status"] == "completed"
    assert findings["threat_count"] is None and findings["threats"] is None


def test_ssh_configuration_api_reuses_session_origin_quota_and_admin_permissions(api, monkeypatch):
    service = SSHExecutionService()
    repo = api.repo
    repo.device.return_value = RegisteredDevice("windows", "active", "normal")
    repo.configuration.return_value = repo._one.return_value = None
    monkeypatch.setattr(service, "_transaction", api.setup.service._transaction)
    monkeypatch.setitem(app.dependency_overrides, routes.get_ssh_execution_service, lambda: service)
    device = api.setup.request.device_id
    path = f"/ssh/devices/{device}"
    request = {"expected_revision": 0, **asdict(fixture_config())}
    assert api.send("PUT", path, token=None, json=request).status_code == 401
    assert api.send("PUT", path, origin=None, json=request).status_code == 403
    assert api.charged == []
    assert api.send("PUT", path, json=request).status_code == 403
    repo.save_configuration.assert_not_called()
    api.user["role"] = "administrator"
    rejected = api.send("PUT", path, json={**request, "private_key": "SYNTHETIC-SECRET"})
    assert rejected.status_code == 422 and "SYNTHETIC-SECRET" not in rejected.text
    result = api.send("PUT", path, json=request)
    assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
    assert result.json() == {"device_id": str(device), "revision": 1, "enabled": True}
    repo.save_configuration.assert_called_once()


@pytest.mark.parametrize("unavailable", [False, True])
def test_mutation_rate_limit_is_fail_closed(api, monkeypatch, unavailable):
    def limit(*, user_id):
        assert user_id == api.user["user_id"]
        if unavailable:
            raise rate_limit.RateLimitUnavailable("TEST-SECRET")
        raise rate_limit.ResponseMutationRateLimitExceeded(12)

    monkeypatch.setattr(routes, "enforce_response_mutation_rate_limit", limit)
    result = api.create()
    assert result.status_code == (503 if unavailable else 429) and "TEST-SECRET" not in result.text
    if not unavailable:
        assert result.headers["Retry-After"] == "12"
    api.repo.insert_action.assert_not_called()


def test_response_quota_uses_existing_atomic_script_and_separate_key(monkeypatch):
    redis = MagicMock()
    client = redis.return_value.__enter__.return_value
    client.eval.return_value = (1, 0)
    monkeypatch.setattr(rate_limit.redis, "Redis", redis)
    monkeypatch.setattr(rate_limit, "get_redis_config", lambda: {})
    rate_limit.enforce_response_mutation_rate_limit(user_id=uuid4())
    script, count, name, *args = client.eval.call_args.args
    assert script is rate_limit.PROVISIONING_RATE_LIMIT_SCRIPT and count == 1
    assert name.startswith("intelsoc:response:mutation:operator:")
    assert args == [60, 30, 0, 0, 1]


@pytest.mark.parametrize("prefix", [CREDENTIAL_PREFIX, ENROLLMENT_PREFIX])
def test_agent_secret_in_action_parameters_has_no_error_or_projection_echo(api, prefix):
    _, token = generate_agent_secret(prefix)
    parameters = {"pid": 42, "started_at": NOW.isoformat(), "executable": rf"C:\Tools\{token}\tool.exe"}
    rejected = api.create(action_type="kill_process", parameters=parameters)
    assert rejected.status_code == 422 and rejected.headers["Cache-Control"] == "no-store"
    assert token not in rejected.text
    api.repo.insert_action.assert_not_called()
    assert api.send("GET", "/actions").json() == []

    safe = api.create()
    assert safe.status_code == 200
    action_id = safe.json()["action_id"]
    stored_id = next(iter(api.actions))
    api.actions[stored_id] = replace(api.actions[stored_id], action_type=ActionType.KILL_PROCESS, parameters=parameters)
    detail = api.send("GET", "/actions/" + action_id)
    listing = api.send("GET", "/actions")
    assert detail.status_code == listing.status_code == 200
    assert token not in detail.text and token not in listing.text
    assert listing.json() == [detail.json()]
    assert detail.json() == {
        **safe.json(), "action_type": "kill_process", "target_key": "Sensitive target withheld", "parameters": {},
    }
    assert api.actions[stored_id].parameters == parameters



def affected_action(api, prefix, key, *, target_only=False):
    created = api.send("POST", "/actions", key=key, json=api.payload)
    assert created.status_code == 200
    action = next(row for row in api.actions.values() if str(row.action_id) == created.json()["action_id"])
    _, secret = generate_agent_secret(prefix)
    path = r"C:\Tools\tool.exe" if target_only else rf"C:\Tools\{secret}\tool.exe"
    target_key = f"historical:{secret}" if target_only else action.target_key
    action = replace(action, action_type=ActionType.KILL_PROCESS, target_key=target_key, parameters={
        "pid": 42, "started_at": NOW.isoformat(), "executable": path,
    })
    api.actions[action.action_id] = action
    return action, secret


@pytest.mark.parametrize("two_affected", [False, True])
def test_safe_projection_preserves_mixed_action_pages_and_pagination(api, two_affected):
    first = api.create()
    assert first.status_code == 200
    affected, secret = affected_action(api, CREDENTIAL_PREFIX, "historical-credential")
    second = api.send("POST", "/actions", key="normal-neighbor", json=api.payload)
    assert second.status_code == 200
    sensitive = [(affected, secret)]
    if two_affected:
        sensitive.append(affected_action(api, ENROLLMENT_PREFIX, "historical-token", target_only=True))
    stored_before, fingerprints_before = api.actions.copy(), api.keys.copy()

    page = api.send("GET", "/actions", params={"limit": 3, "offset": 0})
    assert page.status_code == 200
    head = page.json()
    assert len(head) == 3 and head[0] == first.json() and head[2] == second.json()
    next_page = api.send("GET", "/actions", params={"limit": 3, "offset": 3})
    assert next_page.status_code == 200 and len(next_page.json()) == int(two_affected)
    rows = {row["action_id"]: row for row in head + next_page.json()}
    assert len(rows) == 2 + len(sensitive)
    combined = api.send("GET", "/actions", params={"limit": 10})
    assert combined.status_code == 200
    assert combined.json() == head + next_page.json()
    for action, value in sensitive:
        row = rows[str(action.action_id)]
        assert (row["target_key"], row["parameters"]) == ("Sensitive target withheld", {})
        assert row["action_type"] == "kill_process" and row["execution_state"] == "PENDING_APPROVAL"
        assert value not in page.text and value not in next_page.text and value not in combined.text
    assert api.actions == stored_before and api.keys == fingerprints_before


@pytest.mark.parametrize("operation,role,own,expected,state", [
    ("cancel", "analyst", True, 200, ExecutionState.CANCELLED),
    ("cancel", "analyst", False, 403, ExecutionState.PENDING_APPROVAL),
    ("reject", "administrator", False, 200, ExecutionState.REJECTED),
    ("approve", "administrator", False, 403, ExecutionState.PENDING_APPROVAL),
])
def test_affected_action_mutation_reports_actual_outcome(api, caplog, operation, role, own, expected, state):
    action, secret = affected_action(api, ENROLLMENT_PREFIX, "affected")
    fingerprints = api.keys.copy()
    api.repo.reset_mock()
    api.user["role"] = role
    if not own:
        api.user["user_id"] = uuid4()
    result = api.send("POST", f"/actions/{action.action_id}/{operation}", json={"reason": "Containment review"})
    assert result.status_code == expected
    stored = api.actions[action.action_id]
    assert stored.execution_state is state
    assert stored.parameters == action.parameters and stored.target_key == action.target_key
    assert api.keys == fingerprints
    assert secret not in result.text and secret not in caplog.text
    if expected == 200:
        row = result.json()
        assert row["execution_state"] == state.value and row["action_id"] == str(action.action_id)
        assert (row["target_key"], row["parameters"]) == ("Sensitive target withheld", {})
        api.repo.update_state.assert_called_once()
        api.repo.append_audit.assert_called_once()
        audit = api.repo.append_audit.call_args
        assert audit.args[3] == state.value.lower()
        assert secret not in repr(audit.kwargs)
    else:
        api.repo.update_state.assert_not_called()
        api.repo.append_audit.assert_not_called()


@pytest.mark.parametrize("failure", ["write", "commit"])
def test_affected_action_cancellation_storage_failure_is_not_success(api, setup, monkeypatch, failure):
    action, secret = affected_action(api, CREDENTIAL_PREFIX, "affected")
    api.repo.reset_mock()
    if failure == "write":
        api.repo.update_state.side_effect = ResponseStorageError("synthetic write failure")
    else:
        original = setup.service._transaction

        @contextmanager
        def fail_commit():
            with original() as db:
                yield db
                api.actions[action.action_id] = action
                raise ResponseStorageError("synthetic commit failure")

        monkeypatch.setattr(setup.service, "_transaction", fail_commit)
    result = api.send("POST", f"/actions/{action.action_id}/cancel", json={"reason": "Containment review"})
    assert result.status_code == 503 and secret not in result.text
    assert api.actions[action.action_id] == action
    api.repo.update_state.assert_called_once()
    assert api.repo.append_audit.call_count == int(failure == "commit")
