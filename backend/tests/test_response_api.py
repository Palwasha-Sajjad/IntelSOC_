from dataclasses import replace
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
from app.response.domain import ExecutionState
from app.response.persistence import RegisteredDevice
from app.response.service import ResponseStorageError
from app.services import auth_rate_limit_service as rate_limit

from test_response_service import NOW, default_policy, setup, to_result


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
        ("GET", "/actions"), ("GET", f"/actions/{uuid4()}"), ("POST", "/actions"),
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


def test_safe_error_and_router_inventory(api):
    assert api.send("GET", f"/actions/{uuid4()}").status_code == 404
    api.repo.list.side_effect = ResponseStorageError("SQL private TEST-SECRET")
    result = api.send("GET", "/actions")
    assert result.status_code == 503 and "TEST-SECRET" not in result.text
    routes_in_app = {
        (method.upper(), path.removeprefix(BASE))
        for path, methods in app.openapi()["paths"].items() if path.startswith(BASE + "/")
        for method in methods
    }
    assert routes_in_app == {
        ("GET", "/actions"), ("GET", "/actions/{action_id}"), ("POST", "/actions"),
        ("POST", "/actions/{action_id}/approve"), ("POST", "/actions/{action_id}/reject"),
        ("POST", "/actions/{action_id}/cancel"), ("GET", "/policies"), ("PATCH", "/policies"), ("GET", "/audit"),
    }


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
