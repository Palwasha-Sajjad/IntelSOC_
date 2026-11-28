from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call
from uuid import uuid4

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from app.api import rbac
from app.api.routes import response, response_agents
from app.api.routes.auth import SESSION_COOKIE
from app.main import app
from app.response.agent_persistence import AgentRepository
from app.response.agent_secrets import (
    CREDENTIAL_PREFIX, ENROLLMENT_PREFIX, SECRET_LENGTH, credential_identifier, generate_agent_secret,
)
from app.response.agent_service import AgentAuthenticationFailed, AgentPrincipal, ResponseAgentService
from app.response.service import ResponseConflict, ResponseForbidden, ResponseNotFound, _reason
from app.services import auth_rate_limit_service as quotas
from app.services.auth_security_service import hash_token

from test_response_authorization import authenticated_principal


NOW = datetime(2026, 11, 27, tzinfo=timezone.utc)
ADMIN_PATH = "/api/v1/response/agent-admin/devices/"
EXCHANGE = "/api/v1/response/agent/enroll"
ORIGIN = "https://dashboard.example.invalid"


@pytest.fixture
def agent(monkeypatch):
    service = ResponseAgentService()
    repo = Mock(spec=AgentRepository)
    repo.operator.return_value = ("administrator", "active")
    repo.device_status.return_value = "active"
    repo.pending_enrollment.return_value = None
    repo.active_credential.return_value = None
    repo.now.return_value = NOW
    admin = authenticated_principal(uuid4(), "administrator")
    device = uuid4()
    token_id, token = generate_agent_secret(ENROLLMENT_PREFIX)
    credential_id, credential = generate_agent_secret(CREDENTIAL_PREFIX)
    repo.credential_device.return_value = device
    repo.credential.return_value = {"status": "active", "verifier": hash_token(credential)}
    repo.enrollment.return_value = {
        "status": "pending", "verifier": hash_token(token), "authorized_by": admin.user_id,
        "expires_at": NOW + timedelta(minutes=10), "replaces_credential_id": None,
    }
    identifier_limiter, source_limiter, verification_limiter = Mock(), Mock(), Mock()

    @contextmanager
    def transaction():
        yield None, repo

    monkeypatch.setattr(service, "_transaction", transaction)
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_enrollment_identifier_limit", identifier_limiter)
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_verification_limit", verification_limiter)
    monkeypatch.setattr(response_agents, "enforce_response_agent_enrollment_identifier_limit", identifier_limiter)
    monkeypatch.setattr(response_agents, "enforce_response_agent_enrollment_source_limit", source_limiter)
    return SimpleNamespace(**locals())


def test_authorizes_fixed_device_and_stores_only_verifier(agent):
    issued = agent.service.authorize_enrollment(agent.device, agent.admin)
    assert issued.expires_at == NOW + timedelta(minutes=10)
    assert issued.device_id == agent.device
    assert credential_identifier(issued.enrollment_token, ENROLLMENT_PREFIX) == issued.enrollment_id
    assert issued.enrollment_token not in repr(issued)
    agent.repo.issue_enrollment.assert_called_once_with(
        agent.device, issued.enrollment_id, hash_token(issued.enrollment_token), agent.admin.user_id, None,
        NOW, issued.expires_at,
    )
    agent.repo.agent_audit.assert_called_once_with(
        "response_agent_enrollment_authorized", agent.device, NOW,
        operator=agent.admin.user_id, enrollment=issued.enrollment_id, credential=None,
    )


@pytest.mark.parametrize("role,status", [
    ("analyst", "active"), ("viewer", "active"), ("administrator", "suspended"),
])
def test_role_is_rechecked_under_transaction(agent, role, status):
    agent.repo.operator.return_value = (role, status)
    with pytest.raises(ResponseForbidden):
        agent.service.authorize_enrollment(agent.device, agent.admin)
    agent.repo.device_status.assert_not_called()
    agent.repo.issue_enrollment.assert_not_called()


@pytest.mark.parametrize("status,error", [(None, ResponseNotFound), ("disabled", ResponseConflict)])
def test_enrollment_authorization_requires_existing_active_device(agent, status, error):
    agent.repo.device_status.return_value = status
    with pytest.raises(error):
        agent.service.authorize_enrollment(agent.device, agent.admin)
    agent.repo.issue_enrollment.assert_not_called()


def test_rotation_requires_expected_current_credential_and_retains_it_until_exchange(agent):
    agent.repo.active_credential.return_value = agent.credential_id
    for wrong in [None, uuid4()]:
        with pytest.raises(ResponseConflict):
            agent.service.authorize_enrollment(agent.device, agent.admin, replaces=wrong)
    issue = agent.service.authorize_enrollment(agent.device, agent.admin, replaces=agent.credential_id)
    agent.repo.end_credential.assert_not_called()
    agent.repo.agent_audit.assert_called_once_with(
        "response_agent_replacement_authorized", agent.device, NOW,
        operator=agent.admin.user_id, enrollment=issue.enrollment_id, credential=agent.credential_id,
    )
    agent.repo.enrollment.return_value["replaces_credential_id"] = agent.credential_id
    agent.service.enroll(agent.device, agent.token)
    agent.repo.end_credential.assert_called_once_with(agent.device, agent.credential_id, None, NOW)


def test_issuing_rejects_unexpired_pending_authorization_but_can_replace_expired_token(agent):
    pending = {"expires_at": NOW + timedelta(seconds=1), "enrollment_id": agent.token_id}
    agent.repo.pending_enrollment.return_value = pending
    with pytest.raises(ResponseConflict):
        agent.service.authorize_enrollment(agent.device, agent.admin)
    pending["expires_at"] = NOW
    agent.repo.revoke_enrollment.return_value = {"authorized_by": agent.admin.user_id}
    agent.service.authorize_enrollment(agent.device, agent.admin)
    agent.repo.revoke_enrollment.assert_called_once_with(agent.device, agent.token_id, agent.admin.user_id, NOW)
    assert [call.args[0] for call in agent.repo.agent_audit.call_args_list] == [
        "response_agent_enrollment_revoked", "response_agent_enrollment_authorized",
    ]


@pytest.mark.parametrize("case", ["expired", "consumed", "revoked", "cross-device", "wrong-secret", "disabled",
                                  "unexpected-active", "wrong-purpose", "telemetry"])
def test_denied_exchange_does_not_consume_or_issue(agent, case):
    device, token = agent.device, agent.token
    record = agent.repo.enrollment.return_value
    if case == "expired":
        record["expires_at"] = NOW
    elif case in {"consumed", "revoked"}:
        record["status"] = case
    elif case == "cross-device":
        device = uuid4()
        agent.repo.enrollment.side_effect = lambda bound, _, *, lock: record if bound == agent.device else None
    elif case == "wrong-secret":
        token = token[:-43] + "B" * 43
    elif case == "disabled":
        agent.repo.device_status.return_value = "disabled"
    elif case == "unexpected-active":
        agent.repo.active_credential.return_value = uuid4()
    elif case == "wrong-purpose":
        token = agent.credential
    else:
        token = "synthetic-shared-ingest-key"
    with pytest.raises(AgentAuthenticationFailed):
        agent.service.enroll(device, token)
    if case != "disabled" and case != "unexpected-active":
        agent.repo.device_status.assert_not_called()
    agent.repo.consume_enrollment.assert_not_called()
    agent.repo.issue_credential.assert_not_called()
    agent.repo.agent_audit.assert_not_called()


def test_exchange_consumes_token_and_attributes_secret_free_audit(agent):
    issued = agent.service.enroll(agent.device, agent.token)
    assert issued.credential not in repr(issued)
    agent.identifier_limiter.assert_called_once_with(agent.token_id)
    assert agent.repo.method_calls[:5] == [
        call.enrollment(agent.device, agent.token_id, lock=False),
        call.now(),
        call.device_status(agent.device, write=True),
        call.enrollment(agent.device, agent.token_id, lock=True),
        call.now(),
    ]
    agent.repo.consume_enrollment.assert_called_once_with(agent.device, agent.token_id, NOW)
    agent.repo.issue_credential.assert_called_once_with(
        agent.device, issued.credential_id, agent.token_id, hash_token(issued.credential), NOW,
    )
    assert [call.args[0] for call in agent.repo.agent_audit.call_args_list] == [
        "response_agent_enrollment_consumed", "response_agent_credential_issued",
    ]
    assert all(call.kwargs["authorized_by"] == agent.admin.user_id for call in agent.repo.agent_audit.call_args_list)
    assert issued.credential not in repr(agent.repo.agent_audit.call_args_list)


@pytest.mark.parametrize("case", ["valid", "invalid-secret", "unknown", "missing", "revoked", "superseded",
                                  "cross-device", "inactive", "telemetry", "operator", "enrollment", "oversized"])
def test_device_bound_authentication_returns_distinct_trusted_principal(agent, case):
    token, device = agent.credential, agent.device
    if case == "invalid-secret":
        token = token[:-43] + "B" * 43
    elif case == "unknown":
        agent.repo.credential_device.return_value = None
    elif case == "missing":
        token = None
    elif case in {"revoked", "superseded"}:
        agent.repo.credential.return_value["status"] = case
    elif case == "cross-device":
        device = uuid4()
    elif case == "inactive":
        agent.repo.device_status.return_value = "revoked"
    elif case == "telemetry":
        token = "synthetic-ingest"
    elif case == "operator":
        token = "A" * 43
    elif case == "enrollment":
        token = agent.token
    elif case == "oversized":
        token = token + "A" * 3000
    if case == "valid":
        result = agent.service.authenticate(token, source_ip="192.0.2.1", device=device)
        assert result.device_id == agent.device and result.credential_id == agent.credential_id
        assert result.is_authenticated()
        assert not AgentPrincipal(agent.device, agent.credential_id).is_authenticated()
        assert token not in repr(result)
        with pytest.raises(ResponseForbidden):
            agent.service.history(agent.device, result, limit=10, offset=0)
    else:
        with pytest.raises(AgentAuthenticationFailed):
            agent.service.authenticate(token, source_ip="192.0.2.1", device=device)
    agent.verification_limiter.assert_called_once()
    if case in {"missing", "telemetry", "operator", "enrollment", "oversized"}:
        agent.repo.credential_device.assert_not_called()


def test_revoke_active_credential_also_revokes_its_pending_replacement(agent):
    agent.repo.end_credential.return_value = {"enrollment_id": agent.token_id}
    pending_id = uuid4()
    agent.repo.pending_enrollment.return_value = {
        "enrollment_id": pending_id, "replaces_credential_id": agent.credential_id,
    }
    agent.repo.revoke_enrollment.return_value = {"authorized_by": agent.admin.user_id}
    agent.service.revoke_credential(agent.device, agent.credential_id, agent.admin)
    agent.repo.end_credential.assert_called_once_with(agent.device, agent.credential_id, agent.admin.user_id, NOW)
    agent.repo.revoke_enrollment.assert_called_once_with(agent.device, pending_id, agent.admin.user_id, NOW)


def test_pre_auth_quota_denial_prevents_database_work(agent):
    agent.identifier_limiter.side_effect = quotas.RateLimitUnavailable
    agent.verification_limiter.side_effect = quotas.RateLimitUnavailable
    with pytest.raises(quotas.RateLimitUnavailable):
        agent.service.authenticate(agent.credential, source_ip="192.0.2.1")
    with pytest.raises(quotas.RateLimitUnavailable):
        agent.service.enroll(agent.device, agent.token)
    agent.repo.device_status.assert_not_called()
    agent.repo.credential_device.assert_not_called()


@pytest.fixture
def api(agent, monkeypatch):
    def validate(token):
        if token != "synthetic-operator":
            raise rbac.InvalidSession
        return {"user_id": agent.admin.user_id, "role": agent.repo.operator.return_value[0], "status": "active"}

    monkeypatch.setenv("INTELSOC_DASHBOARD_ORIGIN", ORIGIN)
    monkeypatch.setattr(rbac, "validate_session", validate)
    monkeypatch.setattr(response, "enforce_response_mutation_rate_limit", lambda **_: None)
    monkeypatch.setitem(app.dependency_overrides, response_agents.get_agent_service, lambda: agent.service)
    return TestClient(app)


@pytest.mark.parametrize("role,headers,code", [
    ("administrator", {}, 403),
    ("administrator", {"Origin": ORIGIN}, 401),
    ("administrator", {"Origin": "https://untrusted.example.invalid", "Cookie": SESSION_COOKIE + "=synthetic-operator"}, 403),
    ("analyst", {"Origin": ORIGIN, "Cookie": SESSION_COOKIE + "=synthetic-operator"}, 403),
    ("viewer", {"Origin": ORIGIN, "Cookie": SESSION_COOKIE + "=synthetic-operator"}, 403),
])
def test_admin_route_requires_session_role_and_trusted_origin(api, agent, role, headers, code):
    agent.repo.operator.return_value = (role, "active")
    assert api.post(ADMIN_PATH + str(agent.device) + "/enrollments", json={}, headers=headers).status_code == code
    agent.repo.issue_enrollment.assert_not_called()


def test_issued_secrets_are_returned_only_in_secret_responses(api, agent):
    headers = {"Origin": ORIGIN, "Cookie": SESSION_COOKIE + "=synthetic-operator"}
    authorized = api.post(ADMIN_PATH + str(agent.device) + "/enrollments", json={}, headers=headers)
    exchange = api.post(EXCHANGE, json={"device_id": str(agent.device), "enrollment_token": agent.token})
    for result in (authorized, exchange):
        assert result.status_code == 201
        assert result.headers["Cache-Control"] == "no-store"
    assert len(authorized.json()["enrollment_token"]) == len(exchange.json()["credential"]) == SECRET_LENGTH

    agent.repo.availability_metadata.return_value = {
        "device_status": "active", "credential_status": "active", "now": NOW,
        "first_heartbeat_at": None, "last_heartbeat_at": None, "agent_version": None,
        "protocol_version": None, "platform": None, "reported_capabilities": [],
    }
    agent.repo.history.return_value = {
        "device_id": agent.device, "credentials": [{
            "credential_id": agent.credential_id, "enrollment_id": agent.token_id, "status": "active",
            "issued_at": NOW, "ended_at": None, "revoked_by": None, "verifier": "synthetic-do-not-echo",
        }], "enrollments": [],
    }
    history = api.get(ADMIN_PATH + str(agent.device), headers=headers)
    assert history.status_code == 200
    assert "verifier" not in history.json()["credentials"][0]


def test_exchanges_require_correct_secret_and_errors_redact_inputs(api, agent):
    for value in ["SYNTHETIC_SECRET" * 40, agent.token]:
        body = {"device_id": str(agent.device), "enrollment_token": value}
        if value == agent.token:
            body["ignored"] = value
        result = api.post(EXCHANGE, json=body)
        assert result.status_code == 422 and value not in result.text
        assert result.headers["Cache-Control"] == "no-store"

    headers = {"Cookie": SESSION_COOKIE + "=synthetic-operator", "X-IntelSOC-Key": "synthetic-shared-key"}
    bad = "A" * SECRET_LENGTH
    result = api.post(EXCHANGE, json={"device_id": str(agent.device), "enrollment_token": bad}, headers=headers)
    assert result.status_code == 401 and bad not in result.text
    assert api.get("/api/v1/response/actions", headers={"Authorization": "Bearer " + agent.credential}).status_code == 401


def test_authentication_dependency_keeps_cookie_and_telemetry_credentials_separate(agent):
    test_app = FastAPI()
    test_app.dependency_overrides[response_agents.get_agent_service] = lambda: agent.service

    @test_app.get("/test/{device_id}")
    def protected(principal: AgentPrincipal = Depends(response_agents.require_response_agent)):
        return {"device_id": str(principal.device_id), "trusted": principal.is_authenticated()}

    client = TestClient(test_app)
    path = "/test/" + str(agent.device)
    assert client.get(path, headers={
        "Cookie": SESSION_COOKIE + "=synthetic-operator", "X-IntelSOC-Key": "synthetic-ingest",
    }).status_code == 401
    headers = {"Authorization": "Bearer " + agent.credential}
    assert client.get(path, headers=headers).json() == {"device_id": str(agent.device), "trusted": True}
    assert client.get("/test/" + str(uuid4()), headers=headers).status_code == 401
    assert client.get(path, headers=[*headers.items(), *headers.items()]).status_code == 401


@pytest.mark.parametrize("blocked", [False, True])
def test_verification_uses_existing_source_and_identifier_buckets(monkeypatch, blocked):
    redis_client = MagicMock()
    eval_script = redis_client.return_value.__enter__.return_value.eval
    eval_script.return_value = (0, 8) if blocked else (1, 0)
    monkeypatch.setattr(quotas.redis, "Redis", redis_client)
    if blocked:
        with pytest.raises(quotas.ResponseMutationRateLimitExceeded) as raised:
            quotas.enforce_response_agent_verification_limit(uuid4(), "192.0.2.1")
        assert raised.value.retry_after == 8
    else:
        quotas.enforce_response_agent_verification_limit(uuid4(), "192.0.2.1")
    script, key_count, identifier, source, *limits = eval_script.call_args.args
    assert script is quotas.RATE_LIMIT_SCRIPT and key_count == 2 and limits == [60, 120, 240]
    assert identifier.startswith("intelsoc:response:agent:verify:id:")
    assert source.startswith("intelsoc:response:agent:verify:ip:")


def test_agent_route_inventory_and_reason_redaction():
    operations = {(method.upper(), path) for path, methods in app.openapi()["paths"].items()
                  if path.startswith(("/api/v1/response/agent/", "/api/v1/response/agent-admin/"))
                  for method in methods}
    device = ADMIN_PATH + "{device_id}"
    assert operations == {
        ("POST", EXCHANGE), ("POST", "/api/v1/response/agent/heartbeat"),
        ("POST", "/api/v1/response/agent/poll"),
        ("POST", "/api/v1/response/agent/actions/{action_id}/ack"),
        ("POST", "/api/v1/response/agent/actions/{action_id}/result"),
        ("POST", device + "/enrollments"), ("GET", device),
        ("DELETE", device + "/enrollments/{enrollment_id}"), ("DELETE", device + "/credentials/{credential_id}"),
    }
    for purpose in [CREDENTIAL_PREFIX, ENROLLMENT_PREFIX]:
        _, secret = generate_agent_secret(purpose)
        with pytest.raises(ValueError, match="must not contain authentication credentials") as raised:
            _reason("Review pasted " + secret)
        assert secret not in str(raised.value)


def test_agent_secrets_are_not_accepted_in_policy_documents():
    from app.response.policy import PolicySettings

    from test_response_service import default_policy

    for prefix in (CREDENTIAL_PREFIX, ENROLLMENT_PREFIX):
        _, secret = generate_agent_secret(prefix)
        document = default_policy()
        document["protected_executables"] = ["/opt/" + secret]
        with pytest.raises(ValueError, match="invalid policy document") as raised:
            PolicySettings.from_document(document)
        assert secret not in str(raised.value)


def test_revoke_endpoints_require_administrator_and_confirm_no_content(api, agent):
    path = ADMIN_PATH + str(agent.device)
    headers = {"Origin": ORIGIN, "Cookie": SESSION_COOKIE + "=synthetic-operator"}
    enrollment_path = path + "/enrollments/" + str(agent.token_id)
    credential_path = path + "/credentials/" + str(agent.credential_id)
    agent.repo.operator.return_value = ("analyst", "active")
    assert api.delete(enrollment_path, headers=headers).status_code == 403
    assert api.delete(credential_path, headers=headers).status_code == 403
    agent.repo.revoke_enrollment.assert_not_called()
    agent.repo.end_credential.assert_not_called()
    agent.repo.operator.return_value = ("administrator", "active")
    agent.repo.revoke_enrollment.return_value = {"authorized_by": agent.admin.user_id}
    agent.repo.end_credential.return_value = {"enrollment_id": agent.token_id}
    for candidate in (enrollment_path, credential_path):
        result = api.delete(candidate, headers=headers)
        assert result.status_code == 204 and not result.content
        assert result.headers["Cache-Control"] == "no-store"


@pytest.mark.parametrize("bucket", ["source_limiter", "identifier_limiter"])
def test_exchange_rate_limit_and_storage_outage_have_safe_http_errors(api, agent, bucket):
    data = {"device_id": str(agent.device), "enrollment_token": agent.token}
    for error, code in [(quotas.ResponseMutationRateLimitExceeded(5), 429),
                        (quotas.RateLimitUnavailable(agent.token), 503)]:
        getattr(agent, bucket).side_effect = error
        result = api.post(EXCHANGE, json=data)
        assert result.status_code == code and agent.token not in result.text
        if code == 429:
            assert result.headers["Retry-After"] == "5"
    agent.repo.enrollment.assert_not_called()


@pytest.mark.parametrize("kind,identifier_charged", [
    ("malformed-json", False), ("empty-body", False), ("missing-token", False), ("oversized-token", False),
    ("wrong-type", False), ("invalid-device", True), ("unexpected-field", True),
])
def test_invalid_exchange_charges_source_and_only_a_parseable_identifier(api, agent, kind, identifier_charged):
    data = {"device_id": str(agent.device), "enrollment_token": agent.token}
    if kind == "malformed-json":
        response = api.post(EXCHANGE, content='{"enrollment_token":"' + agent.token,
                            headers={"Content-Type": "application/json"})
    elif kind == "empty-body":
        response = api.post(EXCHANGE)
    else:
        if kind == "missing-token":
            del data["enrollment_token"]
        elif kind == "oversized-token":
            data["enrollment_token"] += "A"
        elif kind == "wrong-type":
            data["enrollment_token"] = {"value": agent.token}
        elif kind == "invalid-device":
            data["device_id"] = "invalid"
        else:
            data["unknown"] = True
        response = api.post(EXCHANGE, json=data)
    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"
    assert agent.token not in response.text
    agent.source_limiter.assert_called_once_with("testclient")
    if identifier_charged:
        agent.identifier_limiter.assert_called_once_with(agent.token_id)
    else:
        agent.identifier_limiter.assert_not_called()
    assert not agent.repo.method_calls


def test_valid_exchange_charges_source_and_identifier_once(api, agent):
    response = api.post(EXCHANGE, json={"device_id": str(agent.device), "enrollment_token": agent.token},
                        headers={"X-Forwarded-For": "192.0.2.99"})
    assert response.status_code == 201
    agent.source_limiter.assert_called_once_with("testclient")
    agent.identifier_limiter.assert_called_once_with(agent.token_id)


def test_source_quota_is_checked_before_body_read(api, agent, monkeypatch):
    original = Request.stream
    observed = []

    async def stream(request):
        observed.append(request.url.path)
        async for chunk in original(request):
            yield chunk

    monkeypatch.setattr(Request, "stream", stream)
    agent.source_limiter.side_effect = quotas.ResponseMutationRateLimitExceeded(5)
    rejected = api.post(EXCHANGE, content="{", headers={"Content-Type": "application/json"})
    assert rejected.status_code == 429 and rejected.headers["Retry-After"] == "5"
    assert observed == []
    agent.identifier_limiter.assert_not_called()
    assert not agent.repo.method_calls
    agent.source_limiter.side_effect = None
    assert api.post(EXCHANGE, content="{", headers={"Content-Type": "application/json"}).status_code == 422
    assert observed == [EXCHANGE]


def test_changing_enrollment_identifiers_does_not_bypass_source_quota(api, agent, monkeypatch):
    redis_client = MagicMock()
    counters = {}

    def evaluate(script, key_count, key, *args):
        assert script is quotas.PROVISIONING_RATE_LIMIT_SCRIPT and key_count == 1
        limit = 60 if ":ip:" in key else 10
        assert args == (60, limit, 0, 0, 1)
        counters[key] = counters.get(key, 0) + 1
        return (1, 0) if counters[key] <= limit else (0, 9)

    redis_client.return_value.__enter__.return_value.eval.side_effect = evaluate
    monkeypatch.setattr(quotas.redis, "Redis", redis_client)
    monkeypatch.setattr(response_agents, "enforce_response_agent_enrollment_source_limit",
                        quotas.enforce_response_agent_enrollment_source_limit)
    monkeypatch.setattr(response_agents, "enforce_response_agent_enrollment_identifier_limit",
                        quotas.enforce_response_agent_enrollment_identifier_limit)
    for attempt in range(61):
        _, token = generate_agent_secret(ENROLLMENT_PREFIX)
        response = api.post(EXCHANGE, json={"device_id": "invalid", "enrollment_token": token},
                            headers={"X-Forwarded-For": f"192.0.2.{attempt + 1}"})
        assert response.status_code == (422 if attempt < 60 else 429)
        assert token not in response.text
    assert [count for key, count in counters.items() if ":ip:" in key] == [61]
    assert [count for key, count in counters.items() if ":id:" in key] == [1] * 60
    assert not agent.repo.method_calls


def test_identifier_quota_blocks_a_parseable_token_on_schema_failure(api, agent):
    agent.identifier_limiter.side_effect = quotas.ResponseMutationRateLimitExceeded(7)
    rejected = api.post(EXCHANGE, json={"device_id": "invalid", "enrollment_token": agent.token})
    assert rejected.status_code == 429 and rejected.headers["Retry-After"] == "7"
    assert agent.token not in rejected.text
    agent.identifier_limiter.assert_called_once_with(agent.token_id)
    agent.source_limiter.assert_called_once_with("testclient")
    assert not agent.repo.method_calls


def test_unknown_enrollment_never_locks_device(agent):
    agent.repo.enrollment.return_value = None
    with pytest.raises(AgentAuthenticationFailed):
        agent.service.enroll(agent.device, agent.token)
    agent.repo.enrollment.assert_called_once_with(agent.device, agent.token_id, lock=False)
    agent.repo.device_status.assert_not_called()


@pytest.mark.parametrize("change", ["revoked", "consumed", "expired", "verifier", "binding", "device"])
def test_enrollment_revalidates_after_preliminary_read(agent, change):
    preliminary = agent.repo.enrollment.return_value
    authoritative = preliminary.copy()
    if change in {"revoked", "consumed"}:
        authoritative["status"] = change
    elif change == "expired":
        agent.repo.now.side_effect = [NOW, preliminary["expires_at"]]
    elif change == "verifier":
        authoritative["verifier"] = "0" * 64
    elif change == "binding":
        authoritative = None
    else:
        agent.repo.device_status.return_value = "disabled"
    agent.repo.enrollment.side_effect = [preliminary, authoritative]

    with pytest.raises(AgentAuthenticationFailed):
        agent.service.enroll(agent.device, agent.token)

    agent.repo.device_status.assert_called_once_with(agent.device, write=True)
    assert agent.repo.enrollment.call_args_list == (
        [call(agent.device, agent.token_id, lock=False)] if change == "device" else
        [call(agent.device, agent.token_id, lock=False), call(agent.device, agent.token_id, lock=True)]
    )
    agent.repo.consume_enrollment.assert_not_called()
    agent.repo.issue_credential.assert_not_called()
    agent.repo.agent_audit.assert_not_called()
