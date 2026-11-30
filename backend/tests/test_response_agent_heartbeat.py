"""Heartbeat API and transactional service regressions with isolated dependencies."""

from datetime import timedelta
from unittest.mock import Mock, call
from uuid import uuid4

import pytest
from fastapi import Request

from app.api.routes import response_agents
from app.api.routes.auth import SESSION_COOKIE
from app.response.agent_service import AgentAuthenticationFailed, AgentPrincipal
from app.response.agent_state import HeartbeatReport, availability
from app.response.agent_wire import TIMING_HEALTH_HEADER, TIMING_NONCE_HEADER, TIMING_TIME_HEADER
from app.response.persistence import RegisteredDevice
from app.services import auth_rate_limit_service as quotas

from test_response_agent import ADMIN_PATH, NOW, ORIGIN, agent, api


HEARTBEAT = "/api/v1/response/agent/heartbeat"
BODY = {
    "agent_version": "1.2.3", "protocol_version": 1, "platform": "linux",
    "reported_capabilities": ["scan_endpoint", "block_ip"],
}


@pytest.fixture
def heartbeat_setup(agent, monkeypatch):
    agent.repo.device.return_value = RegisteredDevice("linux", "active", "medium")
    agent.repo.record_heartbeat.return_value = NOW
    agent.repo.availability_metadata.return_value = {
        "device_status": "active", "credential_status": "active", "now": NOW,
        "first_heartbeat_at": None, "last_heartbeat_at": None, "agent_version": None,
        "protocol_version": None, "platform": None, "reported_capabilities": [],
    }
    agent.repo.history.return_value = {"device_id": agent.device, "credentials": [], "enrollments": []}
    source, credential = Mock(), Mock()
    monkeypatch.setattr(response_agents, "enforce_response_agent_heartbeat_source_limit", source)
    monkeypatch.setattr("app.response.agent_service.enforce_response_agent_heartbeat_credential_limit", credential)
    return source, credential


def headers(agent):
    return {"Authorization": "Bearer " + agent.credential}


def test_first_and_repeated_heartbeat_use_database_time_and_current_principal(api, agent, heartbeat_setup):
    source, credential = heartbeat_setup
    before = NOW
    after = NOW + timedelta(seconds=31)
    agent.repo.now.side_effect = [before, after]
    agent.repo.record_heartbeat.side_effect = [before, after]
    first = api.post(HEARTBEAT, headers={**headers(agent), "X-Forwarded-For": "192.0.2.23"}, json=BODY)
    second = api.post(HEARTBEAT, headers=headers(agent), json={**BODY, "reported_capabilities": []})
    for reply, stamp in [(first, before), (second, after)]:
        assert reply.status_code == 200 and reply.headers["Cache-Control"] == "no-store"
        assert reply.json() == {
            "last_heartbeat_at": stamp.isoformat().replace("+00:00", "Z"), "heartbeat_interval_seconds": 30,
        }
        assert agent.credential not in reply.text
    assert source.call_args_list == [call("testclient")] * 2
    assert credential.call_args_list == [call(agent.credential_id)] * 2
    agent.verification_limiter.assert_not_called()
    for invocation, stamp, capabilities in zip(
        agent.repo.record_heartbeat.call_args_list, [before, after], [("block_ip", "scan_endpoint"), ()],
    ):
        device, identity, report, now = invocation.args
        assert (device, identity, now) == (agent.device, agent.credential_id, stamp)
        assert report.reported_capabilities == capabilities
        assert agent.credential not in repr(invocation)
    agent.repo.agent_audit.assert_not_called()


def test_authenticated_timing_echoes_nonce_and_separate_database_sample(api, agent, heartbeat_setup, caplog):
    nonce = "4" * 32
    agent.repo.record_heartbeat.return_value = NOW - timedelta(seconds=1)
    with caplog.at_level("INFO", logger=response_agents.__name__):
        result = api.post(HEARTBEAT, headers={**headers(agent), TIMING_NONCE_HEADER: nonce,
                                             TIMING_HEALTH_HEADER: "stale"}, json=BODY)
    assert result.status_code == 200 and result.headers["Cache-Control"] == "no-store"
    assert result.headers[TIMING_NONCE_HEADER] == nonce
    assert result.headers[TIMING_TIME_HEADER] == NOW.isoformat(timespec="microseconds")
    assert result.json() == {"heartbeat_interval_seconds": 30,
                             "last_heartbeat_at": (NOW - timedelta(seconds=1)).isoformat().replace("+00:00", "Z")}
    agent.repo.now.assert_called_once()
    assert f"device_id={agent.device} endpoint_status=stale" in caplog.text
    assert nonce not in caplog.text and agent.credential not in caplog.text


def test_unavailable_timing_preserves_heartbeat_and_never_echoes_old_database_time(api, agent, heartbeat_setup):
    agent.repo.record_heartbeat.return_value = NOW + timedelta(seconds=1)
    response = api.post(HEARTBEAT, headers={**headers(agent), TIMING_NONCE_HEADER: "2" * 32}, json=BODY)
    assert response.status_code == 200
    assert TIMING_NONCE_HEADER not in response.headers and TIMING_TIME_HEADER not in response.headers


@pytest.mark.parametrize("extra", [
    [(TIMING_NONCE_HEADER, "a" * 31)],
    [(TIMING_NONCE_HEADER, "a" * 32), (TIMING_NONCE_HEADER, "a" * 32)],
    [(TIMING_HEALTH_HEADER, "ready")],
    [(TIMING_NONCE_HEADER, "c" * 32), (TIMING_HEALTH_HEADER, "arbitrary data")],
])
def test_invalid_optional_timing_headers_cannot_write_heartbeat(api, agent, heartbeat_setup, extra):
    response = api.post(HEARTBEAT, headers=list(headers(agent).items()) + extra, json=BODY)
    assert response.status_code == 422
    assert TIMING_TIME_HEADER not in response.headers and TIMING_NONCE_HEADER not in response.headers
    agent.repo.record_heartbeat.assert_not_called()


def test_timing_does_not_bypass_heartbeat_authentication(api, agent, heartbeat_setup):
    response = api.post(HEARTBEAT, headers={TIMING_NONCE_HEADER: "a" * 32}, json=BODY)
    assert response.status_code == 401 and TIMING_TIME_HEADER not in response.headers
    agent.repo.record_heartbeat.assert_not_called()


@pytest.mark.parametrize("case", ["missing", "invalid", "revoked", "superseded", "inactive", "telemetry", "operator", "duplicate"])
def test_heartbeat_requires_current_agent_credential(api, agent, heartbeat_setup, case):
    source, credential = heartbeat_setup
    supplied = headers(agent)
    if case == "missing":
        supplied = {}
    elif case == "invalid":
        token = agent.credential
        supplied = {"Authorization": "Bearer " + token[:-1] + ("B" if token[-1] == "A" else "A")}
    elif case in {"revoked", "superseded"}:
        agent.repo.credential.return_value["status"] = case
    elif case == "inactive":
        agent.repo.device_status.return_value = "disabled"
    elif case == "telemetry":
        supplied = {"X-IntelSOC-Key": "synthetic-ingest"}
    elif case == "operator":
        supplied = {"Cookie": SESSION_COOKIE + "=synthetic-operator"}
    else:
        supplied = list(supplied.items()) * 2
    reply = api.post(HEARTBEAT, headers=supplied, json=BODY)
    assert reply.status_code == 401 and agent.credential not in reply.text
    source.assert_called_once()
    credential.assert_not_called()
    agent.repo.record_heartbeat.assert_not_called()
    assert all(request.kwargs.get("write") is False for request in agent.repo.device_status.call_args_list)


@pytest.mark.parametrize("changes", [
    {"reported_capabilities": ["run_program"]}, {"reported_capabilities": ["scan_endpoint"] * 2},
    {"reported_capabilities": ["scan_endpoint"] * 7}, {"reported_capabilities": "scan_endpoint"},
    {"reported_capabilities": {"scan_endpoint": "trusted"}}, {"platform": "macos"}, {"platform": "windows"},
    {"agent_version": "1.2.3\n"}, {"agent_version": "x" * 200}, {"protocol_version": 2},
    {"protocol_version": True}, {"protocol_version": "1"}, {"last_heartbeat_at": "2026-11-27T00:00:00Z"},
    {"device_id": "00000000-0000-4000-8000-000000000001"}, {"automatic_response_enabled": True},
    {"trusted_non_destructive_scan_profiles": ["quick"]},
])
def test_invalid_metadata_cannot_write_state_or_policy(api, agent, heartbeat_setup, changes):
    reply = api.post(HEARTBEAT, headers=headers(agent), json={**BODY, **changes})
    assert reply.status_code == 422 and agent.credential not in reply.text
    agent.repo.record_heartbeat.assert_not_called()
    agent.repo.update_policy.assert_not_called()


@pytest.mark.parametrize("changed", ["revoked", "superseded", "other_device", "disabled"])
def test_heartbeat_revalidates_device_and_credential_before_writing(agent, heartbeat_setup, changed):
    principal = agent.service.authenticate_heartbeat(agent.credential)
    if changed == "disabled":
        agent.repo.device.return_value = RegisteredDevice("linux", "disabled", "medium")
    elif changed == "other_device":
        agent.repo.credential.return_value = None
    else:
        agent.repo.credential.return_value["status"] = changed
    with pytest.raises(AgentAuthenticationFailed):
        agent.service.heartbeat(principal, HeartbeatReport(**BODY))
    agent.repo.record_heartbeat.assert_not_called()


def test_forged_principal_is_rejected_before_database_work(agent, heartbeat_setup):
    with pytest.raises(AgentAuthenticationFailed):
        agent.service.heartbeat(AgentPrincipal(uuid4(), uuid4()), HeartbeatReport(**BODY))
    assert not agent.repo.method_calls


@pytest.mark.parametrize("age,device,credential,expected", [
    (None, "active", None, "not_enrolled"), (None, "active", "active", "awaiting_heartbeat"),
    (0, "active", "active", "online"), (90, "active", "active", "online"),
    (90.001, "active", "active", "stale"), (180, "active", "active", "stale"),
    (180.001, "active", "active", "offline"), (0, "active", "revoked", "credential_revoked"),
    (0, "active", "superseded", "credential_superseded"), (0, "disabled", "revoked", "inactive_device"),
])
def test_availability_boundaries_and_precedence(age, device, credential, expected):
    stamp = NOW - timedelta(seconds=age) if age is not None else None
    assert availability(device, credential, stamp, NOW) == expected


@pytest.mark.parametrize("role,code", [("administrator", 200), ("analyst", 403), ("viewer", 403)])
def test_availability_extends_administrator_only_history(api, agent, heartbeat_setup, role, code):
    agent.repo.operator.return_value = (role, "active")
    path = ADMIN_PATH + str(agent.device)
    response = api.get(path, headers={"Origin": ORIGIN, "Cookie": SESSION_COOKIE + "=synthetic-operator"})
    assert response.status_code == code
    if code == 200:
        status = response.json()["agent_status"]
        assert status["availability"] == "awaiting_heartbeat"
        assert status["last_heartbeat_at"] is None
        assert status["reported_capabilities"] == []
    else:
        agent.repo.availability_metadata.assert_not_called()


def test_source_admission_precedes_body_and_limits_oversized_and_malformed_requests(api, agent, heartbeat_setup, monkeypatch):
    source, credential = heartbeat_setup
    calls = []
    stream = Request.stream

    async def observed(request):
        calls.append("body")
        async for chunk in stream(request):
            yield chunk

    monkeypatch.setattr(Request, "stream", observed)
    source.side_effect = quotas.ResponseMutationRateLimitExceeded(5)
    blocked = api.post(HEARTBEAT, content="{", headers={"Content-Type": "application/json"})
    assert blocked.status_code == 429 and blocked.headers["Retry-After"] == "5" and not calls
    source.side_effect = None
    assert api.post(HEARTBEAT, content="{", headers={"Content-Type": "application/json"}).status_code == 422
    oversized = api.post(HEARTBEAT, content=" " * 2049 + agent.credential, headers=headers(agent))
    assert oversized.status_code == 413 and agent.credential not in oversized.text
    assert calls == ["body", "body"]
    assert source.call_count == 3
    credential.assert_not_called()
    agent.repo.record_heartbeat.assert_not_called()


@pytest.mark.parametrize("bucket", [0, 1])
def test_heartbeat_redis_outage_is_sanitized_and_fail_closed(api, agent, heartbeat_setup, bucket):
    heartbeat_setup[bucket].side_effect = quotas.RateLimitUnavailable(agent.credential)
    result = api.post(HEARTBEAT, headers=headers(agent), json=BODY)
    assert result.status_code == 503 and agent.credential not in result.text
    assert result.headers["Cache-Control"] == "no-store"
    agent.repo.record_heartbeat.assert_not_called()


def test_heartbeat_quota_uses_separate_fixed_windows(monkeypatch):
    from unittest.mock import MagicMock

    redis = MagicMock()
    client = redis.return_value.__enter__.return_value
    client.eval.return_value = (1, 0)
    monkeypatch.setattr(quotas.redis, "Redis", redis)
    quotas.enforce_response_agent_heartbeat_source_limit("192.0.2.1")
    quotas.enforce_response_agent_heartbeat_credential_limit(uuid4())
    for invocation, prefix, ceiling in zip(client.eval.call_args_list, ("ip", "id"), (1200, 12)):
        script, count, key, *args = invocation.args
        assert script is quotas.PROVISIONING_RATE_LIMIT_SCRIPT and count == 1
        assert key.startswith("intelsoc:response:agent:heartbeat:" + prefix + ":")
        assert args == [60, ceiling, 0, 0, 1]
