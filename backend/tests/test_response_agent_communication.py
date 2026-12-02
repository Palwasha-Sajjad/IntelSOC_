"""Agent communication HTTP contracts and isolated service boundary tests."""

from datetime import timedelta
from hashlib import sha256
from pathlib import Path
import re
from unittest.mock import MagicMock, Mock
from uuid import uuid4

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from app.api.routes import response_agents as routes
from app.main import app
from app.response import agent_service, dispatch
from app.response.action_protocol import TrustedActionKeys, _canonical_json, _encode_base64url
from app.response.domain import ProtectedTargets
from app.response.defender_timing import TIMED_ACK_HEADER
from app.response.execution_persistence import AttemptState, PollCursor
from app.response.lab_scan_evidence import LabScanExecutionService, _observation
from app.response.lab_scan_receipt import LIVE_RECEIPT_DOMAIN, PILOT_FIXTURE_DIGEST
from app.response.service import ResponseForbidden, ResponseStorageError
from app.response.signed_actions import verify_action_envelope
from app.services import auth_rate_limit_service as quotas

from test_response_agent import agent
from test_response_execution import execution
from test_response_service import NOW, setup


BASE = "/api/v1/response/agent"
POLL = BASE + "/poll"


@pytest.fixture
def communication(execution, agent, monkeypatch):
    r = execution
    source = Mock()
    credential = Mock()
    monkeypatch.setattr(routes, "enforce_response_agent_communication_source_limit", source)
    monkeypatch.setattr(agent_service, "enforce_response_agent_communication_credential_limit", credential)
    monkeypatch.setattr(app, "dependency_overrides", {
        routes.get_agent_service: lambda: agent.service,
        routes.get_poll_service: lambda: r.service,
        routes.get_execution_service: lambda: r.service,
    })
    headers = {"Authorization": "Bearer " + agent.credential}

    def busy(device):
        return any(row.identity.device_id == device and row.state in {
            AttemptState.RESERVED, AttemptState.DISPATCHED, AttemptState.EXECUTING, AttemptState.UNKNOWN,
        } for row in r.state.attempts.values())

    def identity(action_id, attempt_id, device_id, credential_id):
        row = r.state.attempts.get(attempt_id)
        if row and (action_id, device_id, credential_id) == (
            row.identity.action_id, row.identity.device_id, row.identity.credential_id,
        ):
            return row.identity
        return None

    r.repo.device_has_unresolved_attempt.side_effect = busy
    r.repo.queued_candidates.return_value = [{"action_id": r.identity.action_id, "created_at": NOW}]
    r.repo.agent_attempt_identity.side_effect = identity
    return r, TestClient(app), headers, source, credential


def action_path(action_id, operation):
    return f"{BASE}/actions/{action_id}/{operation}"


def test_timed_ack_requires_v2_nonce_and_returns_proof_without_changing_legacy_body(communication, monkeypatch):
    r, client, headers, _, _ = communication
    assert client.post(POLL, json={}, headers=headers).status_code == 200
    attempt = next(iter(r.state.attempts.values()))
    service = LabScanExecutionService.__new__(LabScanExecutionService)
    service.requires_defender_timing = True
    service.agent_attempt_identity = Mock(return_value=attempt.identity)
    service.acknowledge = Mock()
    service.acknowledge_with_timing = Mock(return_value=(type("Accepted", (), {
        "identity": attempt.identity, "state": AttemptState.EXECUTING,
    })(), "synthetic-signed-timing-proof"))
    monkeypatch.setitem(app.dependency_overrides, routes.get_execution_service, lambda: service)
    path = action_path(attempt.identity.action_id, "ack")
    body = {"attempt_id": str(attempt.identity.attempt_id)}
    assert client.post(path, json=body, headers=headers).status_code == 403
    assert client.post(path, json={**body, "observer_timing_nonce": "incorrect"}, headers=headers).status_code == 422
    service.acknowledge_with_timing.assert_not_called()
    result = client.post(path, json={**body, "observer_timing_nonce": "0" * 32}, headers=headers)
    assert result.status_code == 200
    assert result.json() == {**body, "state": "EXECUTING"}
    assert result.headers[TIMED_ACK_HEADER] == "synthetic-signed-timing-proof"
    service.acknowledge_with_timing.assert_called_once()
    service.acknowledge.assert_not_called()


def test_poll_returns_exact_wire_and_round_trips_acknowledgement_and_reports(communication):
    r, client, headers, source, credential = communication
    response = client.post(POLL, json={}, headers=headers)
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    proof = verify_action_envelope(
        response.content, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
        expected_credential_id=r.identity.credential_id, now=NOW, protected_targets=ProtectedTargets(),
    )
    assert proof.action_id == r.identity.action_id
    record = r.state.attempts[proof.attempt_id]
    assert record.authorization_digest == sha256(response.content).hexdigest()
    assert record.identity.owner_id != r.identity.owner_id
    assert [call.args[3] for call in r.repo.append_audit.call_args_list] == ["execution_reserved", "execution_issued"]
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    ack = action_path(proof.action_id, "ack")
    report = action_path(proof.action_id, "result")
    body = {"attempt_id": str(proof.attempt_id)}
    for _ in range(2):
        response = client.post(ack, json=body, headers=headers)
        assert response.status_code == 200 and response.json()["state"] == "EXECUTING"
        assert response.headers["cache-control"] == "no-store"
    for _ in range(2):
        response = client.post(report, json=body | {"outcome": "postcondition_verified"}, headers=headers)
        assert response.status_code == 200
        assert response.json() == body | {"state": "EXECUTING", "outcome_verified": False}
        assert response.headers["cache-control"] == "no-store"
    response = client.post(report, json=body | {"outcome": "inconclusive"}, headers=headers)
    assert response.json() == body | {"state": "UNKNOWN", "outcome_verified": False}
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    assert [call.args[3] for call in r.repo.append_audit.call_args_list].count("execution_acknowledged") == 1
    assert [call.args[3] for call in r.repo.append_audit.call_args_list].count("execution_outcome") == 1
    assert source.call_args_list[0].args[0] == "poll"
    assert credential.call_args_list[0].args == ("poll", r.identity.credential_id)


def test_observer_receipt_forbidden_without_explicit_lab_verifier(communication):
    r, client, headers, _, _ = communication
    offered = client.post(POLL, json={}, headers=headers)
    proof = verify_action_envelope(offered.content, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
                                   expected_credential_id=r.identity.credential_id, now=NOW,
                                   protected_targets=ProtectedTargets())
    attempt = {"attempt_id": str(proof.attempt_id)}
    assert client.post(action_path(proof.action_id, "ack"), json=attempt, headers=headers).status_code == 200
    response = client.post(action_path(proof.action_id, "result"), headers=headers,
                           json=attempt | {"outcome": "postcondition_verified", "observer_receipt": "untrusted"})
    assert response.status_code == 403
    assert "untrusted" not in response.text
    assert r.state.attempts[proof.attempt_id].state is AttemptState.EXECUTING


def test_only_matching_observer_receipt_finalizes_authenticated_live_attempt(communication, monkeypatch):
    r, client, headers, _, _ = communication
    offered = client.post(POLL, json={}, headers=headers)
    proof = verify_action_envelope(offered.content, trusted_keys=r.trusted_keys, expected_device_id=r.identity.device_id,
                                   expected_credential_id=r.identity.credential_id, now=NOW,
                                   protected_targets=ProtectedTargets())
    ids = {"attempt_id": str(proof.attempt_id)}
    assert client.post(action_path(proof.action_id, "ack"), json=ids, headers=headers).status_code == 200
    attempt = r.state.attempts[proof.attempt_id]
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    key_id = sha256(raw).hexdigest()
    service = LabScanExecutionService.live_pilot(TrustedActionKeys({key_id: _encode_base64url(raw)}), key_id,
                                                proof.action_id, attempt.identity.device_id,
                                                attempt.identity.credential_id)
    monkeypatch.setattr(service, "_transaction", r.service._transaction)
    current = NOW + timedelta(seconds=4)
    monkeypatch.setattr(service._outcome_verifier, "_clock", lambda: current)
    r.repo.now.return_value = current
    outcome = routes.OutcomeCode.POSTCONDITION_VERIFIED
    binding = service._outcome_binding(attempt, outcome)
    observation = _observation(binding, PILOT_FIXTURE_DIGEST, NOW + timedelta(seconds=1), NOW + timedelta(seconds=3))
    del observation["owner_id"], observation["acknowledged_at"]
    signed = _encode_base64url(key.sign(LIVE_RECEIPT_DOMAIN + _canonical_json(observation)))
    receipt = _canonical_json({"observation": observation, "signature": signed}).decode("ascii")
    monkeypatch.setitem(app.dependency_overrides, routes.get_execution_service, lambda: service)
    path = action_path(proof.action_id, "result")
    body = ids | {"outcome": outcome.value}
    response = client.post(path, headers=headers, json=body | {"observer_receipt": receipt.replace("one_clean_file", "bad")})
    assert response.json() == ids | {"state": "EXECUTING", "outcome_verified": False}
    response = client.post(path, headers=headers, json=body)
    assert response.json() == ids | {"state": "EXECUTING", "outcome_verified": False}
    for _ in range(2):
        response = client.post(path, headers=headers, json=body | {"observer_receipt": receipt})
        assert response.json() == ids | {"state": "SUCCEEDED", "outcome_verified": True}
    forged = client.post(path, headers=headers, json=body | {"observer_receipt": receipt.replace("one_clean_file", "bad")})
    assert forged.status_code == 403
    assert [call.args[3] for call in r.repo.append_audit.call_args_list].count("execution_outcome") == 1


@pytest.mark.parametrize("op", ["poll", "ack", "result"])
@pytest.mark.parametrize("credential_kind", ["absent", "other_scheme", "duplicated", "invalid_token"])
def test_communication_rejects_non_agent_authentication(communication, op, credential_kind):
    r, client, headers, _, credential = communication
    path = POLL if op == "poll" else action_path(r.identity.action_id, op)
    body = {} if op == "poll" else {"attempt_id": str(r.identity.attempt_id)}
    if op == "result":
        body["outcome"] = "inconclusive"
    cases = {
        "absent": {"Cookie": "intelsoc_session=synthetic", "X-IntelSOC-Key": "synthetic-ingest"},
        "other_scheme": {"Authorization": "IntelSOC synthetic"},
        "duplicated": list(headers.items()) * 2,
        "invalid_token": {"Authorization": "Bearer synthetic-invalid-token"},
    }
    response = client.post(path, json=body, headers=cases[credential_kind])
    assert response.status_code == 401 and response.headers["cache-control"] == "no-store"
    credential.assert_not_called()
    r.repo.insert_attempt.assert_not_called()


@pytest.mark.parametrize(("op", "body"), [
    ("poll", {"device_id": "synthetic"}),
    ("poll", {"cursor": ""}),
    ("poll", {"cursor": "synthetic"}),
    ("poll", {"cursor": 1}),
    ("ack", {"attempt_id": 1}),
    ("ack", {"attempt_id": str(uuid4()), "owner_id": str(uuid4())}),
    ("result", {"attempt_id": str(uuid4()), "outcome": "inconclusive", "verified": True}),
    ("result", {"attempt_id": str(uuid4()), "outcome": "inconclusive", "stdout": "synthetic"}),
    ("result", {"attempt_id": str(uuid4()), "outcome": "lease_expired"}),
])
def test_communication_schema_rejects_unauthorized_input(communication, op, body):
    r, client, headers, _, _ = communication
    path = POLL if op == "poll" else action_path(r.identity.action_id, op)
    response = client.post(path, json=body, headers=headers)
    assert response.status_code == 422 and response.headers["cache-control"] == "no-store"
    assert "synthetic" not in response.text and "stdout" not in response.text
    r.repo.insert_attempt.assert_not_called()
    r.repo.save_attempt.assert_not_called()


def test_source_quota_precedes_parsing_and_body_limit_is_enforced(communication):
    r, client, headers, source, credential = communication
    source.side_effect = quotas.ResponseMutationRateLimitExceeded(7)
    response = client.post(POLL, content=b"bad input", headers=headers | {"Content-Type": "application/json"})
    assert response.status_code == 429 and response.headers["retry-after"] == "7"
    source.side_effect = None
    response = client.post(POLL, content=iter([b" " * 1100, b" " * 1100]), headers=headers)
    assert response.status_code == 413 and response.headers["cache-control"] == "no-store"
    credential.assert_not_called()
    r.repo.insert_attempt.assert_not_called()


def test_credential_quota_and_storage_fail_closed(communication):
    r, client, headers, _, credential = communication
    credential.side_effect = quotas.ResponseMutationRateLimitExceeded(11)
    assert client.post(POLL, json={}, headers=headers).headers["retry-after"] == "11"
    credential.side_effect = None
    r.repo.queued_candidates.side_effect = ResponseStorageError("synthetic storage details")
    response = client.post(POLL, json={}, headers=headers)
    assert response.status_code == 503 and response.headers["cache-control"] == "no-store"
    assert "synthetic" not in response.text
    r.repo.insert_attempt.assert_not_called()


@pytest.mark.parametrize("invalid", [False, True])
def test_missing_or_invalid_signing_key_returns_sanitized_error(communication, monkeypatch, invalid):
    r, client, headers, _, _ = communication
    monkeypatch.delitem(app.dependency_overrides, routes.get_poll_service)
    monkeypatch.delenv("INTELSOC_ACTION_SIGNING_PRIVATE_KEY", raising=False)
    monkeypatch.delenv("INTELSOC_ACTION_SIGNING_PUBLIC_KEY", raising=False)
    if invalid:
        monkeypatch.setenv("INTELSOC_ACTION_SIGNING_PRIVATE_KEY", "synthetic-invalid")
        monkeypatch.setenv("INTELSOC_ACTION_SIGNING_PUBLIC_KEY", "synthetic-invalid")
    response = client.post(POLL, json={}, headers=headers)
    assert "synthetic-invalid" not in response.text
    assert response.status_code == 503 and response.json()["detail"]["code"] == "signing_unavailable"
    assert response.headers["cache-control"] == "no-store"
    r.repo.insert_attempt.assert_not_called()


def test_poll_cursor_carries_progress_after_an_ineligible_page(communication, monkeypatch):
    r, client, headers, _, _ = communication
    candidates = [{"action_id": uuid4(), "created_at": NOW + timedelta(seconds=index - dispatch.POLL_CANDIDATE_LIMIT)}
                  for index in range(dispatch.POLL_CANDIDATE_LIMIT)]
    r.repo.queued_candidates.side_effect = [candidates, [{"action_id": r.identity.action_id, "created_at": NOW}]]
    issue = r.service._issue_on_poll
    def selectively_issue(principal, action_id):
        if action_id != r.identity.action_id:
            raise ResponseForbidden("synthetic denied")
        return issue(principal, action_id)
    monkeypatch.setattr(r.service, "_issue_on_poll", selectively_issue)
    first = client.post(POLL, json={}, headers=headers)
    assert first.status_code == 204 and not first.content
    cursor = first.headers["X-IntelSOC-Poll-Cursor"]
    response = client.post(POLL, json={"cursor": cursor}, headers=headers)
    assert response.status_code == 200
    last = candidates[-1]
    r.repo.queued_candidates.assert_called_with(
        r.identity.device_id, NOW, PollCursor(NOW, last["created_at"], last["action_id"]), dispatch.POLL_CANDIDATE_LIMIT,
    )


def test_agent_action_and_attempt_are_exact_and_ack_expiry_boundary_is_exclusive(communication):
    r, client, headers, _, _ = communication
    response = client.post(POLL, json={}, headers=headers)
    payload = response.json()["payload"]
    action, attempt = payload["action_id"], payload["attempt_id"]
    assert client.post(action_path(uuid4(), "ack"), json={"attempt_id": attempt}, headers=headers).status_code == 404
    assert client.post(action_path("bad-id", "ack"), json={"attempt_id": attempt}, headers=headers).status_code == 422
    record = next(iter(r.state.attempts.values()))
    r.repo.now.return_value = record.authorization_expires_at
    response = client.post(action_path(action, "ack"), json={"attempt_id": attempt}, headers=headers)
    assert response.status_code == 409 and record.state is AttemptState.DISPATCHED


def test_committed_unavailability_is_distinct_and_never_repolled(communication, monkeypatch):
    r, client, headers, _, _ = communication
    withheld = Mock(side_effect=dispatch.CommittedAuthorizationUnavailable("synthetic private reason"))
    monkeypatch.setattr(r.service, "_require_fresh_authorization", withheld)
    response = client.post(POLL, json={}, headers=headers)
    assert response.status_code == 503 and response.json()["detail"]["code"] == "authorization_committed_unavailable"
    assert "synthetic" not in response.text and "signature" not in response.text
    assert next(iter(r.state.attempts.values())).state is AttemptState.DISPATCHED
    assert client.post(POLL, json={}, headers=headers).status_code == 204
    withheld.assert_called_once()


def test_gateway_exposes_only_canonical_post_communication_routes():
    config = (Path(__file__).resolve().parents[2] / "config/caddy/Caddyfile").read_text(encoding="utf-8")
    public, private = config.split("# Private IntelSOC dashboard gateway.")
    matcher, = re.findall(r"(?m)^\s*path_regexp response_agent_communication (\^.*\$)$", public)
    assert re.search(r"@response_agent_communication\s*\{\s*method POST", public)
    assert re.search(r"handle @response_agent_communication\s*\{\s*request_body\s*\{\s*max_size 2048", public)
    for path in (POLL, action_path(uuid4(), "ack"), action_path(uuid4(), "result")):
        assert re.fullmatch(matcher, path)
        assert not re.fullmatch(matcher, path + "/")
    for path in ("/api/v1/response/actions", BASE + "-admin/devices", BASE + "/heartbeat", BASE + "/poll/other"):
        assert not re.fullmatch(matcher, path)
    assert "@response_agent_communication" not in private


def test_gateway_allows_attempt_history_only_on_private_get():
    config = (Path(__file__).resolve().parents[2] / "config/caddy/Caddyfile").read_text(encoding="utf-8")
    public, private = config.split("# Private IntelSOC dashboard gateway.")
    pattern, = re.findall(
        r"@response_read\s*\{\s*method GET\s+path_regexp response_read (\^.*\$)\s*\}", private,
    )
    assert re.search(r"handle @response_read\s*\{\s*reverse_proxy 127\.0\.0\.1:8000\s*\}", private)
    assert re.search(r"https://localhost:8443\s*\{\s*bind 127\.0\.0\.1", private)
    assert "response_read" not in public and "/attempts" not in public
    for listener in (public, private):
        assert re.search(r'handle\s*\{\s*respond "Not Found" 404\s*\}', listener)

    base = "/api/v1/response"
    action_id = "01234567-89ab-4cde-8fab-0123456789ab"
    for path in (
        "/actions", f"/actions/{action_id}", f"/actions/{action_id}/attempts",
        f"/actions/{action_id.upper()}/attempts", "/policies", "/audit",
    ):
        assert re.fullmatch(pattern, base + path)
    for path in (
        "/actions/not-a-uuid/attempts", f"/actions/{action_id}/attempts/",
        f"/actions/{action_id}/attempts/extra", f"/actions/{action_id}/approve", "/agent/poll",
    ):
        assert not re.fullmatch(pattern, base + path)


def test_gateway_exposes_evidence_reviews_as_private_get_and_bounded_post():
    config = (Path(__file__).resolve().parents[2] / "config/caddy/Caddyfile").read_text(encoding="utf-8")
    public, private = config.split("# Private IntelSOC dashboard gateway.")
    assert "/reviews" not in public and "@response_evidence_review_write" not in public
    assert re.search(r"https://localhost:8443\s*\{\s*bind 127\.0\.0\.1", private)

    read, = re.findall(r"@response_read\s*\{\s*method GET\s+path_regexp response_read (\^.*\$)\s*\}", private)
    write, = re.findall(
        r"@response_evidence_review_write\s*\{\s*method POST\s+"
        r"path_regexp response_evidence_review_write (\^.*\$)\s*\}", private,
    )
    assert re.search(
        r"handle @response_evidence_review_write\s*\{\s*request_body\s*\{\s*max_size 2KB\s*\}"
        r"\s*reverse_proxy 127\.0\.0\.1:8000\s*\}", private,
    )
    base = f"/api/v1/response/actions/{uuid4()}/attempts"
    path = f"{base}/{uuid4()}/reviews"
    for pattern in (read, write):
        assert re.fullmatch(pattern, path)
        for denied in (path + "/", path + "/other", f"{base}/not-a-uuid/reviews", base + "/reviews"):
            assert not re.fullmatch(pattern, denied)
    assert not re.fullmatch(write, base)


def test_gateway_reversal_submission_is_private_post_only():
    gateway = (Path(__file__).resolve().parents[2] / "config/caddy/Caddyfile").read_text(encoding="utf-8")
    public, private = gateway.split("# Private IntelSOC dashboard gateway.")
    assert "/reversal" not in public and "@response_reversal_write" not in public
    assert re.search(r"https://localhost:8443\s*\{\s*bind 127\.0\.0\.1", private)
    write, = re.findall(r"@response_reversal_write\s*\{\s*method POST\s+"
                        r"path_regexp response_reversal_write (\^.*\$)\s*\}", private)
    read, = re.findall(r"@response_read\s*\{\s*method GET\s+path_regexp response_read (\^.*\$)\s*\}", private)
    path = f"/api/v1/response/actions/{uuid4()}/attempts/{uuid4()}/reversal"
    assert re.fullmatch(write, path) and not re.fullmatch(read, path)
    for wrong in (path + "/extra", path + "/", path.replace("attempts/", "attempts/other/")):
        assert not re.fullmatch(write, wrong)


@pytest.mark.parametrize("operation, expected", [("poll", (2400, 24)), ("ack", (1200, 60)), ("result", (1200, 60))])
def test_agent_communication_quotas_use_separate_source_and_credential_keys(monkeypatch, operation, expected):
    redis_client = MagicMock()
    evaluation = redis_client.return_value.__enter__.return_value.eval
    evaluation.return_value = (1, 0)
    monkeypatch.setattr(quotas.redis, "Redis", redis_client)
    source, identifier = "192.0.2.1", uuid4()
    quotas.enforce_response_agent_communication_source_limit(operation, source)
    quotas.enforce_response_agent_communication_credential_limit(operation, identifier)
    for call, bucket, raw, limit in zip(evaluation.call_args_list, ("ip", "id"), (source, str(identifier)), expected):
        script, key_count, key, *args = call.args
        assert script is quotas.PROVISIONING_RATE_LIMIT_SCRIPT and key_count == 1
        assert key.startswith(f"intelsoc:response:agent:{operation}:{bucket}:") and raw not in key
        assert args == [60, limit, 0, 0, 1]


@pytest.mark.parametrize("variant", ["oversized", "malformed", "future", "same_time", "reversed", "noncanonical", "nil"])
def test_poll_rejects_invalid_continuation_boundaries(communication, variant):
    r, client, headers, _, _ = communication
    cutoff, previous = NOW, NOW - timedelta(seconds=1)
    if variant == "future":
        cutoff += timedelta(seconds=1)
    if variant == "same_time":
        previous = cutoff
    if variant == "reversed":
        previous = cutoff + timedelta(seconds=1)
    cursor = routes._format_cursor(PollCursor(cutoff, previous, r.identity.action_id))
    if variant == "oversized":
        cursor += "x"
    if variant == "malformed":
        cursor = cursor.replace("|", "/", 1)
    if variant == "noncanonical":
        cursor = cursor.replace("+00:00", "-00:00", 1)
    if variant == "nil":
        cursor = cursor[:-36] + "00000000-0000-0000-0000-000000000000"
    response = client.post(POLL, json={"cursor": cursor}, headers=headers)
    assert response.status_code == 422 and response.headers["cache-control"] == "no-store"
    assert cursor not in response.text
    r.repo.queued_candidates.assert_not_called()
    r.repo.insert_attempt.assert_not_called()


def test_poll_completion_discards_cursor_and_next_scan_reads_fresh_boundary(communication):
    r, client, headers, _, _ = communication
    cursor = PollCursor(NOW, NOW - timedelta(seconds=1), uuid4())
    r.repo.queued_candidates.return_value = []
    new_cutoff = NOW + timedelta(seconds=5)
    r.repo.now.return_value = new_cutoff
    completed = client.post(POLL, json={"cursor": routes._format_cursor(cursor)}, headers=headers)
    assert completed.status_code == 204 and not completed.content
    assert routes._CURSOR_HEADER not in completed.headers
    r.repo.queued_candidates.assert_called_with(r.identity.device_id, NOW, cursor, 12)
    started = client.post(POLL, json={}, headers=headers)
    assert started.status_code == 204 and routes._CURSOR_HEADER not in started.headers
    r.repo.queued_candidates.assert_called_with(r.identity.device_id, new_cutoff, None, 12)


def test_cursor_with_foreign_action_uuid_cannot_change_device_scope(communication):
    r, client, headers, _, _ = communication
    foreign_action = uuid4()
    cursor = PollCursor(NOW, NOW - timedelta(seconds=1), foreign_action)
    r.repo.queued_candidates.return_value = []
    response = client.post(POLL, json={"cursor": routes._format_cursor(cursor)}, headers=headers)
    assert response.status_code == 204
    r.repo.queued_candidates.assert_called_once_with(r.identity.device_id, NOW, cursor, 12)
    r.repo.insert_attempt.assert_not_called()


@pytest.mark.parametrize("committed", [False, True])
def test_endpoint_poll_withholds_authorization_after_backend_unavailability(
    communication, tmp_path, monkeypatch, committed,
):
    import asyncio

    from app.endpoint_agent.client import AgentClient, ReconciliationRequired, RetryLater
    from app.endpoint_agent.config import AgentConfig, AgentCredential
    from app.endpoint_agent.transport import AgentReply
    from app.response.action_protocol import _encode_base64url

    r, api, headers, _, _ = communication
    if committed:
        monkeypatch.setattr(r.service, "_require_fresh_authorization", Mock(
            side_effect=dispatch.CommittedAuthorizationUnavailable("synthetic private reason"),
        ))
    else:
        monkeypatch.setattr(r.service, "_issue_on_poll", Mock(
            side_effect=ResponseStorageError("synthetic private reason"),
        ))

    key_id = r.signing_key.key_id
    public_key = r.trusted_keys.get(key_id).public_bytes_raw()
    config = AgentConfig(
        "https://fixture.invalid", r.identity.device_id, str(tmp_path / "fixture-ca.pem"),
        {key_id: _encode_base64url(public_key)},
    )
    credential = AgentCredential(headers["Authorization"].removeprefix("Bearer "))
    replies = []

    class InProcessTransport:
        async def post(self, path, body, *, bearer, response_limit):
            response = api.post(
                path, content=body,
                headers={"Authorization": "Bearer " + bearer, "Content-Type": "application/json"},
            )
            assert len(response.content) <= response_limit
            replies.append(response)
            return AgentReply(response.status_code, tuple(response.headers.multi_items()), response.content)

    expected = ReconciliationRequired if committed else RetryLater
    with pytest.raises(expected) as failure:
        asyncio.run(AgentClient(config, InProcessTransport()).poll_delivery(credential, now=NOW))

    assert type(failure.value) is expected
    if committed:
        assert not isinstance(failure.value, RetryLater)
    reply, = replies
    assert reply.status_code == 503
    assert reply.json()["detail"]["code"] == ("authorization_committed_unavailable" if committed else "unavailable")
    assert "synthetic private reason" not in str(failure.value)
    assert credential.value not in str(failure.value)
    assert not any(value in reply.text for value in ("signature", "synthetic private reason", credential.value))
    assert [row.state for row in r.state.attempts.values()] == ([AttemptState.DISPATCHED] if committed else [])
