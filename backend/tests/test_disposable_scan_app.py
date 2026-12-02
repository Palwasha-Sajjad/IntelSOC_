"""Inert startup tests; no live database, Redis, scanner or network."""
from hashlib import sha256
from unittest.mock import Mock
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import disposable_scan_app as entry
from app.main import app as main_app
from app.response.action_protocol import _encode_base64url


@pytest.fixture
def isolated(monkeypatch):
    for name, value in entry._ISOLATED_SETTINGS.items():
        monkeypatch.setenv(name, value)
    for name, value in {"POSTGRES_USER": "fixture", "POSTGRES_PASSWORD": "fixture",
                        "INTELSOC_DISPOSABLE_SCAN": "1",
                        "INTELSOC_DASHBOARD_ORIGIN": "https://localhost:10443"}.items():
        monkeypatch.setenv(name, value)
    for name in ("ACTION_ID", "DEVICE_ID", "CREDENTIAL_ID", "APPROVER_ID"):
        monkeypatch.setenv("INTELSOC_ACCEPTANCE_" + name, str(uuid4()))
    signer = Ed25519PrivateKey.generate()
    public = signer.public_key().public_bytes_raw()
    observer = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    for name, value in {
        "INTELSOC_ACTION_SIGNING_PRIVATE_KEY": _encode_base64url(signer.private_bytes_raw()),
        "INTELSOC_ACTION_SIGNING_PUBLIC_KEY": _encode_base64url(public),
        "INTELSOC_ACCEPTANCE_SIGNING_PIN": sha256(public).hexdigest(),
        "INTELSOC_ACCEPTANCE_OBSERVER_PIN": sha256(observer).hexdigest(),
        "INTELSOC_ACCEPTANCE_OBSERVER_PUBLIC_KEY": _encode_base64url(observer),
    }.items():
        monkeypatch.setenv(name, value)
    connect = Mock()
    factory = Mock(return_value=connect)
    check = Mock()
    compose = Mock()
    monkeypatch.setattr(entry, "_configured_connection", factory)
    monkeypatch.setattr(entry, "_require_fresh_scope", check)
    monkeypatch.setattr(entry, "_require_redis", Mock())
    monkeypatch.setattr(entry, "configure_disposable_scan", compose)
    return factory, connect, check, compose


@pytest.mark.parametrize("platform", ["linux", "windows"])
def test_creates_separate_scan_only_application(isolated, monkeypatch, platform):
    factory, connect, check, compose = isolated
    monkeypatch.setenv("INTELSOC_ACCEPTANCE_PLATFORM", platform)
    original = dict(main_app.dependency_overrides)
    app = entry.create_app()
    assert app is not main_app
    assert main_app.dependency_overrides == original
    assert any(route.path == "/api/v1/health" for route in app.routes)
    factory.assert_called_once_with()
    assert check.call_args.args == (connect,)
    entry._require_redis.assert_called_once_with()
    assert compose.call_args.args == (app,)
    assert compose.call_args.kwargs["connect"] is connect
    assert compose.call_args.kwargs["device_id"] == check.call_args.kwargs["device_id"]
    assert compose.call_args.kwargs["platform"] == check.call_args.kwargs["platform"] == platform


@pytest.mark.parametrize("name,value", [
    ("INTELSOC_DISPOSABLE_SCAN", "0"), ("POSTGRES_DB", "intelsoc"),
    ("POSTGRES_PORT", "5433"), ("POSTGRES_HOST", "remote.example"),
    ("REDIS_PORT", "6380"), ("INTELSOC_DASHBOARD_ORIGIN", "https://localhost:8443"),
    ("INTELSOC_ACCEPTANCE_DEVICE_ID", "d4b0f148-9e0a-4e19-8397-07bd7dc298f4"),
    ("INTELSOC_ACCEPTANCE_DEVICE_ID", "bd4e32bb-274a-48c4-9379-ae430391cfc7"),
    ("INTELSOC_ACCEPTANCE_SIGNING_PIN", "0" * 64),
    ("INTELSOC_ACCEPTANCE_PLATFORM", "unsupported"),
])
def test_rejects_nonisolated_configuration_before_connecting(isolated, monkeypatch, name, value):
    factory, _, check, compose = isolated
    monkeypatch.setenv(name, value)
    with pytest.raises(entry.AcceptanceStartupError):
        entry.create_app()
    factory.assert_not_called()
    check.assert_not_called()
    compose.assert_not_called()


def test_scope_rejection_never_composes_routes(isolated):
    _, _, check, compose = isolated
    check.side_effect = entry.AcceptanceStartupError("not fresh")
    with pytest.raises(entry.AcceptanceStartupError):
        entry.create_app()
    compose.assert_not_called()


@pytest.mark.parametrize("row", [(True,), (False,), None])
def test_database_guard_is_read_only_and_refuses_noneligible_scope(row):
    from unittest.mock import MagicMock

    connect = MagicMock()
    cursor = connect.return_value.__enter__.return_value.cursor.return_value.__enter__.return_value
    cursor.execute.return_value.fetchone.return_value = row
    identifiers = dict(zip(("action_id", "device_id", "credential_id", "approver_id"),
                           (uuid4() for _ in range(4)), strict=True))
    if row == (True,):
        entry._require_fresh_scope(connect, **identifiers)
    else:
        with pytest.raises(entry.AcceptanceStartupError):
            entry._require_fresh_scope(connect, **identifiers)
    first, second = cursor.execute.call_args_list
    assert first.args[0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    assert second.args[0].strip().startswith("SELECT current_database()")
    assert "NOT EXISTS (SELECT 1 FROM public.response_execution_attempts)" in second.args[0]
    assert second.args[1][0] == entry._DB_NAME


def test_redis_failure_prevents_application_composition(isolated):
    from redis import ConnectionError

    _, _, _, compose = isolated
    entry._require_redis.side_effect = ConnectionError("fixture failure")
    with pytest.raises(entry.AcceptanceStartupError):
        entry.create_app()
    compose.assert_not_called()


@pytest.mark.parametrize("reply", [True, False, None])
def test_redis_readiness_uses_ping_only(monkeypatch, reply):
    from unittest.mock import MagicMock
    from app.core import config

    settings = {"host": "127.0.0.1", "port": 26380}
    monkeypatch.setattr(config, "get_redis_config", lambda: settings)
    factory = MagicMock()
    client = factory.return_value.__enter__.return_value
    client.ping.return_value = reply
    monkeypatch.setattr(entry, "Redis", factory)
    if reply is True:
        entry._require_redis()
    else:
        with pytest.raises(entry.AcceptanceStartupError):
            entry._require_redis()
    factory.assert_called_once_with(**settings)
    client.ping.assert_called_once_with()
    assert len(client.method_calls) == 1


def test_redis_readiness_rejects_main_port(monkeypatch):
    from app.core import config

    monkeypatch.setattr(config, "get_redis_config", lambda: {"host": "127.0.0.1", "port": 6380})
    factory = Mock()
    monkeypatch.setattr(entry, "Redis", factory)
    with pytest.raises(entry.AcceptanceStartupError):
        entry._require_redis()
    factory.assert_not_called()


@pytest.mark.parametrize("route,payload,secret", [
    ("/api/v1/auth/login", {"email": "fixture@example.invalid", "password": "x" * 129}, "x" * 129),
    ("/api/v1/auth/activate", {"invitation_token": "synthetic-invalid-token", "password": "too-short"},
     "synthetic-invalid-token"),
])
def test_invalid_auth_payload_redacted(isolated, route, payload, secret):
    from fastapi.testclient import TestClient

    with TestClient(entry.create_app()) as client:
        result = client.post(route, json=payload)
    assert result.status_code == 422
    assert result.json() == {"detail": "Invalid authentication request"}
    assert result.headers["Cache-Control"] == "no-store"
    assert secret not in result.text


def test_non_auth_validation_keeps_standard_response(isolated):
    from fastapi.testclient import TestClient

    app = entry.create_app()

    @app.get("/fixture/validation")
    def fixture_validation(value: int):
        return {"value": value}

    with TestClient(app) as client:
        result = client.get("/fixture/validation", params={"value": "not-an-integer"})
    assert result.status_code == 422
    assert isinstance(result.json()["detail"], list)
    assert result.json()["detail"][0]["loc"] == ["query", "value"]
