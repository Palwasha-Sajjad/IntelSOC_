from unittest.mock import patch
from uuid import uuid4

from fastapi import Depends, FastAPI, Request, Response
from fastapi.testclient import TestClient
import pytest

from app.api import rbac
from app.api.routes.auth import SESSION_COOKIE
from app.response.authorization import OperatorPrincipal, require_response_operator
from app.services.auth_session_service import InvalidSession


def authenticated_principal(user_id, role="analyst", *, session_id=None):
    """Issue a principal through the real dependency with a synthetic session lookup."""
    request = Request({
        "type": "http", "method": "GET",
        "headers": [(b"cookie", f"{SESSION_COOKIE}=synthetic".encode())],
    })
    with patch.object(rbac, "validate_session", return_value={
        "user_id": user_id, "role": role, "status": "active", "session_id": session_id,
    }) as validate:
        principal = require_response_operator(request, Response())
        validate.assert_called_once_with("synthetic")
    assert principal.is_authenticated()
    return principal


@pytest.fixture
def client():
    app = FastAPI()

    @app.api_route("/test-only", methods=["GET", "POST"])
    def inspect_principal(principal: OperatorPrincipal = Depends(require_response_operator)):
        return {"user_id": str(principal.user_id)}

    return TestClient(app)


@pytest.mark.parametrize("role,status,valid_identity,expected", [
    ("analyst", "active", True, 200),
    ("administrator", "active", True, 200),
    ("viewer", "active", True, 403),
    ("analyst", "suspended", True, 401),
    ("analyst", "active", False, 401),
    ("service", "active", True, 403),
    ("agent_gateway", "active", True, 403),
    ("reconciler", "active", True, 403),
])
def test_response_operator_uses_server_session(client, monkeypatch, role, status, valid_identity, expected):
    user_id = uuid4()
    monkeypatch.setattr(rbac, "validate_session", lambda _: {
        "user_id": user_id if valid_identity else "invalid", "role": role, "status": status,
    })
    result = client.get("/test-only", params={"role": "administrator", "user_id": str(uuid4())})
    assert result.status_code == expected
    if expected == 200:
        assert result.json() == {"user_id": str(user_id)}


def test_missing_session_has_no_principal(client, monkeypatch):
    def validate(token):
        assert token is None
        raise InvalidSession
    monkeypatch.setattr(rbac, "validate_session", validate)
    assert client.get("/test-only").status_code == 401


def test_response_mutation_requires_existing_trusted_origin(client, monkeypatch):
    user_id = uuid4()
    monkeypatch.setenv("INTELSOC_DASHBOARD_ORIGIN", "https://dashboard.example.invalid")

    def validate(token):
        assert token == "synthetic"
        return {"user_id": user_id, "role": "analyst", "status": "active"}

    monkeypatch.setattr(rbac, "validate_session", validate)
    cookie = {"Cookie": f"{SESSION_COOKIE}=synthetic" }
    assert client.post("/test-only", headers=cookie).status_code == 403
    response = client.post("/test-only", headers={**cookie, "Origin": "https://dashboard.example.invalid"})
    assert response.status_code == 200 and response.json() == {"user_id": str(user_id)}
