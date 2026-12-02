"""Separate, one-shot backend composition for a disposable protected-file scan.

Never import this factory from the ordinary backend entrypoint. The dedicated
acceptance database must be provisioned independently before startup.
"""
import os
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.responses import JSONResponse
from psycopg import Error as PostgresError
from redis import Redis, RedisError

from app.response.action_protocol import TrustedActionKeys
from app.response.action_signing_keys import load_action_signing_key
from app.response.lab_scan_evidence import configure_disposable_linux_scan
from app.response.lab_scan_receipt import LINUX_PILOT_DEVICE
from app.response.lab_defender_receipt import WINDOWS_PILOT_DEVICE
from app.workers.response_worker import _configured_connection, WorkerConnectionConfigurationError


_DB_NAME = "intelsoc_response_acceptance"
_ISOLATED_SETTINGS = {
    "POSTGRES_HOST": "127.0.0.1",
    "POSTGRES_PORT": "25433",
    "POSTGRES_DB": _DB_NAME,
    "REDIS_HOST": "127.0.0.1",
    "REDIS_PORT": "26380",
}
_DENIED_DEVICES = frozenset({
    LINUX_PILOT_DEVICE, WINDOWS_PILOT_DEVICE,
    UUID("d4b0f148-9e0a-4e19-8397-07bd7dc298f4"),
    UUID("bd4e32bb-274a-48c4-9379-ae430391cfc7"),
})


class AcceptanceStartupError(RuntimeError):
    """Isolated scan startup did not satisfy its explicit prerequisites."""


def _identifier(name):
    raw = os.environ[name]
    value = UUID(raw)
    if not value.int or str(value) != raw:
        raise ValueError("invalid acceptance identifier")
    return value


def _configuration():
    if os.environ.get("INTELSOC_DISPOSABLE_SCAN") != "1":
        raise ValueError("explicit acceptance opt-in required")
    if any(os.environ.get(key) != value for key, value in _ISOLATED_SETTINGS.items()):
        raise ValueError("isolated database and Redis required")
    if not all(os.environ.get(key, "").strip() for key in ("POSTGRES_USER", "POSTGRES_PASSWORD")):
        raise ValueError("explicit database credentials required")
    origin = urlsplit(os.environ["INTELSOC_DASHBOARD_ORIGIN"])
    if (origin.scheme != "https" or origin.hostname not in {"localhost", "127.0.0.1"}
            or origin.port in {None, 443, 8443, 9443}
            or origin.path or origin.query or origin.fragment or origin.username or origin.password):
        raise ValueError("separate private dashboard origin required")
    ids = {name: _identifier("INTELSOC_ACCEPTANCE_" + name.upper())
           for name in ("action_id", "device_id", "credential_id", "approver_id")}
    if ids["device_id"] in _DENIED_DEVICES or len(set(ids.values())) != len(ids):
        raise ValueError("dedicated acceptance identifiers required")
    signer = load_action_signing_key()
    pin = os.environ["INTELSOC_ACCEPTANCE_SIGNING_PIN"]
    observer_pin = os.environ["INTELSOC_ACCEPTANCE_OBSERVER_PIN"]
    if pin != signer.key_id or pin == observer_pin:
        raise ValueError("independent trust pins required")
    return dict(ids, signing_key=signer, signing_key_id=pin,
                authorization_trust=TrustedActionKeys({pin: os.environ["INTELSOC_ACTION_SIGNING_PUBLIC_KEY"]}),
                observer_key_id=observer_pin, observer_trust=TrustedActionKeys({
                    observer_pin: os.environ["INTELSOC_ACCEPTANCE_OBSERVER_PUBLIC_KEY"],
                }))


def _require_fresh_scope(connect, *, action_id, device_id, credential_id, approver_id):
    """Read-only preflight; never create or clear records to make a scope eligible."""
    with connect() as connection, connection.cursor() as cursor:
        cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        result = cursor.execute("""
            SELECT current_database() = %s
              AND (SELECT count(*) FROM public.registered_devices) = 1
              AND EXISTS (SELECT 1 FROM public.registered_devices
                          WHERE device_id=%s AND platform='linux' AND status='active')
              AND EXISTS (SELECT 1 FROM public.response_agent_credentials
                          WHERE device_id=%s AND credential_id=%s AND status='active')
              AND EXISTS (SELECT 1 FROM public.users
                          WHERE user_id=%s AND role='administrator' AND status='active')
              AND EXISTS (SELECT 1 FROM public.response_policies
                          WHERE singleton AND settings->>'automatic_response_enabled'='false')
              AND (SELECT count(*) FROM public.response_actions) = 1
              AND EXISTS (SELECT 1 FROM public.response_actions
                          WHERE action_id=%s AND device_id=%s AND action_type='scan_endpoint'
                            AND authorization_mode='manual' AND target_key='scan:pilot-file'
                            AND parameters='{"profile":"pilot-file"}'::jsonb
                            AND requested_by IS NOT NULL AND requested_by<>%s
                            AND original_action_id IS NULL
                            AND execution_state IN ('PENDING_APPROVAL','APPROVED','QUEUED')
                            AND execution_deadline>clock_timestamp())
              AND NOT EXISTS (SELECT 1 FROM public.response_execution_attempts)
            """, (_DB_NAME, device_id, device_id, credential_id, approver_id,
                  action_id, device_id, approver_id)).fetchone()
        if result != (True,):
            raise AcceptanceStartupError("disposable database scope is not eligible")


def _require_redis():
    """Check the configured acceptance Redis without writing keys."""
    from app.core.config import get_redis_config

    settings = get_redis_config()
    if settings.get("host") != "127.0.0.1" or settings.get("port") != 26380:
        raise AcceptanceStartupError("isolated Redis configuration changed")
    with Redis(**settings) as client:
        if client.ping() is not True:
            raise AcceptanceStartupError("isolated Redis unavailable")


async def _secure_validation_error_handler(request: Request, exc: RequestValidationError):
    """Keep authentication inputs out of validation error responses."""
    path = request.url.path.rstrip("/")
    if path == "/api/v1/auth" or path.startswith("/api/v1/auth/"):
        return JSONResponse(status_code=422,
                            content={"detail": "Invalid authentication request"},
                            headers={"Cache-Control": "no-store"})
    return await request_validation_exception_handler(request, exc)


def create_app():
    """Compose only the existing scan path on a new application, never app.main."""
    try:
        scope = _configuration()
        connect = _configured_connection()
        _require_fresh_scope(connect, **{name: scope[name] for name in
                                       ("action_id", "device_id", "credential_id", "approver_id")})
        _require_redis()
        from app.api.routes import auth, response, response_agents
        from app.api.routes.health import router as health_router

        application = FastAPI(title="IntelSOC disposable scan acceptance", docs_url=None,
                              redoc_url=None, openapi_url=None)
        application.add_exception_handler(RequestValidationError, _secure_validation_error_handler)
        for router in (health_router, auth.router, response.router, response_agents.router):
            application.include_router(router, prefix="/api/v1")
        configure_disposable_linux_scan(application, connect=connect, **scope)
        return application
    except (KeyError, ValueError, OSError, PostgresError, RedisError, WorkerConnectionConfigurationError,
            AcceptanceStartupError):
        raise AcceptanceStartupError("disposable scan startup rejected; verify isolated prerequisites") from None
