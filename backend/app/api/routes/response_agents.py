"""Privileged enrollment and administrator-only Response Agent lifecycle routes."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, SecretStr

from app.api.response_schemas import Page, ResponseRequest
from app.api.routes.response import (
    MutationOperator, NO_STORE, Operator, ResponseRoute, _error, _invoke,
)
from app.response.agent_secrets import ENROLLMENT_PREFIX, SECRET_LENGTH, credential_identifier
from app.response.agent_service import AgentAuthenticationFailed, AgentPrincipal, ResponseAgentService
from app.response.agent_state import (
    HEARTBEAT_BODY_LIMIT, HEARTBEAT_INTERVAL, Availability, Capability, HeartbeatReport, Platform,
)
from app.response.domain import normalize_device_id
from app.services.auth_rate_limit_service import (
    RateLimitUnavailable, ResponseMutationRateLimitExceeded, enforce_response_agent_enrollment_identifier_limit,
    enforce_response_agent_enrollment_source_limit, enforce_response_agent_heartbeat_source_limit,
)


router = APIRouter(prefix="/response", tags=["response-agent"], route_class=ResponseRoute)
_DEVICE = "/agent-admin/devices/{device_id}"


class EnrollmentRequest(ResponseRequest):
    replaces_credential_id: UUID | None = None


class ExchangeRequest(ResponseRequest):
    device_id: UUID
    enrollment_token: SecretStr = Field(min_length=SECRET_LENGTH, max_length=SECRET_LENGTH)


class EnrollmentIssued(BaseModel):
    device_id: UUID
    enrollment_id: UUID
    expires_at: datetime
    enrollment_token: str


class CredentialIssued(BaseModel):
    device_id: UUID
    credential_id: UUID
    issued_at: datetime
    credential: str


class CredentialMetadata(BaseModel):
    credential_id: UUID
    enrollment_id: UUID
    status: Literal["active", "superseded", "revoked"]
    issued_at: datetime
    ended_at: datetime | None
    revoked_by: UUID | None


class EnrollmentMetadata(BaseModel):
    enrollment_id: UUID
    authorized_by: UUID
    replaces_credential_id: UUID | None
    status: Literal["pending", "expired", "consumed", "revoked"]
    issued_at: datetime
    expires_at: datetime
    consumed_at: datetime | None
    revoked_at: datetime | None
    revoked_by: UUID | None


class AgentStatus(BaseModel):
    availability: Availability
    credential_status: Literal["active", "revoked", "superseded"] | None
    first_heartbeat_at: datetime | None
    last_heartbeat_at: datetime | None
    agent_version: str | None
    protocol_version: int | None
    platform: Platform | None
    reported_capabilities: list[Capability]


class HeartbeatAccepted(BaseModel):
    last_heartbeat_at: datetime
    heartbeat_interval_seconds: int


class AgentHistory(BaseModel):
    device_id: UUID
    credentials: list[CredentialMetadata]
    enrollments: list[EnrollmentMetadata]
    agent_status: AgentStatus


def get_agent_service() -> ResponseAgentService:
    return ResponseAgentService()


AgentService = Annotated[ResponseAgentService, Depends(get_agent_service)]


def _source(request: Request) -> str | None:
    return request.client.host if request.client else None


def _agent_call(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except AgentAuthenticationFailed:
        raise _error(401, "invalid_agent_authentication", "Invalid response agent authentication") from None
    except ResponseMutationRateLimitExceeded as error:
        raise _error(429, "rate_limited", "Too many response agent requests",
                     headers={"Retry-After": str(error.retry_after)}) from None
    except RateLimitUnavailable:
        raise _error(503, "unavailable", "Response agent authentication unavailable") from None


def _bearer_credential(request: Request) -> str | None:
    headers = request.headers.getlist("Authorization")
    if len(headers) == 1 and len(headers[0]) == 7 + SECRET_LENGTH:
        scheme, _, value = headers[0].partition(" ")
        if scheme.lower() == "bearer":
            return value
    return None


def require_response_agent(request: Request, service: AgentService) -> AgentPrincipal:
    """Verify a general agent request and any device identity in its route."""
    device = request.path_params.get("device_id")
    if device is not None:
        try:
            device = normalize_device_id(device)
        except ValueError:
            raise _error(401, "invalid_agent_authentication", "Invalid response agent authentication") from None
    return _agent_call(service.authenticate, _bearer_credential(request), source_ip=_source(request), device=device)


def require_heartbeat_agent(request: Request, service: AgentService) -> AgentPrincipal:
    return _agent_call(service.authenticate_heartbeat, _bearer_credential(request))


@router.post(_DEVICE + "/enrollments", response_model=EnrollmentIssued, status_code=status.HTTP_201_CREATED)
def authorize_enrollment(
    device_id: UUID, body: EnrollmentRequest, response: Response, operator: MutationOperator, service: AgentService,
):
    response.headers.update(NO_STORE)
    return _invoke(service.authorize_enrollment, device_id, operator, replaces=body.replaces_credential_id)


@router.get(_DEVICE, response_model=AgentHistory)
def read_agent_history(device_id: UUID, query: Annotated[Page, Query()], operator: Operator, service: AgentService):
    return _invoke(service.history, device_id, operator, **query.model_dump())


@router.delete(_DEVICE + "/enrollments/{enrollment_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_enrollment(device_id: UUID, enrollment_id: UUID, operator: MutationOperator, service: AgentService):
    _invoke(service.revoke_enrollment, device_id, enrollment_id, operator)
    return Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE)


@router.delete(_DEVICE + "/credentials/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_credential(device_id: UUID, credential_id: UUID, operator: MutationOperator, service: AgentService):
    _invoke(service.revoke_credential, device_id, credential_id, operator)
    return Response(status_code=status.HTTP_204_NO_CONTENT, headers=NO_STORE)


class EnrollmentRoute(ResponseRoute):
    def _request_handler(self):
        handle = super()._request_handler()

        async def check_quota(request: Request):
            # FastAPI reads and parses the body inside handle, before dependencies run.
            await run_in_threadpool(_agent_call, enforce_response_agent_enrollment_source_limit, _source(request))
            try:
                return await handle(request)
            except RequestValidationError as error:
                if isinstance(error.body, dict):
                    identifier = credential_identifier(error.body.get("enrollment_token"), ENROLLMENT_PREFIX)
                    if identifier is not None:
                        await run_in_threadpool(_agent_call, enforce_response_agent_enrollment_identifier_limit, identifier)
                raise

        return check_quota


enrollment_router = APIRouter(route_class=EnrollmentRoute)


@enrollment_router.post("/agent/enroll", response_model=CredentialIssued, status_code=status.HTTP_201_CREATED)
def exchange_enrollment(body: ExchangeRequest, response: Response, service: AgentService):
    response.headers.update(NO_STORE)
    return _agent_call(service.enroll, body.device_id, body.enrollment_token.get_secret_value())


router.include_router(enrollment_router)


class HeartbeatRoute(ResponseRoute):
    def _request_handler(self):
        handle = super()._request_handler()

        async def check_request(request: Request):
            await run_in_threadpool(_agent_call, enforce_response_agent_heartbeat_source_limit, _source(request))
            received = 0

            async def receive():
                nonlocal received
                message = await request.receive()
                received += len(message.get("body", b""))
                if received > HEARTBEAT_BODY_LIMIT:
                    raise _error(413, "body_too_large", "Heartbeat request body is too large")
                return message

            return await handle(Request(request.scope, receive))

        return check_request


heartbeat_router = APIRouter(route_class=HeartbeatRoute)


@heartbeat_router.post("/agent/heartbeat", response_model=HeartbeatAccepted)
def heartbeat(
    report: HeartbeatReport, response: Response, service: AgentService,
    agent: Annotated[AgentPrincipal, Depends(require_heartbeat_agent)],
):
    response.headers.update(NO_STORE)
    accepted = _invoke(_agent_call, service.heartbeat, agent, report)
    return HeartbeatAccepted(last_heartbeat_at=accepted, heartbeat_interval_seconds=HEARTBEAT_INTERVAL)


router.include_router(heartbeat_router)
