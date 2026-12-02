"""Response Agent enrollment, communication and administrator routes."""

from datetime import datetime, timezone
import logging
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, BeforeValidator, Field, SecretStr, StrictBool, StringConstraints, field_validator

from app.api.response_schemas import Page, ResponseRequest
from app.api.routes.response import (
    MutationOperator, NO_STORE, Operator, ResponseRoute, _error, _invoke, get_reversal_exchange,
)
from app.response.agent_wire import (
    ENROLLMENT_PREFIX, POLL_CURSOR_HEADER as _CURSOR_HEADER, POLL_CURSOR_LENGTH, REVERSAL_COMPLETION_HEADER, SECRET_LENGTH,
    agent_uuid as _agent_uuid, credential_identifier, format_poll_cursor as _format_cursor,
    parse_poll_cursor as _parse_cursor,
    TIMING_HEALTH_HEADER, TIMING_NONCE_HEADER, TIMING_TIME_HEADER, TimingHealth, valid_timing_nonce,
)
from app.response.agent_service import AgentAuthenticationFailed, AgentPrincipal, ResponseAgentService
from app.response.agent_state import (
    HEARTBEAT_BODY_LIMIT, HEARTBEAT_INTERVAL, Availability, Capability, HeartbeatReport, Platform,
)
from app.response.domain import normalize_device_id
from app.response.defender_timing import IP_BLOCK_ACK_HEADER, RESTRICTION_ACK_HEADER, TIMED_ACK_HEADER
from app.response.execution import ResponseExecutionService
from app.response.execution_persistence import AttemptState, OutcomeCode
from app.response.ip_block_receipt import MAX_IP_BLOCK_RECEIPT
from app.response.primary_completion import PRIMARY_COMPLETION_HEADER
from app.response.lab_scan_receipt import MAX_LIVE_RECEIPT
from app.response.service import ResponseConflict, ResponseForbidden
from app.services.auth_rate_limit_service import (
    RateLimitUnavailable, ResponseMutationRateLimitExceeded, enforce_response_agent_enrollment_identifier_limit,
    enforce_response_agent_enrollment_source_limit, enforce_response_agent_heartbeat_source_limit,
    enforce_response_agent_communication_source_limit,
)


router = APIRouter(prefix="/response", tags=["response-agent"], route_class=ResponseRoute)
_DEVICE = "/agent-admin/devices/{device_id}"
log = logging.getLogger(__name__)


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
    report: HeartbeatReport, request: Request, response: Response, service: AgentService,
    agent: Annotated[AgentPrincipal, Depends(require_heartbeat_agent)],
):
    response.headers.update(NO_STORE)
    nonces = request.headers.getlist(TIMING_NONCE_HEADER)
    health = request.headers.getlist(TIMING_HEALTH_HEADER)
    if not nonces and not health:
        accepted = _invoke(_agent_call, service.heartbeat, agent, report)
    else:
        if (len(nonces) != 1 or not valid_timing_nonce(nonces[0]) or len(health) > 1
                or (health and health[0] not in tuple(TimingHealth))):
            raise _error(422, "invalid_request", "Invalid response timing headers")
        accepted, sampled = _invoke(_agent_call, service.heartbeat_with_time, agent, report)
        # A retained heartbeat from a newer database clock cannot be a fresh time assertion.
        if sampled.utcoffset() is not None and accepted.utcoffset() is not None and sampled >= accepted:
            response.headers[TIMING_NONCE_HEADER] = nonces[0]
            response.headers[TIMING_TIME_HEADER] = sampled.astimezone(timezone.utc).isoformat(timespec="microseconds")
        log.info("Response timing health device_id=%s endpoint_status=%s server_sample=%s",
                 agent.device_id, health[0] if health else "not_reported",
                 "available" if TIMING_TIME_HEADER in response.headers else "unavailable")
    return HeartbeatAccepted(last_heartbeat_at=accepted, heartbeat_interval_seconds=HEARTBEAT_INTERVAL)


router.include_router(heartbeat_router)



COMMUNICATION_BODY_LIMIT = 2048
AgentIdentifier = Annotated[UUID, BeforeValidator(_agent_uuid)]


class PollRequest(ResponseRequest):
    cursor: Annotated[str, StringConstraints(strict=True, min_length=POLL_CURSOR_LENGTH, max_length=POLL_CURSOR_LENGTH)] | None = None
    reversal_journal_id: AgentIdentifier | None = None

    @field_validator("cursor")
    @classmethod
    def validate_cursor(cls, value):
        if value is not None:
            _parse_cursor(value)
        return value


class AcknowledgeRequest(ResponseRequest):
    attempt_id: AgentIdentifier


class TimedAcknowledgeRequest(AcknowledgeRequest):
    observer_timing_nonce: Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9a-f]{32}$")] | None = None
    ip_block_nonce: Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9a-f]{32}$")] | None = None
    restriction_nonce: Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9a-f]{32}$")] | None = None
    reversal_offer_digest: Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9a-f]{64}$")] | None = None


class OutcomeRequest(AcknowledgeRequest):
    outcome: Literal[
        OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.ALREADY_SATISFIED,
        OutcomeCode.EXECUTION_FAILED, OutcomeCode.INCONCLUSIVE,
    ]
    observer_receipt: Annotated[str, StringConstraints(strict=True, min_length=1, max_length=MAX_LIVE_RECEIPT,
                                                       pattern=r"^[ -~]+$")] | None = Field(default=None, repr=False)
    observer_confirmation_only: StrictBool = False
    reversal_receipt: Annotated[str, StringConstraints(strict=True, min_length=1, max_length=MAX_LIVE_RECEIPT,
                                                      pattern=r"^[ -~]+$")] | None = Field(default=None, repr=False)
    reversal_confirmation_only: StrictBool = False
    ip_block_receipt: Annotated[str, StringConstraints(strict=True, min_length=1, max_length=MAX_IP_BLOCK_RECEIPT,
                                                      pattern=r"^[ -~]+$")] | None = Field(default=None, repr=False)
    ip_block_confirmation_only: StrictBool = False


class AttemptAccepted(BaseModel):
    attempt_id: UUID
    state: AttemptState


class OutcomeAccepted(AttemptAccepted):
    outcome_verified: bool


class CommunicationRoute(ResponseRoute):
    def _request_handler(self):
        handle = super()._request_handler()
        operation = self.path.rsplit("/", 1)[-1]

        async def check_request(request: Request):
            await run_in_threadpool(
                _agent_call, enforce_response_agent_communication_source_limit, operation, _source(request),
            )
            received = 0

            async def receive():
                nonlocal received
                message = await request.receive()
                received += len(message.get("body", b""))
                if received > COMMUNICATION_BODY_LIMIT:
                    raise _error(413, "body_too_large", "Response agent request body is too large")
                return message

            return await handle(Request(request.scope, receive))

        return check_request


def require_communication_agent(request: Request, service: AgentService) -> AgentPrincipal:
    operation = request.scope["route"].path.rsplit("/", 1)[-1]
    return _agent_call(service.authenticate_communication, _bearer_credential(request), operation)


def _configured_ip_service(request: Request):
    from app.response.dispatch import ResponseDispatchService

    configured = getattr(request.app.state, "response_ip_execution_service", None)
    if type(configured) is ResponseDispatchService and configured.ip_block_start_enabled:
        return configured
    return None


def get_execution_service(request: Request) -> ResponseExecutionService:
    return _configured_ip_service(request) or ResponseExecutionService()


def _require_reversal_exchange(exchange):
    if exchange is None:
        raise _error(403, "reversal_unavailable", "Response reversal is unavailable")
    return exchange


CommunicationAgent = Annotated[AgentPrincipal, Depends(require_communication_agent)]


def get_poll_service(request: Request, body: PollRequest, _agent: CommunicationAgent):
    if body.reversal_journal_id is not None:
        return None
    configured = _configured_ip_service(request)
    if configured is not None:
        return configured
    # Signing is loaded only for authenticated polling. Enrollment and startup
    # retain their existing dependency boundaries.
    try:
        from app.response.action_signing_keys import SigningKeyError, load_action_signing_key
        from app.response.dispatch import ResponseDispatchService
    except (ImportError, OSError):
        raise _error(503, "signing_unavailable", "Response authorization signing unavailable") from None
    try:
        return ResponseDispatchService(signing_key=load_action_signing_key())
    except SigningKeyError:
        raise _error(503, "signing_unavailable", "Response authorization signing unavailable") from None


ExecutionService = Annotated[ResponseExecutionService, Depends(get_execution_service)]
communication_router = APIRouter(route_class=CommunicationRoute)


@communication_router.post(
    "/agent/poll", response_class=Response, responses={
        200: {"description": "Canonical v1 signed authorization", "content": {"application/json": {}}},
        204: {"description": "No instruction; optional X-IntelSOC-Poll-Cursor continuation"},
    },
)
def poll(body: PollRequest, agent: CommunicationAgent, service=Depends(get_poll_service),
         reversal=Depends(get_reversal_exchange)):
    from app.response.action_signing_keys import SigningKeyError
    from app.response.dispatch import CommittedAuthorizationUnavailable, InvalidPollCursor
    from app.response.signed_actions import ActionAuthorizationError

    if body.reversal_journal_id is not None:
        if body.cursor is not None:
            raise _error(422, "invalid_request", "Reversal polling does not support a continuation")
        wire = _invoke(_require_reversal_exchange(reversal).poll_delivery, agent, body.reversal_journal_id)
        if wire is not None:
            return Response(content=wire, media_type="application/json", headers=NO_STORE)
        return Response(status_code=204, headers=NO_STORE)

    after = _parse_cursor(body.cursor) if body.cursor is not None else None
    try:
        wire, continuation = service.poll(agent, after)
    except InvalidPollCursor:
        raise _error(422, "invalid_request", "Invalid poll cursor") from None
    except CommittedAuthorizationUnavailable:
        raise _error(503, "authorization_committed_unavailable", "Committed authorization could not be delivered") from None
    except (ActionAuthorizationError, SigningKeyError):
        raise _error(503, "signing_unavailable", "Response authorization signing unavailable") from None
    except ResponseForbidden:
        raise _error(403, "poll_unavailable", "Response poll unavailable") from None
    except ResponseConflict:
        raise _error(409, "poll_unavailable", "Response poll unavailable") from None
    if wire is not None:
        return Response(content=wire, media_type="application/json", headers=NO_STORE)
    headers = dict(NO_STORE)
    if continuation is not None:
        headers[_CURSOR_HEADER] = _format_cursor(continuation)
    return Response(status_code=204, headers=headers)


@communication_router.post("/agent/actions/{action_id}/ack", response_model=AttemptAccepted)
def acknowledge(action_id: AgentIdentifier, body: TimedAcknowledgeRequest, response: Response,
                agent: CommunicationAgent, service: ExecutionService, reversal=Depends(get_reversal_exchange)):
    response.headers.update(NO_STORE)
    if sum(value is not None for value in (body.reversal_offer_digest, body.observer_timing_nonce,
                                           body.ip_block_nonce, body.restriction_nonce)) > 1:
        raise _error(422, "invalid_request", "Conflicting execution acknowledgement")
    if body.reversal_offer_digest is not None:
        exchange = _require_reversal_exchange(reversal)
        identity = _invoke(exchange.agent_attempt_identity, action_id, body.attempt_id, agent)
        wire = _invoke(exchange.acknowledge_delivery, identity, agent, body.reversal_offer_digest)
        return Response(content=wire, media_type="application/json", headers=NO_STORE)
    identity = _invoke(service.agent_attempt_identity, action_id, body.attempt_id, agent)
    if body.restriction_nonce is not None or getattr(service, "requires_restriction_start", False) is True:
        from app.response.lab_scan_evidence import LabScanExecutionService

        if type(service) is not LabScanExecutionService or not valid_timing_nonce(body.restriction_nonce):
            raise _error(403, "response_forbidden", "Protected restriction acknowledgement required")
        attempt, proof = _invoke(service.acknowledge_restriction, identity, agent, body.restriction_nonce)
        response.headers[RESTRICTION_ACK_HEADER] = proof
    elif body.ip_block_nonce is not None:
        from app.response.dispatch import ResponseDispatchService

        if type(service) is not ResponseDispatchService or not service.ip_block_start_enabled:
            raise _error(403, "response_forbidden", "IP block start permit unavailable")
        attempt, proof = _invoke(service.acknowledge_ip_block, identity, agent, body.ip_block_nonce)
        response.headers[IP_BLOCK_ACK_HEADER] = proof
    elif body.observer_timing_nonce is not None or getattr(service, "requires_defender_timing", False) is True:
        from app.response.lab_scan_evidence import LabScanExecutionService

        if type(service) is not LabScanExecutionService or not valid_timing_nonce(body.observer_timing_nonce):
            raise _error(403, "response_forbidden", "Independent timing acknowledgement required")
        attempt, proof = _invoke(service.acknowledge_with_timing, identity, agent, body.observer_timing_nonce)
        response.headers[TIMED_ACK_HEADER] = proof
    else:
        attempt = _invoke(service.acknowledge, identity, agent)
    return AttemptAccepted(attempt_id=attempt.identity.attempt_id, state=attempt.state)


@communication_router.post("/agent/actions/{action_id}/result", response_model=OutcomeAccepted)
def report_outcome(action_id: AgentIdentifier, body: OutcomeRequest, response: Response,
                   agent: CommunicationAgent, service: ExecutionService, reversal=Depends(get_reversal_exchange)):
    response.headers.update(NO_STORE)
    if sum(receipt is not None for receipt in (body.observer_receipt, body.ip_block_receipt,
                                               body.reversal_receipt)) > 1:
        raise _error(422, "invalid_request", "Conflicting execution evidence")
    if body.observer_confirmation_only and body.observer_receipt is None:
        raise _error(422, "invalid_request", "Missing observer receipt")
    if body.ip_block_confirmation_only and body.ip_block_receipt is None:
        raise _error(422, "invalid_request", "Missing IP block receipt")
    if body.ip_block_receipt is not None:
        from app.response.dispatch import ResponseDispatchService

        if body.outcome is not OutcomeCode.POSTCONDITION_VERIFIED:
            raise _error(422, "invalid_request", "Invalid IP block outcome")
        if type(service) is not ResponseDispatchService or not service.ip_block_start_enabled:
            raise _error(403, "response_forbidden", "Independent IP block evidence unavailable")
        identity = _invoke(service.agent_attempt_identity, action_id, body.attempt_id, agent)
        attempt, completion = _invoke(service.finalize_ip_block, identity, agent, body.ip_block_receipt.encode("ascii"),
                                      confirmation_only=body.ip_block_confirmation_only)
        response.headers[PRIMARY_COMPLETION_HEADER] = completion.decode("ascii")
        return OutcomeAccepted(attempt_id=attempt.identity.attempt_id, state=attempt.state, outcome_verified=True)
    if body.reversal_confirmation_only and body.reversal_receipt is None:
        raise _error(422, "invalid_request", "Missing reversal receipt")
    if body.reversal_receipt is not None:
        if body.outcome not in {OutcomeCode.POSTCONDITION_VERIFIED, OutcomeCode.ALREADY_SATISFIED}:
            raise _error(422, "invalid_request", "Invalid reversal outcome")
        exchange = _require_reversal_exchange(reversal)
        identity = _invoke(exchange.agent_attempt_identity, action_id, body.attempt_id, agent)
        attempt, completion = _invoke(exchange.finalize_delivery, identity, agent, body.reversal_receipt.encode("ascii"),
                          expected_outcome=body.outcome, confirmation_only=body.reversal_confirmation_only)
        response.headers[REVERSAL_COMPLETION_HEADER] = completion.decode("ascii")
        return OutcomeAccepted(attempt_id=attempt.identity.attempt_id, state=attempt.state, outcome_verified=True)
    identity = _invoke(service.agent_attempt_identity, action_id, body.attempt_id, agent)
    if body.observer_receipt is None:
        attempt = _invoke(service.report_outcome, identity, agent, body.outcome)
    else:
        from app.response.lab_scan_evidence import LabScanExecutionService

        if type(service) is not LabScanExecutionService:
            raise _error(403, "response_forbidden", "Independent pilot evidence is unavailable")
        if service.primary_completion_enabled:
            if body.outcome is not OutcomeCode.POSTCONDITION_VERIFIED:
                raise _error(422, "invalid_request", "Invalid independent primary outcome")
            attempt, completion = _invoke(service.finalize_observed_primary, identity, agent,
                body.observer_receipt.encode("ascii"), confirmation_only=body.observer_confirmation_only)
            response.headers[PRIMARY_COMPLETION_HEADER] = completion.decode("ascii")
            return OutcomeAccepted(attempt_id=attempt.identity.attempt_id, state=attempt.state, outcome_verified=True)
        if body.observer_confirmation_only:
            raise _error(403, "response_forbidden", "Observer confirmation is unavailable")
        attempt = _invoke(service.report_observed_outcome, identity, agent, body.outcome,
                          body.observer_receipt.encode("ascii"))
    return OutcomeAccepted(
        attempt_id=attempt.identity.attempt_id, state=attempt.state,
        outcome_verified=attempt.state in {AttemptState.SUCCEEDED, AttemptState.NO_OP, AttemptState.FAILED},
    )


router.include_router(communication_router)
