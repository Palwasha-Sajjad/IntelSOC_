"""Authenticated operator API for response actions, policies and audit."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError, ResponseValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, UUID4, ValidationError

from app.api.response_schemas import (
    ActionDetailView, ActionQuery, ActionView, AttemptHistoryQuery, AttemptView, AuditEvent, AuditPage, AuditQuery,
    CreateActionRequest, Page,
    ErrorResponse, EvidenceReviewRequest, EvidenceReviewView, PolicyReplacement, PolicyView, ReasonRequest,
    ReversalDeliveryView,
)
from app.response.authorization import OperatorPrincipal, require_response_operator
from app.response.domain import ActionType, Actor
from app.response.service import (
    ActionRequest, IdempotencyConflict, ResponseAttemptNotFound, ResponseConflict, ResponseForbidden, ResponseNotFound,
    ResponseService, ResponseStorageError,
)
from app.response.ssh_execution import SSHConfiguration, SSHExecutionService
from app.services.auth_rate_limit_service import (
    RateLimitUnavailable, ResponseMutationRateLimitExceeded, enforce_response_mutation_rate_limit,
)


NO_STORE = {"Cache-Control": "no-store"}


def _error(status: int, code: str, message: str, *, headers: dict[str, str] | None = None) -> HTTPException:
    return HTTPException(status, detail={"code": code, "message": message}, headers=headers)


class ResponseRoute(APIRoute):
    def _request_handler(self):
        return super().get_route_handler()

    def get_route_handler(self):
        handle = self._request_handler()

        async def safe_handler(request: Request):
            try:
                return await handle(request)
            except (RequestValidationError, HTTPException) as error:
                if isinstance(error, RequestValidationError):
                    error = _error(422, "invalid_request", "Invalid response request")
                detail = error.detail
                if not isinstance(detail, dict):
                    code, message = {
                        400: ("invalid_request", "Invalid response request"),
                        401: ("authentication_required", "Invalid or expired session"),
                        403: ("forbidden", "Operation forbidden"),
                        503: ("unavailable", "Response service unavailable"),
                    }.get(error.status_code, ("request_failed", "Response request failed"))
                    detail = {"code": code, "message": message}
                return JSONResponse(
                    {"detail": detail}, error.status_code, headers={**(error.headers or {}), **NO_STORE},
                )
            except (ResponseValidationError, ValidationError, ResponseStorageError, psycopg.Error, OSError, KeyError):
                return JSONResponse(
                    {"detail": {"code": "unavailable", "message": "Response service unavailable"}},
                    503,
                    headers=NO_STORE,
                )

        return safe_handler


router = APIRouter(
    prefix="/response", tags=["response"], route_class=ResponseRoute,
    responses={422: {"model": ErrorResponse, "description": "Invalid response request"}},
)


def get_response_service() -> ResponseService:
    return ResponseService()


def get_ssh_execution_service() -> SSHExecutionService:
    return SSHExecutionService()


def get_reversal_exchange(request: Request):
    from app.response.reversal_exchange import ReversalExchangeService

    configured = getattr(request.app.state, "response_reversal_exchange", None)
    return configured if type(configured) is ReversalExchangeService else None


Operator = Annotated[OperatorPrincipal, Depends(require_response_operator)]
Service = Annotated[ResponseService, Depends(get_response_service)]
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", pattern=r"^[\x21-\x7e]{1,128}$")]
ReviewIdempotencyKey = Annotated[UUID4, Header(alias="Idempotency-Key")]


def _mutation_operator(operator: Operator) -> OperatorPrincipal:
    try:
        enforce_response_mutation_rate_limit(user_id=operator.user_id)
    except ResponseMutationRateLimitExceeded as error:
        raise _error(
            429, "rate_limited", "Too many response mutations", headers={"Retry-After": str(error.retry_after)},
        ) from None
    except RateLimitUnavailable:
        raise _error(503, "unavailable", "Response mutations unavailable") from None
    return operator


MutationOperator = Annotated[OperatorPrincipal, Depends(_mutation_operator)]


def _invoke(operation: Callable, *args, conflict_code: str = "response_conflict", **kwargs):
    try:
        return operation(*args, **kwargs)
    except ResponseForbidden:
        raise _error(403, "forbidden", "Operation forbidden") from None
    except ResponseAttemptNotFound:
        raise _error(404, "attempt_not_found", "Response execution attempt not found") from None
    except ResponseNotFound:
        raise _error(404, "action_not_found", "Response action not found") from None
    except IdempotencyConflict:
        raise _error(409, "idempotency_conflict", "Idempotency key already identifies a different request") from None
    except ResponseConflict:
        raise _error(409, conflict_code, "Response state or revision has changed") from None
    except ValueError:
        raise _error(422, "invalid_response_input", "Response input violates validation or safety policy") from None


class SSHConfigurationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    expected_revision: int = Field(ge=0, lt=2147483647)
    host: str = Field(max_length=253)
    port: int = Field(ge=1, le=65535)
    username: str = Field(max_length=64)
    expected_hostname: str = Field(max_length=63)
    expected_sid: str = Field(max_length=96)
    host_public_key: str = Field(max_length=80)
    host_fingerprint: str = Field(max_length=50)
    identity_ref: str = Field(max_length=48)
    enabled: bool = False


class SSHConfigurationRevision(BaseModel):
    device_id: UUID
    revision: int
    enabled: bool


@router.put("/ssh/devices/{device_id}", response_model=SSHConfigurationRevision)
def configure_ssh_device(
    device_id: UUID, body: SSHConfigurationRequest, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    fields = body.model_dump(exclude={"expected_revision"})
    configuration = _invoke(SSHConfiguration, **fields)
    result = _invoke(service.configure, operator, device_id, configuration, expected_revision=body.expected_revision)
    return JSONResponse({
        "device_id": str(result.device_id), "revision": result.revision, "enabled": result.configuration.enabled,
    }, headers=NO_STORE)


class SSHJobView(BaseModel):
    job_id: UUID
    action_id: UUID
    device_id: UUID
    state: str
    reconciled_at: datetime | None


def _disposable_ssh_worker(service: SSHExecutionService):
    from app.workers.response_ssh_worker import SSHResponseWorker

    try:
        return SSHResponseWorker.disposable_windows(service)
    except (OSError, KeyError, ValueError):
        raise _error(503, "unavailable", "Disposable Windows SSH execution is unavailable") from None


@router.post("/ssh/actions/{action_id}/assign", response_model=SSHJobView)
def assign_disposable_ssh_action(
    action_id: UUID, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    return _invoke(_disposable_ssh_worker(service).enqueue, operator, action_id)


@router.post("/ssh/actions/{action_id}/jobs/{job_id}/quiescence-review", response_model=SSHJobView)
def review_disposable_ssh_job(
    action_id: UUID, job_id: UUID, body: ReasonRequest, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    return _invoke(_disposable_ssh_worker(service).reconcile_process, operator, action_id, job_id, body.reason)


@router.post("/ssh/actions/{action_id}/jobs/{job_id}/reverse-ip", response_model=SSHJobView, status_code=201)
def prepare_ssh_ip_reversal(
    action_id: UUID, job_id: UUID, body: ReasonRequest, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    return _invoke(_disposable_ssh_worker(service).prepare_ip_reversal, operator, action_id, job_id, body.reason)


@router.post("/ssh/actions/{action_id}/jobs/{job_id}/reverse-domain", response_model=SSHJobView, status_code=201)
def prepare_ssh_domain_reversal(
    action_id: UUID, job_id: UUID, body: ReasonRequest, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    return _invoke(_disposable_ssh_worker(service).prepare_domain_reversal, operator, action_id, job_id, body.reason)


@router.post("/ssh/actions/{action_id}/jobs/{job_id}/reverse-account", response_model=SSHJobView, status_code=201)
def prepare_ssh_account_reversal(
    action_id: UUID, job_id: UUID, body: ReasonRequest, operator: MutationOperator,
    service: Annotated[SSHExecutionService, Depends(get_ssh_execution_service)],
):
    return _invoke(_disposable_ssh_worker(service).prepare_account_reversal, operator, action_id, job_id, body.reason)


@router.get("/actions", response_model=list[ActionView])
def list_actions(query: Annotated[ActionQuery, Query()], operator: Operator, service: Service):
    actions = _invoke(service.list_actions, operator, **query.model_dump())
    return [ActionView.from_action(action) for action in actions]


@router.get("/actions/{action_id}", response_model=ActionDetailView)
def get_action(action_id: UUID, operator: Operator, service: Service):
    action, findings = _invoke(service.get_action_detail, action_id, operator)
    detail = ActionDetailView(**ActionView.from_action(action).model_dump(), scan_findings=findings)
    exclude = None if action.action_type is ActionType.SCAN_ENDPOINT else {"scan_findings"}
    return JSONResponse(detail.model_dump(mode="json", exclude=exclude), headers=NO_STORE)


@router.get("/actions/{action_id}/attempts", response_model=list[AttemptView], response_model_exclude_unset=True)
def list_attempts(action_id: UUID, query: Annotated[AttemptHistoryQuery, Query()], operator: Operator, service: Service):
    return _invoke(service.list_attempts, action_id, operator, **query.model_dump())


@router.get("/actions/{action_id}/attempts/{attempt_id}/reviews", response_model=list[EvidenceReviewView])
def list_evidence_reviews(
    action_id: UUID, attempt_id: UUID, query: Annotated[Page, Query()], operator: Operator, service: Service,
):
    rows = _invoke(service.list_evidence_reviews, action_id, attempt_id, operator, **query.model_dump())
    return [EvidenceReviewView(action_id=action_id, **row) for row in rows]


@router.post("/actions/{action_id}/attempts/{attempt_id}/reviews", response_model=EvidenceReviewView)
def record_evidence_review(
    action_id: UUID, attempt_id: UUID, body: EvidenceReviewRequest, request: Request, key: ReviewIdempotencyKey,
    operator: MutationOperator, service: Service,
):
    if len(request.headers.getlist("Idempotency-Key")) != 1:
        raise _error(422, "invalid_request", "Exactly one Idempotency-Key header is required")
    row = _invoke(
        service.record_evidence_review, action_id, attempt_id, operator, request_id=key, **body.model_dump(),
    )
    return EvidenceReviewView(action_id=action_id, **row)


@router.post("/actions/{action_id}/attempts/{attempt_id}/reversal", response_model=ReversalDeliveryView, status_code=201)
def prepare_reversal(action_id: UUID, attempt_id: UUID, body: ReasonRequest, operator: MutationOperator,
                     reversal=Depends(get_reversal_exchange)):
    if reversal is None or not reversal.operator_submission_enabled:
        raise _error(403, "reversal_unavailable", "Response reversal is unavailable")
    offer = _invoke(reversal.prepare_operator_delivery, action_id, attempt_id, operator, reason=body.reason)
    return ReversalDeliveryView(action_id=offer.reversal_action_id, attempt_id=offer.reversal_attempt_id,
        original_action_id=offer.original_action_id, original_attempt_id=offer.original_attempt_id,
        action_type=offer.action.action_type, offer_expires_at=offer.expires_at)


@router.post("/actions", response_model=ActionView)
def create_action(
    body: CreateActionRequest, request: Request, key: IdempotencyKey, operator: MutationOperator, service: Service,
):
    if len(request.headers.getlist("Idempotency-Key")) != 1:
        raise _error(422, "invalid_request", "Exactly one Idempotency-Key header is required")
    action_request = ActionRequest(
        device_id=body.device_id, action_type=body.action_type, parameters=body.parameters,
        reason=body.reason, deadline=body.execution_deadline, idempotency_key=key,
        incident_id=body.incident_id, alert_id=body.alert_id, duration_seconds=body.mitigation_duration_seconds,
    )
    action = _invoke(service.create_manual, action_request, operator, directly_authorized=body.directly_authorized)
    return ActionView.from_action(action)


def _decide(operation: Callable, action_id: UUID, body: ReasonRequest, operator: OperatorPrincipal) -> ActionView:
    return ActionView.from_action(_invoke(operation, action_id, operator, reason=body.reason))


@router.post("/actions/{action_id}/approve", response_model=ActionView)
def approve_action(action_id: UUID, body: ReasonRequest, operator: MutationOperator, service: Service):
    return _decide(service.approve, action_id, body, operator)


@router.post("/actions/{action_id}/reject", response_model=ActionView)
def reject_action(action_id: UUID, body: ReasonRequest, operator: MutationOperator, service: Service):
    return _decide(service.reject, action_id, body, operator)


@router.post("/actions/{action_id}/cancel", response_model=ActionView)
def cancel_action(action_id: UUID, body: ReasonRequest, operator: MutationOperator, service: Service):
    return _decide(service.cancel, action_id, body, operator)


@router.get("/policies", response_model=PolicyView)
def get_policy(operator: Operator, service: Service):
    revision, settings = _invoke(service.get_policy_status, operator)
    return PolicyView(revision=revision, settings=settings, recovery_required=settings is None)


@router.patch("/policies", response_model=PolicyView)
def replace_policy(body: PolicyReplacement, operator: MutationOperator, service: Service):
    policy = _invoke(
        service.update_policy, operator, body.settings, expected_revision=body.expected_revision,
        reason=body.reason, conflict_code="policy_revision_conflict",
    )
    return PolicyView(revision=policy.revision, settings=policy.settings, recovery_required=False)


def _revision(value: object) -> int | None:
    return value if type(value) is int and value > 0 else None


@router.get("/audit", response_model=AuditPage)
def list_audit(query: Annotated[AuditQuery, Query()], operator: Operator, service: Service):
    page = {"limit": query.limit, "offset": query.offset}
    if query.scope == "policies":
        rows = _invoke(service.get_policy_audit, operator, **page)
        items = [
            AuditEvent(
                audit_id=row["audit_id"], event_type=row["event_type"], actor_type=Actor.ADMINISTRATOR,
                actor_user_id=row["actor_user_id"], created_at=row["created_at"],
                policy_revision=_revision(row["policy_revision"]), previous_revision=_revision(row["previous_revision"]),
            )
            for row in rows
        ]
    else:
        rows = _invoke(service.get_action_audit, query.action_id, operator, attempt_id=query.attempt_id, **page)
        items = [
            AuditEvent(
                audit_id=row["audit_id"], action_id=row["action_id"], event_type=row["event_type"],
                actor_type=row["actor_type"], actor_user_id=row["actor_user_id"],
                from_state=row["from_state"], to_state=row["to_state"], created_at=row["created_at"],
                policy_revision=_revision(row.get("metadata", {}).get("policy_revision")),
            )
            for row in rows
        ]
    return AuditPage(scope=query.scope, items=items)
