"""Frontend-facing response action, policy, and audit contracts."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field, StrictBool, StrictInt,
    StringConstraints, UUID4, field_validator, model_validator,
)

from app.response.agent_secrets import contains_agent_secret
from app.response.domain import ActionType, Actor, AuthorizationMode, EvidenceDisposition, ExecutionState, PARAMETER_MODELS
from app.response.execution_persistence import AttemptState
from app.response.persistence import ResponseAction
from app.response.policy import PolicySettings
from app.response.scan_findings import ScanFindings


class ResponseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


Reason = Annotated[str, StringConstraints(strict=True, min_length=1, max_length=4000)]
BoundedInt = Annotated[int, Field(strict=True, gt=0, le=2**31 - 1)]
Parameter = Annotated[str, StringConstraints(strict=True, max_length=1024)] | StrictInt
PrimaryAction = Literal[
    ActionType.BLOCK_IP, ActionType.SCAN_ENDPOINT, ActionType.KILL_PROCESS,
    ActionType.LOCK_USER, ActionType.ISOLATE_HOST, ActionType.SINKHOLE_DOMAIN,
]


class ReasonRequest(ResponseRequest):
    reason: Reason


class CreateActionRequest(ReasonRequest):
    device_id: UUID
    action_type: PrimaryAction
    parameters: dict[Annotated[str, StringConstraints(max_length=64)], Parameter] = Field(max_length=8)
    execution_deadline: AwareDatetime
    incident_id: UUID | None = None
    alert_id: UUID | None = None
    mitigation_duration_seconds: BoundedInt | None = None
    directly_authorized: StrictBool = False

    @field_validator("execution_deadline", mode="before")
    @classmethod
    def require_iso_timestamp(cls, value):
        if type(value) is not str or "T" not in value or len(value) > 40:
            raise ValueError("a timezone-aware ISO timestamp is required")
        return value

    @model_validator(mode="after")
    def validate_parameters(self) -> "CreateActionRequest":
        PARAMETER_MODELS[self.action_type].model_validate(self.parameters)
        return self


class Page(ResponseRequest):
    limit: int = Field(default=50, ge=1, le=100)
    offset: int = Field(default=0, ge=0, le=100000)


class AttemptHistoryQuery(Page):
    include_adjudication: bool = False
    include_reversal: bool = False


class ActionQuery(Page):
    state: ExecutionState | None = None
    device_id: UUID | None = None
    action_type: ActionType | None = None


class AuditQuery(Page):
    scope: Literal["actions", "policies"] = "actions"
    action_id: UUID | None = None
    attempt_id: UUID | None = None

    @model_validator(mode="after")
    def validate_scope(self) -> "AuditQuery":
        if self.scope == "policies" and (self.action_id is not None or self.attempt_id is not None):
            raise ValueError("identifiers are only supported for action audit")
        if self.attempt_id is not None and self.action_id is None:
            raise ValueError("attempt_id requires action_id")
        return self


class PolicyReplacement(ReasonRequest):
    expected_revision: int = Field(strict=True, ge=1, le=2**63 - 1)
    settings: Annotated[PolicySettings, BeforeValidator(PolicySettings.from_document)]


class ActionView(BaseModel):
    action_id: UUID
    device_id: UUID
    incident_id: UUID | None
    alert_id: UUID | None
    action_type: ActionType
    authorization_mode: AuthorizationMode
    execution_state: ExecutionState
    target_key: str
    parameters: dict[str, Parameter]
    requested_by: UUID | None
    is_recommendation: bool
    created_at: datetime
    updated_at: datetime
    execution_deadline: datetime
    mitigation_duration_seconds: int | None

    @classmethod
    def from_action(cls, action: ResponseAction) -> "ActionView":
        fields = {key: getattr(action, key) for key in cls.model_fields if key != "parameters"}
        if contains_agent_secret(action.target_key) or any(
            isinstance(value, str) and contains_agent_secret(value) for value in action.parameters.values()
        ):
            # Withhold the target and parameters only in the outbound representation.
            fields["target_key"] = "Sensitive target withheld"
            return cls(**fields, parameters={})
        parameters = PARAMETER_MODELS[action.action_type].model_validate(action.parameters)
        return cls(**fields, parameters=parameters.model_dump())


class ActionDetailView(ActionView):
    scan_findings: ScanFindings | None = None


class HistoricalOutcomeView(BaseModel):
    reviewer_user_id: UUID
    conclusion: Literal["postcondition_verified", "already_satisfied", "execution_failed"]
    source: Literal["independently_verified"]
    source_id: UUID
    verifier_version: int
    policy_version: int
    observed_from: datetime
    observed_to: datetime
    verified_at: datetime
    decided_at: datetime


class VerifiedDisputeView(HistoricalOutcomeView):
    dispute_id: UUID


class HistoricalAdjudicationView(HistoricalOutcomeView):
    adjudication_id: UUID
    verified_dispute: VerifiedDisputeView | None


class AttemptView(BaseModel):
    action_id: UUID
    attempt_id: UUID
    device_id: UUID
    state: AttemptState
    uncertainty_reason: Literal["inconclusive", "lease_expired"] | None
    created_at: datetime
    updated_at: datetime
    lease_started_at: datetime
    lease_expires_at: datetime
    dispatched_at: datetime | None
    authorization_expires_at: datetime | None
    acknowledged_at: datetime | None
    completed_at: datetime | None
    historical_adjudication: HistoricalAdjudicationView | None = None
    original_action_id: UUID | None = None


class ReversalDeliveryView(BaseModel):
    action_id: UUID
    attempt_id: UUID
    original_action_id: UUID
    original_attempt_id: UUID
    action_type: Literal[ActionType.UNBLOCK_IP, ActionType.UNLOCK_USER, ActionType.UNISOLATE_HOST, ActionType.UNSINKHOLE_DOMAIN]
    state: Literal[AttemptState.DISPATCHED] = AttemptState.DISPATCHED
    offer_expires_at: datetime


class EvidenceReviewRequest(ResponseRequest):
    disposition: EvidenceDisposition
    evidence_reference: UUID4


class EvidenceReviewView(BaseModel):
    review_id: UUID
    action_id: UUID
    attempt_id: UUID
    reviewer_user_id: UUID
    reviewed_at: datetime
    disposition: EvidenceDisposition
    evidence_reference: UUID
    source: Literal["operator_reported"] = "operator_reported"


class PolicyView(BaseModel):
    revision: int
    recovery_required: bool
    settings: PolicySettings | None


class AuditEvent(BaseModel):
    audit_id: UUID
    event_type: str
    actor_type: Actor
    actor_user_id: UUID | None
    action_id: UUID | None = None
    from_state: ExecutionState | None = None
    to_state: ExecutionState | None = None
    policy_revision: int | None = None
    previous_revision: int | None = None
    created_at: datetime


class AuditPage(BaseModel):
    scope: Literal["actions", "policies"]
    items: list[AuditEvent]


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorResponse(BaseModel):
    detail: ErrorDetail
