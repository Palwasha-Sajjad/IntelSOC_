"""Verified scan findings stored with the execution audit."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ScanThreat(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    severity: str | None
    affected_paths: list[str]


class ScanFindings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint: str
    antivirus: Literal["Microsoft Defender Antivirus"] = "Microsoft Defender Antivirus"
    scan_type: Literal["custom"] = "custom"
    target: str
    fixture_sha256: str = Field(pattern="^[0-9a-f]{64}$")
    started_at: datetime
    finished_at: datetime
    duration_ms: int = Field(ge=0)
    completion_status: Literal["completed", "stopped"]
    threat_count: int | None = Field(default=None, ge=0)
    threats: list[ScanThreat] | None = None
    remediation_status: Literal["disabled"] = "disabled"
    evidence_source: Literal["defender_operational", "windows_security"]
    scan_id: UUID | None = None
    start_record_id: int = Field(gt=0)
    terminal_record_id: int = Field(gt=0)
