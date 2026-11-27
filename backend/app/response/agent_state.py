"""Validate heartbeat reports and derive server-side availability."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator


HEARTBEAT_INTERVAL = 30
ONLINE_SECONDS = 90
STALE_SECONDS = 180
HEARTBEAT_BODY_LIMIT = 2048
Platform = Literal["windows", "linux"]
Capability = Literal["block_ip", "kill_process", "lock_user", "isolate_host", "sinkhole_domain", "scan_endpoint"]
Version = Annotated[str, StringConstraints(strict=True, pattern=r"^[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}$", max_length=20)]
ProtocolVersion = Annotated[int, Field(strict=True, ge=1, le=1)]
Availability = Literal[
    "inactive_device", "not_enrolled", "credential_revoked", "credential_superseded",
    "awaiting_heartbeat", "online", "stale", "offline",
]


class HeartbeatReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)

    agent_version: Version
    protocol_version: ProtocolVersion
    platform: Platform
    reported_capabilities: tuple[Capability, ...] = Field(max_length=6)

    @field_validator("reported_capabilities")
    @classmethod
    def unique_capabilities(cls, values):
        if len(set(values)) != len(values):
            raise ValueError("reported capabilities must be unique")
        return tuple(sorted(values))


def availability(
    device_status: str, credential_status: str | None, last_heartbeat: datetime | None, now: datetime,
) -> Availability:
    if device_status != "active":
        return "inactive_device"
    if credential_status == "revoked":
        return "credential_revoked"
    if credential_status == "superseded":
        return "credential_superseded"
    if credential_status != "active":
        return "not_enrolled"
    if last_heartbeat is None:
        return "awaiting_heartbeat"
    age = (now - last_heartbeat).total_seconds()
    if age <= ONLINE_SECONDS:
        return "online"
    if age <= STALE_SECONDS:
        return "stale"
    return "offline"
