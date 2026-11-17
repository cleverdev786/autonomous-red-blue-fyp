"""Typed structured application logging and audit contracts."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TypeAlias

from pydantic import BaseModel, ConfigDict, Field

from schemas.common import Identifier


class ApplicationEventType(str, Enum):
    """Observable application event categories required by Milestone 9."""

    HTTP_REQUEST = "http_request"
    VALIDATION_EVENT = "validation_event"
    DATABASE_EVENT = "database_event"
    FILE_ACCESS_EVENT = "file_access_event"
    APPLICATION_ERROR = "application_error"


LogAttributeValue: TypeAlias = str | int | float | bool | None


class ApplicationLogEvent(BaseModel):
    """Normalized application observation with run correlation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: str = Field(pattern=r"^1\.0$")
    event_id: Identifier
    timestamp: datetime
    run_id: Identifier
    request_id: Identifier
    event_type: ApplicationEventType
    component: Identifier
    route_name: Identifier
    method: str = Field(min_length=1, max_length=10)
    status_code: int | None = Field(default=None, ge=100, le=599)
    attributes: dict[Identifier, LogAttributeValue] = Field(
        default_factory=dict,
        max_length=20,
    )
    error_type: Identifier | None = None
