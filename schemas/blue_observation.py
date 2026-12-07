"""Sanitized Blue observations and ingestion counters."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

from schemas.blue_monitoring import FixtureSourceProgress
from schemas.logging import ApplicationEventType


class ObservationFields(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    event_type: ApplicationEventType | None = None
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] | None = None
    route_name: Literal["health", "login", "search", "documents", "file_read", "other"] | None = (
        None
    )
    status_code: int | None = None
    run_hint: str | None = None
    request_hint: str | None = None


class BlueObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal["1.0"] = "1.0"
    observation_id: UUID
    session_id: UUID
    source: Literal["fixture-application", "application-stdout"] = "fixture-application"
    collector: Literal["docker-stdout"] = "docker-stdout"
    origin: Literal["application", "server", "unknown"]
    runtime_id: str
    runtime_started_at: str
    observed_at: str
    collected_at: AwareDatetime
    correlation_trusted: Literal[False] = False
    fields: ObservationFields


class RetainedObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    observation: BlueObservation
    sha256: str


class ObservationCounts(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    accepted: int = 0
    malformed: int = 0
    dropped: int = 0
    duplicates: int = 0
    coverage_gaps: int = 0


class ObservationReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    progress: FixtureSourceProgress
    counts: ObservationCounts
    observations: tuple[RetainedObservation, ...]
