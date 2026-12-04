"""Scope and lifecycle records for the offline Blue monitor."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    StrictBool,
    field_validator,
)

from schemas.common import Identifier

FixtureSource = Literal["fixture-application", "fixture-server", "fixture-crs"]


class StartFixtureMonitoring(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["start"]
    request_id: Identifier
    expected_revision: int = Field(strict=True, ge=0, le=0)
    confirmed: StrictBool
    sources: tuple[FixtureSource, ...] = Field(min_length=1, max_length=3)
    expires_at: AwareDatetime

    @field_validator("sources")
    @classmethod
    def unique_sources(cls, value: tuple[FixtureSource, ...]) -> tuple[FixtureSource, ...]:
        if len(set(value)) != len(value):
            raise ValueError("Select each source once.")
        if "fixture-crs" in value and "fixture-application" not in value:
            raise ValueError("CRS requires the scoped application source.")
        return tuple(sorted(value))


class FinishFixtureMonitoring(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal["stop", "cancel"]
    request_id: Identifier
    expected_revision: int = Field(strict=True, ge=1)


class FixtureMonitoringCommand(
    RootModel[
        Annotated[StartFixtureMonitoring | FinishFixtureMonitoring, Field(discriminator="action")]
    ]
):
    pass


class FixtureSourceProgress(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    cursor: int = Field(default=0, strict=True, ge=0, le=2**63 - 1)
    status: Literal["pending", "available", "unavailable"] = "pending"


class FixtureMonitoringCheckpoint(FixtureSourceProgress):
    source: FixtureSource
    expected_revision: int = Field(strict=True, ge=1)
    cursor: int = Field(strict=True, ge=0, le=2**63 - 1)
    status: Literal["available", "unavailable"]


class FixtureMonitoringStatus(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: UUID
    status: Literal["active", "stopped", "cancelled", "expired", "revoked"]
    expires_at: AwareDatetime
    revision: int = Field(strict=True, ge=1)
    sources: dict[FixtureSource, FixtureSourceProgress]
    fixture_only: Literal[True] = True
