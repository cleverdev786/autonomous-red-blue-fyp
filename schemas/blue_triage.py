"""Read models for passive fixture investigations."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, computed_field

from schemas.blue_crs import CRSCoverageStatus, CRSLink
from schemas.blue_monitoring import FixtureSourceProgress
from schemas.blue_observation import ObservationCounts

TriageCategory = Literal[
    "no_signal",
    "insufficient_metadata",
    "validation_rejection",
    "file_access_denied",
    "server_error",
    "proxy_rule_match",
]


class TriageGroup(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    group_id: UUID
    runtime_id: str
    origin: Literal["application", "server", "unknown", "crs"]
    route_name: str | None
    category: TriageCategory
    classification: Literal["no_signal", "unknown", "suspicious"]
    severity: Literal["none", "unknown", "low", "medium"]
    confidence: Literal["unknown", "low", "medium"]
    verification: Literal["not_applicable", "unconfirmed"]
    rule_ids: tuple[int, ...]
    observation_ids: tuple[UUID, ...]

    @computed_field
    @property
    def observation_count(self) -> int:
        return len(self.observation_ids)

    @computed_field
    @property
    def verification_reason(self) -> Literal["independent_confirmation_required"] | None:
        if self.verification == "unconfirmed":
            return "independent_confirmation_required"
        return None


class TriageReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: UUID
    application_progress: FixtureSourceProgress
    application_counts: ObservationCounts
    crs_status: CRSCoverageStatus
    crs_counts: ObservationCounts
    groups: tuple[TriageGroup, ...]
    telemetry_links: tuple[CRSLink, ...]
    fixture_only: Literal[True] = True
