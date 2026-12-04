"""Coverage and sanitized detection-only observations for the qualified proxy."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from schemas.blue_observation import ObservationCounts

CRSCoverageStatus = Literal[
    "out_of_scope", "missing", "pending", "available", "unavailable", "degraded", "inactive"
]


class CRSAudit(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    observation_id: UUID
    observed_at: str
    runtime_id: str
    source_digest: str
    status_code: int
    run_hint: str | None = None
    request_hint: str | None = None
    rule_ids: tuple[int, ...] = ()
    detection_only: Literal[True] = True


class CRSLink(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    application_id: UUID
    proxy_id: UUID
    attribution_confirmed: Literal[False] = False


class CRSCoverage(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    status: CRSCoverageStatus
    application_status: Literal["pending", "available", "unavailable"]
    cursor: int = 0
    counts: ObservationCounts = ObservationCounts()
    audits: tuple[CRSAudit, ...] = ()
    links: tuple[CRSLink, ...] = ()
    unlinked_application: int = 0
    direct_traffic_covered: Literal[False] = False
