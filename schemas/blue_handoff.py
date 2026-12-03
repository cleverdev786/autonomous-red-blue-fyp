"""Data-only contracts for synthetic Red handoffs and retained Blue evidence."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBytes

from schemas.common import Identifier
from schemas.red_team import RedScopeReference
from schemas.red_team_state import (
    AssessmentState,
    EvidenceArtifactDTO,
    FindingDTO,
    PendingHandoffDTO,
    ReceiptDTO,
)


class SyntheticRedHandoff(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    assessment_scope: RedScopeReference
    assessment_state: AssessmentState
    handoff: PendingHandoffDTO
    finding: FindingDTO
    receipts: tuple[ReceiptDTO, ...] = Field(max_length=24)
    artifact: EvidenceArtifactDTO
    original: StrictBytes | None = Field(repr=False)


class FixtureEvidenceSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["completed"] = "completed"
    request_count: int = Field(ge=1, le=24)


class FixtureEvidenceManifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    data_only: Literal[True] = True
    requires_confirmation: Literal[True] = True
    assessment_scope: RedScopeReference
    finding_id: Identifier
    operation_id: Identifier
    receipt_id: Identifier
    evidence_id: Identifier
    source_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_bytes: int = Field(ge=1, le=16_384)
    retained_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    retained_bytes: int = Field(ge=1, le=4096)


class RetainedFixtureHandoff(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    import_id: UUID
    session_id: UUID
    imported_at: datetime
    manifest: FixtureEvidenceManifest
    summary: FixtureEvidenceSummary
