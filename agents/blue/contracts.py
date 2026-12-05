"""Typed, read-only contracts for Blue source analysis."""

from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from schemas.common import Identifier, VulnerabilityClass
from services.blue.source_snapshot import BaselineIdentity


class _AnalysisModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Route(_AnalysisModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str = Field(max_length=256, pattern=r"^/[A-Za-z0-9_./{}-]*$")
    input_name: str = Field(max_length=100, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")


class FindingEvidence(_AnalysisModel):
    finding_id: Identifier
    receipt_id: Identifier
    confirmation_id: UUID


class ConfirmedRouteFinding(FindingEvidence):
    """Projection from trusted, confirmed baseline evidence, never a Red handoff."""

    scope_id: UUID
    baseline: BaselineIdentity
    status: Literal["confirmed"]
    family: VulnerabilityClass
    route: Route


class AnalysisRequest(_AnalysisModel):
    scope_id: UUID
    operation_id: Identifier
    finding_ids: tuple[Identifier, ...] = Field(min_length=1, max_length=24)

    @model_validator(mode="after")
    def unique_findings(self) -> "AnalysisRequest":
        if len(set(self.finding_ids)) != len(self.finding_ids):
            raise ValueError("finding IDs must be unique")
        return self


class SourceSite(_AnalysisModel):
    path: str
    function: str
    start_line: int
    end_line: int
    file_sha256: str


_BenignBindingValue = Annotated[
    str, StringConstraints(min_length=1, max_length=80, pattern=r"^[A-Za-z0-9]+( [A-Za-z0-9]+)*$")
]


class SQLAlchemyBindingRegressionSpec(_AnalysisModel):
    """Evaluator-supplied driver values in placeholder order, bound to one localization."""

    model_config = ConfigDict(strict=True, revalidate_instances="always")

    template: Literal["sqlalchemy-driver-binding-v1"]
    analysis_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    site: SourceSite
    expected_values: tuple[_BenignBindingValue, _BenignBindingValue]


class RootCause(_AnalysisModel):
    site: SourceSite
    strategy: Literal["sqlite-value-binding-v1"] | None = "sqlite-value-binding-v1"
    cause: Literal["sqlite_query_interpolates_input", "sqlalchemy_text_interpolates_input"] = (
        "sqlite_query_interpolates_input"
    )
    evidence: tuple[FindingEvidence, ...]


class UnresolvedFinding(_AnalysisModel):
    evidence: FindingEvidence
    reason: Literal[
        "unsupported_family",
        "route_unresolved",
        "ambiguous_route",
        "unsupported_sql_form",
        "route_input_mismatch",
        "source_unscannable",
    ]
    guidance: str


class AnalysisReport(_AnalysisModel):
    version: Literal[1] = 1
    stage: Literal["source_analysis"] = "source_analysis"
    scope_id: UUID
    operation_id: Identifier
    baseline: BaselineIdentity
    input_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    status: Literal["succeeded", "inconclusive"]
    reason: Literal["localized", "manual_review_required"]
    scanned_files: int
    root_causes: tuple[RootCause, ...]
    unresolved: tuple[UnresolvedFinding, ...]

    @property
    def output_sha256(self) -> str:
        return sha256(self.model_dump_json().encode()).hexdigest()
