"""Draft deterministic parameter bindings for a freshly localized Blue finding."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from agents.blue.code_analysis import analyze_source
from agents.blue.contracts import AnalysisRequest, ConfirmedRouteFinding, SourceSite
from orchestrator.blue_policy import CandidateDenied, CandidateScope
from services.blue.candidate_repository import CandidateDelta, CandidateRepository
from services.blue.source_snapshot import BaselineIdentity, SourceSnapshot

BindingStrategy = Literal["sqlite-value-binding-v1", "sqlalchemy-text-value-binding-v1"]


@dataclass(frozen=True, slots=True)
class RemediationDraft:
    strategy: BindingStrategy
    site: SourceSite
    analysis_sha256: str
    delta: CandidateDelta


def generate_candidate(
    snapshot: SourceSnapshot,
    request: AnalysisRequest,
    site: SourceSite,
    repository: CandidateRepository,
    scope: CandidateScope,
    *,
    read_confirmed: Callable[[UUID, str], ConfirmedRouteFinding | None],
    authorize_analysis: Callable[[UUID, BaselineIdentity], None],
) -> RemediationDraft:
    """Re-check the selection against protected evidence before requesting a scoped edit."""
    if scope.session_id != request.scope_id or scope.baseline != snapshot.identity:
        raise CandidateDenied("remediation_scope_mismatch")
    scope.check_delta({site.path}, set())
    report = analyze_source(
        snapshot, request, read_confirmed=read_confirmed, authorize=authorize_analysis
    )
    matches = [root for root in report.root_causes if root.site == site]
    if len(matches) != 1:
        raise CandidateDenied("remediation_site_unresolved")
    [root] = matches
    strategy: BindingStrategy
    if root.cause == "sqlite_query_interpolates_input":
        strategy = "sqlite-value-binding-v1"
    elif root.cause == "sqlalchemy_text_interpolates_input":
        strategy = "sqlalchemy-text-value-binding-v1"
    else:
        raise CandidateDenied("remediation_strategy_unsupported")
    try:
        from infrastructure.blue.sql_value_binding import bind_sql_values
    except ModuleNotFoundError as exc:
        if exc.name == "libcst":
            raise CandidateDenied("qualified_libcst_unavailable") from None
        raise
    original = next(blob.content for blob in snapshot.files if blob.path == site.path)
    replacement = bind_sql_values(
        original, site, sqlalchemy=strategy == "sqlalchemy-text-value-binding-v1"
    )
    delta = repository.draft_source_edit(
        snapshot, scope, path=site.path, original_sha256=site.file_sha256, replacement=replacement
    )
    return RemediationDraft(strategy, site, report.output_sha256, delta)
