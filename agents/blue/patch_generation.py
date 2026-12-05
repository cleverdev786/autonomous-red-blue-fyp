"""Draft deterministic parameter bindings for a freshly localized Blue finding."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

from agents.blue.code_analysis import analyze_source
from agents.blue.contracts import AnalysisRequest, ConfirmedRouteFinding, SourceSite
from orchestrator.blue_policy import CandidateDenied, CandidateScope
from services.blue.candidate_repository import CandidateDelta, CandidateRepository, StagedCandidate
from services.blue.source_snapshot import BaselineIdentity, SourceSnapshot

BindingStrategy = Literal["sqlite-value-binding-v1", "sqlalchemy-text-value-binding-v1"]
_OFFLINE_REGRESSION_PATH = "generated_tests/test_sqlalchemy_binding.py"
_OFFLINE_REGRESSION = b'''"""Benign SQLAlchemy driver-binding fixture. No candidate verdict authority."""


def check_binding(statement, parameters):
    expected = {"mars_value_1": "B18 fixture label", "mars_value_2": "B18 fixture digest"}
    if (
        statement.compile().params.keys() != expected.keys()
        or parameters != expected
        or any(value in str(statement) for value in expected.values())
    ):
        raise AssertionError("expected separate named values for the benign fixture")
'''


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
    include_offline_regression: bool = False,
) -> RemediationDraft:
    """Re-check the selection and optionally attach a benign offline regression fixture."""
    with stage_candidate(
        snapshot,
        request,
        site,
        repository,
        scope,
        read_confirmed=read_confirmed,
        authorize_analysis=authorize_analysis,
        include_offline_regression=include_offline_regression,
    ) as (draft, _):
        return draft


@contextmanager
def stage_candidate(
    snapshot: SourceSnapshot,
    request: AnalysisRequest,
    site: SourceSite,
    repository: CandidateRepository,
    scope: CandidateScope,
    *,
    read_confirmed: Callable[[UUID, str], ConfirmedRouteFinding | None],
    authorize_analysis: Callable[[UUID, BaselineIdentity], None],
    include_offline_regression: bool = False,
) -> Iterator[tuple[RemediationDraft, StagedCandidate]]:
    """Keep the exact generated draft available for a scoped runtime handoff."""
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
    generated_test = None
    if include_offline_regression:
        if strategy != "sqlalchemy-text-value-binding-v1":
            raise CandidateDenied("offline_regression_strategy_unsupported")
        # Record the checked evidence identity without putting finding data in executable code.
        binding = f"# Analysis SHA-256: {report.output_sha256}\n".encode("ascii")
        generated_test = (_OFFLINE_REGRESSION_PATH, binding + _OFFLINE_REGRESSION)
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
    with repository.staged_source_edit(
        snapshot,
        scope,
        path=site.path,
        original_sha256=site.file_sha256,
        replacement=replacement,
        generated_test=generated_test,
    ) as candidate:
        yield RemediationDraft(strategy, site, report.output_sha256, candidate.delta), candidate
