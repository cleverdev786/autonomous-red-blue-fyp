"""Hard limits and write authorization for a Blue candidate attempt."""

import re
from pathlib import PurePosixPath
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from services.blue.source_snapshot import BaselineIdentity

_APP = "dummy_apps/vulnerable_store/app"
_SOURCE_PATH = re.compile(rf"{_APP}/[A-Za-z_][A-Za-z0-9_]*\.py")
_GENERATED_PATH = re.compile(r"generated_tests/test_[A-Za-z0-9_]+\.py")
_PROTECTED = {
    "__init__.py",
    "baseline.py",
    "config.py",
    "reset.py",
    "seed.py",
    "structured_logging.py",
}


class CandidateDenied(RuntimeError):
    """A candidate operation or tree failed a scope or integrity check."""


class CandidateScope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, revalidate_instances="always")

    session_id: UUID
    case_id: UUID
    attempt_id: UUID
    baseline: BaselineIdentity
    application_paths: tuple[str, ...] = Field(max_length=15)
    generated_paths: tuple[str, ...] = Field(default=(), max_length=2)
    max_source_files: int = Field(default=3, strict=True, ge=0, le=3)
    max_generated_files: int = Field(default=2, strict=True, ge=0, le=2)
    max_insertions: int = Field(default=150, strict=True, ge=0, le=150)
    max_deletions: int = Field(default=150, strict=True, ge=0, le=150)
    max_diff_bytes: int = Field(default=32 * 1024, strict=True, ge=0, le=32 * 1024)

    @property
    def branch_ref(self) -> str:
        return f"refs/heads/blue/{self.session_id.hex}/{self.case_id.hex}/{self.attempt_id.hex}"

    def check_paths(self, tracked: set[str]) -> None:
        if len(set(self.application_paths)) != len(self.application_paths) or any(
            not _SOURCE_PATH.fullmatch(path)
            or path not in tracked
            or PurePosixPath(path).name in _PROTECTED
            for path in self.application_paths
        ):
            raise CandidateDenied("invalid_application_scope")
        if len(set(self.generated_paths)) != len(self.generated_paths) or any(
            len(path) > 128 or not _GENERATED_PATH.fullmatch(path) or path in tracked
            for path in self.generated_paths
        ):
            raise CandidateDenied("invalid_generated_scope")

    def check_delta(self, source: set[str], generated: set[str]) -> None:
        if not source.issubset(self.application_paths) or not generated.issubset(
            self.generated_paths
        ):
            raise CandidateDenied("unauthorized_candidate_change")
        if len(source) > self.max_source_files or len(generated) > self.max_generated_files:
            raise CandidateDenied("candidate_file_budget_exceeded")

    def check_size(self, insertions: int, deletions: int, patch_bytes: int) -> None:
        if (
            insertions > self.max_insertions
            or deletions > self.max_deletions
            or patch_bytes > self.max_diff_bytes
        ):
            raise CandidateDenied("candidate_diff_budget_exceeded")


CandidateOperation = Literal[
    "allocate_branch",
    "stage_source_edit",
    "stage_generated_test",
    "validate_delta",
    "export_candidate",
]
