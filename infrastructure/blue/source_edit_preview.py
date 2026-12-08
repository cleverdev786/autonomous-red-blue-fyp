"""Common provenance and diff construction for offline Blue source edits."""

import re
from dataclasses import dataclass
from difflib import diff_bytes, unified_diff
from hashlib import sha256
from pathlib import PurePosixPath

from agents.blue.contracts import SourceSite
from orchestrator.blue_policy import CandidateDenied
from services.blue.source_snapshot import SourceBlob


@dataclass(frozen=True, slots=True)
class SourceEditPreview:
    strategy: str
    site: SourceSite
    rationale: str
    replacement: bytes
    diff: bytes


def check_preview_source(blob: SourceBlob, expected_sha256: str, *, reason: str) -> PurePosixPath:
    if sha256(blob.content).hexdigest() != expected_sha256:
        raise CandidateDenied("remediation_source_mismatch")
    path = PurePosixPath(blob.path)
    if (
        not re.fullmatch(r"[A-Za-z0-9_./-]+\.py", blob.path)
        or path.is_absolute()
        or ".." in path.parts
        or path.as_posix() != blob.path
        or not blob.content.endswith(b"\n")
        or b"\r" in blob.content.replace(b"\r\n", b"")
    ):
        raise CandidateDenied(reason)
    return path


def source_edit_preview(
    blob: SourceBlob, site: SourceSite, replacement: bytes, *, strategy: str, rationale: str
) -> SourceEditPreview:
    diff = b"".join(
        diff_bytes(
            unified_diff,
            blob.content.splitlines(keepends=True),
            replacement.splitlines(keepends=True),
            fromfile=f"a/{blob.path}".encode("ascii"),
            tofile=f"b/{blob.path}".encode("ascii"),
        )
    )
    return SourceEditPreview(strategy, site, rationale, replacement, diff)
