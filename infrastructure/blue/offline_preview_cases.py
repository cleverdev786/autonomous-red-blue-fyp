"""Fixed inert source inputs for the trusted offline qualification runner."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from infrastructure.blue.analysis_adapter import SourceUnscannable, scan_routes
from infrastructure.blue.html_text_encoding import preview_html_text_encoding
from infrastructure.blue.path_containment import preview_path_containment
from infrastructure.blue.source_edit_preview import check_preview_source, source_edit_preview
from infrastructure.blue.sql_value_binding import bind_sql_values
from orchestrator.blue_policy import CandidateDenied
from services.blue.offline_previews import CASE_IDENTITIES, CasePreview, Family
from services.blue.source_snapshot import SourceBlob

FIXTURE_ROOT = Path("/tmp/preview-documents")

_SQL = b"""import sqlite3
from fastapi import FastAPI
app = FastAPI()

def lookup(db: sqlite3.Connection, key):
    return db.execute(f"SELECT payload FROM notes WHERE label = '{key}'")

@app.get("/notes")
def serve(key: str):
    with sqlite3.connect("inventory.db") as db:
        return lookup(db, key).fetchone()
"""

_HTML = b"""def message(label: str) -> str:
    return f"<p>{label}</p>"
"""

_PATH = b"""from pathlib import Path

ROOT = Path("/tmp/preview-documents")

def document(name: str) -> bytes:
    return (ROOT / name).read_bytes()
"""


@dataclass(frozen=True, slots=True)
class QualificationCase:
    family: Family
    blob: SourceBlob
    digest: str


CASES = tuple(
    QualificationCase(family, SourceBlob(identity.path, content), identity.digest)
    for (family, identity), content in zip(
        CASE_IDENTITIES.items(), (_SQL, _HTML, _PATH), strict=True
    )
)
_LABELS = {
    "sqlite": "SQLite value binding",
    "html": "HTML text encoding",
    "path": "Path containment",
}


def analyze_case(family: Family, blob: SourceBlob, expected_sha256: str) -> CasePreview:
    if sha256(blob.content).hexdigest() != expected_sha256:
        raise CandidateDenied("remediation_source_mismatch")
    try:
        if family == "sqlite":
            check_preview_source(blob, expected_sha256, reason="offline_source_unsupported")
            route = ("GET", "/notes")
            matches = scan_routes((blob,), {route})[route]
            if (
                len(matches) != 1
                or matches[0].site is None
                or matches[0].sqlalchemy
                or matches[0].inputs != ("key",)
            ):
                raise CandidateDenied("offline_source_unsupported")
            site = matches[0].site
            replacement = bind_sql_values(blob.content, site, sqlalchemy=False)
            compile(replacement, blob.path, "exec", dont_inherit=True)
            result = source_edit_preview(
                blob,
                site,
                replacement,
                strategy="sqlite-value-binding-v1",
                rationale="Bind the independently matched SQLite value without changing the query structure.",
            )
        elif family == "html":
            result = preview_html_text_encoding(blob, expected_sha256=expected_sha256)
        else:
            result = preview_path_containment(
                blob, expected_sha256=expected_sha256, approved_root=FIXTURE_ROOT
            )
        diff = result.diff.decode("utf-8")
    except (CandidateDenied, SourceUnscannable, SyntaxError, UnicodeDecodeError):
        return CasePreview(
            family=family,
            label=_LABELS[family],
            source_sha256=expected_sha256,
            status="manual_review",
            rationale="The source shape or qualification context is unsupported.",
        )
    return CasePreview(
        family=family,
        label=_LABELS[family],
        source_sha256=expected_sha256,
        status="preview",
        rationale=result.rationale,
        strategy=result.strategy,
        site=result.site,
        diff=diff,
    )
