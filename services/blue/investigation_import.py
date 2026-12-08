"""Retain a review-only copy of evidence from a completed Red assessment."""

import json
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from os import geteuid
from pathlib import Path
from stat import S_ISDIR, S_ISREG
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from schemas.common import Identifier, VulnerabilityClass
from schemas.red_team import RedStandardAuthorization
from schemas.red_team_state import (
    AssessmentState,
    CoverageDTO,
    FindingState,
    RedAssessmentDetailDTO,
)
from services.red_assessment_store import RedAssessmentStore, StoreConflict
from services.red_evidence_store import EvidenceDenied, RedEvidenceStore
from services.target_registry import TargetRegistry, TargetRegistryError

STORE_ID = 0x4D42494D
MAX_RECEIPTS = 24
COMPLETED = {AssessmentState.COMPLETED, AssessmentState.COMPLETED_WITH_LIMITATIONS}
EvidenceRevision = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class ImportDenied(Exception):
    """The selected Red record is unavailable or unsuitable for import."""


class ManualReviewDenied(Exception):
    """The current retained investigation cannot be referred."""


class InvestigationsUnavailable(Exception):
    """The retained investigation store cannot be used safely."""


class ImportedReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_id: Identifier
    receipt_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    evidence_id: Identifier
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    request_count: int = Field(ge=1, le=24)


class ImportableFinding(BaseModel):
    finding_id: Identifier
    category: VulnerabilityClass


class ImportedInvestigation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    investigation_id: UUID
    imported_at: AwareDatetime
    status: Literal["source_confirmation_pending"] = "source_confirmation_pending"
    assessment_id: Identifier
    assessment_status: Literal["completed", "completed_with_limitations"]
    finding_id: Identifier
    target_id: Identifier
    target_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    authorization_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    operation_id: Identifier
    test_id: Identifier
    category: VulnerabilityClass
    coverage: CoverageDTO
    receipts: tuple[ImportedReceipt, ...] = Field(min_length=1, max_length=MAX_RECEIPTS)


class ManualReviewDisposition(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    operator: str
    recorded_at: AwareDatetime
    evidence_revision: EvidenceRevision
    reason: Literal["source_confirmation_unavailable"] = "source_confirmation_unavailable"


class InvestigationView(ImportedInvestigation):
    evidence_revision: EvidenceRevision
    manual_review: ManualReviewDisposition | None


class InvestigationImports:
    def __init__(self, red_db: Path, registry: TargetRegistry) -> None:
        self.red = RedAssessmentStore(red_db, read_only=True)
        self.journal = RedEvidenceStore(self.red, red_db.with_name(red_db.name + ".evidence"))
        self.registry = registry
        self.path = (red_db.parent / "blue-investigations" / red_db.name).absolute()

    def _eligible_assessment(
        self, assessment_id: str
    ) -> tuple[RedAssessmentDetailDTO, RedStandardAuthorization]:
        try:
            snapshot, authorization = self.red.load(assessment_id, include_deleted=False)
        except StoreConflict as exc:
            raise ImportDenied("assessment_not_found") from exc

        assessment = snapshot.assessment
        scope = assessment.scope
        if (
            scope.assessment_id != assessment_id
            or assessment.status not in COMPLETED
            or not assessment.workflow_complete
            or authorization.scope != scope
        ):
            raise ImportDenied("assessment_ineligible")
        target = self.registry.get_target(scope.target_id)
        if sha256(target.model_dump_json().encode()).hexdigest() != scope.target_fingerprint:
            raise ImportDenied("evidence_mismatch")
        # Reconstruct the historical Red policy record without applying today's budget.
        body = authorization.model_dump(mode="json", exclude={"scope"})
        body.update(
            assessment_id=scope.assessment_id,
            target_id=scope.target_id,
            target_fingerprint=scope.target_fingerprint,
            allowed_methods=sorted(body["allowed_methods"]),
            allowed_classes=sorted(body["allowed_classes"]),
        )
        if sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest() != scope.authorization_fingerprint or (
            authorization.scheme,
            authorization.hostname,
            authorization.port,
        ) != (target.scheme, target.hostname, target.port):
            raise ImportDenied("evidence_mismatch")
        return snapshot, authorization

    def list_source(
        self, assessment_id: str, *, offset: int, limit: int
    ) -> tuple[list[ImportableFinding], int]:
        try:
            snapshot, _ = self._eligible_assessment(assessment_id)
            scope = snapshot.assessment.scope
            findings, total = self.journal.list_findings_page(
                assessment_id=scope.assessment_id,
                status=FindingState.CONFIRMED,
                offset=offset,
                limit=limit,
            )
            handoffs = {
                item.finding_id
                for item in self.journal.list_pending_handoffs(scope)
                if item.scope == scope and item.data_only
            }
            return [
                ImportableFinding(finding_id=item.finding_id, category=item.category)
                for item in findings
                if item.scope == scope
                and item.finding_id in handoffs
                and item.category in {category.value for category in VulnerabilityClass}
            ], total
        except (
            EvidenceDenied,
            OSError,
            sqlite3.Error,
            TargetRegistryError,
            ValidationError,
        ) as exc:
            raise ImportDenied("evidence_unavailable") from exc

    def _resolve(self, assessment_id: str, finding_id: str) -> ImportedInvestigation:
        snapshot, authorization = self._eligible_assessment(assessment_id)
        assessment = snapshot.assessment
        scope = assessment.scope
        target = self.registry.get_target(scope.target_id)

        finding = next(
            (item for item in self.journal.list_findings(scope) if item.finding_id == finding_id),
            None,
        )
        if finding is None or finding.status != FindingState.CONFIRMED or finding.scope != scope:
            raise ImportDenied("finding_ineligible")
        if not any(
            item.scope == scope and item.finding_id == finding_id and item.data_only
            for item in self.journal.list_pending_handoffs(scope)
        ):
            raise ImportDenied("handoff_unavailable")

        operation = next(
            (item for item in snapshot.operations if item.operation_id == finding.operation_id),
            None,
        )
        if (
            operation is None
            or operation.scope != scope
            or operation.status not in {"approved", "running", "completed"}
            or operation.test_id not in target.allowed_test_ids
        ):
            raise ImportDenied("evidence_mismatch")
        test = self.registry.get_security_test(operation.test_id)
        endpoint = self.registry.get_endpoint(scope.target_id, test.endpoint_id)
        if (
            test.target_id != scope.target_id
            or test.method not in authorization.allowed_methods
            or test.vulnerability_class not in authorization.allowed_classes
            or finding.category != test.vulnerability_class.value
            or finding.oracle_id != test.success_evidence_rule_id
            or finding.route != endpoint.path
        ):
            raise ImportDenied("evidence_mismatch")

        receipt_ids = finding.evidence_receipt_ids
        if not 1 <= len(receipt_ids) == len(set(receipt_ids)) <= MAX_RECEIPTS:
            raise ImportDenied("evidence_mismatch")
        receipts = {item.receipt_id: item for item in self.journal.list_receipts(scope)}
        artifacts = {item.evidence_id: item for item in self.journal.list_evidence(scope)}
        summaries = []
        for receipt_id in receipt_ids:
            receipt = receipts.get(receipt_id)
            if (
                receipt is None
                or receipt.scope != scope
                or receipt.operation_id != operation.operation_id
                or receipt.plan_version != operation.plan_version
                or receipt.test_id != operation.test_id
                or receipt.target_revision != scope.target_fingerprint
                or receipt.source != "controlled_http"
                or receipt.status != "completed"
                or not 1 <= receipt.request_count <= test.max_requests
                or not any(
                    item.endpoint_id == test.endpoint_id and item.method == test.method
                    for item in receipt.exchanges
                )
            ):
                raise ImportDenied("evidence_mismatch")
            artifact = artifacts.get(receipt.evidence_id)
            if (
                artifact is None
                or artifact.scope != scope
                or artifact.receipt_id != receipt_id
                or artifact.operation_id != operation.operation_id
                or artifact.content_type != "application/json"
                or artifact.storage_ref != f"{assessment_id}/{receipt.evidence_id}.json"
            ):
                raise ImportDenied("evidence_mismatch")

            # Keep only provenance and the bounded count. The Red reader verifies the file digest.
            if not S_ISREG((self.journal.evidence_root / artifact.storage_ref).lstat().st_mode):
                raise ImportDenied("evidence_unavailable")
            content = self.journal.read_evidence(scope, artifact.evidence_id)
            if not 0 < len(content) <= 16_384 or sha256(content).hexdigest() != artifact.sha256:
                raise ImportDenied("evidence_mismatch")
            try:
                evidence = json.loads(content)
            except (ValueError, RecursionError) as exc:
                raise ImportDenied("evidence_mismatch") from exc
            if not isinstance(evidence, dict) or any(
                evidence.get(field) != expected
                for field, expected in (
                    ("operation_id", receipt.operation_id),
                    ("test_id", receipt.test_id),
                    ("status", receipt.status),
                )
            ):
                raise ImportDenied("evidence_mismatch")
            summaries.append(
                ImportedReceipt(
                    receipt_id=receipt_id,
                    receipt_sha256=sha256(receipt.model_dump_json().encode()).hexdigest(),
                    evidence_id=artifact.evidence_id,
                    evidence_sha256=artifact.sha256,
                    request_count=receipt.request_count,
                )
            )
        if finding.evidence_id not in {item.evidence_id for item in summaries}:
            raise ImportDenied("evidence_mismatch")

        return ImportedInvestigation(
            investigation_id=uuid4(),
            imported_at=datetime.now(UTC),
            assessment_id=assessment_id,
            assessment_status=assessment.status.value,
            finding_id=finding_id,
            target_id=scope.target_id,
            target_fingerprint=scope.target_fingerprint,
            category=test.vulnerability_class,
            authorization_fingerprint=scope.authorization_fingerprint,
            operation_id=operation.operation_id,
            test_id=test.test_id,
            coverage=assessment.coverage,
            receipts=tuple(summaries),
        )

    @contextmanager
    def _database(
        self, *, write: bool = False, create: bool = False
    ) -> Iterator[sqlite3.Connection | None]:
        try:
            if create:
                self.path.parent.mkdir(mode=0o700, exist_ok=True)
            try:
                parent = self.path.parent.lstat()
            except FileNotFoundError:
                yield None
                return
            if not S_ISDIR(parent.st_mode) or parent.st_uid != geteuid() or parent.st_mode & 0o077:
                raise InvestigationsUnavailable
            if create:
                try:
                    self.path.touch(mode=0o600, exist_ok=False)
                except FileExistsError:
                    pass
            try:
                file = self.path.lstat()
            except FileNotFoundError:
                yield None
                return
            if (
                not S_ISREG(file.st_mode)
                or file.st_uid != geteuid()
                or file.st_mode & 0o077
                or file.st_nlink != 1
            ):
                raise InvestigationsUnavailable
            uri = f"{self.path.as_uri()}?mode={'rw' if write else 'ro'}"
            with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
                db.execute("PRAGMA trusted_schema=OFF")
                if write:
                    db.execute("PRAGMA foreign_keys=ON")
                    db.execute("BEGIN IMMEDIATE")
                store_id = db.execute("PRAGMA application_id").fetchone()[0]
                if (
                    store_id == 0
                    and not db.execute("SELECT 1 FROM sqlite_schema LIMIT 1").fetchone()
                ):
                    # A process may have stopped after creating the file and before committing the schema.
                    if not create:
                        yield None
                        return
                    db.execute(f"PRAGMA application_id={STORE_ID}")
                    db.execute("""
                        CREATE TABLE investigations (
                            investigation_id TEXT PRIMARY KEY,
                            owner TEXT NOT NULL,
                            assessment_id TEXT NOT NULL,
                            finding_id TEXT NOT NULL,
                            payload TEXT NOT NULL CHECK (length(payload) <= 12000),
                            payload_sha256 TEXT NOT NULL,
                            UNIQUE (owner, assessment_id, finding_id)
                        )
                    """)
                elif store_id != STORE_ID:
                    raise InvestigationsUnavailable
                yield db
        except (OSError, sqlite3.Error, ValidationError) as exc:
            raise InvestigationsUnavailable from exc

    @staticmethod
    def _read(row: tuple) -> ImportedInvestigation:
        record_id, assessment_id, finding_id, payload, digest = row
        if not isinstance(payload, str) or sha256(payload.encode()).hexdigest() != digest:
            raise InvestigationsUnavailable
        record = ImportedInvestigation.model_validate_json(payload)
        if (str(record.investigation_id), record.assessment_id, record.finding_id) != (
            record_id,
            assessment_id,
            finding_id,
        ):
            raise InvestigationsUnavailable
        return record

    def _views(
        self, db: sqlite3.Connection, owner: str, rows: list[tuple]
    ) -> list[InvestigationView]:
        reviews = {}
        if (
            rows
            and db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='manual_review_dispositions'"
            ).fetchone()
        ):
            # Only IDs from the already owner-scoped, bounded investigation query are included.
            placeholders = ",".join("?" for _ in rows)
            reviews = dict(
                db.execute(
                    f"SELECT investigation_id, decision FROM manual_review_dispositions "
                    f"WHERE investigation_id IN ({placeholders})",
                    tuple(row[0] for row in rows),
                )
            )
        views = []
        for row in rows:
            item = self._read(row)
            evidence_revision = row[4]
            payload = reviews.get(str(item.investigation_id))
            decision = None
            if payload is not None:
                decision = ManualReviewDisposition.model_validate_json(payload)
                if decision.operator != owner or decision.evidence_revision != evidence_revision:
                    raise InvestigationsUnavailable
            views.append(
                InvestigationView(
                    **item.model_dump(), evidence_revision=evidence_revision, manual_review=decision
                )
            )
        return views

    @staticmethod
    def _owned_row(db: sqlite3.Connection, owner: str, investigation_id: UUID) -> tuple | None:
        return db.execute(
            """
            SELECT investigation_id, assessment_id, finding_id, payload, payload_sha256
            FROM investigations WHERE owner=? AND investigation_id=?
        """,
            (owner, str(investigation_id)),
        ).fetchone()

    def list(self, owner: str) -> list[InvestigationView]:
        with self._database() as db:
            if db is None:
                return []
            rows = db.execute(
                """
                SELECT investigation_id, assessment_id, finding_id, payload, payload_sha256
                FROM investigations WHERE owner=? ORDER BY rowid DESC LIMIT 50
            """,
                (owner,),
            ).fetchall()
            return self._views(db, owner, rows)

    def read(self, owner: str, investigation_id: UUID) -> InvestigationView | None:
        with self._database() as db:
            if db is None:
                return None
            row = self._owned_row(db, owner, investigation_id)
            return self._views(db, owner, [row])[0] if row is not None else None

    def refer_for_manual_review(
        self, owner: str, investigation_id: UUID, evidence_revision: str
    ) -> InvestigationView:
        with self._database(write=True) as db:
            row = self._owned_row(db, owner, investigation_id) if db is not None else None
            if db is None or row is None:
                raise ManualReviewDenied("investigation_not_found")
            current = self._views(db, owner, [row])[0]
            if current.evidence_revision != evidence_revision:
                raise ManualReviewDenied("stale_evidence")
            if current.manual_review is not None:
                return current

            decision = ManualReviewDisposition(
                operator=owner, recorded_at=datetime.now(UTC), evidence_revision=evidence_revision
            )
            db.execute("""
                CREATE TABLE IF NOT EXISTS manual_review_dispositions (
                    investigation_id TEXT PRIMARY KEY REFERENCES investigations(investigation_id),
                    decision TEXT NOT NULL
                )
            """)
            db.execute(
                "INSERT INTO manual_review_dispositions VALUES (?, ?)",
                (str(investigation_id), decision.model_dump_json()),
            )
            return current.model_copy(update={"manual_review": decision})

    def import_finding(self, owner: str, assessment_id: str, finding_id: str) -> InvestigationView:
        try:
            proposal = self._resolve(assessment_id, finding_id)
        except (
            EvidenceDenied,
            OSError,
            sqlite3.Error,
            TargetRegistryError,
            ValidationError,
        ) as exc:
            raise ImportDenied("evidence_unavailable") from exc
        payload = proposal.model_dump_json()
        with self._database(write=True, create=True) as db:
            if db is None:
                raise InvestigationsUnavailable
            row = db.execute(
                """
                SELECT investigation_id, assessment_id, finding_id, payload, payload_sha256
                FROM investigations WHERE owner=? AND assessment_id=? AND finding_id=?
            """,
                (owner, assessment_id, finding_id),
            ).fetchone()
            if row is not None:
                saved = self._read(row)
                if saved != proposal.model_copy(
                    update={
                        "investigation_id": saved.investigation_id,
                        "imported_at": saved.imported_at,
                    }
                ):
                    raise ImportDenied("retained_evidence_conflict")
                return self._views(db, owner, [row])[0]
            db.execute(
                """
                INSERT INTO investigations
                    (investigation_id, owner, assessment_id, finding_id, payload, payload_sha256)
                VALUES (?, ?, ?, ?, ?, ?)
            """,
                (
                    str(proposal.investigation_id),
                    owner,
                    assessment_id,
                    finding_id,
                    payload,
                    sha256(payload.encode()).hexdigest(),
                ),
            )
        return InvestigationView(
            **proposal.model_dump(),
            evidence_revision=sha256(payload.encode()).hexdigest(),
            manual_review=None,
        )
