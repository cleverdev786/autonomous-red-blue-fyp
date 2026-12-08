"""Offline terminal reconciliation of one proven-abandoned execution lease."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from stat import S_ISREG

from schemas.red_queue import QueueJobDTO
from schemas.red_team import ExecutionWork
from schemas.red_team_state import FindingDTO, FindingState, OperationDTO
from services.red_assessment_queue import QueueDenied, RedAssessmentQueue
from services.red_evidence_store import RedEvidenceStore


class RedAssessmentRecovery:
    def __init__(self, *, queue: RedAssessmentQueue, journal: RedEvidenceStore) -> None:
        if queue.store.path.resolve() != journal.store.path.resolve():
            raise ValueError("queue and recovery journal must share one database")
        self.queue = queue
        self.journal = journal

    def recover(
        self,
        lease: QueueJobDTO,
        *,
        prove_quiescent: Callable[[QueueJobDTO], bool],
        recovered_at: datetime,
    ) -> QueueJobDTO | None:
        """Reconcile offline using a trusted, read-only quiescence check.

        The check must cover both the lease owner and any external work it started.
        A completed receipt can support attribution of the inconclusive finding.
        """
        self.queue._aware(recovered_at, "recovery timestamp")
        work = lease.work
        claimed_at = lease.claimed_at
        if lease.status != "running" or claimed_at is None or not isinstance(work, ExecutionWork):
            return None
        scope = work.scope
        with self.queue.store._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            self.queue.store._require_scope(db, scope)
            row = db.execute(
                "SELECT * FROM red_queue_jobs WHERE job_id=?",
                (lease.job_id,),
            ).fetchone()
            if row is None or self.queue._job(row) != lease:
                return None
            if recovered_at < claimed_at:
                raise QueueDenied("recovery cannot precede claim")
            if lease.cancellation_requested_at and recovered_at < lease.cancellation_requested_at:
                raise QueueDenied("recovery cannot precede cancellation")
            if prove_quiescent(lease) is not True:
                return None
            row = db.execute(
                "SELECT payload FROM red_operations WHERE assessment_id=? AND operation_id=?",
                (scope.assessment_id, work.operation_id),
            ).fetchone()
            if row is None:
                raise QueueDenied("recovery requires the persisted operation")
            operation = OperationDTO.model_validate_json(row["payload"])
            if (
                operation.scope != scope
                or operation.operation_id != work.operation_id
                or operation.plan_version != work.plan_version
                or operation.test_id is None
                or operation.status != "approved"
            ):
                raise QueueDenied("recovery operation does not match the lease")

            if (
                db.execute(
                    """SELECT 1 FROM red_queue_jobs
                   WHERE assessment_id=? AND status='running' AND job_id<>? LIMIT 1""",
                    (scope.assessment_id, lease.job_id),
                ).fetchone()
                is not None
            ):
                raise QueueDenied("another lease still owns work in this assessment")

            receipt_ids = self._evidence_receipts(operation, claimed_at, recovered_at)
            finding = FindingDTO(
                scope=scope,
                finding_id="finding-"
                + sha256(f"recovery:{lease.job_id}:{lease.lease_id}".encode()).hexdigest()[:24],
                operation_id=operation.operation_id,
                status=FindingState.INCONCLUSIVE,
                evidence_receipt_ids=receipt_ids,
            )
            self.journal._add_finding(db, finding)
            return self.queue._terminalize_interrupted_execution(
                db,
                lease,
                operation,
                recovered_at,
            )

    def _evidence_receipts(
        self,
        operation: OperationDTO,
        claimed_at: datetime,
        recovered_at: datetime,
    ) -> tuple[str, ...]:
        """Keep only an unambiguous, intact receipt reference for the audit finding."""
        scope = operation.scope
        try:
            receipts = [
                receipt
                for receipt in self.journal.list_receipts(scope)
                if receipt.operation_id == operation.operation_id
                and claimed_at <= receipt.recorded_at <= recovered_at
            ]
            if len(receipts) != 1:
                return ()
            receipt = receipts[0]
            if (
                receipt.scope != scope
                or receipt.plan_version != operation.plan_version
                or receipt.test_id != operation.test_id
                or receipt.target_revision != scope.target_fingerprint
                or receipt.source != "controlled_http"
            ):
                return ()
            artifact = next(
                (
                    item
                    for item in self.journal.list_evidence(scope)
                    if item.evidence_id == receipt.evidence_id
                ),
                None,
            )
            if (
                artifact is None
                or artifact.scope != scope
                or artifact.receipt_id != receipt.receipt_id
                or artifact.operation_id != operation.operation_id
                or artifact.content_type != "application/json"
                or artifact.storage_ref != f"{scope.assessment_id}/{receipt.evidence_id}.json"
                or not S_ISREG((self.journal.evidence_root / artifact.storage_ref).lstat().st_mode)
            ):
                return ()
            content = self.journal.read_evidence(scope, receipt.evidence_id)
            if not 0 < len(content) <= 16_384:
                return ()
            summary = json.loads(content)
            if not isinstance(summary, dict) or any(
                summary.get(field) != getattr(receipt, field)
                for field in ("operation_id", "test_id", "status")
            ):
                return ()
        except (OSError, ValueError, RecursionError):
            return ()
        return (receipt.receipt_id,)
