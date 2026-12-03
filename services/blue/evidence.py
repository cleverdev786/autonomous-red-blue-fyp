"""Verify synthetic provenance and project evidence onto bounded safe fields."""

import hashlib
import json

from schemas.blue_handoff import (
    FixtureEvidenceManifest,
    FixtureEvidenceSummary,
    RetainedFixtureHandoff,
    SyntheticRedHandoff,
)
from schemas.blue_team import BlueFixtureScope
from schemas.red_team_state import AssessmentState, FindingState
from services.blue.sessions import BlueFixtureDenied


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def prepare_fixture_evidence(
    record: SyntheticRedHandoff,
    scope: BlueFixtureScope,
) -> tuple[FixtureEvidenceManifest, FixtureEvidenceSummary]:
    origin, finding, artifact = record.assessment_scope, record.finding, record.artifact
    if (
        record.assessment_state
        not in {AssessmentState.COMPLETED, AssessmentState.COMPLETED_WITH_LIMITATIONS}
        or finding.status != FindingState.CONFIRMED
        or not record.handoff.data_only
        or record.handoff.finding_id != finding.finding_id
    ):
        raise BlueFixtureDenied("fixture_handoff_ineligible")
    if (
        origin.target_id != scope.target_id
        or origin.target_fingerprint != _sha256(scope.target_id.encode())
        or any(item.scope != origin for item in (record.handoff, finding, artifact))
    ):
        raise BlueFixtureDenied("fixture_handoff_scope_mismatch")

    receipts = {receipt.receipt_id: receipt for receipt in record.receipts}
    receipt = receipts.get(artifact.receipt_id)
    if (
        receipt is None
        or len(receipts) != len(record.receipts)
        or receipts.keys() != set(finding.evidence_receipt_ids)
        or len(receipts) != len(finding.evidence_receipt_ids)
        or any(
            item.scope != origin
            or item.source != "controlled_http"
            or item.status != "completed"
            or item.target_revision != _sha256(scope.source_snapshot.encode())
            or item.operation_id != finding.operation_id
            for item in receipts.values()
        )
        or receipt.request_count == 0
        or receipt.evidence_id != artifact.evidence_id
        or finding.evidence_id != artifact.evidence_id
        or artifact.operation_id != finding.operation_id
        or artifact.content_type != "application/json"
    ):
        raise BlueFixtureDenied("fixture_handoff_evidence_mismatch")

    original = record.original
    if original is None:
        raise BlueFixtureDenied("fixture_handoff_unavailable")
    if not 0 < len(original) <= 16_384:
        raise BlueFixtureDenied("fixture_evidence_size")
    if _sha256(original) != artifact.sha256:
        raise BlueFixtureDenied("fixture_evidence_hash")
    try:
        metadata = json.loads(original)
    except (ValueError, RecursionError) as exc:
        raise BlueFixtureDenied("fixture_evidence_format") from exc
    if not isinstance(metadata, dict) or any(
        metadata.get(field) != expected
        for field, expected in (
            ("operation_id", receipt.operation_id),
            ("test_id", receipt.test_id),
            ("status", receipt.status),
        )
    ):
        raise BlueFixtureDenied("fixture_evidence_format")

    # Only fixed values and a bounded count cross into the retained evidence payload.
    summary = FixtureEvidenceSummary(request_count=receipt.request_count)
    retained = summary.model_dump_json().encode()
    manifest = FixtureEvidenceManifest(
        assessment_scope=origin,
        finding_id=finding.finding_id,
        operation_id=finding.operation_id,
        receipt_id=receipt.receipt_id,
        evidence_id=artifact.evidence_id,
        source_sha256=artifact.sha256,
        source_bytes=len(original),
        retained_sha256=_sha256(retained),
        retained_bytes=len(retained),
    )
    return manifest, summary


def verify_retained_evidence(record: RetainedFixtureHandoff) -> None:
    retained = record.summary.model_dump_json().encode()
    if record.manifest.retained_bytes != len(
        retained
    ) or record.manifest.retained_sha256 != _sha256(retained):
        raise BlueFixtureDenied("fixture_retained_evidence_integrity")
