import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from schemas.blue_handoff import SyntheticRedHandoff
from schemas.blue_team import BlueFixtureCommand, BlueFixtureScope, CreateBlueFixtureSession
from schemas.red_team import RedScopeReference
from schemas.red_team_state import (
    AssessmentState,
    EvidenceArtifactDTO,
    FindingDTO,
    FindingState,
    PendingHandoffDTO,
    ReceiptDTO,
    ReceiptExchangeDTO,
)
from services.blue.investigations import BlueFixtureHandoffs
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions

NOW = datetime(2026, 12, 3, tzinfo=UTC)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def synthetic_record(assessment_id="synthetic-assessment"):
    scope = RedScopeReference(
        assessment_id=assessment_id,
        target_id="blue-fixture",
        target_fingerprint=digest(b"blue-fixture"),
        authorization_fingerprint=digest(b"synthetic-authorization"),
    )
    receipt = ReceiptDTO(
        scope=scope,
        receipt_id="receipt-1",
        operation_id="operation-1",
        plan_version="plan-1",
        test_id="fixture-check",
        run_id="run-1",
        target_revision=digest(b"blue-fixture-v1"),
        recorded_at=NOW,
        source="controlled_http",
        status="completed",
        request_count=1,
        exchanges=(
            ReceiptExchangeDTO(
                step_id="step-1",
                endpoint_id="fixture-endpoint",
                method="GET",
                status_code=200,
                body_sha256=digest(b"synthetic response"),
                body_length=18,
            ),
        ),
        raw_response_sha256=digest(b"synthetic response"),
        evidence_id="artifact-1",
    )
    finding = FindingDTO(
        scope=scope,
        finding_id="finding-1",
        operation_id=receipt.operation_id,
        status=FindingState.CONFIRMED,
        oracle_id="fixture-oracle",
        evidence_receipt_ids=("receipt-1",),
        severity="low",
        category="fixture-category",
        route="/example?secret=do-not-retain",
        provenance="controlled_http",
        reproduction_scope="registered_local_lab",
        evidence_id="artifact-1",
    )
    original = json.dumps(
        {
            "operation_id": receipt.operation_id,
            "test_id": receipt.test_id,
            "status": receipt.status,
            "secret": "do-not-retain",
        }
    ).encode()
    return SyntheticRedHandoff(
        assessment_scope=scope,
        assessment_state=AssessmentState.COMPLETED_WITH_LIMITATIONS,
        handoff=PendingHandoffDTO(scope=scope, finding_id=finding.finding_id),
        finding=finding,
        receipts=(receipt,),
        original=original,
        artifact=EvidenceArtifactDTO(
            scope=scope,
            evidence_id=receipt.evidence_id,
            receipt_id=receipt.receipt_id,
            operation_id=receipt.operation_id,
            sha256=digest(original),
            content_type="application/json",
            storage_ref="unused/synthetic.json",
        ),
    )


@pytest.fixture
def fixture_sessions():
    with BlueFixtureSessions(clock=lambda: NOW) as sessions:

        def authorize(request_id, operator="fixture-owner"):
            session, _ = sessions.create(
                operator,
                CreateBlueFixtureSession(
                    request_id=request_id,
                    confirmed=True,
                    scope=BlueFixtureScope(
                        target_id="blue-fixture",
                        source_snapshot="blue-fixture-v1",
                        mode="manual",
                        expires_at=NOW + timedelta(minutes=30),
                    ),
                ),
            )
            return operator, session.session_id

        yield sessions, authorize


def test_import_retains_only_verified_synthetic_metadata_and_is_idempotent(fixture_sessions):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    second_session = authorize("two")
    source = synthetic_record()
    original_state = source.model_dump()
    service = BlueFixtureHandoffs(sessions, (source,))
    key = (source.assessment_scope.assessment_id, source.finding.finding_id)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(service.import_finding, *owner, *key)
        second = pool.submit(service.import_finding, *owner, *key)
        retained = first.result()
        assert second.result() == retained
    assert retained.manifest.source_sha256 == source.artifact.sha256
    assert retained.manifest.retained_sha256 == digest(retained.summary.model_dump_json().encode())
    assert retained.summary.model_dump() == {"status": "completed", "request_count": 1}
    assert retained.manifest.data_only is True
    assert retained.manifest.requires_confirmation is True
    serialized = retained.model_dump_json()
    assert "do-not-retain" not in serialized and "unused/synthetic.json" not in serialized
    assert service.import_finding(*second_session, *key).import_id != retained.import_id
    assert source.model_dump() == original_state

    missing_source = BlueFixtureHandoffs(sessions, ())
    assert missing_source.read(*owner, retained.import_id) == retained
    assert missing_source.import_finding(*owner, *key) == retained
    with pytest.raises(BlueFixtureDenied, match="fixture_handoff_unavailable"):
        missing_source.import_finding(*authorize("three"), *key)


@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (
            lambda record: {"assessment_state": AssessmentState.CANCELLED},
            "fixture_handoff_ineligible",
        ),
        (
            lambda record: {
                "finding": record.finding.model_copy(update={"status": FindingState.SUSPECTED})
            },
            "fixture_handoff_ineligible",
        ),
        (
            lambda record: {
                "handoff": record.handoff.model_copy(
                    update={
                        "scope": record.assessment_scope.model_copy(update={"target_id": "other"})
                    }
                )
            },
            "fixture_handoff_scope_mismatch",
        ),
        (
            lambda record: {
                "assessment_scope": record.assessment_scope.model_copy(
                    update={"target_fingerprint": "0" * 64}
                )
            },
            "fixture_handoff_scope_mismatch",
        ),
        (
            lambda record: {
                "receipts": (record.receipts[0].model_copy(update={"target_revision": "0" * 64}),)
            },
            "fixture_handoff_evidence_mismatch",
        ),
        (
            lambda record: {"artifact": record.artifact.model_copy(update={"receipt_id": "other"})},
            "fixture_handoff_evidence_mismatch",
        ),
        (lambda record: {"original": None}, "fixture_handoff_unavailable"),
        (lambda record: {"original": b"x" * 16_385}, "fixture_evidence_size"),
        (lambda record: {"original": b"tampered"}, "fixture_evidence_hash"),
        (
            lambda record: {
                "original": b"[]",
                "artifact": record.artifact.model_copy(update={"sha256": digest(b"[]")}),
            },
            "fixture_evidence_format",
        ),
    ],
)
def test_invalid_handoff_does_not_consume_the_import_key(fixture_sessions, mutate, error):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    source = synthetic_record()
    invalid = source.model_copy(update=mutate(source))
    key = (source.assessment_scope.assessment_id, source.finding.finding_id)
    with pytest.raises(BlueFixtureDenied, match=error):
        BlueFixtureHandoffs(sessions, (invalid,)).import_finding(*owner, *key)
    accepted = BlueFixtureHandoffs(sessions, (source,)).import_finding(*owner, *key)
    assert accepted.manifest.source_sha256 == source.artifact.sha256


def test_import_and_read_enforce_session_ownership_and_revocation(fixture_sessions):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    other = authorize("two", "other-operator")
    service = BlueFixtureHandoffs(sessions, (synthetic_record(),))
    args = ("synthetic-assessment", "finding-1")
    with pytest.raises(BlueFixtureDenied, match="fixture_handoff_invalid_reference"):
        service.import_finding(*owner, "../live-store", args[1])
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        service.import_finding(other[0], owner[1], *args)
    retained = service.import_finding(*owner, *args)
    with pytest.raises(BlueFixtureDenied, match="fixture_handoff_unavailable"):
        service.read(*other, retained.import_id)
    sessions.submit(*owner, BlueFixtureCommand(action="revoke"))
    with pytest.raises(BlueFixtureDenied, match="scope_revoked"):
        service.read(*owner, retained.import_id)


def test_snapshot_conflict_cannot_replace_the_retained_manifest(fixture_sessions):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    source = synthetic_record()
    args = ("synthetic-assessment", "finding-1")
    store = BlueFixtureHandoffs(sessions, (source,))
    retained = store.import_finding(*owner, *args)
    changed = source.original + b" "
    replacement = source.model_copy(
        update={
            "original": changed,
            "artifact": source.artifact.model_copy(update={"sha256": digest(changed)}),
        }
    )
    with pytest.raises(BlueFixtureDenied, match="fixture_handoff_source_conflict"):
        BlueFixtureHandoffs(sessions, (replacement,)).import_finding(*owner, *args)
    assert store.read(*owner, retained.import_id) == retained


def test_retained_manifest_corruption_fails_closed_without_original(fixture_sessions):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    service = BlueFixtureHandoffs(sessions, (synthetic_record(),))
    record = service.import_finding(*owner, "synthetic-assessment", "finding-1")
    changed = record.manifest.model_copy(update={"source_sha256": "0" * 64})
    payload = record.model_copy(update={"manifest": changed}).model_dump_json().encode()
    with sessions._connect() as db:
        db.execute("UPDATE fixture_handoffs SET payload = ?", (payload,))
    with pytest.raises(BlueFixtureDenied, match="fixture_retained_evidence_integrity"):
        BlueFixtureHandoffs(sessions, ()).read(*owner, record.import_id)


def test_evidence_quota_refuses_new_records_and_preserves_existing(fixture_sessions, monkeypatch):
    sessions, authorize = fixture_sessions
    owner = authorize("one")
    other = authorize("two")
    monkeypatch.setattr("services.blue.investigations.FIXTURE_HANDOFF_LIMIT", 1)
    args = ("synthetic-assessment", "finding-1")
    service = BlueFixtureHandoffs(sessions, (synthetic_record(),))
    retained = service.import_finding(*owner, *args)
    with pytest.raises(BlueFixtureDenied, match="fixture_evidence_quota"):
        service.import_finding(*other, *args)
    assert service.import_finding(*owner, *args) == retained
