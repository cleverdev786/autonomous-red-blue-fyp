"""Protected confirmation binding against inert Red journal entries."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
from pydantic import TypeAdapter

from orchestrator.policy_engine import StandardRedPolicy
from schemas.red_team import RedEndpointCandidate
from schemas.red_team_state import (
    AssessmentDTO,
    CoverageDTO,
    FindingDTO,
    FindingState,
    OperationDTO,
    PlanVersionDTO,
    ReceiptDTO,
    ReceiptExchangeDTO,
)
from services.blue.baseline_records import (
    BaselineRecord,
    ConfirmationObservation,
    ProtectedBaselines,
)
from services.blue.confirmation import ProtectedConfirmation
from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked
from services.red_assessment_store import RedAssessmentStore
from services.red_evidence_store import RedEvidenceStore

AT = datetime(2026, 12, 5, 10, tzinfo=UTC)
ROOT = Path(__file__).resolve().parents[1]
TEST_ID = "sqli-login-bypass-001"


def write_observation(root, baseline, observation):
    path = root / f"{baseline.scope_id.hex}-{baseline.confirmation_id.hex}.observation.json"
    path.unlink(missing_ok=True)
    if observation is not None:
        path.write_bytes(TypeAdapter(ConfirmationObservation).dump_json(observation))
        path.chmod(0o400)
    return path


@pytest.fixture
def evidence(tmp_path, registry):
    auth = StandardRedPolicy(
        registry=registry, budget_file=ROOT / "config/red_standard.json"
    ).freeze(
        assessment_id="inert-assessment", approval_id="inert-approval", target_id="vulnerable-store"
    )
    origin = auth.scope
    db = RedAssessmentStore(tmp_path / "red.sqlite3")
    coverage = CoverageDTO()
    db.create(
        AssessmentDTO(
            scope=origin,
            mode="manual",
            status="completed_with_limitations",
            workflow_complete=True,
            coverage=coverage,
        ),
        auth,
        request_id="inert-request",
    )
    test = registry.get_security_test(TEST_ID)
    endpoint = registry.get_endpoint(origin.target_id, test.endpoint_id)
    db.add_candidate(
        origin.assessment_id,
        RedEndpointCandidate(
            candidate_id="candidate",
            method=test.method,
            path=endpoint.path,
            source="registered",
            observed_at=AT,
        ),
    )
    db.add_plan(
        PlanVersionDTO(
            scope=origin, plan_version="plan", surface_revision="surface", status="approved"
        )
    )
    db.add_operation(
        OperationDTO(
            scope=origin,
            operation_id="operation",
            plan_version="plan",
            candidate_id="candidate",
            test_id=TEST_ID,
            status="completed",
        )
    )
    receipt = ReceiptDTO(
        scope=origin,
        receipt_id="inert-receipt",
        operation_id="operation",
        plan_version="plan",
        test_id=TEST_ID,
        run_id="inert-run",
        target_revision=origin.target_fingerprint,
        recorded_at=AT,
        source="controlled_http",
        status="completed",
        request_count=1,
        exchanges=(
            ReceiptExchangeDTO(
                step_id="sample",
                endpoint_id=test.endpoint_id,
                method=test.method,
                status_code=200,
                body_sha256="a" * 64,
                body_length=0,
            ),
        ),
        raw_response_sha256="b" * 64,
        evidence_id="inert-evidence",
    )
    journal = RedEvidenceStore(db, tmp_path / "red-evidence")
    artifact = journal.add_receipt_with_evidence(receipt, data={"fixture": "no execution"})
    finding = FindingDTO(
        scope=origin,
        finding_id="inert-finding",
        operation_id=receipt.operation_id,
        status=FindingState.CONFIRMED,
        oracle_id=test.success_evidence_rule_id,
        evidence_receipt_ids=(receipt.receipt_id,),
        severity="low",
        category=test.vulnerability_class.value,
        route=endpoint.path,
        provenance="controlled_http",
        reproduction_scope="registered_local_lab",
        evidence_id=artifact.evidence_id,
    )
    journal._record_verified_finding(finding)
    journal.ensure_pending_handoff(finding)
    baseline = BaselineRecord(
        uuid4(),
        uuid4(),
        BaselineIdentity(
            origin.target_id,
            "1" * 40,
            "2" * 40,
            "3" * 64,
            "4" * 64,
            "sha256:" + "5" * 64,
            "6" * 64,
        ),
        tmp_path / "inert-source",
        (AT - timedelta(seconds=10)).isoformat(),
    )
    observation = ConfirmationObservation(
        origin=origin,
        before=baseline,
        after=baseline,
        observed_from=AT - timedelta(seconds=1),
        observed_through=AT + timedelta(seconds=1),
        expires_at=AT + timedelta(minutes=1),
        receipt_sha256=sha256(receipt.model_dump_json().encode()).hexdigest(),
        artifact_sha256=artifact.sha256,
    )
    journal = RedEvidenceStore(RedAssessmentStore(db.path, read_only=True), journal.evidence_root)
    root = tmp_path / "protected"
    root.mkdir(mode=0o700)
    baselines = ProtectedBaselines(root)
    baselines.put(baseline)
    return baselines, journal, registry, baseline, finding, observation, root


@pytest.fixture
def stored_evidence(evidence):
    _, _, _, baseline, _, observation, root = evidence
    write_observation(root, baseline, observation)
    return evidence


def service(evidence, *, clock=None, authorize=None):
    baselines, journal, registry, baseline, *_ = evidence
    return ProtectedConfirmation(
        baselines,
        journal,
        registry,
        baseline.scope_id,
        clock=clock if clock is not None else lambda: AT + timedelta(seconds=2),
        authorize=authorize if authorize is not None else Mock(),
    )


def test_observation_producer_persists_one_immutable_record_for_the_binder(evidence):
    baselines, journal, _, baseline, finding, observed, root = evidence
    origin = finding.scope
    confirmation_id = baseline.confirmation_id
    producer = service(evidence)
    original_red_bytes = journal.read_evidence(origin, finding.evidence_id)
    assert baselines.get_observation(baseline) is None

    producer.record_observation(confirmation_id, origin, finding.finding_id, observed)
    producer.record_observation(confirmation_id, origin, finding.finding_id, observed)
    reopened_store = ProtectedBaselines(root)
    binder = service((reopened_store, *evidence[1:]))
    assert reopened_store.get_observation(baseline) == observed
    assert reopened_store.get_confirmation(baseline) is None

    changed = replace(observed, expires_at=observed.expires_at + timedelta(seconds=1))
    with pytest.raises(SnapshotBlocked, match="confirmation_observation_conflict"):
        producer.record_observation(confirmation_id, origin, finding.finding_id, changed)
    assert reopened_store.get_observation(baseline) == observed
    assert binder.bind(confirmation_id, origin, finding.finding_id).receipt_id == "inert-receipt"
    assert journal.read_evidence(origin, finding.evidence_id) == original_red_bytes
    assert all(path.stat().st_mode & 0o777 == 0o400 for path in root.iterdir())


def test_producer_cannot_replace_an_observation_pinned_by_a_binding(stored_evidence):
    baselines, _, _, baseline, finding, observed, root = stored_evidence
    confirmation = service(stored_evidence)
    confirmation.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    original_binding = baselines.get_confirmation(baseline)
    write_observation(root, baseline, None)
    changed = replace(observed, expires_at=observed.expires_at + timedelta(seconds=1))

    with pytest.raises(SnapshotBlocked, match="confirmation_observation_conflict"):
        confirmation.record_observation(
            baseline.confirmation_id, finding.scope, finding.finding_id, changed
        )
    assert baselines.get_observation(baseline) is None
    assert baselines.get_confirmation(baseline) == original_binding


def test_confirmation_binds_then_resolves_one_immutable_analysis_projection(stored_evidence):
    _, _, _, baseline, finding, observation, root = stored_evidence
    binding = service(stored_evidence)
    assert (
        binding.read_confirmed(baseline.confirmation_id, baseline.scope_id, finding.finding_id)
        is None
    )
    projection = binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    assert projection.baseline == baseline.identity
    assert projection.receipt_id == "inert-receipt"
    assert projection.route.input_name == "username"
    assert binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id) == projection
    reopened = service((ProtectedBaselines(root), *stored_evidence[1:]))
    assert (
        reopened.read_confirmed(baseline.confirmation_id, baseline.scope_id, finding.finding_id)
        == projection
    )
    changed = replace(observation, expires_at=observation.expires_at + timedelta(seconds=1))
    write_observation(root, baseline, changed)
    with pytest.raises(SnapshotBlocked, match="confirmation_binding_conflict"):
        binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    with pytest.raises(SnapshotBlocked, match="confirmation_observation_mismatch"):
        reopened.read_confirmed(baseline.confirmation_id, baseline.scope_id, finding.finding_id)
    assert len(tuple(root.iterdir())) == 3
    assert all(path.stat().st_mode & 0o777 == 0o400 for path in root.iterdir())


@pytest.mark.parametrize("operation", ["bind", "record_observation"])
@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("missing_baseline", "fresh_baseline_confirmation_required"),
        ("unprotected_observation", "baseline_record_integrity"),
        ("blue_scope", "confirmation_observation_mismatch"),
        ("drift", "confirmation_observation_mismatch"),
        ("red_scope", "confirmation_observation_mismatch"),
        ("expired", "confirmation_observation_stale"),
        ("future_observation", "confirmation_observation_stale"),
        ("old_receipt", "confirmation_observation_stale"),
        ("receipt_digest", "confirmation_receipt_mismatch"),
        ("artifact_digest", "confirmation_artifact_mismatch"),
        ("missing_artifact", "confirmation_artifact_mismatch"),
        ("tampered_artifact", "confirmation_artifact_mismatch"),
        ("missing_finding", "confirmation_finding_ineligible"),
    ],
)
def test_invalid_provenance_is_rejected_without_a_blue_write(evidence, operation, fault, reason):
    _, journal, _, baseline, finding, observed, root = evidence
    origin = finding.scope
    confirmation_id = baseline.confirmation_id
    finding_id = finding.finding_id
    if fault == "missing_baseline":
        confirmation_id = uuid4()
    elif fault == "blue_scope":
        observed = replace(observed, before=replace(baseline, scope_id=uuid4()))
    elif fault == "drift":
        observed = replace(observed, after=replace(baseline, started_at=AT.isoformat()))
    elif fault == "red_scope":
        origin = origin.model_copy(update={"assessment_id": "different-assessment"})
    elif fault == "expired":
        observed = replace(observed, expires_at=AT + timedelta(seconds=2))
    elif fault == "future_observation":
        observed = replace(observed, observed_through=AT + timedelta(seconds=3))
    elif fault == "old_receipt":
        observed = replace(observed, observed_from=AT + timedelta(seconds=1))
    elif fault == "receipt_digest":
        observed = replace(observed, receipt_sha256="a" * 64)
    elif fault == "artifact_digest":
        observed = replace(observed, artifact_sha256="a" * 64)
    elif fault == "missing_artifact":
        [artifact] = journal.list_evidence(origin)
        (journal.evidence_root / artifact.storage_ref).unlink()
    elif fault == "tampered_artifact":
        [artifact] = journal.list_evidence(origin)
        (journal.evidence_root / artifact.storage_ref).write_bytes(b"changed")
    elif fault == "missing_finding":
        finding_id = "missing-finding"

    if operation == "bind" or fault == "unprotected_observation":
        path = write_observation(root, baseline, observed)
        if fault == "unprotected_observation":
            path.chmod(0o644)
    protected_before = {path.name: path.read_bytes() for path in root.iterdir()}
    confirmation = service(evidence)
    with pytest.raises(SnapshotBlocked, match=reason):
        if operation == "bind":
            confirmation.bind(confirmation_id, origin, finding_id)
        else:
            confirmation.record_observation(confirmation_id, origin, finding_id, observed)
    assert {path.name: path.read_bytes() for path in root.iterdir()} == protected_before


def test_binder_requires_a_protected_observation(evidence):
    baselines, _, _, baseline, finding, _, _ = evidence
    with pytest.raises(SnapshotBlocked, match="confirmation_observation_missing"):
        service(evidence).bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    assert baselines.get_confirmation(baseline) is None


@pytest.mark.parametrize("denial", ["initial", "revoked", "expired"])
def test_producer_requires_a_current_grant_and_fresh_observation_at_persistence(
    evidence, denial, monkeypatch
):
    baselines, journal, _, baseline, finding, observed, _ = evidence
    read_red = Mock(wraps=journal.store.load)
    monkeypatch.setattr(journal.store, "load", read_red)
    current = AT + timedelta(seconds=2)
    if denial == "initial":
        authorize = Mock(side_effect=SnapshotBlocked("revoked"))
    elif denial == "revoked":
        authorize = Mock(side_effect=[None, SnapshotBlocked("revoked")])
    else:
        authorize = Mock()
    clock = Mock(side_effect=[current, observed.expires_at])
    producer = service(evidence, authorize=authorize, clock=clock)
    reason = "confirmation_observation_stale" if denial == "expired" else "revoked"
    with pytest.raises(SnapshotBlocked, match=reason):
        producer.record_observation(
            baseline.confirmation_id, finding.scope, finding.finding_id, observed
        )
    expected = ("record_observation", baseline, finding.scope, finding.finding_id)
    assert [call.args for call in authorize.call_args_list] == [expected] * (
        1 if denial == "initial" else 2
    )
    assert read_red.call_count == (0 if denial == "initial" else 1)
    assert baselines.get_observation(baseline) is None
    assert baselines.get_confirmation(baseline) is None


def test_confirmation_authorizes_before_observation_and_again_before_writing(
    stored_evidence, monkeypatch
):
    baselines, _, _, baseline, finding, _, root = stored_evidence
    read_observation = Mock(wraps=baselines.get_observation)
    monkeypatch.setattr(baselines, "get_observation", read_observation)
    authorize = Mock(side_effect=SnapshotBlocked("revoked"))
    binding = service(stored_evidence, authorize=authorize)
    with pytest.raises(SnapshotBlocked, match="revoked"):
        binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    read_observation.assert_not_called()

    authorize.side_effect = [None, SnapshotBlocked("revoked")]
    with pytest.raises(SnapshotBlocked, match="revoked"):
        binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    assert not tuple(root.glob("*.confirmation.json"))


def test_confirmation_reader_requires_current_scope_freshness_and_authority(stored_evidence):
    _, _, _, baseline, finding, observed, _ = stored_evidence
    binding = service(stored_evidence)
    binding.bind(baseline.confirmation_id, finding.scope, finding.finding_id)
    reader = service(stored_evidence, authorize=Mock(side_effect=SnapshotBlocked("revoked")))
    with pytest.raises(SnapshotBlocked, match="confirmation_scope_mismatch"):
        reader.read_confirmed(baseline.confirmation_id, uuid4(), finding.finding_id)
    with pytest.raises(SnapshotBlocked, match="revoked"):
        reader.read_confirmed(baseline.confirmation_id, baseline.scope_id, finding.finding_id)
    with pytest.raises(SnapshotBlocked, match="confirmation_observation_stale"):
        service(stored_evidence, clock=lambda: observed.expires_at).read_confirmed(
            baseline.confirmation_id, baseline.scope_id, finding.finding_id
        )
