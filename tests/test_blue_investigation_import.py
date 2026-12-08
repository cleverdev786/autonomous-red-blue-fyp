"""Data-only Blue imports through the authenticated normal console."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dashboard.api.console import create_console_app
from dashboard.api.local_auth import RequireLocalSession
from orchestrator.policy_engine import StandardRedPolicy
from schemas.red_team import RedEndpointCandidate
from schemas.red_team_state import (
    AssessmentDTO,
    CoverageDTO,
    FindingDTO,
    OperationDTO,
    PlanVersionDTO,
    ReceiptDTO,
    ReceiptExchangeDTO,
)
from services.red_assessment_store import RedAssessmentStore
from services.red_evidence_store import RedEvidenceStore
from services.target_registry import TargetRegistry

ROOT = Path(__file__).resolve().parents[1]
API = "/api/blue/investigations"
ORIGIN = "http://127.0.0.1:8090"
COMMAND = {"assessment_id": "assessment-one", "finding_id": "finding-one"}


@pytest.fixture
def red_record(tmp_path, request):
    overrides = getattr(request, "param", {})
    registry = TargetRegistry.from_directories(
        targets_dir=ROOT / "config/targets", security_tests_dir=ROOT / "config/security_tests"
    )
    approval = StandardRedPolicy(
        registry=registry, budget_file=ROOT / "config/red_standard.json"
    ).freeze(
        assessment_id=COMMAND["assessment_id"],
        approval_id="approval-one",
        target_id="vulnerable-store",
    )
    scope = approval.scope
    red_db = tmp_path / "red.sqlite3"
    store = RedAssessmentStore(red_db)
    journal = RedEvidenceStore(store, tmp_path / "red.sqlite3.evidence")
    initial_status = overrides.get("assessment_status", "running")
    store.create(
        AssessmentDTO(
            scope=scope,
            mode="manual",
            status=initial_status,
            workflow_complete=initial_status in {"cancelled", "failed"},
            coverage=CoverageDTO(),
        ),
        approval,
        request_id="create-one",
    )
    at = datetime(2026, 12, 8, tzinfo=UTC)
    store.add_candidate(
        scope.assessment_id,
        RedEndpointCandidate(
            candidate_id="candidate-one",
            method="GET",
            path="/scenarios/xss/search",
            source="registered",
            observed_at=at,
        ),
    )
    store.add_plan(
        PlanVersionDTO(
            scope=scope, plan_version="plan-one", surface_revision="surface-one", status="approved"
        )
    )
    store.add_operation(
        OperationDTO(
            scope=scope,
            operation_id="operation-one",
            plan_version="plan-one",
            candidate_id="candidate-one",
            test_id="xss-reflection-001",
            status="completed",
        )
    )
    receipt = ReceiptDTO(
        scope=scope,
        receipt_id="receipt-one",
        operation_id="operation-one",
        plan_version="plan-one",
        test_id="xss-reflection-001",
        run_id="run-one",
        target_revision=scope.target_fingerprint,
        recorded_at=at,
        source="controlled_http",
        status="completed",
        request_count=1,
        exchanges=(
            ReceiptExchangeDTO(
                step_id="step-one",
                endpoint_id=overrides.get("endpoint", "scenario-xss-search"),
                method="GET",
                status_code=200,
                body_sha256="a" * 64,
                body_length=1,
            ),
        ),
        raw_response_sha256="b" * 64,
        evidence_id="evidence-one",
    )
    artifact = journal.add_receipt_with_evidence(
        receipt,
        data={
            "operation_id": "operation-one",
            "test_id": "xss-reflection-001",
            "status": "completed",
            "reason_code": "retain-no-source-detail",
        },
    )
    finding = FindingDTO(
        scope=scope,
        finding_id=COMMAND["finding_id"],
        operation_id="operation-one",
        status="confirmed",
        oracle_id=overrides.get("oracle", "unescaped-reflection-evidence-001"),
        evidence_receipt_ids=("receipt-one",),
        evidence_id=artifact.evidence_id,
        severity="medium",
        category="xss",
        route="/scenarios/xss/search",
        provenance="controlled_http",
        reproduction_scope="registered_local_lab",
    )
    journal._record_verified_finding(finding)
    journal._record_verified_finding(
        FindingDTO(
            scope=scope,
            finding_id="suspected-one",
            operation_id="operation-one",
            status="suspected",
        )
    )
    if overrides.get("assessment_status", "completed") == "completed":
        journal.finalize_assessment(
            scope,
            CoverageDTO(eligible=2, executed=1, completed=1, blocked=1),
            journal.list_findings(scope),
        )
    return red_db, journal.evidence_root / artifact.storage_ref


def client_for(app, operator="alice"):
    sessions = next(
        middleware.kwargs["sessions"]
        for middleware in app.user_middleware
        if middleware.cls is RequireLocalSession
    )
    return TestClient(app, cookies={"mars_session": sessions.create(operator)})


def import_finding(client, command=COMMAND):
    csrf = client.get(f"{API}/csrf").json()["csrf_token"]
    return client.post(API, json=command, headers={"Origin": ORIGIN, "X-Blue-CSRF": csrf})


def test_import_reopens_after_restart_and_preserves_red_state(red_record):
    red_db, evidence = red_record
    before = red_db.read_bytes(), evidence.read_bytes()
    first = client_for(create_console_app(red_state_db=red_db))
    listing = first.get(f"{API}/from/assessment-one")
    assert listing.json() == {
        "items": [{"finding_id": "finding-one", "category": "xss"}],
        "total": 1,
    }
    response = import_finding(first)
    assert response.status_code == 200, response.text
    saved = response.json()
    assert saved["status"] == "source_confirmation_pending"
    assert saved["assessment_status"] == "completed_with_limitations"
    assert saved["coverage"]["blocked"] == 1
    assert saved["finding_id"] == "finding-one"
    assert "retain-no-source-detail" not in response.text
    assert "storage_ref" not in response.text

    reopened = create_console_app(red_state_db=red_db)
    owner = client_for(reopened)
    detail = f"{API}/{saved['investigation_id']}"
    assert owner.get(detail).json() == saved
    assert owner.get(API).json()["items"] == [saved]
    assert import_finding(owner).json() == saved
    assert client_for(reopened, "bob").get(detail).status_code == 404
    assert client_for(reopened, "bob").get(API).json()["items"] == []
    assert (red_db.read_bytes(), evidence.read_bytes()) == before


def test_import_requires_same_origin_and_operator_token(red_record):
    red_db, _ = red_record
    app = create_console_app(red_state_db=red_db)
    client = client_for(app)
    assert TestClient(app).get(API).status_code == 401
    assert TestClient(app).get(f"{API}/csrf").status_code == 401
    assert TestClient(app).post(API, json=COMMAND).status_code == 401
    assert client.get(API, headers={"Origin": "https://example.test"}).status_code == 403
    assert client.get(f"{API}/csrf", headers={"Origin": "https://example.test"}).status_code == 403
    token = client.get(f"{API}/csrf").json()["csrf_token"]
    assert client.post(API, json=COMMAND, headers={"X-Blue-CSRF": token}).status_code == 403
    assert client.post(API, json=COMMAND, headers={"Origin": ORIGIN}).status_code == 403
    headers = {"Origin": ORIGIN, "X-Blue-CSRF": token}
    assert client_for(app, "bob").post(API, json=COMMAND, headers=headers).status_code == 403
    for body in (
        {**COMMAND, "execute": True},
        {**COMMAND, "owner": "bob"},
        {**COMMAND, "finding_id": "../other"},
    ):
        assert client.post(API, json=body, headers=headers).status_code == 422
    assert (
        client.post(
            API,
            content=b"[" * 2049,
            headers={
                **headers,
                "Content-Type": "application/json",
            },
        ).status_code
        == 413
    )
    assert not (red_db.parent / "blue-investigations").exists()
    assert client.get(API).json()["items"] == []


@pytest.mark.parametrize(
    "red_record",
    [
        {"assessment_status": "running"},
        {"assessment_status": "cancelled"},
        {"assessment_status": "failed"},
        {"oracle": "other-oracle"},
        {"endpoint": "other-endpoint"},
    ],
    indirect=True,
)
def test_nonterminal_and_mismatched_records_do_not_create_storage(red_record):
    red_db, _ = red_record
    client = client_for(create_console_app(red_state_db=red_db))
    assert import_finding(client).status_code == 409
    assessment = (
        RedAssessmentStore(red_db, read_only=True).load(COMMAND["assessment_id"])[0].assessment
    )
    if assessment.status != "completed_with_limitations":
        assert client.get(f"{API}/from/assessment-one").status_code == 409
    assert client.get(API).json()["items"] == []
    assert not (red_db.parent / "blue-investigations").exists()


def test_missing_corrupt_unconfirmed_and_deleted_evidence_are_denied(red_record):
    red_db, evidence = red_record
    client = client_for(create_console_app(red_state_db=red_db))
    assert import_finding(client, {**COMMAND, "finding_id": "suspected-one"}).status_code == 409
    content = evidence.read_bytes()
    evidence.write_bytes(b"tampered")
    assert import_finding(client).status_code == 409
    evidence.unlink()
    assert import_finding(client).status_code == 409
    evidence.write_bytes(content)
    RedAssessmentStore(red_db).delete_history([COMMAND["assessment_id"]])
    assert import_finding(client).status_code == 404
    assert client.get(f"{API}/from/assessment-one").status_code == 404
    assert not (red_db.parent / "blue-investigations").exists()


def test_interrupted_initialization_and_concurrent_imports(red_record):
    red_db, _ = red_record
    path = red_db.parent / "blue-investigations" / red_db.name
    path.parent.mkdir(mode=0o700)
    path.touch(mode=0o600)
    app = create_console_app(red_state_db=red_db)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(import_finding, (client_for(app), client_for(app)))
    assert first.status_code == second.status_code == 200
    saved = first.json()
    assert saved == second.json()
    client = client_for(app)
    assert client.get(API).json()["items"] == [saved]
    assert client.post(f"{API}/{saved['investigation_id']}/verify", json={}).status_code == 404
    with sqlite3.connect(path) as db:
        assert db.execute("SELECT name FROM sqlite_schema WHERE type='table'").fetchall() == [
            ("investigations",),
        ]
    other = client_for(create_console_app(red_state_db=red_db.with_name("other.sqlite3")))
    assert other.get(API).json()["items"] == []
    assert other.get(f"{API}/{saved['investigation_id']}").status_code == 404


def test_stale_authorization_fingerprint_prevents_import(red_record):
    red_db, _ = red_record
    with sqlite3.connect(red_db) as db:
        (payload,) = db.execute("SELECT authorization_json FROM red_assessments").fetchone()
        authorization = json.loads(payload)
        authorization["allowed_methods"] = ["GET"]
        db.execute("UPDATE red_assessments SET authorization_json=?", (json.dumps(authorization),))
    client = client_for(create_console_app(red_state_db=red_db))
    assert client.get(f"{API}/from/assessment-one").status_code == 409
    assert import_finding(client).status_code == 409
    assert not (red_db.parent / "blue-investigations").exists()


def test_changed_receipt_cannot_replace_retained_evidence(red_record):
    red_db, _ = red_record
    client = client_for(create_console_app(red_state_db=red_db))
    saved = import_finding(client).json()
    with sqlite3.connect(red_db) as db:
        # Simulate an offline corruption of the inert fixture journal.
        db.execute("DROP TRIGGER red_receipts_no_update")
        db.execute(
            "UPDATE red_receipts SET payload=json_set(payload, '$.raw_response_sha256', ?)",
            ("d" * 64,),
        )
    assert import_finding(client).json() == {"detail": "retained_evidence_conflict"}
    assert client.get(f"{API}/{saved['investigation_id']}").json() == saved


def test_import_token_is_available_when_retained_store_cannot_be_read(red_record):
    red_db, _ = red_record
    path = red_db.parent / "blue-investigations"
    path.mkdir(mode=0o700)
    (path / red_db.name).write_text("unavailable")
    client = client_for(create_console_app(red_state_db=red_db))
    assert client.get(API).status_code == 503
    assert client.get(f"{API}/csrf").status_code == 200
    assert import_finding(client).status_code == 503
    assert (path / red_db.name).read_text() == "unavailable"


def refer_for_manual_review(client, item):
    token = client.get(f"{API}/csrf").json()["csrf_token"]
    return client.post(
        f"{API}/{item['investigation_id']}/manual-review",
        json={"evidence_revision": item.get("evidence_revision", "0" * 64)},
        headers={"Origin": ORIGIN, "X-Blue-CSRF": token},
    )


def test_manual_review_is_durable_and_keeps_source_confirmation_pending(red_record):
    red_db, artifact = red_record
    before = red_db.read_bytes(), artifact.read_bytes()
    first = client_for(create_console_app(red_state_db=red_db))
    imported = import_finding(first).json()
    response = refer_for_manual_review(first, imported)
    assert response.status_code == 200, response.text
    saved = response.json()
    disposition = saved.pop("manual_review")
    assert saved == {key: value for key, value in imported.items() if key != "manual_review"}
    assert saved["status"] == "source_confirmation_pending"
    assert disposition["operator"] == "alice"
    assert disposition["reason"] == "source_confirmation_unavailable"
    assert disposition["evidence_revision"] == imported["evidence_revision"]
    assert datetime.fromisoformat(disposition["recorded_at"]).tzinfo is not None

    owner = client_for(create_console_app(red_state_db=red_db))
    expected = {**saved, "manual_review": disposition}
    detail = f"{API}/{saved['investigation_id']}"
    assert owner.get(detail).json() == expected
    assert owner.get(API).json()["items"] == [expected]
    assert refer_for_manual_review(owner, imported).json() == expected
    assert import_finding(owner).json() == expected
    assert (red_db.read_bytes(), artifact.read_bytes()) == before


def test_review_denials_leave_existing_store_byte_identical(red_record):
    red_db, artifact = red_record
    app = create_console_app(red_state_db=red_db)
    owner = client_for(app)
    saved = import_finding(owner).json()
    path = red_db.parent / "blue-investigations" / red_db.name
    before = path.read_bytes(), red_db.read_bytes(), artifact.read_bytes()
    endpoint = f"{API}/{saved['investigation_id']}/manual-review"
    command = {"evidence_revision": saved["evidence_revision"]}
    token = owner.get(f"{API}/csrf").json()["csrf_token"]
    headers = {"Origin": ORIGIN, "X-Blue-CSRF": token}
    foreign = client_for(app, "bob")
    assert TestClient(app).post(endpoint, json=command, headers=headers).status_code == 401
    assert (
        owner.post(
            endpoint,
            json=command,
            headers={
                **headers,
                "Origin": "https://example.test",
            },
        ).status_code
        == 403
    )
    assert owner.post(endpoint, json=command, headers={"Origin": ORIGIN}).status_code == 403
    assert foreign.post(endpoint, json=command, headers=headers).status_code == 403
    assert refer_for_manual_review(foreign, saved).status_code == 404
    assert refer_for_manual_review(owner, {**saved, "evidence_revision": "0" * 64}).json() == {
        "detail": "stale_evidence",
    }
    for field in ("owner", "reason", "execution_requested"):
        assert (
            owner.post(endpoint, json={**command, field: True}, headers=headers).status_code == 422
        )
    assert owner.get(endpoint.removesuffix("/manual-review")).json() == saved
    assert (path.read_bytes(), red_db.read_bytes(), artifact.read_bytes()) == before


def test_manual_review_serializes_replays_and_preserves_retained_payload(red_record):
    red_db, _ = red_record
    app = create_console_app(red_state_db=red_db)
    owner = client_for(app)
    saved = import_finding(owner).json()
    path = red_db.parent / "blue-investigations" / red_db.name
    with sqlite3.connect(path) as db:
        original = db.execute("SELECT payload, payload_sha256 FROM investigations").fetchone()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(
            lambda client: refer_for_manual_review(client, saved), (owner, client_for(app))
        )
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()
    with sqlite3.connect(path) as db:
        assert (
            db.execute("SELECT payload, payload_sha256 FROM investigations").fetchone() == original
        )
        assert db.execute("SELECT count(*) FROM manual_review_dispositions").fetchone() == (1,)
        assert db.execute(
            "SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name"
        ).fetchall() == [("investigations",), ("manual_review_dispositions",)]


def test_manual_review_compares_the_exact_retained_evidence_revision(red_record):
    red_db, _ = red_record
    owner = client_for(create_console_app(red_state_db=red_db))
    saved = import_finding(owner).json()
    path = red_db.parent / "blue-investigations" / red_db.name
    with sqlite3.connect(path) as db:
        (payload,) = db.execute("SELECT payload FROM investigations").fetchone()
        newer = payload.replace('"receipt-one"', '"replacement-receipt"')
        assert newer != payload
        db.execute(
            "UPDATE investigations SET payload=?, payload_sha256=?",
            (newer, sha256(newer.encode()).hexdigest()),
        )
    before = path.read_bytes()
    assert refer_for_manual_review(owner, saved).status_code == 409
    assert path.read_bytes() == before
    current = owner.get(f"{API}/{saved['investigation_id']}").json()
    assert current["evidence_revision"] != saved["evidence_revision"]
    assert refer_for_manual_review(owner, current).status_code == 200
    assert refer_for_manual_review(owner, saved).status_code == 409


def test_review_of_unknown_investigation_does_not_create_a_store(red_record):
    red_db, _ = red_record
    owner = client_for(create_console_app(red_state_db=red_db))
    result = refer_for_manual_review(
        owner,
        {
            "investigation_id": "8cb5b9a5-3261-41bc-8272-e6c52ce7b224",
            "evidence_revision": "0" * 64,
        },
    )
    assert result.status_code == 404
    assert not (red_db.parent / "blue-investigations").exists()
