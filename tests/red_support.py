"""Reusable synthetic Red state/execution builders; no Docker or external HTTP."""
from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

from orchestrator.limits import RunLimitTracker
from orchestrator.policy_engine import PolicyEngine, StandardRedPolicy
from orchestrator.red_team_flow import (
    RedQueuedStageRunner,
    RedStageCoordinator,
)
from schemas.limits import ExecutionLimits
from schemas.red_queue import QueueResourceDTO
from schemas.red_team import (
    ExecutionWork,
    ExecutionWorkResult,
    PlanningWork,
    PlanningWorkResult,
    ReconnaissanceWork,
    ReconnaissanceWorkResult,
    RedEndpointCandidate,
    VerificationWork,
    VerificationWorkResult,
)
from schemas.red_team_state import (
    AssessmentDTO,
    AssessmentState,
    CoverageDTO,
    FindingDTO,
    OperationDTO,
    PlanVersionDTO,
    ReceiptDTO,
)
from security_tests.registry import SecurityTestRegistry
from services.controlled_executor import (
    ControlledExecutor,
    PolicyAdmittedExecutor,
    TransportResponse,
)
from services.red_admission import AdmissionRequest, TrustedRedAdmission
from services.red_assessment_queue import RedAssessmentQueue
from services.red_assessment_store import RedAssessmentStore
from services.red_assessment_supervisor import (
    RedAssessmentSupervisor,
)
from services.red_evidence_store import RedEvidenceStore
from services.target_registry import TargetRegistry

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 10, 28, 18, tzinfo=UTC)
IP = "172.19.0.7"

def build_environment(tmp_path, *, mode="autonomous", workers=None):
    registry = TargetRegistry.from_directories(
        targets_dir=ROOT / "config/targets",
        security_tests_dir=ROOT / "config/security_tests",
    )
    authorization = StandardRedPolicy(
        registry=registry, budget_file=ROOT / "config/red_standard.json",
    ).freeze(
        assessment_id=f"as-t22-{mode}",
        approval_id=f"approval-t22-{mode}",
        target_id="vulnerable-store",
    )
    store = RedAssessmentStore(tmp_path / f"{mode}.sqlite3")
    store.create(
        AssessmentDTO(
            scope=authorization.scope,
            mode=mode,
            status="running",
            workflow_complete=False,
            coverage=CoverageDTO(),
        ),
        authorization,
        request_id=f"request-t22-{mode}",
    )
    candidate = RedEndpointCandidate(
        candidate_id="candidate-xss",
        method="GET",
        path="/scenarios/xss/search",
        parameter_names=("q",),
        source="registered",
        observed_at=NOW,
    )
    store.add_candidate(authorization.scope.assessment_id, candidate)
    surface = store.record_surface(
        authorization.scope, candidates=(candidate,), observed_at=NOW,
    )
    plan = PlanVersionDTO(
        scope=authorization.scope,
        plan_version="plan-t22",
        surface_revision=surface.surface_revision,
        status="approved",
        plan_digest="c" * 64,
    )
    store.add_plan(plan)
    operation = OperationDTO(
        scope=authorization.scope,
        operation_id="operation-t22",
        plan_version=plan.plan_version,
        candidate_id=candidate.candidate_id,
        test_id="xss-reflection-001",
        status="approved",
    )
    store.add_operation(operation)
    journal = RedEvidenceStore(store, tmp_path / f"{mode}-evidence")
    receipt = ReceiptDTO(
        scope=authorization.scope,
        receipt_id="receipt-t22",
        operation_id=operation.operation_id,
        plan_version=plan.plan_version,
        test_id=operation.test_id,
        run_id="run-t22",
        target_revision=authorization.scope.target_fingerprint,
        recorded_at=NOW,
        source="controlled_http",
        status="completed",
        request_count=0,
        exchanges=(),
        raw_response_sha256=hashlib.sha256(b"t22").hexdigest(),
        evidence_id="evidence-t22",
    )
    journal.add_receipt_with_evidence(
        receipt,
        data={
            "operation_id": operation.operation_id,
            "test_id": operation.test_id,
            "status": "completed",
        },
    )
    journal._record_verified_finding(
        FindingDTO(
            scope=authorization.scope,
            finding_id="finding-t22",
            operation_id=operation.operation_id,
            status="inconclusive",
            oracle_id="unescaped-reflection-evidence-001",
            evidence_receipt_ids=(receipt.receipt_id,),
        )
    )
    tasks = (
        ReconnaissanceWork(scope=authorization.scope),
        PlanningWork(
            scope=authorization.scope,
            surface_revision=surface.surface_revision,
            candidates=(candidate,),
            vetted_test_ids=(operation.test_id,),
        ),
        ExecutionWork(
            scope=authorization.scope,
            plan_version=plan.plan_version,
            operation_id=operation.operation_id,
        ),
        VerificationWork(
            scope=authorization.scope,
            plan_version=plan.plan_version,
            operation_id=operation.operation_id,
            receipt_ids=(receipt.receipt_id,),
            oracle_id="unescaped-reflection-evidence-001",
        ),
    )
    default_workers = {
        "reconnaissance": lambda task: ReconnaissanceWorkResult(
            scope=task.scope, candidates=(candidate,),
        ),
        "planning": lambda task: PlanningWorkResult(
            scope=task.scope,
            plan_version=plan.plan_version,
            operation_ids=(operation.operation_id,),
        ),
        "execution": lambda task: ExecutionWorkResult(
            scope=task.scope,
            plan_version=task.plan_version,
            operation_id=task.operation_id,
            receipt_ids=(receipt.receipt_id,),
        ),
        "verification": lambda task: VerificationWorkResult(
            scope=task.scope,
            plan_version=task.plan_version,
            operation_id=task.operation_id,
            outcome="inconclusive",
            evidence_receipt_ids=(receipt.receipt_id,),
        ),
    }
    coordinator = RedStageCoordinator(
        journal=journal,
        workers=workers or default_workers,
        clock=lambda: NOW,
    )
    return coordinator, journal, tasks, default_workers


def build_supervisor(tmp_path, *, mode):
    coordinator, journal, tasks, _ = build_environment(tmp_path, mode=mode)
    snapshot, _ = journal.store.load(tasks[0].scope.assessment_id)
    awaiting = AssessmentDTO.model_validate(snapshot.assessment.model_copy(update={
        "status": AssessmentState.AWAITING_AUTHORIZATION,
        "workflow_complete": False,
    }))
    with journal.store._connect() as db:
        db.execute(
            """UPDATE red_assessments SET assessment_json=?
               WHERE assessment_id=?""",
            (awaiting.model_dump_json(), tasks[0].scope.assessment_id),
        )
    queue = RedAssessmentQueue(journal.store)
    runner = RedQueuedStageRunner(
        queue=queue,
        coordinator=coordinator,
        clock=lambda: NOW + timedelta(minutes=10),
    )
    return (
        RedAssessmentSupervisor(queue=queue, runner=runner),
        journal,
        tasks,
    )


def resources():
    return (
        QueueResourceDTO(resource_class="light"),
        QueueResourceDTO(resource_class="light"),
        QueueResourceDTO(
            resource_class="docker",
            requests=2,
            runtime_seconds=30,
            cpu_cores=0.5,
            memory_mb=512,
        ),
        QueueResourceDTO(resource_class="light"),
    )


def authorize(supervisor, task, mode):
    return supervisor.authorize(
        task.scope,
        approval_id=f"approval-t22-{mode}",
        command_id=f"authorize-{mode}",
        authorized_at=NOW,
    )


class XssTransport:
    def __init__(self) -> None:
        self.calls: list[dict] = []

    def send(self, **kwargs) -> TransportResponse:
        self.calls.append(kwargs)
        marker = kwargs["query_params"]["q"]
        return TransportResponse(
            status_code=200,
            text=f"Search term: {marker}",
            headers={},
        )


def build_execution_env(
    tmp_path: Path,
    *,
    allowed_classes: set[str] | None = None,
):
    registry = TargetRegistry.from_directories(
        targets_dir=ROOT / "config/targets",
        security_tests_dir=ROOT / "config/security_tests",
    )
    policy = StandardRedPolicy(
        registry=registry,
        budget_file=ROOT / "config/red_standard.json",
    )
    authorization = policy.freeze(
        assessment_id="as-1",
        approval_id="operator-review-1",
        target_id="vulnerable-store",
        allowed_classes=allowed_classes,
    )
    store = RedAssessmentStore(tmp_path / "red.sqlite3")
    store.create(
        AssessmentDTO(
            scope=authorization.scope,
            mode="manual",
            status="running",
            workflow_complete=False,
            coverage=CoverageDTO(),
        ),
        authorization,
        request_id="request-1",
    )
    store.add_candidate(
        "as-1",
        RedEndpointCandidate(
            candidate_id="candidate-xss",
            method="GET",
            path="/scenarios/xss/search",
            parameter_names=("q",),
            source="registered",
            observed_at=datetime(2026, 10, 28, tzinfo=UTC),
        ),
    )
    store.add_plan(
        PlanVersionDTO(
            scope=authorization.scope,
            plan_version="plan-1",
            surface_revision="surface-1",
            status="approved",
        )
    )
    store.add_operation(
        OperationDTO(
            scope=authorization.scope,
            operation_id="op-xss",
            plan_version="plan-1",
            candidate_id="candidate-xss",
            test_id="xss-reflection-001",
            status="approved",
        )
    )
    journal = RedEvidenceStore(store, tmp_path / "evidence")
    admission = TrustedRedAdmission(
        store=store,
        journal=journal,
        policy=policy,
        pinned_ips=frozenset({IP}),
        resolver=lambda _: (IP,),
    )
    transport = XssTransport()
    executor = ControlledExecutor(
        target_registry=registry,
        test_registry=SecurityTestRegistry.default(),
        policy_engine=PolicyEngine(registry=registry, project_root=ROOT),
        limits=RunLimitTracker(
            ExecutionLimits(

                max_attack_attempts=3,

                max_http_requests=24,
                max_runtime_seconds=180,
            )
        ),
        transport=transport,
    )
    request = AdmissionRequest(
        scope=authorization.scope,
        operation_id="op-xss",
        plan_version="plan-1",
        tool="controlled_http",
        method="GET",
        url="http://vulnerable-store:8000/scenarios/xss/search",
    )
    return PolicyAdmittedExecutor(admission=admission, executor=executor), request, transport
