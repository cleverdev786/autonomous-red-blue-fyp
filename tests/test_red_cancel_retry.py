"""T24 prompt cancellation and no-blind-retry recovery tests."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event

import pytest

from orchestrator.red_team_flow import RedQueuedStageRunner, RedStageCoordinator
from schemas.red_queue import QueueResourceDTO
from schemas.red_team import ExecutionWork, RedPolicyUsage
from schemas.red_team_state import OperationDTO
from services.red_assessment_queue import QueueDenied, RedAssessmentQueue
from services.red_assessment_recovery import RedAssessmentRecovery
from services.red_assessment_store import RedAssessmentStore
from services.red_evidence_store import RedEvidenceStore
from services.zap_adapter import (
    FixedTargetedZapRunner,
    TargetedZapOperation,
    ZapAdapterDenied,
)
from tests.red_support import NOW, build_environment, build_execution_env


def test_cancel_before_start_revokes_queue_and_is_idempotent(tmp_path):
    _, journal, tasks, _ = build_environment(tmp_path, mode="manual")
    queue = RedAssessmentQueue(journal.store)
    queue.enqueue(
        job_id="job-cancel-before",
        work=tasks[0],
        resource=QueueResourceDTO(resource_class="light"),
        enqueued_at=NOW,
    )

    first = queue.request_cancellation(
        tasks[0].scope,
        cancellation_id="cancel-before",
        requested_at=NOW + timedelta(seconds=1),
    )
    second = queue.request_cancellation(
        tasks[0].scope,
        cancellation_id="cancel-before",
        requested_at=NOW + timedelta(seconds=1),
    )

    assert first == second
    assert first[0].status == "cancelled"
    assert queue.claim_next(
        worker_id="worker-after-cancel",
        claimed_at=NOW + timedelta(seconds=2),
    ) is None
    snapshot, _ = journal.store.load(tasks[0].scope.assessment_id)
    assert snapshot.assessment.status == "cancelled"
    assert snapshot.plans[0].plan_version == "plan-t22"
    assert journal.list_receipts(tasks[0].scope)[0].receipt_id == "receipt-t22"
    assert journal.list_events(tasks[0].scope)[-1]["action"] == (
        "assessment-cancellation"
    )
    with pytest.raises(QueueDenied, match="not queueable|cannot accept"):
        queue.enqueue(
            job_id="job-after-cancel",
            work=tasks[0],
            resource=QueueResourceDTO(resource_class="light"),
            enqueued_at=NOW + timedelta(seconds=2),
        )


def test_cancel_during_worker_signals_stop_and_records_cancelled_stage(tmp_path):
    _, journal, tasks, workers = build_environment(tmp_path, mode="manual")
    started = Event()
    release = Event()

    def blocked_execution(task):
        started.set()
        assert release.wait(timeout=5)
        return workers["execution"](task)

    coordinator = RedStageCoordinator(
        journal=journal,
        workers={**workers, "execution": blocked_execution},
        clock=lambda: NOW + timedelta(seconds=2),
    )
    coordinator.run_manual(tasks[0])
    coordinator.run_manual(tasks[1])
    queue = RedAssessmentQueue(journal.store)
    queue.enqueue(
        job_id="job-cancel-running",
        work=tasks[2],
        resource=QueueResourceDTO(
            resource_class="docker", requests=2, runtime_seconds=30,
            cpu_cores=0.5, memory_mb=512,
        ),
        enqueued_at=NOW,
    )
    runner = RedQueuedStageRunner(
        queue=queue,
        coordinator=coordinator,
        clock=lambda: NOW + timedelta(seconds=3),
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            runner.run_next,
            worker_id="worker-cancel-running",
            claimed_at=NOW + timedelta(seconds=1),
        )
        assert started.wait(timeout=5)
        jobs = queue.request_cancellation(
            tasks[0].scope,
            cancellation_id="cancel-running",
            requested_at=NOW + timedelta(seconds=2),
        )
        assert jobs[0].status == "running"
        assert jobs[0].cancellation_requested_at is not None
        release.set()
        assert future.result(timeout=5) is None

    job = queue.list_jobs(tasks[0].scope)[0]
    snapshot, _ = journal.store.load(tasks[0].scope.assessment_id)
    assert job.status == "cancelled"
    assert snapshot.assessment.status == "cancelled"
    assert next(stage for stage in snapshot.stages if stage.stage == "execution").status == "cancelled"


def test_controlled_http_stops_after_current_request_when_cancelled(tmp_path):
    dispatcher, request, transport = build_execution_env(tmp_path)
    state = {"cancelled": False}
    original_send = transport.send

    def send_then_cancel(**kwargs):
        response = original_send(**kwargs)
        state["cancelled"] = True
        return response

    transport.send = send_then_cancel
    receipt = dispatcher.execute(
        request=request,
        usage=RedPolicyUsage(),
        attempt_number=1,
        run_id="run-cancelled-http",
        cancellation_requested=lambda: state["cancelled"],
    )

    assert receipt.status == "cancelled"
    assert receipt.error_class == "cancellation-requested"
    assert receipt.request_count == 1
    assert len(transport.calls) == 1
    persisted = dispatcher.admission.journal.list_receipts(request.scope)[0]
    assert persisted.status == "cancelled"


def test_targeted_zap_requests_stop_scan_after_cancellation():
    calls = []
    state = {"cancelled": False}

    def request_json(route, params, timeout):
        calls.append((route, params, timeout))
        if route.endswith("/scan/"):
            state["cancelled"] = True
            return {"scan": "7"}
        return {}

    runner = FixedTargetedZapRunner(
        request_json=request_json,
        gate_status=lambda _timeout: {"forwarded": 0, "limit": 2},
        cancellation_requested=lambda: state["cancelled"],
    )
    operation = TargetedZapOperation(
        test_id="xss-reflection-001",
        scanner_id="40012",
        endpoint_id="scenario-xss-search",
        method="GET",
        url="http://vulnerable-store:8000/scenarios/xss/search?q=notebook",
        scan_policy_name="mars-xss-reflection-001",
        request_limit=2,
        duration_seconds=30,
    )

    with pytest.raises(ZapAdapterDenied, match="targeted_runner_cancelled"):
        runner(operation)

    assert any(route.endswith("/stop/") for route, _params, _timeout in calls)
    assert not any(route.endswith("/alerts/") for route, _params, _timeout in calls)


@pytest.mark.parametrize("mode", ["manual", "autonomous"])
@pytest.mark.parametrize(
    "evidence",
    [
        "absent",
        "intact",
        "missing",
        "tampered",
        "conflicting",
        "wrong-summary",
        "scanner",
        "cancelled",
        "finished",
        "before-stage",
        "before-worker",
    ],
)
def test_restart_recovery_marks_unknown_execution_inconclusive_without_retry(
    tmp_path, mode, evidence
):
    _, journal, tasks, workers = build_environment(tmp_path, mode=mode)
    attempts = []

    def interrupt(task):
        attempts.append(task.operation_id)
        raise KeyboardInterrupt("process lost")

    coordinator = RedStageCoordinator(
        journal=journal,
        workers={**workers, "execution": interrupt},
        clock=lambda: NOW,
    )
    if mode == "manual":
        coordinator.run_manual(tasks[0])
        coordinator.run_manual(tasks[1])
    else:
        coordinator.run_autonomous(tasks[:2])
    recovery_operation = OperationDTO(
        scope=tasks[0].scope,
        operation_id="operation-recovery",
        plan_version=tasks[2].plan_version,
        candidate_id="candidate-xss",
        test_id="xss-reflection-001",
        status="approved",
    )
    journal.store.add_operation(recovery_operation)
    recovery_work = ExecutionWork(
        scope=tasks[0].scope,
        plan_version=tasks[2].plan_version,
        operation_id=recovery_operation.operation_id,
    )
    scope = recovery_work.scope
    prior_receipts = journal.list_receipts(scope)
    prior_findings = journal.list_findings(scope)
    prior_summary = journal.read_evidence(scope, "evidence-t22")
    queue = RedAssessmentQueue(journal.store)
    queue.enqueue(
        job_id="job-recovery",
        work=recovery_work,
        resource=QueueResourceDTO(
            resource_class="docker",
            requests=2,
            runtime_seconds=30,
            cpu_cores=0.5,
            memory_mb=512,
        ),
        enqueued_at=NOW,
    )
    runner = RedQueuedStageRunner(queue=queue, coordinator=coordinator)
    if evidence == "before-stage":
        queue.claim_next(worker_id="worker-lost", claimed_at=NOW)
    else:
        persist_stage = journal.transition_stage

        def interrupt_before_worker(stage, event):
            if stage.status == "running":
                raise KeyboardInterrupt("process lost")
            persist_stage(stage, event)

        with pytest.MonkeyPatch.context() as patch:
            if evidence == "before-worker":
                patch.setattr(journal, "transition_stage", interrupt_before_worker)
            with pytest.raises(KeyboardInterrupt, match="process lost"):
                runner.run_next(worker_id="worker-lost", claimed_at=NOW)

    (lease,) = queue.list_jobs(scope)
    if evidence in {"intact", "missing", "tampered", "conflicting", "wrong-summary", "scanner"}:
        receipt = prior_receipts[0].model_copy(
            update={
                "receipt_id": "receipt-interrupted",
                "operation_id": recovery_work.operation_id,
                "evidence_id": "evidence-interrupted",
            }
        )
        if evidence == "scanner":
            receipt = receipt.model_copy(
                update={"source": "zap", "observation_status": "suspected"}
            )
        summary = {
            "operation_id": receipt.operation_id,
            "test_id": receipt.test_id,
            "status": "failed" if evidence == "wrong-summary" else receipt.status,
        }
        artifact = journal.add_receipt_with_evidence(receipt, data=summary)
        path = journal.evidence_root / artifact.storage_ref
        if evidence == "missing":
            path.unlink()
        elif evidence == "tampered":
            path.write_bytes(b"changed")
        elif evidence == "conflicting":
            journal.add_receipt_with_evidence(
                receipt.model_copy(
                    update={
                        "receipt_id": "receipt-conflict",
                        "evidence_id": "evidence-conflict",
                    }
                ),
                data=summary,
            )
    receipts_before = journal.list_receipts(scope)
    evidence_before = {path: path.read_bytes() for path in journal.evidence_root.rglob("*.json")}

    restored_store = RedAssessmentStore(journal.store.path)
    restored_journal = RedEvidenceStore(restored_store, journal.evidence_root)
    restored_queue = RedAssessmentQueue(restored_store)
    recovery = RedAssessmentRecovery(queue=restored_queue, journal=restored_journal)
    recovery_time = NOW + timedelta(minutes=1)
    db_before = restored_store.path.read_bytes()
    assert (
        recovery.recover(lease, prove_quiescent=lambda _: False, recovered_at=recovery_time) is None
    )
    stale = lease.model_copy(update={"lease_id": "stale-lease"})
    assert (
        recovery.recover(
            stale, prove_quiescent=lambda _: pytest.fail("stale lease"), recovered_at=recovery_time
        )
        is None
    )
    assert restored_queue.list_jobs(scope) == (lease,)
    assert restored_journal.list_findings(scope) == prior_findings
    assert restored_store.path.read_bytes() == db_before

    if evidence == "finished":
        finished = restored_queue.finish(
            job_id=lease.job_id,
            lease_id=lease.lease_id,
            worker_id=lease.worker_id,
            status="completed",
            finished_at=recovery_time,
        )
        assert (
            recovery.recover(
                lease,
                prove_quiescent=lambda _: pytest.fail("finished lease"),
                recovered_at=recovery_time,
            )
            is None
        )
        assert restored_queue.list_jobs(scope) == (finished,)
        assert restored_journal.list_findings(scope) == prior_findings
        assert restored_journal.list_receipts(scope) == receipts_before
        return

    if evidence == "cancelled":
        restored_queue.request_cancellation(
            scope,
            cancellation_id="cancel-interrupted",
            requested_at=recovery_time + timedelta(seconds=1),
        )
        assert (
            recovery.recover(
                lease,
                prove_quiescent=lambda _: pytest.fail("lease snapshot before cancellation"),
                recovered_at=recovery_time,
            )
            is None
        )
        (lease,) = restored_queue.list_jobs(scope)
        with pytest.raises(QueueDenied, match="recovery cannot precede cancellation"):
            recovery.recover(
                lease,
                prove_quiescent=lambda _: pytest.fail("early recovery"),
                recovered_at=recovery_time,
            )
        recovery_time = lease.cancellation_requested_at

    if evidence == "absent":
        with sqlite3.connect(restored_store.path) as db:
            db.execute("""CREATE TRIGGER interrupt_recovery BEFORE UPDATE ON red_queue_jobs
                          BEGIN SELECT RAISE(ABORT, 'recovery interrupted'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="recovery interrupted"):
            recovery.recover(
                lease, prove_quiescent=lambda job: job == lease, recovered_at=recovery_time
            )
        assert RedAssessmentQueue(RedAssessmentStore(restored_store.path)).list_jobs(scope) == (
            lease,
        )
        assert restored_journal.list_findings(scope) == prior_findings
        with sqlite3.connect(restored_store.path) as db:
            db.execute("DROP TRIGGER interrupt_recovery")

    recovered = recovery.recover(
        lease, prove_quiescent=lambda job: job == lease, recovered_at=recovery_time
    )
    terminal = "cancelled" if evidence == "cancelled" else "failed"
    assert recovered.status == terminal
    assert (
        restored_queue.claim_next(
            worker_id="worker-no-retry",
            claimed_at=NOW + timedelta(minutes=2),
        )
        is None
    )
    findings = restored_journal.list_findings(scope)
    assert findings[:-1] == prior_findings
    assert len(findings) == len(prior_findings) + 1
    assert findings[-1].status == "inconclusive"
    assert findings[-1].evidence_receipt_ids == (
        ("receipt-interrupted",) if evidence == "intact" else ()
    )
    snapshot, authorization = restored_store.load(scope.assessment_id)
    assert authorization.budget.max_retries == 0
    assert snapshot.assessment.status == terminal
    execution_stages = [stage.status for stage in snapshot.stages if stage.stage == "execution"]
    if evidence == "before-stage":
        assert execution_stages == []
    else:
        assert execution_stages == ["blocked" if evidence == "before-worker" else terminal]
    assert snapshot.plans[0].plan_version == "plan-t22"

    reopened_store = RedAssessmentStore(journal.store.path)
    reopened_queue = RedAssessmentQueue(reopened_store)
    reopened_journal = RedEvidenceStore(reopened_store, restored_journal.evidence_root)
    assert (
        RedAssessmentRecovery(queue=reopened_queue, journal=reopened_journal).recover(
            lease,
            prove_quiescent=lambda _: pytest.fail("terminal lease"),
            recovered_at=NOW + timedelta(minutes=3),
        )
        is None
    )
    assert reopened_queue.list_jobs(scope) == (recovered,)
    assert reopened_journal.list_findings(scope) == findings
    assert reopened_journal.list_receipts(scope) == receipts_before
    assert reopened_journal.read_evidence(scope, "evidence-t22") == prior_summary
    assert {
        path: path.read_bytes() for path in journal.evidence_root.rglob("*.json")
    } == evidence_before
    assert attempts == (
        [] if evidence in {"before-stage", "before-worker"} else [recovery_work.operation_id]
    )
