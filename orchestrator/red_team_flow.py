"""Deterministic Red stage coordination and durable queue dispatch."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from uuid import uuid4

from agents.red.contracts import RedWork, RedWorkResult, validate_worker_result
from schemas.red_team import ExecutionWork, PlanningWork, RedWorkerStatus, VerificationWork
from schemas.red_team_state import (
    AssessmentState,
    FindingState,
    StageDTO,
    StageState,
    StageTransitionEventDTO,
)
from services.red_assessment_queue import RedAssessmentQueue
from services.red_evidence_store import RedEvidenceStore


class RedTeamFlowError(RuntimeError):
    """Raised when a Red Team recommendation fails deterministic validation."""


class RedStageBlocked(RedTeamFlowError):
    """A persisted assessment state or prerequisite denied stage dispatch."""


class RedStageExecutionError(RedTeamFlowError):
    """A worker raised or returned data outside its typed stage contract."""


class RedStageCancelled(RedTeamFlowError):
    """A durable stop request cancelled stage dispatch or its remaining work."""


_RED_STAGE_ORDER = (
    "reconnaissance",
    "planning",
    "execution",
    "verification",
)


class RedStageCoordinator:
    """Model-free coordinator over durable Red v1 stage contracts.

    Workers own their stage artifacts. This class owns only dependency checks,
    dispatch, and atomic stage-transition/event persistence.
    """

    def __init__(
        self,
        *,
        journal: RedEvidenceStore,
        workers: Mapping[str, Callable[[RedWork], RedWorkResult]],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        event_id_factory: Callable[[], str] = lambda: f"event-{uuid4().hex}",
    ) -> None:
        if set(workers) != set(_RED_STAGE_ORDER):
            raise ValueError("coordinator requires exactly the four Red stage workers")
        self.journal = journal
        self.workers = dict(workers)
        self.clock = clock
        self.event_id_factory = event_id_factory

    def run_manual(
        self,
        task: RedWork,
        *,
        cancellation_requested: Callable[[], bool] = lambda: False,
    ) -> RedWorkResult:
        self._require_mode(task, "manual")
        return self._run_stage(task, cancellation_requested)

    def run_autonomous(
        self,
        tasks: Sequence[RedWork],
        *,
        cancellation_requested: Callable[[], bool] = lambda: False,
    ) -> tuple[RedWorkResult, ...]:
        work = tuple(tasks)
        if not work:
            raise ValueError("autonomous dispatch requires at least one stage task")
        if any(task.scope != work[0].scope for task in work):
            raise RedStageBlocked("autonomous tasks must share one authorized scope")
        positions = [_RED_STAGE_ORDER.index(task.stage) for task in work]
        if positions != sorted(set(positions)):
            raise RedStageBlocked("autonomous tasks must follow dependency order")
        self._require_mode(work[0], "autonomous")
        results = []
        for task in work:
            result = self._run_stage(task, cancellation_requested)
            results.append(result)
            if result.status != RedWorkerStatus.SUCCEEDED:
                break
        return tuple(results)

    def _require_mode(self, task: RedWork, expected: str) -> None:
        snapshot, authorization = self.journal.store.load(task.scope.assessment_id)
        if snapshot.assessment.scope != task.scope or authorization.scope != task.scope:
            raise RedStageBlocked("task scope differs from persisted authorization")
        if snapshot.assessment.mode != expected:
            raise RedStageBlocked(f"assessment is not in {expected} mode")
        if snapshot.assessment.status != AssessmentState.RUNNING:
            raise RedStageBlocked("assessment is not running")

    def validate_for_queue(self, task: RedWork, expected_mode: str) -> None:
        """Validate one command without mutating stage or queue state."""
        snapshot, authorization = self.journal.store.load(task.scope.assessment_id)
        if snapshot.assessment.scope != task.scope or authorization.scope != task.scope:
            raise RedStageBlocked("task scope differs from persisted authorization")
        if snapshot.assessment.mode != expected_mode:
            raise RedStageBlocked(f"assessment is not in {expected_mode} mode")
        if snapshot.assessment.status not in {
            AssessmentState.QUEUED, AssessmentState.RUNNING,
        }:
            raise RedStageBlocked("assessment is not dispatchable")
        current = next(
            (item for item in snapshot.stages if item.stage == task.stage), None
        )
        if current is not None and current.status in {
            StageState.RUNNING, StageState.QUEUED,
        }:
            raise RedStageBlocked(f"{task.stage} already has active work")
        denial = self._prerequisite_denial(task)
        if denial is not None:
            raise RedStageBlocked(denial)

    def _run_stage(
        self,
        task: RedWork,
        cancellation_requested: Callable[[], bool],
    ) -> RedWorkResult:
        snapshot, authorization = self.journal.store.load(task.scope.assessment_id)
        if authorization.scope != task.scope or snapshot.assessment.scope != task.scope:
            raise RedStageBlocked("task scope differs from persisted authorization")
        if snapshot.assessment.status != AssessmentState.RUNNING:
            raise RedStageBlocked("assessment is not running")
        current = next(
            (item for item in snapshot.stages if item.stage == task.stage), None
        )
        state = current.status if current is not None else StageState.NOT_STARTED
        if state == StageState.RUNNING:
            raise RedStageBlocked(
                f"{task.stage} has an interrupted running operation requiring recovery"
            )
        plan_version = self._task_plan_version(task)
        if state not in {StageState.READY, StageState.QUEUED}:
            self._transition(
                task, state, StageState.READY, "before_worker", plan_version,
            )
            state = StageState.READY

        reason = self._prerequisite_denial(task)
        if reason is not None:
            self._transition(
                task, state, StageState.BLOCKED, "before_worker", plan_version,
            )
            raise RedStageBlocked(reason)

        if state == StageState.READY:
            self._transition(
                task, state, StageState.QUEUED, "before_worker", plan_version,
            )
            state = StageState.QUEUED
        self._transition(
            task, state, StageState.RUNNING, "before_worker", plan_version,
        )
        if cancellation_requested():
            self._transition(
                task, StageState.RUNNING, StageState.CANCELLED,
                "after_worker", plan_version,
            )
            raise RedStageCancelled(f"{task.stage} cancelled before worker dispatch")
        try:
            result = validate_worker_result(task, self.workers[task.stage](task))
        except Exception as exc:
            if cancellation_requested():
                self._transition(
                    task, StageState.RUNNING, StageState.CANCELLED,
                    "after_worker", plan_version,
                )
                raise RedStageCancelled(f"{task.stage} cancelled in flight") from exc
            self._transition(
                task,
                StageState.RUNNING,
                StageState.FAILED,
                "after_worker",
                plan_version,
            )
            raise RedStageExecutionError(f"{task.stage} worker failed") from exc

        if cancellation_requested():
            self._transition(
                task, StageState.RUNNING, StageState.CANCELLED,
                "after_worker", plan_version,
            )
            raise RedStageCancelled(f"{task.stage} cancelled in flight")

        final_state = StageState(result.status.value)
        final_plan = self._result_plan_version(task, result)
        if result.status == RedWorkerStatus.SUCCEEDED:
            denial = self._result_denial(task, result)
            if denial is not None:
                self._transition(
                    task,
                    StageState.RUNNING,
                    StageState.FAILED,
                    "after_worker",
                    plan_version,
                )
                raise RedStageExecutionError(denial)
        self._transition(
            task,
            StageState.RUNNING,
            final_state,
            "after_worker",
            final_plan,
        )
        return result

    def _prerequisite_denial(self, task: RedWork) -> str | None:
        snapshot, _ = self.journal.store.load(task.scope.assessment_id)
        stage_states = {item.stage: item.status for item in snapshot.stages}
        position = _RED_STAGE_ORDER.index(task.stage)
        for required in _RED_STAGE_ORDER[:position]:
            if stage_states.get(required) != StageState.SUCCEEDED:
                return f"{task.stage} requires succeeded {required}"

        if isinstance(task, PlanningWork):
            surface = snapshot.surfaces[-1] if snapshot.surfaces else None
            candidates = {item.candidate_id: item for item in snapshot.candidates}
            canonical = (
                tuple(candidates.get(candidate_id) for candidate_id in surface.candidate_ids)
                if surface is not None
                else ()
            )
            if (
                surface is None
                or surface.surface_revision != task.surface_revision
                or any(item is None for item in canonical)
                or tuple(sorted(canonical, key=lambda item: item.candidate_id))
                != tuple(sorted(task.candidates, key=lambda item: item.candidate_id))
            ):
                return "planning requires the persisted reconnaissance surface"
        elif isinstance(task, ExecutionWork):
            plan = next(
                (item for item in snapshot.plans if item.plan_version == task.plan_version),
                None,
            )
            operation = next(
                (item for item in snapshot.operations if item.operation_id == task.operation_id),
                None,
            )
            if (
                operation is None
                or plan is None
                or plan.status != "approved"
                or not snapshot.surfaces
                or plan.surface_revision != snapshot.surfaces[-1].surface_revision
                or operation.plan_version != task.plan_version
                or operation.status != "approved"
            ):
                return "execution requires an approved operation on the active plan"
        elif isinstance(task, VerificationWork):
            operation = next(
                (item for item in snapshot.operations if item.operation_id == task.operation_id),
                None,
            )
            receipts = {
                item.receipt_id: item for item in self.journal.list_receipts(task.scope)
            }
            if (
                operation is None
                or operation.plan_version != task.plan_version
                or any(
                    receipt_id not in receipts
                    or receipts[receipt_id].operation_id != task.operation_id
                    for receipt_id in task.receipt_ids
                )
            ):
                return "verification requires persisted receipts for its operation"
        return None

    def _result_denial(self, task: RedWork, result: RedWorkResult) -> str | None:
        snapshot, _ = self.journal.store.load(task.scope.assessment_id)
        if task.stage == "reconnaissance":
            persisted = {item.candidate_id: item for item in snapshot.candidates}
            if any(persisted.get(item.candidate_id) != item for item in result.candidates):
                return "reconnaissance worker did not persist its candidate output"
            surface = snapshot.surfaces[-1] if snapshot.surfaces else None
            if surface is None or set(surface.candidate_ids) != {
                item.candidate_id for item in result.candidates
            }:
                return "reconnaissance worker did not persist its surface output"
        elif task.stage == "planning":
            plan = next(
                (item for item in snapshot.plans if item.plan_version == result.plan_version),
                None,
            )
            operations = {
                item.operation_id: item for item in snapshot.operations
                if item.plan_version == result.plan_version
            }
            if (
                plan is None
                or plan.status != "approved"
                or plan.surface_revision != task.surface_revision
                or set(operations) != set(result.operation_ids)
            ):
                return "planning worker did not persist its plan output"
            current_gap_ids = {
                item.gap_id
                for item in self.journal.list_coverage_gaps(task.scope)
                if item.surface_revision == task.surface_revision
                and item.status.value == "open"
            }
            if current_gap_ids != set(result.coverage_gap_ids):
                return "planning worker did not persist its coverage-gap output"
        elif task.stage == "execution":
            receipts = {
                item.receipt_id: item for item in self.journal.list_receipts(task.scope)
            }
            artifacts = {
                item.receipt_id: item for item in self.journal.list_evidence(task.scope)
            }
            if any(
                receipt_id not in receipts
                or receipts[receipt_id].operation_id != task.operation_id
                or receipts[receipt_id].plan_version != task.plan_version
                or receipt_id not in artifacts
                for receipt_id in result.receipt_ids
            ):
                return "execution worker did not persist its receipt output"
            try:
                for receipt_id in result.receipt_ids:
                    self.journal.read_evidence(
                        task.scope, receipts[receipt_id].evidence_id,
                    )
            except ValueError:
                return "execution worker persisted unreadable evidence"
        elif task.stage == "verification":
            if result.outcome == "not_tested":
                operation = next(
                    (
                        item for item in snapshot.operations
                        if item.operation_id == task.operation_id
                    ),
                    None,
                )
                gaps = self.journal.list_coverage_gaps(task.scope)
                if operation is None or not any(
                    item.candidate_id == operation.candidate_id
                    and item.test_id == operation.test_id
                    and item.reason == "not_tested"
                    and item.status.value == "open"
                    for item in gaps
                ):
                    return "verification worker did not persist its coverage gap"
            else:
                expected = FindingState(result.outcome)
                if not any(
                    item.operation_id == task.operation_id
                    and item.status == expected
                    and item.oracle_id == task.oracle_id
                    and item.evidence_receipt_ids == result.evidence_receipt_ids
                    for item in self.journal.list_findings(task.scope)
                ):
                    return "verification worker did not persist its finding output"
        return None

    def _transition(
        self,
        task: RedWork,
        previous: StageState,
        status: StageState,
        phase: str,
        plan_version: str | None,
    ) -> None:
        occurred_at = self.clock()
        stage = StageDTO(
            scope=task.scope,
            stage=task.stage,
            status=status,
            plan_version=plan_version,
        )
        event = StageTransitionEventDTO(
            scope=task.scope,
            event_id=self.event_id_factory(),
            stage=task.stage,
            previous_status=previous,
            status=status,
            phase=phase,
            occurred_at=occurred_at,
        )
        self.journal.transition_stage(stage, event)

    @staticmethod
    def _task_plan_version(task: RedWork) -> str | None:
        return task.plan_version if isinstance(task, (ExecutionWork, VerificationWork)) else None

    @staticmethod
    def _result_plan_version(task: RedWork, result: RedWorkResult) -> str | None:
        if isinstance(task, PlanningWork):
            return result.plan_version
        return RedStageCoordinator._task_plan_version(task)


class RedQueuedStageRunner:
    """Claim one durable queue lease and dispatch it through the T22 coordinator."""

    def __init__(
        self,
        *,
        queue: RedAssessmentQueue,
        coordinator: RedStageCoordinator,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if queue.store.path.resolve() != coordinator.journal.store.path.resolve():
            raise ValueError("queue and coordinator must share one assessment database")
        self.queue = queue
        self.coordinator = coordinator
        self.clock = clock

    def run_next(
        self, *, worker_id: str, claimed_at: datetime | None = None
    ) -> RedWorkResult | None:
        job = self.queue.claim_next(
            worker_id=worker_id,
            claimed_at=claimed_at or self.clock(),
        )
        if job is None:
            return None
        assert job.worker_id is not None and job.lease_id is not None
        assessment, _ = self.queue.store.load(job.work.scope.assessment_id)
        cancellation_requested = lambda: self.queue.cancellation_requested(
            job_id=job.job_id, lease_id=job.lease_id
        )
        try:
            if assessment.assessment.mode == "manual":
                result = self.coordinator.run_manual(
                    job.work, cancellation_requested=cancellation_requested,
                )
            else:
                result = self.coordinator.run_autonomous(
                    (job.work,), cancellation_requested=cancellation_requested,
                )[0]
        except RedStageCancelled:
            self.queue.finish(
                job_id=job.job_id,
                lease_id=job.lease_id,
                worker_id=job.worker_id,
                status="cancelled",
                finished_at=self.clock(),
            )
            return None
        except Exception:
            self.queue.finish(
                job_id=job.job_id,
                lease_id=job.lease_id,
                worker_id=job.worker_id,
                status="failed",
                finished_at=self.clock(),
            )
            raise
        self.queue.finish(
            job_id=job.job_id,
            lease_id=job.lease_id,
            worker_id=job.worker_id,
            status=(
                "completed"
                if result.status == RedWorkerStatus.SUCCEEDED
                else "failed"
            ),
            finished_at=self.clock(),
        )
        return result
