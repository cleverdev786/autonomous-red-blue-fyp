"""Record and bind protected confirmation provenance for one eligible Red finding."""

from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256
from typing import Literal
from uuid import UUID

from agents.blue.contracts import ConfirmedRouteFinding, Route
from schemas.common import VulnerabilityClass
from schemas.red_team import RedScopeReference
from schemas.red_team_state import AssessmentState, FindingState
from services.blue.baseline_records import (
    BaselineRecord,
    ConfirmationBinding,
    ConfirmationObservation,
    ProtectedBaselines,
)
from services.blue.source_snapshot import SnapshotBlocked
from services.red_assessment_store import StoreConflict
from services.red_evidence_store import EvidenceDenied, RedEvidenceStore
from services.target_registry import TargetRegistry

_TEST_ID = "sqli-login-bypass-001"
_INPUT = "username"
_Authorize = Callable[
    [
        Literal["record_observation", "bind_confirmation", "read_confirmation"],
        BaselineRecord,
        RedScopeReference,
        str,
    ],
    None,
]


class ProtectedConfirmation:
    """One Store case using read-only Red evidence and the existing Blue protected store."""

    def __init__(
        self,
        baselines: ProtectedBaselines,
        journal: RedEvidenceStore,
        registry: TargetRegistry,
        scope_id: UUID,
        *,
        authorize: _Authorize,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        if not journal.store.read_only:
            raise ValueError("confirmation requires read-only Red evidence")
        self._baselines = baselines
        self._journal = journal
        self._registry = registry
        self._scope_id = scope_id
        self._authorize = authorize
        self._clock = clock

    def record_observation(
        self,
        confirmation_id: UUID,
        origin: RedScopeReference,
        finding_id: str,
        observed: ConfirmationObservation,
    ) -> None:
        """Publish provenance supplied by the trusted collector under a separate grant."""
        baseline = self._baselines.get(self._scope_id, confirmation_id)
        if baseline is None:
            raise SnapshotBlocked("fresh_baseline_confirmation_required")
        self._authorize("record_observation", baseline, origin, finding_id)
        self._check_observation(baseline, origin, observed)
        self._validate_evidence(baseline, origin, finding_id, observed)
        self._authorize("record_observation", baseline, origin, finding_id)
        self._check_freshness(baseline, observed)
        self._baselines._put_observation(baseline, observed)

    def bind(
        self, confirmation_id: UUID, origin: RedScopeReference, finding_id: str
    ) -> ConfirmedRouteFinding:
        baseline = self._baselines.get(self._scope_id, confirmation_id)
        if baseline is None:
            raise SnapshotBlocked("fresh_baseline_confirmation_required")
        self._authorize("bind_confirmation", baseline, origin, finding_id)
        observed = self._baselines.get_observation(baseline)
        if observed is None:
            raise SnapshotBlocked("confirmation_observation_missing")
        self._check_observation(baseline, origin, observed)

        binding = self._validate_evidence(baseline, origin, finding_id, observed)
        self._authorize("bind_confirmation", baseline, origin, finding_id)
        self._check_freshness(baseline, observed)
        if self._baselines.get_observation(baseline) != observed:
            raise SnapshotBlocked("confirmation_observation_mismatch")
        self._baselines.put_confirmation(baseline, binding)
        return binding.finding

    def read_confirmed(
        self, confirmation_id: UUID, scope_id: UUID, finding_id: str
    ) -> ConfirmedRouteFinding | None:
        """Resolve one protected finding for the analysis reader's pinned confirmation ID."""
        if scope_id != self._scope_id:
            raise SnapshotBlocked("confirmation_scope_mismatch")
        baseline = self._baselines.get(scope_id, confirmation_id)
        binding = self._baselines.get_confirmation(baseline) if baseline else None
        if binding is None or binding.finding.finding_id != finding_id:
            return None
        self._authorize("read_confirmation", baseline, binding.origin, finding_id)
        self._check_freshness(baseline, binding)
        observed = self._baselines.get_observation(baseline)
        if observed is None or observed.sha256 != binding.observation_sha256:
            raise SnapshotBlocked("confirmation_observation_mismatch")
        return binding.finding

    def _check_observation(
        self, baseline: BaselineRecord, origin: RedScopeReference, observed: ConfirmationObservation
    ) -> None:
        if observed.origin != origin or observed.before != baseline or observed.after != baseline:
            raise SnapshotBlocked("confirmation_observation_mismatch")
        self._check_freshness(baseline, observed)

    def _check_freshness(
        self, baseline: BaselineRecord, window: ConfirmationObservation | ConfirmationBinding
    ) -> None:
        try:
            started_at = datetime.fromisoformat(baseline.started_at)
            current = self._clock()
            if (
                all(
                    value.utcoffset() is not None
                    for value in (
                        started_at,
                        window.observed_from,
                        window.observed_through,
                        current,
                        window.expires_at,
                    )
                )
                and started_at
                <= window.observed_from
                <= window.observed_through
                <= current
                < window.expires_at
            ):
                return
        except (AttributeError, TypeError, ValueError):
            pass
        raise SnapshotBlocked("confirmation_observation_stale")

    def _validate_evidence(
        self,
        baseline: BaselineRecord,
        origin: RedScopeReference,
        finding_id: str,
        observed: ConfirmationObservation,
    ) -> ConfirmationBinding:
        test = self._registry.get_security_test(_TEST_ID)
        target = self._registry.get_target(test.target_id)
        endpoint = self._registry.get_endpoint(test.target_id, test.endpoint_id)
        if (
            origin.target_id != baseline.identity.target_id
            or origin.target_id != test.target_id
            or origin.target_fingerprint != sha256(target.model_dump_json().encode()).hexdigest()
            or test.vulnerability_class != VulnerabilityClass.SQL_INJECTION
            or _INPUT not in test.allowed_parameter_names
        ):
            raise SnapshotBlocked("confirmation_scope_mismatch")

        journal = self._journal
        try:
            snapshot, red_authorization = journal.store.load(origin.assessment_id)
        except StoreConflict:
            raise SnapshotBlocked("confirmation_assessment_ineligible") from None
        if (
            snapshot.assessment.scope != origin
            or snapshot.assessment.status
            not in {
                AssessmentState.COMPLETED,
                AssessmentState.COMPLETED_WITH_LIMITATIONS,
            }
            or red_authorization.scope != origin
            or test.method not in red_authorization.allowed_methods
            or test.vulnerability_class not in red_authorization.allowed_classes
        ):
            raise SnapshotBlocked("confirmation_assessment_ineligible")

        finding = next(
            (item for item in journal.list_findings(origin) if item.finding_id == finding_id), None
        )
        if (
            finding is None
            or finding.scope != origin
            or finding.status != FindingState.CONFIRMED
            or finding.oracle_id != test.success_evidence_rule_id
            or finding.category != test.vulnerability_class.value
            or finding.route != endpoint.path
            or not any(
                handoff.scope == origin and handoff.finding_id == finding_id
                for handoff in journal.list_pending_handoffs(origin)
            )
        ):
            raise SnapshotBlocked("confirmation_finding_ineligible")
        if len(finding.evidence_receipt_ids) != 1:
            raise SnapshotBlocked("confirmation_receipt_mismatch")
        [receipt_id] = finding.evidence_receipt_ids
        receipt = next(
            (item for item in journal.list_receipts(origin) if item.receipt_id == receipt_id), None
        )
        operation = next(
            (item for item in snapshot.operations if item.operation_id == finding.operation_id),
            None,
        )
        if (
            receipt is None
            or receipt.scope != origin
            or receipt.source != "controlled_http"
            or receipt.status != "completed"
            or receipt.request_count == 0
            or not any(
                item.endpoint_id == test.endpoint_id and item.method == test.method
                for item in receipt.exchanges
            )
            or receipt.target_revision != origin.target_fingerprint
            or receipt.test_id != test.test_id
            or receipt.operation_id != finding.operation_id
            or receipt.evidence_id != finding.evidence_id
            or operation is None
            or operation.status != "completed"
            or operation.test_id != test.test_id
            or operation.plan_version != receipt.plan_version
            or sha256(receipt.model_dump_json().encode()).hexdigest() != observed.receipt_sha256
        ):
            raise SnapshotBlocked("confirmation_receipt_mismatch")
        if not (observed.observed_from <= receipt.recorded_at <= observed.observed_through):
            raise SnapshotBlocked("confirmation_observation_stale")

        artifact = next(
            (
                item
                for item in journal.list_evidence(origin)
                if item.evidence_id == receipt.evidence_id
            ),
            None,
        )
        if (
            artifact is None
            or artifact.scope != origin
            or artifact.receipt_id != receipt_id
            or artifact.operation_id != receipt.operation_id
            or artifact.sha256 != observed.artifact_sha256
        ):
            raise SnapshotBlocked("confirmation_artifact_mismatch")
        try:
            content = journal.read_evidence(origin, artifact.evidence_id)
        except EvidenceDenied:
            raise SnapshotBlocked("confirmation_artifact_mismatch") from None
        if sha256(content).hexdigest() != artifact.sha256:
            raise SnapshotBlocked("confirmation_artifact_mismatch")

        return ConfirmationBinding(
            finding=ConfirmedRouteFinding(
                finding_id=finding_id,
                receipt_id=receipt_id,
                confirmation_id=baseline.confirmation_id,
                scope_id=baseline.scope_id,
                baseline=baseline.identity,
                status="confirmed",
                family=test.vulnerability_class,
                route=Route(method=test.method.value, path=endpoint.path, input_name=_INPUT),
            ),
            origin=origin,
            baseline_started_at=baseline.started_at,
            receipt_sha256=observed.receipt_sha256,
            artifact_sha256=observed.artifact_sha256,
            observation_sha256=observed.sha256,
            observed_from=observed.observed_from,
            observed_through=observed.observed_through,
            expires_at=observed.expires_at,
        )
