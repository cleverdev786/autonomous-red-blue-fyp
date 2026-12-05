"""Protected observations of benign driver calls. This module issues no gate verdicts."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.sql.elements import TextClause

from agents.blue.contracts import SQLAlchemyBindingRegressionSpec
from agents.blue.patch_generation import render_binding_regression
from infrastructure.blue.candidate_executor import candidate_source_mount
from orchestrator.blue_policy import CandidateDenied
from services.blue.candidate_repository import CandidateDelta, GeneratedTestDigest, StagedCandidate


@dataclass(frozen=True, slots=True)
class BindingRuntime:
    """Launcher identity with a source tree verified from the actual mounted files."""

    container_id: str
    image_id: str
    source_tree: str
    started_at: str


class BindingObservation(StrEnum):
    INLINED_VALUES = "inlined_values"
    EXPECTED_BINDINGS = "expected_bindings"
    UNEXPECTED_BINDINGS = "unexpected_bindings"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True, slots=True)
class BindingPairResult:
    baseline: BindingObservation
    candidate: BindingObservation

    @property
    def matches_expected_pair(self) -> bool:
        return (
            self.baseline is BindingObservation.INLINED_VALUES
            and self.candidate is BindingObservation.EXPECTED_BINDINGS
        )


_InspectRuntime = Callable[[str], BindingRuntime]
_RecordCall = Callable[[object, object], None]
_ObserveCall = Callable[[BindingRuntime, SQLAlchemyBindingRegressionSpec, _RecordCall], object]
_INCONCLUSIVE = BindingPairResult(BindingObservation.INCONCLUSIVE, BindingObservation.INCONCLUSIVE)


def check_binding_pair(
    staged: StagedCandidate,
    delta: CandidateDelta,
    spec: SQLAlchemyBindingRegressionSpec,
    baseline_runtime: BindingRuntime,
    candidate_runtime: BindingRuntime,
    *,
    inspect: _InspectRuntime,
    observe: _ObserveCall,
) -> BindingPairResult:
    """Compare observations from a trusted launcher and protected driver-call hook.

    The runtime identities must come from the trusted launch and confirmation records.
    Inspect must revalidate the pinned runtime, actual source mount, and isolation.
    Observe must synchronously capture the one call at the approved site through
    protected instrumentation in a clean, bounded run. Its return value is ignored.
    The callback and hook belong to the verifier's trust domain and must never
    forward candidate logs, stdout, or verdicts into the capture channel.
    """
    if (
        type(baseline_runtime) is not BindingRuntime
        or baseline_runtime.container_id != delta.baseline.container_id
        or baseline_runtime.image_id != delta.baseline.image_id
        or baseline_runtime.source_tree != delta.base_tree
        or type(candidate_runtime) is not BindingRuntime
        or type(candidate_runtime.container_id) is not str
        or not re.fullmatch(r"[a-f0-9]{64}", candidate_runtime.container_id)
        or candidate_runtime.container_id == baseline_runtime.container_id
        or candidate_runtime.image_id != baseline_runtime.image_id
        or candidate_runtime.source_tree != delta.tree
        or not baseline_runtime.started_at
        or not candidate_runtime.started_at
    ):
        return _INCONCLUSIVE
    try:
        spec = SQLAlchemyBindingRegressionSpec.model_validate(spec)
        if spec.expected_values[0] == spec.expected_values[1]:
            return _INCONCLUSIVE
        path, artifact = render_binding_regression(spec)
        if delta.generated_tests != (GeneratedTestDigest(path, sha256(artifact).hexdigest()),):
            return _INCONCLUSIVE
        with candidate_source_mount(staged, delta) as mount:
            with (Path(mount["source"]) / path).open("rb") as exported:
                if exported.read(len(artifact) + 1) != artifact:
                    return _INCONCLUSIVE
            return BindingPairResult(
                _collect(baseline_runtime, spec, inspect, observe),
                _collect(candidate_runtime, spec, inspect, observe),
            )
    except (CandidateDenied, OSError, ValidationError):
        return _INCONCLUSIVE


def _collect(
    runtime: BindingRuntime,
    spec: SQLAlchemyBindingRegressionSpec,
    inspect: _InspectRuntime,
    observe: _ObserveCall,
) -> BindingObservation:
    observation = None

    def record_call(statement: object, parameters: object) -> None:
        nonlocal observation
        if observation is not None:
            observation = BindingObservation.INCONCLUSIVE
        else:
            observation = _classify_call(statement, parameters, spec.expected_values)

    try:
        before = inspect(runtime.container_id)
        if type(before) is not BindingRuntime or before != runtime:
            return BindingObservation.INCONCLUSIVE
        observe(runtime, spec, record_call)
        after = inspect(runtime.container_id)
        if type(after) is BindingRuntime and after == runtime and observation is not None:
            return observation
    except Exception:  # noqa: BLE001 - failed inspection or capture cannot establish an observation
        return BindingObservation.INCONCLUSIVE
    return BindingObservation.INCONCLUSIVE


def _classify_call(
    statement: object, parameters: object, values: tuple[str, str]
) -> BindingObservation:
    if type(statement) is not TextClause or len(statement.text) > 4096:
        return BindingObservation.INCONCLUSIVE
    if parameters is not None and (
        type(parameters) is not dict
        or len(parameters) > 2
        or any(type(key) is not str or type(value) is not str for key, value in parameters.items())
    ):
        return BindingObservation.INCONCLUSIVE
    compiled = statement.compile().params
    literals = tuple(repr(value) in statement.text for value in values)
    if not compiled and parameters is None and all(literals):
        return BindingObservation.INLINED_VALUES
    expected = {"mars_value_1": values[0], "mars_value_2": values[1]}
    if compiled == dict.fromkeys(expected) and parameters == expected and not any(literals):
        return BindingObservation.EXPECTED_BINDINGS
    return BindingObservation.UNEXPECTED_BINDINGS
