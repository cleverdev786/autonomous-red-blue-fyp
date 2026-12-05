from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256

import pytest
from sqlalchemy import text

from agents.blue.contracts import SourceSite, SQLAlchemyBindingRegressionSpec
from agents.blue.patch_generation import render_binding_regression
from services.blue.candidate_repository import GeneratedTestDigest, StagedCandidate
from tests.test_blue_verification import candidate as candidate  # noqa: PLC0414
from verification.blue_driver_binding import BindingObservation, BindingRuntime, check_binding_pair

VALUES = ("Sample label", "Sample digest")
BINDINGS = {"mars_value_1": VALUES[0], "mars_value_2": VALUES[1]}
BOUND = text("SELECT value FROM sample WHERE label = :mars_value_1 AND token = :mars_value_2")
# An ordinary lookup fixture with no executable input and no database connection.
INLINE = text("SELECT value FROM sample WHERE label = 'Sample label' AND token = 'Sample digest'")


@pytest.fixture
def pair(candidate, tmp_path):
    spec = SQLAlchemyBindingRegressionSpec(
        template="sqlalchemy-driver-binding-v1",
        analysis_sha256="b" * 64,
        site=SourceSite(
            path="sample.py", function="lookup", start_line=1, end_line=2, file_sha256="c" * 64
        ),
        expected_values=VALUES,
    )
    path, artifact = render_binding_regression(spec)
    (tmp_path / path).parent.mkdir()
    (tmp_path / path).write_bytes(artifact)
    delta = replace(
        candidate, generated_tests=(GeneratedTestDigest(path, sha256(artifact).hexdigest()),)
    )
    staged = StagedCandidate(tmp_path, delta, lambda: nullcontext(tmp_path))
    base = BindingRuntime(
        delta.baseline.container_id, delta.baseline.image_id, delta.base_tree, "base start"
    )
    patched = BindingRuntime("d" * 64, delta.baseline.image_id, delta.tree, "candidate start")
    return staged, spec, base, patched


@pytest.mark.parametrize(
    ("fault", "expected"),
    [
        ("none", BindingObservation.EXPECTED_BINDINGS),
        ("missing", BindingObservation.INCONCLUSIVE),
        ("forged_output", BindingObservation.INCONCLUSIVE),
        ("forged_call", BindingObservation.INCONCLUSIVE),
        ("duplicate", BindingObservation.INCONCLUSIVE),
        ("timeout_after_call", BindingObservation.INCONCLUSIVE),
        ("identity_drift", BindingObservation.INCONCLUSIVE),
        ("container_restart", BindingObservation.INCONCLUSIVE),
        ("wrong_values", BindingObservation.UNEXPECTED_BINDINGS),
        ("prebound", BindingObservation.UNEXPECTED_BINDINGS),
    ],
)
def test_protected_pair_derives_results_from_scoped_driver_calls(pair, fault, expected):
    staged, spec, base, patched = pair
    probes = []

    def inspect(container_id):
        if container_id == base.container_id:
            return base
        if fault == "identity_drift" and patched in probes:
            return replace(patched, source_tree="e" * 40)
        if fault == "container_restart" and patched in probes:
            return replace(patched, started_at="later start")
        return patched

    def observe(runtime, approved_spec, record_call):
        assert approved_spec == spec
        probes.append(runtime)
        if runtime == base:
            record_call(INLINE, None)
        elif fault == "forged_call":
            record_call({"compiled": True, "status": "pass"}, BINDINGS)
        elif fault == "duplicate":
            record_call(BOUND, BINDINGS)
            record_call(BOUND, BINDINGS)
        elif fault == "wrong_values":
            record_call(BOUND, dict.fromkeys(BINDINGS, "Other value"))
        elif fault == "prebound":
            record_call(BOUND.bindparams(**BINDINGS), BINDINGS)
        elif fault not in {"missing", "forged_output"}:
            record_call(BOUND, BINDINGS)
            if fault == "timeout_after_call":
                raise TimeoutError
        if fault == "forged_output":
            return {"status": "pass", "bindings": BINDINGS}
        return None

    result = check_binding_pair(
        staged, staged.delta, spec, base, patched, inspect=inspect, observe=observe
    )
    assert result.baseline is BindingObservation.INLINED_VALUES
    assert result.candidate is expected
    assert result.matches_expected_pair is (fault == "none")


@pytest.mark.parametrize("fault", ["wrong_tree", "same_runtime", "wrong_spec", "artifact_changed"])
def test_unbound_pair_never_collects_driver_calls(pair, fault):
    staged, spec, base, patched = pair
    if fault == "wrong_tree":
        patched = replace(patched, source_tree="e" * 40)
    elif fault == "same_runtime":
        patched = replace(patched, container_id=staged.delta.baseline.container_id)
    elif fault == "wrong_spec":
        spec = spec.model_copy(update={"expected_values": ("Other label", VALUES[1])})
    else:
        [artifact] = staged.delta.generated_tests
        (staged.path / artifact.path).write_bytes(b"# forged artifact")

    def unexpected(*_):
        pytest.fail("unbound pair reached runtime inspection or collection")

    result = check_binding_pair(
        staged, staged.delta, spec, base, patched, inspect=unexpected, observe=unexpected
    )
    assert not result.matches_expected_pair
    assert result.baseline is result.candidate is BindingObservation.INCONCLUSIVE
