from __future__ import annotations

from tests.isolated_support import EXEC_ID, configured

"""Offline Gate 2/3 tests: injected Git/Docker and benign local pipe limits."""

import sys
from hashlib import sha256

import pytest

from security_tests.registry import SecurityTestRegistry
from services.isolated_compose_executor import (
    BinaryResult,
    IsolatedDockerExecutor,
    IsolatedExecutionBlocked,
    RealExecutionAdmission,
    load_real_admission,
    run_local_binary,
)


def test_admission_requires_independent_immutable_sha(environment):
    root, _ext, path, pin, _registry = environment
    assert load_real_admission(root, path, sha256(pin.canonical_bytes()).hexdigest()) == pin
    path.write_bytes(pin.canonical_bytes() + b" ")
    with pytest.raises(IsolatedExecutionBlocked, match="digest mismatch"):
        load_real_admission(root, path, sha256(pin.canonical_bytes()).hexdigest())


@pytest.mark.parametrize("scenario", [
    "sqli-login-001", "xss-search-001", "path-traversal-read-001",
])
def test_bounded_registered_flow_from_actual_executor_fixture(environment, scenario, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("real subprocess called"))
    seam, _calls, dispatches, payload = configured(environment, scenario=scenario)
    receipt = seam.run_registered()
    assert receipt.outcome == "baseline_exploit_confirmed"
    assert receipt.observation_sha256 is not None
    assert receipt.model_calls == 0 and receipt.scope == "development_only_not_final_research"
    assert len(dispatches) == 1
    assert dispatches[0][-2:] == ("--run-id", "gate2-run-1")
    assert "compose.isolated.yaml" in " ".join(dispatches[0])
    assert receipt.stdout_sha256 == sha256(payload).hexdigest()
    directory = seam.evidence / receipt.case_id
    assert (directory / "stdout.raw").read_bytes() == payload
    assert (directory / "observation.json").is_file()
    with pytest.raises(IsolatedExecutionBlocked, match="case already exists"):
        seam.run_registered()
    assert len(dispatches) == 1


@pytest.mark.parametrize("fault", [
    "head", "dirty", "context", "daemon", "config", "source_inside",
    "image", "container_id", "privileged", "labels",
    "extra_mount", "cpu", "network_owner", "third_party",
    "volume_owner", "image_owner", "network_binding",
    "config_executor_port", "requested_ports_missing",
    "requested_port_app", "requested_port_executor",
    "effective_port_app", "effective_port_executor", "effective_port_unrelated",
    "effective_ports_missing", "effective_ports_empty_list",
    "effective_ports_null_object",
])
def test_preflight_fail_closed_before_registered_execution(environment, fault):
    seam, _calls, dispatches, _ = configured(environment, fault=fault)
    with pytest.raises(IsolatedExecutionBlocked):
        seam.run_registered()
    assert dispatches == []
    assert not list(seam.evidence.iterdir())


def test_host_source_tamper_rejected_without_execution(environment):
    seam, _calls, dispatches, _ = configured(environment)
    (seam.root / "services/controlled_executor.py").write_text("tampered")
    with pytest.raises(IsolatedExecutionBlocked, match="source hash drift"):
        seam.run_registered()
    assert dispatches == []


@pytest.mark.parametrize("response,expected", [
    (BinaryResult(5, b"not JSON", b"docker failed"), "executor_failed"),
    (BinaryResult(-1, b"partial", b"", True), "inconclusive"),
    (BinaryResult(0, b"x" * 65537, b""), "executor_failed"),
    (BinaryResult(0, b'{"run_id":"wrong"}', b""), "provenance_failed"),
])
def test_failed_incomplete_oversized_and_forged_outputs_never_pass(
    environment, response, expected,
):
    seam, _calls, dispatches, _ = configured(environment, process=response)
    receipt = seam.run_registered()
    assert receipt.outcome == expected
    assert receipt.observation_sha256 is None
    assert len(dispatches) == 1


def test_no_evidence_inside_source_and_no_missing_pin(environment):
    root, external, path, pin, registry = environment
    with pytest.raises(IsolatedExecutionBlocked):
        IsolatedDockerExecutor(
            source_root=root, evidence_root=root, admission_path=path,
            admission_sha256=sha256(pin.canonical_bytes()).hexdigest(),
            registry=registry, implementations=SecurityTestRegistry.default())
    with pytest.raises(IsolatedExecutionBlocked):
        IsolatedDockerExecutor(
            source_root=root, evidence_root=external / "evidence", admission_path=path,
            admission_sha256="0" * 64,
            registry=registry, implementations=SecurityTestRegistry.default())


def test_post_dispatch_daemon_drift_invalidates_semantics_and_preserves_bytes(environment):
    seam, _calls, dispatches, payload = configured(environment)
    original = seam.runner
    dispatched = False

    def injected(argv, cwd):
        nonlocal dispatched
        if "infrastructure.executor.run_verification_test" in argv:
            dispatched = True
        if dispatched and argv[-3:] == ("info", "--format", "{{json .}}"):
            return BinaryResult(0, b'{"ID":"different-after-dispatch"}', b"")
        return original(argv, cwd)

    seam.runner = injected
    receipt = seam.run_registered()
    assert receipt.outcome == "provenance_failed"
    assert receipt.observation_sha256 is None
    assert len(dispatches) == 1
    assert (seam.evidence / receipt.case_id / "stdout.raw").read_bytes() == payload
    with pytest.raises(IsolatedExecutionBlocked):
        seam.run_registered()
    assert len(dispatches) == 1


def test_bounded_local_binary_exact_raw_bytes_and_no_shell(tmp_path):
    # Harmless Python-only local subprocess. Never a Docker or registered test.
    payload = run_local_binary(
        (sys.executable, "-c",
         ("import sys; sys.stdout.buffer.write(b'\\r\\nabc'); "
          "sys.stderr.buffer.write(b'\\x00z')")), tmp_path,
    )
    assert payload == BinaryResult(0, bytes([13, 10]) + b"abc", bytes([0]) + b"z")


def test_bounded_local_binary_rejects_unlimited_pipe_output(tmp_path):
    # stdout alone cannot grow past the live read cap before being rejected.
    with pytest.raises(IsolatedExecutionBlocked, match="hard limit"):
        run_local_binary(
            (sys.executable, "-c",
             ("import sys; sys.stdout.buffer.write(b'X' * 200000); "
              "sys.stdout.buffer.flush()")), tmp_path,
        )


def test_evidence_directory_replacement_fails_without_dispatch(environment):
    seam, _calls, dispatches, _ = configured(environment)
    outside = seam.evidence.parent / "relocated"
    seam.evidence.rename(outside)
    seam.evidence.symlink_to(outside, target_is_directory=True)
    with pytest.raises(IsolatedExecutionBlocked, match="evidence parent changed"):
        seam.run_registered()
    assert dispatches == []


@pytest.mark.parametrize("value", [
    {"schema_version": "isolated-registered-live-admission-v1"},
    {"allow_single_registered_execution": False},
    {"final_evaluation": True},
    {"attempt_number": 2},
    {"app_container_id": EXEC_ID},
])
def test_real_admission_does_not_expand_authorization(environment, value):
    from pydantic import ValidationError

    pin = environment[3]
    with pytest.raises(ValidationError):
        RealExecutionAdmission.model_validate({**pin.model_dump(), **value})
