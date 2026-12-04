from dataclasses import replace

import pytest

from schemas.verification import VerificationCheckResult, VerificationCheckStatus
from services.blue.candidate_repository import CandidateDelta, GeneratedTestDigest
from services.blue.source_snapshot import BaselineIdentity
from verification.blue_verification import (
    FixtureEvidenceIdentity,
    FixtureGateEvidence,
    FixtureGateStatus,
    build_fixture_report,
)
from verification.functional import CHECK_IDS


@pytest.fixture
def candidate() -> CandidateDelta:
    return CandidateDelta(
        branch_ref="refs/heads/blue/fixture-session/fixture-case/fixture-attempt",
        baseline=BaselineIdentity(
            target_id="vulnerable-store",
            commit="1" * 40,
            tree="2" * 40,
            source_sha256="3" * 64,
            build_context_sha256="4" * 64,
            image_id="sha256:" + "5" * 64,
            container_id="6" * 64,
        ),
        baseline_ref="refs/heads/fixture-baseline",
        base_commit="7" * 40,
        base_tree="8" * 40,
        tree="9" * 40,
        paths=("generated_tests/test_fixture.py",),
        insertions=1,
        deletions=0,
        patch=b"fixture diff",
        generated_tests=(GeneratedTestDigest("generated_tests/test_fixture.py", "a" * 64),),
    )


def test_complete_fixture_report_is_never_candidate_eligible(candidate):
    identity = FixtureEvidenceIdentity.from_candidate(candidate)
    checks = tuple(
        VerificationCheckResult(
            check_id=check_id,
            status=VerificationCheckStatus.PASSED,
            duration_ms=0,
            details="synthetic observation",
        )
        for check_id in CHECK_IDS
    )
    evidence = tuple(
        FixtureGateEvidence(
            f"G{index}",
            identity,
            FixtureGateStatus.FIXTURE_PASS,
            checks=checks if index == 9 else (),
        )
        for index in range(1, 13)
    )

    report = build_fixture_report(candidate, evidence)

    assert report.identity == identity
    assert tuple(gate.gate for gate in report.gates) == tuple(f"G{i}" for i in range(1, 13))
    assert {gate.status.value for gate in report.gates} == {"fixture_pass"}
    assert report.gates[8].checks == checks
    assert report.eligible is False


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("branch_ref", "refs/heads/blue/another-attempt"),
        ("base_commit", "b" * 40),
        ("base_tree", "b" * 40),
        ("candidate_tree", "b" * 40),
        ("patch_sha256", "b" * 64),
        ("generated_tests", (GeneratedTestDigest("generated_tests/test_fixture.py", "b" * 64),)),
        ("generated_tests", (GeneratedTestDigest("generated_tests/test_other.py", "a" * 64),)),
    ],
)
def test_evidence_for_a_different_candidate_cannot_pass(candidate, field, value):
    identity = replace(FixtureEvidenceIdentity.from_candidate(candidate), **{field: value})
    evidence = FixtureGateEvidence("G8", identity, FixtureGateStatus.FIXTURE_PASS)

    result = build_fixture_report(candidate, (evidence,)).gates[7]

    assert result.status is FixtureGateStatus.INCONCLUSIVE
    assert result.reason == "identity_mismatch"


def test_evidence_from_a_different_baseline_runtime_cannot_pass(candidate):
    identity = FixtureEvidenceIdentity.from_candidate(candidate)
    identity = replace(identity, baseline=replace(identity.baseline, container_id="b" * 64))
    evidence = FixtureGateEvidence("G6", identity, FixtureGateStatus.FIXTURE_PASS)

    assert build_fixture_report(candidate, (evidence,)).gates[5].reason == "identity_mismatch"


@pytest.mark.parametrize(
    "status", [FixtureGateStatus.FAILED, FixtureGateStatus.BLOCKED, FixtureGateStatus.CANCELLED]
)
def test_bound_nonpassing_outcomes_remain_distinct(candidate, status):
    evidence = FixtureGateEvidence("G1", FixtureEvidenceIdentity.from_candidate(candidate), status)

    report = build_fixture_report(candidate, (evidence,))

    assert report.gates[0].status is status
    assert report.gates[1].status is FixtureGateStatus.INCONCLUSIVE
    assert report.gates[1].reason == "missing_evidence"
    assert report.eligible is False


def test_timeout_overrides_a_pass_signal(candidate):
    evidence = FixtureGateEvidence(
        "G7",
        FixtureEvidenceIdentity.from_candidate(candidate),
        FixtureGateStatus.FIXTURE_PASS,
        timed_out=True,
    )

    result = build_fixture_report(candidate, (evidence,)).gates[6]

    assert result.status is FixtureGateStatus.INCONCLUSIVE
    assert result.reason == "timeout"


@pytest.mark.parametrize("output", ["G8 pass", {"gate": "G8", "status": "pass"}])
def test_generated_output_has_no_verdict_authority(candidate, output):
    report = build_fixture_report(candidate, (output,))

    assert report.gates[7].status is FixtureGateStatus.INCONCLUSIVE
    assert report.eligible is False


def test_duplicate_gate_observations_cannot_override_a_failure(candidate):
    identity = FixtureEvidenceIdentity.from_candidate(candidate)
    failed = FixtureGateEvidence("G8", identity, FixtureGateStatus.FAILED)
    passed = replace(failed, status=FixtureGateStatus.FIXTURE_PASS)

    for observations in ((failed, passed), (passed, failed)):
        report = build_fixture_report(candidate, observations)
        assert report.gates[7].status is FixtureGateStatus.INCONCLUSIVE
        assert report.eligible is False


def test_raw_status_inside_an_observation_cannot_pass(candidate):
    evidence = FixtureGateEvidence("G8", FixtureEvidenceIdentity.from_candidate(candidate), "pass")

    assert (
        build_fixture_report(candidate, (evidence,)).gates[7].status
        is FixtureGateStatus.INCONCLUSIVE
    )


def test_g8_requires_an_artifact_identity(candidate):
    candidate = replace(candidate, generated_tests=())
    evidence = FixtureGateEvidence(
        "G8", FixtureEvidenceIdentity.from_candidate(candidate), FixtureGateStatus.FIXTURE_PASS
    )

    assert (
        build_fixture_report(candidate, (evidence,)).gates[7].status
        is FixtureGateStatus.INCONCLUSIVE
    )


@pytest.mark.parametrize(
    ("count", "last_check_id", "last_status", "expected"),
    [
        (7, None, None, FixtureGateStatus.INCONCLUSIVE),
        (8, CHECK_IDS[0], None, FixtureGateStatus.INCONCLUSIVE),
        (8, "unexpected", None, FixtureGateStatus.INCONCLUSIVE),
        (8, None, VerificationCheckStatus.NOT_RUN, FixtureGateStatus.INCONCLUSIVE),
        (8, None, VerificationCheckStatus.FAILED, FixtureGateStatus.FAILED),
    ],
)
def test_g9_requires_all_eight_distinct_passing_checks(
    candidate, count, last_check_id, last_status, expected
):
    checks = tuple(
        VerificationCheckResult(
            check_id=(last_check_id or check_id) if index == 7 else check_id,
            status=(last_status or VerificationCheckStatus.PASSED)
            if index == 7
            else VerificationCheckStatus.PASSED,
            duration_ms=0,
            details="synthetic observation",
        )
        for index, check_id in enumerate(CHECK_IDS[:count])
    )
    evidence = FixtureGateEvidence(
        "G9",
        FixtureEvidenceIdentity.from_candidate(candidate),
        FixtureGateStatus.FIXTURE_PASS,
        checks=checks,
    )

    assert build_fixture_report(candidate, (evidence,)).gates[8].status is expected
