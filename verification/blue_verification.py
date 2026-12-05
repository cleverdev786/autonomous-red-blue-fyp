"""Construct fixture-only Blue reports from inert verifier observations."""

from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256

from schemas.verification import VerificationCheckResult, VerificationCheckStatus
from services.blue.candidate_repository import CandidateDelta, GeneratedTestDigest
from services.blue.source_snapshot import BaselineIdentity
from verification.functional import CHECK_IDS

FIXTURE_GATE_IDS = tuple(f"G{index}" for index in range(1, 13))


class FixtureGateStatus(StrEnum):
    FIXTURE_PASS = "fixture_pass"
    FAILED = "failed"
    INCONCLUSIVE = "inconclusive"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class FixtureEvidenceIdentity:
    baseline: BaselineIdentity
    branch_ref: str
    base_commit: str
    base_tree: str
    candidate_tree: str
    patch_sha256: str
    generated_tests: tuple[GeneratedTestDigest, ...]

    @classmethod
    def from_candidate(cls, candidate: CandidateDelta) -> "FixtureEvidenceIdentity":
        return cls(
            baseline=candidate.baseline,
            branch_ref=candidate.branch_ref,
            base_commit=candidate.base_commit,
            base_tree=candidate.base_tree,
            candidate_tree=candidate.tree,
            patch_sha256=candidate.patch_sha256,
            generated_tests=candidate.generated_tests,
        )


@dataclass(frozen=True, slots=True)
class FixtureGateEvidence:
    """An observation supplied by the test's synthetic independent verifier."""

    gate: str
    identity: FixtureEvidenceIdentity
    status: FixtureGateStatus
    checks: tuple[VerificationCheckResult, ...] = ()
    timed_out: bool = False


@dataclass(frozen=True, slots=True)
class FixtureGateResult:
    gate: str
    status: FixtureGateStatus
    reason: str
    checks: tuple[VerificationCheckResult, ...] = ()


@dataclass(frozen=True, slots=True)
class FixtureVerificationReport:
    identity: FixtureEvidenceIdentity
    gates: tuple[FixtureGateResult, ...]

    @property
    def eligible(self) -> bool:
        # Synthetic passes establish report behavior only.
        return False


def build_fixture_report(
    candidate: CandidateDelta, observations: tuple[object, ...]
) -> FixtureVerificationReport:
    """Bind fixture observations to an independently supplied candidate record."""
    identity = FixtureEvidenceIdentity.from_candidate(candidate)
    if type(observations) is not tuple or len(observations) > len(FIXTURE_GATE_IDS):
        return FixtureVerificationReport(
            identity,
            tuple(
                FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "invalid_evidence_batch")
                for gate in FIXTURE_GATE_IDS
            ),
        )

    evidence: dict[str, FixtureGateEvidence] = {}
    duplicates: set[str] = set()
    for observation in observations:
        if (
            type(observation) is FixtureGateEvidence
            and type(observation.gate) is str
            and observation.gate in FIXTURE_GATE_IDS
        ):
            if observation.gate in evidence:
                duplicates.add(observation.gate)
            evidence[observation.gate] = observation

    gates = tuple(
        FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "duplicate_evidence")
        if gate in duplicates
        else _gate_result(gate, identity, evidence.get(gate))
        for gate in FIXTURE_GATE_IDS
    )
    return FixtureVerificationReport(identity, gates)


def _demo_candidate() -> CandidateDelta:
    source_path = "fixtures/summary.py"
    test_path = "generated_tests/test_example.py"
    test_source = (
        b"from fixtures.summary import summary\n\n"
        b"def test_summary():\n"
        b'    assert summary() == "Summary ready"\n'
    )
    patch = (
        f"diff --git a/{source_path} b/{source_path}\n"
        f"--- a/{source_path}\n+++ b/{source_path}\n"
        '@@ -1,2 +1,2 @@\n def summary():\n-    return "Summary"\n+    return "Summary ready"\n'
        f"diff --git a/{test_path} b/{test_path}\n"
        f"new file mode 100644\n--- /dev/null\n+++ b/{test_path}\n@@ -0,0 +1,4 @@\n"
    ).encode() + b"".join(b"+" + line for line in test_source.splitlines(keepends=True))
    return CandidateDelta(
        branch_ref="refs/heads/blue/fixture/example",
        baseline=BaselineIdentity(
            target_id="blue-fixture",
            commit="1" * 40,
            tree="2" * 40,
            source_sha256="3" * 64,
            build_context_sha256="4" * 64,
            image_id="sha256:" + "5" * 64,
            container_id="6" * 64,
        ),
        baseline_ref="refs/heads/fixture-baseline",
        base_commit="7" * 40,
        base_tree="2" * 40,
        tree="8" * 40,
        paths=(source_path, test_path),
        insertions=5,
        deletions=1,
        patch=patch,
        generated_tests=(GeneratedTestDigest(test_path, sha256(test_source).hexdigest()),),
    )


DEMO_FIXTURE_CANDIDATE = _demo_candidate()


def demo_fixture_report() -> FixtureVerificationReport:
    """Show the strongest synthetic outcome without staging a candidate or running checks."""
    candidate = DEMO_FIXTURE_CANDIDATE
    identity = FixtureEvidenceIdentity.from_candidate(candidate)
    checks = tuple(
        VerificationCheckResult(
            check_id=check_id,
            status=VerificationCheckStatus.PASSED,
            duration_ms=0,
            details="Synthetic observation",
        )
        for check_id in CHECK_IDS
    )
    return build_fixture_report(
        candidate,
        tuple(
            FixtureGateEvidence(
                gate, identity, FixtureGateStatus.FIXTURE_PASS, checks if gate == "G9" else ()
            )
            for gate in FIXTURE_GATE_IDS
        ),
    )


def _gate_result(
    gate: str, identity: FixtureEvidenceIdentity, evidence: FixtureGateEvidence | None
) -> FixtureGateResult:
    if evidence is None:
        return FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "missing_evidence")
    if type(evidence.identity) is not FixtureEvidenceIdentity or evidence.identity != identity:
        return FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "identity_mismatch")
    if type(evidence.status) is not FixtureGateStatus or type(evidence.timed_out) is not bool:
        return FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "invalid_evidence")
    if evidence.timed_out:
        return FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "timeout")
    if (
        evidence.status is FixtureGateStatus.FIXTURE_PASS
        and gate == "G8"
        and not identity.generated_tests
    ):
        return FixtureGateResult(gate, FixtureGateStatus.INCONCLUSIVE, "missing_generated_artifact")
    if evidence.status is FixtureGateStatus.FIXTURE_PASS and gate == "G9":
        return _functional_result(evidence.checks)
    return FixtureGateResult(gate, evidence.status, "fixture_observation")


def _functional_result(checks: tuple[VerificationCheckResult, ...]) -> FixtureGateResult:
    if (
        type(checks) is not tuple
        or len(checks) != len(CHECK_IDS)
        or any(
            type(check) is not VerificationCheckResult
            or type(check.check_id) is not str
            or type(check.status) is not VerificationCheckStatus
            for check in checks
        )
        or {check.check_id for check in checks} != set(CHECK_IDS)
    ):
        return FixtureGateResult("G9", FixtureGateStatus.INCONCLUSIVE, "incomplete_checks")
    if any(check.status is VerificationCheckStatus.FAILED for check in checks):
        return FixtureGateResult("G9", FixtureGateStatus.FAILED, "functional_failure", checks)
    if not all(check.passed for check in checks):
        return FixtureGateResult("G9", FixtureGateStatus.INCONCLUSIVE, "incomplete_checks", checks)
    return FixtureGateResult("G9", FixtureGateStatus.FIXTURE_PASS, "fixture_observation", checks)
