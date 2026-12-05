"""Deterministic patch-risk explanations for the Blue fixture demo."""

from collections.abc import Mapping
from dataclasses import dataclass

from verification.blue_verification import (
    FIXTURE_GATE_IDS,
    FixtureGateResult,
    FixtureGateStatus,
    FixtureVerificationReport,
)

_POLICY_VERSION = "blue-fixture-risk-v1"
_LEVELS = ("low", "medium", "high")
_RUBRIC = {
    "footprint": (
        "Small, localized source edit.",
        "Larger local edit.",
        "Multiple source locations.",
    ),
    "behavioral_impact": (
        "Contained and known behavior.",
        "Shared behavior.",
        "Security-sensitive or broad behavior.",
    ),
    "strategy_maturity": (
        "Qualified common pattern.",
        "Supported variation.",
        "Complex qualified case.",
    ),
    "interaction": ("Independent change.", "Shared dependencies.", "Significant interaction."),
    "residual_uncertainty": (
        "Strong evidence.",
        "Limited non-blocking concern.",
        "Substantial non-blocking concern requiring expert review.",
    ),
}


@dataclass(frozen=True, slots=True)
class FixtureRiskFactor:
    dimension: str
    score: int | None
    reason: str


@dataclass(frozen=True, slots=True)
class FixtureRiskAssessment:
    level: str | None
    factors: tuple[FixtureRiskFactor, ...]
    blocking_gates: tuple[str, ...] = ()
    verification_issue: str | None = None
    policy_version: str = _POLICY_VERSION


def assess_fixture_risk(
    report: FixtureVerificationReport | None, scores: Mapping[str, object]
) -> FixtureRiskAssessment:
    """Apply the ordinal rubric to classified fixture inputs. Severity stays outside the policy."""
    factors = []
    for dimension, reasons in _RUBRIC.items():
        score = scores.get(dimension)
        if type(score) is int and 0 <= score < len(reasons):
            factors.append(FixtureRiskFactor(dimension, score, reasons[score]))
        else:
            factors.append(FixtureRiskFactor(dimension, None, "Unknown or invalid factor."))
    breakdown = tuple(factors)

    if (
        type(report) is not FixtureVerificationReport
        or type(report.gates) is not tuple
        or len(report.gates) != len(FIXTURE_GATE_IDS)
        or any(
            type(gate) is not FixtureGateResult or type(gate.status) is not FixtureGateStatus
            for gate in report.gates
        )
        or tuple(gate.gate for gate in report.gates) != FIXTURE_GATE_IDS
    ):
        return FixtureRiskAssessment(
            None, breakdown, verification_issue="Invalid fixture verification report."
        )
    blocking_gates = tuple(
        gate.gate for gate in report.gates if gate.status is not FixtureGateStatus.FIXTURE_PASS
    )
    known_scores = [factor.score for factor in breakdown if factor.score is not None]
    if blocking_gates or len(known_scores) != len(breakdown):
        return FixtureRiskAssessment(None, breakdown, blocking_gates=blocking_gates)
    return FixtureRiskAssessment(_LEVELS[max(known_scores)], breakdown)
