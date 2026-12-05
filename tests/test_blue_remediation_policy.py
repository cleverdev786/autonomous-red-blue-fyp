from dataclasses import replace

import pytest

from services.blue.remediation_policy import assess_fixture_risk
from verification.blue_verification import FixtureGateStatus, demo_fixture_report

FACTORS = {
    "footprint": 0,
    "behavioral_impact": 0,
    "strategy_maturity": 0,
    "interaction": 0,
    "residual_uncertainty": 0,
}


@pytest.mark.parametrize(("score", "level"), [(0, "low"), (1, "medium"), (2, "high")])
def test_maximum_factor_determines_fixture_patch_risk(score, level):
    report = demo_fixture_report()
    factors = {**FACTORS, "interaction": score}
    assessment = assess_fixture_risk(report, factors)

    assert assessment.level == level
    assert assessment.policy_version == "blue-fixture-risk-v1"
    assert [(factor.dimension, factor.score) for factor in assessment.factors] == list(
        factors.items()
    )
    assert (
        assessment.factors[3].reason
        == ("Independent change.", "Shared dependencies.", "Significant interaction.")[score]
    )
    assert assessment == assess_fixture_risk(report, dict(reversed(list(factors.items()))))
    assert assessment == assess_fixture_risk(report, {**factors, "severity": "critical"})
    assert report.eligible is False


@pytest.mark.parametrize("unknown", [None, True, -1, 3, "2"])
def test_missing_or_invalid_factor_leaves_risk_unassessed(unknown):
    report = demo_fixture_report()
    factors = {**FACTORS, "footprint": 2}
    del factors["strategy_maturity"]
    if unknown is not None:
        factors["strategy_maturity"] = unknown
    assessment = assess_fixture_risk(report, factors)

    assert assessment.level is None
    assert assessment.factors[2].score is None
    assert assessment.factors[2].reason == "Unknown or invalid factor."
    assert report.eligible is False


@pytest.mark.parametrize(
    "status",
    [
        FixtureGateStatus.FAILED,
        FixtureGateStatus.INCONCLUSIVE,
        FixtureGateStatus.BLOCKED,
        FixtureGateStatus.CANCELLED,
    ],
)
def test_unsatisfied_gate_prevents_fixture_scoring(status):
    report = demo_fixture_report()
    gate = replace(report.gates[0], status=status)
    report = replace(report, gates=(gate, *report.gates[1:]))

    assessment = assess_fixture_risk(report, {**FACTORS, "footprint": 2})
    assert assessment.level is None
    assert assessment.blocking_gates == ("G1",)
    assert report.eligible is False


def test_invalid_report_cannot_supply_fixture_risk():
    report = demo_fixture_report()
    forged_status = replace(report.gates[0], status="fixture_pass")
    for invalid in (
        None,
        replace(report, gates=report.gates[:-1]),
        replace(report, gates=(forged_status, *report.gates[1:])),
    ):
        assessment = assess_fixture_risk(invalid, FACTORS)
        assert assessment.level is None
        assert assessment.verification_issue == "Invalid fixture verification report."
