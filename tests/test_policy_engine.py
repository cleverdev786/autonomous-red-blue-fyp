"""Fail-closed policy-engine tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from orchestrator.limits import RunLimitTracker
from orchestrator.policy_engine import PolicyEngine
from schemas.common import (
    HttpMethod,
    PolicyReasonCode,
)
from schemas.limits import ExecutionLimits
from services.target_registry import TargetRegistry

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def policy(registry: TargetRegistry) -> PolicyEngine:
    return PolicyEngine(registry=registry, project_root=ROOT)


def test_registered_target_is_allowed(policy: PolicyEngine) -> None:
    decision = policy.validate_target("vulnerable-store")
    assert decision.allowed is True


def test_unregistered_target_is_blocked(policy: PolicyEngine) -> None:
    decision = policy.validate_target("example.com")

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.UNKNOWN_TARGET


@pytest.mark.parametrize(
    ("scheme", "hostname", "port", "reason"),
    [
        ("https", "vulnerable-store", 8000, PolicyReasonCode.SCHEME_NOT_ALLOWED),
        ("http", "example.com", 8000, PolicyReasonCode.HOST_NOT_ALLOWED),
        ("http", "127.0.0.1", 8000, PolicyReasonCode.HOST_NOT_ALLOWED),
        ("http", "vulnerable-store", 22, PolicyReasonCode.PORT_NOT_ALLOWED),
    ],
)
def test_network_destination_must_match_registered_target(
    policy: PolicyEngine,
    scheme: str,
    hostname: str,
    port: int,
    reason: PolicyReasonCode,
) -> None:
    decision = policy.validate_network_destination(
        target_id="vulnerable-store",
        scheme=scheme,
        hostname=hostname,
        port=port,
    )

    assert decision.allowed is False
    assert decision.reason_code == reason


def test_registered_network_destination_is_allowed(policy: PolicyEngine) -> None:
    decision = policy.validate_network_destination(
        target_id="vulnerable-store",
        scheme="http",
        hostname="vulnerable-store",
        port=8000,
    )
    assert decision.allowed is True


def test_unknown_endpoint_is_blocked(policy: PolicyEngine) -> None:
    decision = policy.validate_endpoint(
        target_id="vulnerable-store",
        endpoint_id="admin-panel",
    )

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.UNKNOWN_ENDPOINT


def test_wrong_http_method_is_blocked(policy: PolicyEngine) -> None:
    decision = policy.validate_http_method(
        target_id="vulnerable-store",
        endpoint_id="scenario-xss-search",
        method=HttpMethod.POST,
    )

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.METHOD_NOT_ALLOWED


def test_registered_test_is_allowed_only_on_its_endpoint(policy: PolicyEngine) -> None:
    allowed = policy.validate_security_test(
        target_id="vulnerable-store",
        test_id="xss-reflection-001",
        endpoint_id="scenario-xss-search",
    )
    blocked = policy.validate_security_test(
        target_id="vulnerable-store",
        test_id="xss-reflection-001",
        endpoint_id="scenario-sqli-login",
    )

    assert allowed.allowed is True
    assert blocked.allowed is False
    assert blocked.reason_code == PolicyReasonCode.TEST_ENDPOINT_MISMATCH


def test_unknown_test_is_blocked(policy: PolicyEngine) -> None:
    decision = policy.validate_security_test(
        target_id="vulnerable-store",
        test_id="arbitrary-new-test",
    )

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.UNKNOWN_TEST


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


def make_tracker(clock: FakeClock | None = None) -> RunLimitTracker:
    return RunLimitTracker(
        ExecutionLimits(

            max_attack_attempts=1,

            max_http_requests=2,
            max_runtime_seconds=5,
        ),
        clock=clock or FakeClock(),
    )


def test_http_budget_is_blocked_after_limit(policy: PolicyEngine) -> None:
    tracker = make_tracker()
    tracker.consume_http_requests(2)

    decision = policy.validate_http_request_budget(tracker)

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.REQUEST_LIMIT_REACHED


def test_attack_attempt_budget_is_blocked_after_limit(
    policy: PolicyEngine,
) -> None:
    tracker = make_tracker()
    tracker.consume_attack_attempts()

    decision = policy.validate_attack_attempt_budget(tracker)

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.ATTEMPT_LIMIT_REACHED


def test_runtime_expiry_blocks_future_budget(policy: PolicyEngine) -> None:
    clock = FakeClock()
    tracker = make_tracker(clock)
    clock.advance(5)

    decision = policy.validate_runtime_budget(tracker)

    assert decision.allowed is False
    assert decision.reason_code == PolicyReasonCode.TIME_LIMIT_REACHED
