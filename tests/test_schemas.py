"""Retained target, policy and lab-check contracts."""
import pytest
from pydantic import ValidationError

from schemas.common import HttpMethod, PolicyReasonCode, VulnerabilityClass
from schemas.targets import EndpointDefinition, SecurityTestDefinition, TargetDefinition
from schemas.verification import PolicyDecision


@pytest.fixture
def endpoint() -> EndpointDefinition:
    return EndpointDefinition(
        endpoint_id="search",
        path="/search",
        allowed_methods=(HttpMethod.GET,),
        input_fields=("q",),
    )

@pytest.fixture
def target(endpoint: EndpointDefinition) -> TargetDefinition:
    return TargetDefinition(
        target_id="vulnerable-store",
        container_name="fyp-vulnerable-store",
        hostname="vulnerable-store",
        port=8000,
        endpoints=(endpoint,),
        allowed_test_ids=("xss-search-001",),
        source_root="dummy_apps/vulnerable_store",
        writable_patch_roots=(
            "dummy_apps/vulnerable_store/app",
            "dummy_apps/vulnerable_store/tests/generated",
        ),
        log_sources=("data/logs/vulnerable-store.jsonl",),
        reset_operation_id="reset-vulnerable-store",
    )

def test_target_definition_accepts_registered_local_shape(target: TargetDefinition) -> None:
    assert target.scheme == "http"
    assert target.port == 8000
    assert target.endpoints[0].endpoint_id == "search"

def test_target_rejects_external_url_style_endpoint(endpoint: EndpointDefinition) -> None:
    with pytest.raises(ValidationError):
        EndpointDefinition(
            endpoint_id="bad",
            path="https://example.com/search",
            allowed_methods=(HttpMethod.GET,),
        )

def test_target_rejects_parent_directory_escape(endpoint: EndpointDefinition) -> None:
    with pytest.raises(ValidationError):
        TargetDefinition(
            target_id="bad-target",
            container_name="bad-target",
            hostname="bad-target",
            port=8000,
            endpoints=(endpoint,),
            allowed_test_ids=("test-1",),
            source_root="../outside",
            writable_patch_roots=("dummy_apps/app",),
            log_sources=("data/log.jsonl",),
            reset_operation_id="reset",
        )

def test_policy_decision_reason_must_match_allowed_flag() -> None:
    allowed = PolicyDecision(
        allowed=True,
        reason_code=PolicyReasonCode.ALLOWED,
        message="Registered operation is permitted.",
    )
    assert allowed.allowed is True

    with pytest.raises(ValidationError):
        PolicyDecision(
            allowed=False,
            reason_code=PolicyReasonCode.ALLOWED,
            message="Contradictory decision.",
        )

def test_schema_serialization_round_trip(target: TargetDefinition) -> None:
    serialized = target.model_dump_json()
    restored = TargetDefinition.model_validate_json(serialized)
    assert restored == target

@pytest.mark.parametrize("status", ["passed", "failed", "not_run"])
def test_verification_check_status_is_observational_and_serializable(status):
    from schemas.verification import VerificationCheckResult
    check = VerificationCheckResult(check_id="health", status=status, duration_ms=1, details="observed")
    assert VerificationCheckResult.model_validate_json(check.model_dump_json()) == check
    assert check.passed is (status == "passed")

def test_registered_security_test_uses_only_approved_vulnerability_enum() -> None:
    test = SecurityTestDefinition(
        test_id="xss-search-001",
        vulnerability_class=VulnerabilityClass.XSS,
        target_id="vulnerable-store",
        endpoint_id="search",
        method=HttpMethod.GET,
        allowed_parameter_names=("q",),
        request_template_id="xss-search-template",
        success_evidence_rule_id="xss-reflection-rule",
        description="Controlled reflected XSS test for the local dummy search endpoint.",
    )
    assert test.vulnerability_class == VulnerabilityClass.XSS

    with pytest.raises(ValidationError):
        SecurityTestDefinition(
            test_id="bad-test",
            vulnerability_class="ssrf",
            target_id="vulnerable-store",
            endpoint_id="search",
            method=HttpMethod.GET,
            request_template_id="bad-template",
            success_evidence_rule_id="bad-rule",
            description="Not an approved vulnerability class.",
        )
