"""Fail-closed deterministic authorization for sensitive project actions."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

from orchestrator.limits import RunLimitTracker
from schemas.common import HttpMethod, PolicyReasonCode, VulnerabilityClass
from schemas.red_team import (
    RedPolicyOperation,
    RedPolicyUsage,
    RedScopeReference,
    RedStandardAuthorization,
    RedStandardBudget,
)
from schemas.verification import PolicyDecision
from services.target_registry import (
    TargetRegistry,
    UnknownSecurityTestError,
    UnknownTargetError,
)


class PolicyEngine:
    """Authorize only actions explicitly allowed by trusted project policy."""

    def __init__(
        self,
        *,
        registry: TargetRegistry,
        project_root: Path,
    ) -> None:
        self.registry = registry
        self.project_root = project_root.resolve(strict=False)

    @staticmethod
    def _allow(message: str) -> PolicyDecision:
        return PolicyDecision(
            allowed=True,
            reason_code=PolicyReasonCode.ALLOWED,
            message=message,
        )

    @staticmethod
    def _deny(
        reason_code: PolicyReasonCode,
        message: str,
    ) -> PolicyDecision:
        return PolicyDecision(
            allowed=False,
            reason_code=reason_code,
            message=message,
        )

    def validate_target(self, target_id: str) -> PolicyDecision:
        try:
            self.registry.get_target(target_id)
        except UnknownTargetError:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TARGET,
                f"Target {target_id!r} is not registered.",
            )
        return self._allow(f"Target {target_id!r} is registered.")

    def validate_network_destination(
        self,
        *,
        target_id: str,
        scheme: str,
        hostname: str,
        port: int,
    ) -> PolicyDecision:
        try:
            target = self.registry.get_target(target_id)
        except UnknownTargetError:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TARGET,
                f"Target {target_id!r} is not registered.",
            )

        if scheme != target.scheme:
            return self._deny(
                PolicyReasonCode.SCHEME_NOT_ALLOWED,
                f"Scheme {scheme!r} does not match the registered target.",
            )
        if hostname != target.hostname:
            return self._deny(
                PolicyReasonCode.HOST_NOT_ALLOWED,
                f"Hostname {hostname!r} is not the registered target hostname.",
            )
        if port != target.port:
            return self._deny(
                PolicyReasonCode.PORT_NOT_ALLOWED,
                f"Port {port!r} is not the registered target port.",
            )

        return self._allow(
            f"Destination {scheme}://{hostname}:{port} matches registered target "
            f"{target_id!r}."
        )

    def validate_endpoint(
        self,
        *,
        target_id: str,
        endpoint_id: str,
    ) -> PolicyDecision:
        try:
            target = self.registry.get_target(target_id)
        except UnknownTargetError:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TARGET,
                f"Target {target_id!r} is not registered.",
            )

        endpoint = next(
            (
                item
                for item in target.endpoints
                if item.endpoint_id == endpoint_id
            ),
            None,
        )
        if endpoint is None:
            return self._deny(
                PolicyReasonCode.UNKNOWN_ENDPOINT,
                f"Endpoint {endpoint_id!r} is not registered for target "
                f"{target_id!r}.",
            )

        return self._allow(
            f"Endpoint {endpoint_id!r} is registered for target {target_id!r}."
        )

    def validate_http_method(
        self,
        *,
        target_id: str,
        endpoint_id: str,
        method: HttpMethod,
    ) -> PolicyDecision:
        endpoint_decision = self.validate_endpoint(
            target_id=target_id,
            endpoint_id=endpoint_id,
        )
        if not endpoint_decision.allowed:
            return endpoint_decision

        target = self.registry.get_target(target_id)
        endpoint = next(
            item
            for item in target.endpoints
            if item.endpoint_id == endpoint_id
        )

        if method not in endpoint.allowed_methods:
            return self._deny(
                PolicyReasonCode.METHOD_NOT_ALLOWED,
                f"Method {method.value!r} is not permitted for endpoint "
                f"{endpoint_id!r}.",
            )

        return self._allow(
            f"Method {method.value!r} is permitted for endpoint "
            f"{endpoint_id!r}."
        )

    def validate_security_test(
        self,
        *,
        target_id: str,
        test_id: str,
        endpoint_id: str | None = None,
    ) -> PolicyDecision:
        try:
            target = self.registry.get_target(target_id)
        except UnknownTargetError:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TARGET,
                f"Target {target_id!r} is not registered.",
            )

        try:
            security_test = self.registry.get_security_test(test_id)
        except UnknownSecurityTestError:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TEST,
                f"Security test {test_id!r} is not registered.",
            )

        if test_id not in target.allowed_test_ids:
            return self._deny(
                PolicyReasonCode.UNKNOWN_TEST,
                f"Security test {test_id!r} is not allowed for target "
                f"{target_id!r}.",
            )

        if security_test.target_id != target_id:
            return self._deny(
                PolicyReasonCode.TEST_TARGET_MISMATCH,
                f"Security test {test_id!r} belongs to a different target.",
            )

        if endpoint_id is not None and security_test.endpoint_id != endpoint_id:
            return self._deny(
                PolicyReasonCode.TEST_ENDPOINT_MISMATCH,
                f"Security test {test_id!r} is registered for endpoint "
                f"{security_test.endpoint_id!r}, not {endpoint_id!r}.",
            )

        return self._allow(
            f"Security test {test_id!r} is registered for target "
            f"{target_id!r}."
        )


    def validate_runtime_budget(
        self,
        tracker: RunLimitTracker,
    ) -> PolicyDecision:
        if not tracker.runtime_available():
            return self._deny(
                PolicyReasonCode.TIME_LIMIT_REACHED,
                "Experiment runtime budget is exhausted.",
            )
        return self._allow("Experiment runtime budget remains available.")


    def validate_attack_attempt_budget(
        self,
        tracker: RunLimitTracker,
        *,
        amount: int = 1,
    ) -> PolicyDecision:
        if not tracker.runtime_available():
            return self.validate_runtime_budget(tracker)
        if not tracker.can_consume_attack_attempts(amount):
            return self._deny(
                PolicyReasonCode.ATTEMPT_LIMIT_REACHED,
                "Attack-attempt budget would be exceeded.",
            )
        return self._allow("Attack-attempt budget is available.")


    def validate_http_request_budget(
        self,
        tracker: RunLimitTracker,
        *,
        amount: int = 1,
    ) -> PolicyDecision:
        if not tracker.runtime_available():
            return self.validate_runtime_budget(tracker)
        if not tracker.can_consume_http_requests(amount):
            return self._deny(
                PolicyReasonCode.REQUEST_LIMIT_REACHED,
                "HTTP-request budget would be exceeded.",
            )
        return self._allow("HTTP-request budget is available.")


class StandardRedPolicy:
    """T03 immutable policy preflight against the fixed, registered Docker lab.

    Policy decisions alone never authorize dispatch: later tasks bind real
    operator approval and atomic budget consumption to each operation.
    """

    def __init__(self, *, registry: TargetRegistry, budget_file: Path) -> None:
        self.registry = registry
        self.budget = RedStandardBudget.model_validate(
            json.loads(budget_file.read_text(encoding="utf-8"))
        )
        self.base = PolicyEngine(registry=registry, project_root=budget_file.parent)

    def freeze(
        self,
        *,
        assessment_id: str,
        approval_id: str,
        target_id: str,
        allowed_methods: set[str] | frozenset[str] | None = None,
        allowed_classes: set[str] | frozenset[str] | None = None,
    ) -> RedStandardAuthorization:
        if target_id != "vulnerable-store":
            raise ValueError("target not enabled for Red v1")
        target = self.registry.get_target(target_id)
        methods = frozenset(allowed_methods if allowed_methods is not None else ("GET", "POST"))
        classes = frozenset(
            allowed_classes if allowed_classes is not None
            else tuple(v.value for v in VulnerabilityClass)
        )
        allowed_method_values = {"GET", "POST"}
        allowed_class_values = {v.value for v in VulnerabilityClass}
        if not methods or not methods.issubset(allowed_method_values):
            raise ValueError("method not approved for Standard Red assessment")
        if not classes or not classes.issubset(allowed_class_values):
            raise ValueError("class not approved for Standard Red assessment")

        target_fp = sha256(target.model_dump_json().encode("utf-8")).hexdigest()
        body = {
            "assessment_id": assessment_id,
            "approval_id": approval_id,
            "target_id": target_id,
            "target_fingerprint": target_fp,
            "scheme": target.scheme,
            "hostname": target.hostname,
            "port": target.port,
            "budget": self.budget.model_dump(mode="json"),
            "allowed_methods": sorted(methods),
            "allowed_classes": sorted(classes),
        }
        auth_fp = sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return RedStandardAuthorization(
            scope=RedScopeReference(
                assessment_id=assessment_id, target_id=target_id,
                target_fingerprint=target_fp,
                authorization_fingerprint=auth_fp,
            ),
            approval_id=approval_id,
            scheme=target.scheme,
            hostname=target.hostname,
            port=target.port,
            budget=self.budget,
            allowed_methods=methods,
            allowed_classes=classes,
        )

    def check(
        self,
        snapshot: RedStandardAuthorization,
        operation: RedPolicyOperation,
        usage: RedPolicyUsage,
    ) -> PolicyDecision:
        """Fail closed on tampering, unregistered operations and exhausted limits."""
        deny = self.base._deny
        try:
            current = self.freeze(
                assessment_id=snapshot.scope.assessment_id,
                approval_id=snapshot.approval_id,
                target_id=snapshot.scope.target_id,
                allowed_methods={v.value for v in snapshot.allowed_methods},
                allowed_classes={v.value for v in snapshot.allowed_classes},
            )
        except (ValueError, TypeError, KeyError):
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Invalid approval snapshot.")
        if current != snapshot or operation.scope != snapshot.scope:
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Approval or target fingerprint mismatch.")
        target = self.registry.get_target(snapshot.scope.target_id)
        decision = self.base.validate_network_destination(
            target_id=target.target_id, scheme=operation.scheme,
            hostname=operation.hostname, port=operation.port,
        )
        if not decision.allowed:
            return decision
        if operation.method not in snapshot.allowed_methods:
            return deny(PolicyReasonCode.METHOD_NOT_ALLOWED, "HTTP method outside approval.")
        if operation.retry_number > snapshot.budget.max_retries:
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Retries exceed Standard limit.")
        if operation.depth > snapshot.budget.max_depth:
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Crawl depth exceeds Standard limit.")
        if usage.elapsed_seconds >= snapshot.budget.max_runtime_seconds:
            return deny(PolicyReasonCode.TIME_LIMIT_REACHED, "Standard runtime exhausted.")
        if usage.active_operations >= snapshot.budget.max_parallel_operations:
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Standard concurrency exhausted.")
        if usage.http_requests + operation.requests > snapshot.budget.max_http_requests:
            return deny(PolicyReasonCode.REQUEST_LIMIT_REACHED, "Standard request budget exhausted.")

        endpoint = self.base.validate_http_method(
            target_id=target.target_id, endpoint_id=operation.endpoint_id,
            method=operation.method,
        )
        if not endpoint.allowed:
            return endpoint
        if operation.kind == "crawl":
            if operation.method.value != "GET" or operation.test_id is not None or operation.vulnerability_class is not None:
                return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Crawl is limited to GET without test payloads.")
            if usage.crawl_requests + operation.requests > snapshot.budget.max_crawl_requests:
                return deny(PolicyReasonCode.REQUEST_LIMIT_REACHED, "Standard crawl budget exhausted.")
        elif operation.kind == "test":
            if usage.tests_started >= snapshot.budget.max_tests:
                return deny(PolicyReasonCode.ATTEMPT_LIMIT_REACHED, "Standard test budget exhausted.")
            if operation.vulnerability_class not in snapshot.allowed_classes:
                return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Vulnerability class outside approval.")
            if operation.test_id is None:
                return deny(PolicyReasonCode.UNKNOWN_TEST, "A registered test is required.")
            decision = self.base.validate_security_test(
                target_id=target.target_id, endpoint_id=operation.endpoint_id,
                test_id=operation.test_id,
            )
            if not decision.allowed:
                return decision
            registered = self.registry.get_security_test(operation.test_id)
            if (registered.method != operation.method
                    or registered.vulnerability_class != operation.vulnerability_class):
                return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Test metadata differs from registered policy.")
        else:
            return deny(PolicyReasonCode.PROHIBITED_OPERATION, "Unknown Standard operation.")
        return self.base._allow("Operation is within frozen Standard assessment bounds.")
