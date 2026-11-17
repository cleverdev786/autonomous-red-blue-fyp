"""Synthetic registered responses used by isolated-executor tests; no network."""
from pathlib import Path

from orchestrator.limits import RunLimitTracker
from orchestrator.policy_engine import PolicyEngine
from schemas.limits import ExecutionLimits
from schemas.registered_red_observation import REGISTERED
from security_tests.registry import SecurityTestRegistry
from services.controlled_executor import (
    ControlledExecutor,
    TransportResponse,
    TransportTimeoutError,
)
from services.target_registry import TargetRegistry

REPO = Path(__file__).resolve().parents[1]

class _R4B1InertTransport:
    def __init__(self, replies, *, timeout_step=None):
        self.replies=tuple(replies)
        self.timeout_step=timeout_step
        self.calls=[]

    def send(self, **kwargs):
        self.calls.append(kwargs)
        index=len(self.calls)
        if self.timeout_step==index:
            raise TransportTimeoutError("offline fake-transport timeout")
        if index > len(self.replies):
            raise AssertionError("registered executor made an unexpected request")
        code,body=self.replies[index-1]
        return TransportResponse(status_code=code,text=body,headers={})


_R4B1_CASES=(
    ("sqli-login-001",
     ((401, "Invalid credentials"),(200, '{"authenticated":true}')),
     ((401, "Invalid credentials"),(401, "Invalid credentials"))),
    ("xss-search-001",
     ((200, "<p>Search term: notebook</p>"),
      (200, '<p><script>fyp_xss_marker()</script></p>')),
     ((200, "<p>Search term: notebook</p>"),
      (200, '<p>&lt;script&gt;fyp_xss_marker()&lt;/script&gt;</p>'))),
    ("path-traversal-read-001",
     ((200, "Public scenario guide"),
      (200, "FYP_SCENARIO_SECRET=synthetic-traversal-evidence-only")),
     ((200, "Public scenario guide"),(403, "Scenario sandbox escape blocked"))),
)


def _r4b1_actual_executor_result(scenario, replies, *, timeout_step=None):
    """Use actual ControlledExecutor + policy + registered-test evaluator.

    Only HTTP send is replaced by an inert in-memory response sequencer.
    """
    test_id=REGISTERED[scenario][0]
    registry=TargetRegistry.from_directories(
        targets_dir=REPO/"config/targets",
        security_tests_dir=REPO/"config/security_tests")
    fake=_R4B1InertTransport(replies,timeout_step=timeout_step)
    executor=ControlledExecutor(
        target_registry=registry,
        test_registry=SecurityTestRegistry.default(),
        policy_engine=PolicyEngine(registry=registry,project_root=REPO),
        limits=RunLimitTracker(ExecutionLimits(
            max_attack_attempts=3,
            max_http_requests=10,max_runtime_seconds=60)),
        transport=fake,
    )
    result=executor.execute_registered_test(
        test_id=test_id,attempt_number=1,run_id="r4b1-offline-executor")
    assert len(fake.calls) <= 2, "no retries or unexpected extra requests"
    return result,fake

from collections.abc import Mapping
from typing import Any

from fastapi.testclient import TestClient


class ClientTransportAdapter:
    """Adapter letting unit tests exercise the executor without external network."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.calls: list[tuple[str, str]] = []

    def send(
        self,
        *,
        method: str,
        url: str,
        query_params: Mapping[str, str],
        json_body: Mapping[str, Any] | None,
        timeout_seconds: int,
        run_id: str,
        request_id: str,
    ) -> TransportResponse:
        self.calls.append((method, url))
        # Only the path/query from the registry-built URL is used by TestClient.
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        response = self.client.request(
            method,
            parts.path,
            params=dict(query_params),
            json=dict(json_body) if json_body is not None else None,
            headers={
                "X-FYP-Run-ID": run_id,
                "X-FYP-Request-ID": request_id,
            },
            follow_redirects=False,
        )
        return TransportResponse(
            status_code=response.status_code,
            text=response.text,
            headers=dict(response.headers),
        )
