"""Actual API → queue → deterministic workers, with synthetic tool responses."""

import asyncio
import subprocess
from datetime import UTC, datetime

import httpx
import pytest

from dashboard.api.console import create_console_app
from orchestrator.red_team_flow import RedStageExecutionError
from schemas.red_team import HttpExchangeEvidence
from schemas.red_team import TestExecutionResult as ExecutionResult
from security_tests.registry import SecurityTestRegistry
from services.red_runtime import RedRuntime


@pytest.mark.parametrize("tool_failure", [False, True])
def test_api_drives_real_workers_without_live_tools(tmp_path, monkeypatch, tool_failure):
    calls, runtimes = [], []
    replies = {
        "sqli-login-bypass-001": ((401, 200), ('{}', '{"authenticated":true}')),
        "xss-reflection-001": ((200, 200), ("Search term: notebook", "<script>fyp_xss_marker()</script>")),
        "path-traversal-private-file-001": ((200, 200), ("Public scenario guide", "FYP_SCENARIO_SECRET=synthetic-traversal-evidence-only")),
    }

    def run_command(argv, **kwargs):
        calls.append(argv)
        if tool_failure:
            raise subprocess.CalledProcessError(1, argv)
        test_id = argv[argv.index("--test-id") + 1]
        test = SecurityTestRegistry.default().get(test_id)
        statuses, bodies = replies[test_id]
        exchanges = tuple(HttpExchangeEvidence(
            exchange_id=f"exchange-{i}", request_id=f"request-{i}",
            step_id=step.step_id, endpoint_id=step.endpoint_id, method=step.method,
            status_code=statuses[i], body_excerpt=bodies[i], duration_ms=1,
        ) for i, step in enumerate(test.build_steps()))
        result = ExecutionResult(
            run_id=f"synthetic-{len(calls)}", test_id=test_id, target_id="vulnerable-store",
            attempt_number=1, completed=True, timed_out=False, request_count=2,
            duration_ms=2, exchanges=exchanges, evidence=test.evaluate(exchanges),
        )
        return subprocess.CompletedProcess(argv, 0, stdout=result.model_dump_json().encode())

    def runtime_factory(**kwargs):
        runtime = RedRuntime(**kwargs, run_command=run_command)
        runtimes.append(runtime)
        return runtime

    monkeypatch.setattr("dashboard.api.console.RedRuntime", runtime_factory)
    # Drain deterministically instead of starting a concurrent worker in this integration test.
    monkeypatch.setattr(RedRuntime, "start", lambda self: None)
    monkeypatch.setattr(RedRuntime, "stop", lambda self: None)
    app = create_console_app(red_state_db=tmp_path / "red.db", require_login=False)

    async def exercise():
        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            headers = {"Origin": "http://127.0.0.1:8090"}
            headers["X-Red-CSRF"] = (await client.get("/api/red/operator/csrf")).json()["csrf_token"]
            draft = await client.post("/api/red/assessments", headers=headers, json={
                "request_id": "runtime-create", "target_id": "vulnerable-store",
                "mode": "autonomous", "approval_id": "runtime-approval",
            })
            assert draft.status_code == 201
            assessment = draft.json()["assessment_id"]
            path = f"/api/red/assessments/{assessment}"
            denied = await client.post(path + "/start", headers=headers, json={"request_id": "denied-start"})
            assert denied.status_code == 409 and not calls
            assert (await client.post(path + "/authorize", headers=headers, json={
                "request_id": "runtime-authorize", "approval_id": "runtime-approval",
            })).status_code == 202
            assert (await client.post(path + "/start", headers=headers, json={"request_id": "runtime-start"})).status_code == 202
            runtime = runtimes[0]
            for _ in range(8):
                try:
                    runtime.supervisor.run_next(worker_id="test-worker", claimed_at=datetime.now(UTC))
                except RedStageExecutionError:
                    assert tool_failure
                    break
            workspace = (await client.get(path)).json()
            findings = (await client.get(path + "/findings")).json()["items"]
            if tool_failure:
                assert workspace["assessment"]["status"] == "failed"
                assert not findings
            else:
                assert workspace["assessment"]["workflow_complete"] is True
                assert len(calls) == len(findings) == 3
                assert {f["status"] for f in findings} == {"confirmed"}
                assert len(runtime.journal.list_receipts(runtime.store.load(assessment)[0].assessment.scope)) == 3
    asyncio.run(exercise())
