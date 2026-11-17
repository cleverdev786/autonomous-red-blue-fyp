"""Lab event correlation, bounded structured logging and redaction."""
import inspect
import json
from pathlib import Path

from fastapi.testclient import TestClient

from dummy_apps.vulnerable_store.app.config import StoreSettings
from dummy_apps.vulnerable_store.app.main import create_app
from dummy_apps.vulnerable_store.app.structured_logging import (
    emit_structured_event,
    request_logging_context,
)
from orchestrator.limits import RunLimitTracker
from orchestrator.policy_engine import PolicyEngine
from schemas.limits import ExecutionLimits
from schemas.logging import ApplicationEventType, ApplicationLogEvent
from security_tests.registry import SecurityTestRegistry
from services.controlled_executor import ControlledExecutor, HttpTransport
from services.target_registry import TargetRegistry
from tests.registered_support import ClientTransportAdapter

ROOT = Path(__file__).resolve().parents[1]
TARGET_ID = "vulnerable-store"


def _parse_application_events(output: str) -> tuple[ApplicationLogEvent, ...]:
    events: list[ApplicationLogEvent] = []
    for line in output.splitlines():
        try:
            decoded = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(decoded, dict) or decoded.get("schema_version") != "1.0":
            continue
        events.append(ApplicationLogEvent.model_validate(decoded))
    return tuple(events)

def test_structural_fields_cannot_be_overridden_by_caller_attributes(capsys) -> None:
    with request_logging_context(
        run_id="trusted-run",
        request_id="trusted-request",
        method="POST",
        route_name="login",
    ):
        event = emit_structured_event(
            event_type=ApplicationEventType.DATABASE_EVENT,
            status_code=201,
            attributes={
                "schema_version": "evil",
                "event_id": "evil",
                "timestamp": "evil",
                "run_id": "evil-run",
                "request_id": "evil-request",
                "event_type": "application_error",
                "component": "evil-component",
                "route_name": "evil-route",
                "method": "DELETE",
                "status_code": 599,
                "username": "student1",
                "password": "must-never-appear",
                "api_token": "must-never-appear",
                "environment": "must-never-appear",
            },
        )

    assert event.schema_version == "1.0"
    assert event.run_id == "trusted-run"
    assert event.request_id == "trusted-request"
    assert event.event_type == ApplicationEventType.DATABASE_EVENT
    assert event.component == "vulnerable-store"
    assert event.route_name == "login"
    assert event.method == "POST"
    assert event.status_code == 201
    assert event.attributes == {"username": "student1"}

    emitted = capsys.readouterr().out.strip()
    parsed = ApplicationLogEvent.model_validate_json(emitted)
    assert parsed == event
    assert "must-never-appear" not in emitted

def test_newline_and_quote_heavy_attribute_remains_one_json_line(capsys) -> None:
    value = 'line-one\n"quoted"\n{still-data}'
    with request_logging_context(
        run_id="run-json",
        request_id="req-json",
        method="GET",
        route_name="search",
    ):
        emit_structured_event(
            event_type=ApplicationEventType.VALIDATION_EVENT,
            attributes={"value": value},
        )

    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    event = ApplicationLogEvent.model_validate_json(lines[0])
    assert event.attributes["value"] == value

def test_scenario_logs_use_neutral_route_names_and_no_registry_ground_truth(
    app_settings: StoreSettings,
    capsys,
) -> None:
    app = create_app(app_settings, reset_on_start=True)
    with TestClient(app) as client:
        response = client.get(
            "/scenarios/xss/search",
            params={"q": "<script>alert(1)</script>"},
            headers={
                "X-FYP-Run-ID": "neutral-run",
                "X-FYP-Request-ID": "neutral-request",
            },
        )
    assert response.status_code == 200

    output = capsys.readouterr().out
    events = _parse_application_events(output)
    selected = [event for event in events if event.run_id == "neutral-run"]
    assert selected
    assert {event.route_name for event in selected} == {"search"}
    assert {event.request_id for event in selected} == {"neutral-request"}

    serialized = "\n".join(event.model_dump_json() for event in selected)
    assert "/scenarios/" not in serialized
    assert "endpoint_id" not in serialized
    assert "test_id" not in serialized
    assert "vulnerability_class" not in serialized

def test_required_application_event_categories_are_emitted(
    app_settings: StoreSettings,
    capsys,
) -> None:
    app = create_app(app_settings, reset_on_start=True)
    with TestClient(app) as client:
        headers = {
            "X-FYP-Run-ID": "category-run",
            "X-FYP-Request-ID": "req-db",
        }
        client.post(
            "/scenarios/sql-injection/login",
            json={"username": "student1", "password": "demo-pass-1"},
            headers=headers,
        )
        client.get(
            "/scenarios/xss/search",
            params={"q": "notebook"},
            headers={**headers, "X-FYP-Request-ID": "req-validation"},
        )
        client.get(
            "/scenarios/path-traversal/read",
            params={"path": "guide.txt"},
            headers={**headers, "X-FYP-Request-ID": "req-file"},
        )
        client.get(
            "/scenarios/path-traversal/read",
            headers={**headers, "X-FYP-Request-ID": "req-invalid"},
        )

    events = [
        event
        for event in _parse_application_events(capsys.readouterr().out)
        if event.run_id == "category-run"
    ]
    event_types = {event.event_type for event in events}
    assert ApplicationEventType.HTTP_REQUEST in event_types
    assert ApplicationEventType.VALIDATION_EVENT in event_types
    assert ApplicationEventType.DATABASE_EVENT in event_types
    assert ApplicationEventType.FILE_ACCESS_EVENT in event_types

def test_unhandled_application_error_is_structured_without_raw_path(
    app_settings: StoreSettings,
    capsys,
) -> None:
    app = create_app(app_settings, reset_on_start=True)

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError("synthetic failure")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get(
            "/boom",
            headers={
                "X-FYP-Run-ID": "error-run",
                "X-FYP-Request-ID": "error-request",
            },
        )
    assert response.status_code == 500

    events = [
        event
        for event in _parse_application_events(capsys.readouterr().out)
        if event.run_id == "error-run"
    ]
    error_events = [
        event
        for event in events
        if event.event_type == ApplicationEventType.APPLICATION_ERROR
    ]
    assert len(error_events) == 1
    assert error_events[0].route_name == "other"
    assert error_events[0].error_type == "RuntimeError"
    assert "/boom" not in error_events[0].model_dump_json()

def test_executor_request_ids_correlate_with_application_logs(
    registry: TargetRegistry,
    app_settings: StoreSettings,
    capsys,
) -> None:
    app = create_app(app_settings, reset_on_start=True)
    with TestClient(app) as client:
        transport = ClientTransportAdapter(client)
        policy = PolicyEngine(registry=registry, project_root=ROOT)
        limits = RunLimitTracker(
            ExecutionLimits(
                max_attack_attempts=1,
                max_http_requests=10,
                max_runtime_seconds=60,
            )
        )
        executor = ControlledExecutor(
            target_registry=registry,
            test_registry=SecurityTestRegistry.default(),
            policy_engine=policy,
            limits=limits,
            transport=transport,
        )
        result = executor.execute_registered_test(
            test_id="xss-reflection-001",
            attempt_number=1,
            run_id="correlation-run",
        )

    assert result.run_id == "correlation-run"
    request_ids = {exchange.request_id for exchange in result.exchanges}
    assert len(request_ids) == 2

    events = [
        event
        for event in _parse_application_events(capsys.readouterr().out)
        if event.run_id == "correlation-run"
    ]
    assert events
    assert {event.request_id for event in events} == request_ids

def test_executor_transport_exposes_fixed_correlation_not_generic_headers() -> None:
    parameters = inspect.signature(HttpTransport.send).parameters
    assert "run_id" in parameters
    assert "request_id" in parameters
    assert "headers" not in parameters

    executor_parameters = inspect.signature(
        ControlledExecutor.execute_registered_test
    ).parameters
    assert set(executor_parameters) == {
        "self",
        "test_id",
        "attempt_number",
        "run_id",
        "cancellation_requested",
    }
