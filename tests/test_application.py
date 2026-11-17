from tests.http_support import request

"""The application exposes only authentication, health and the Red workspace."""


import pytest

from dashboard.api.console import create_console_app


def test_health_and_red_work_without_research_or_model_configuration(tmp_path):
    app = create_console_app(red_state_db=tmp_path / "red.db", require_login=False)
    response = request(app, "GET", "/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert request(app, "GET", "/api/red/targets").status_code == 200


@pytest.mark.parametrize("path", [
    "/api/overview", "/api/runs", "/api/metrics/rq1", "/api/mars/plans",
    "/api/mars/jobs", "/api/console/status", "/api/console/models/local",
    "/api/console/assessment/registry", "/api/console/q8/status",
    "/research-dashboard/",
])
def test_retired_interfaces_are_absent(tmp_path, path):
    app = create_console_app(red_state_db=tmp_path / "red.db", require_login=False)
    assert path not in {getattr(route, "path", None) for route in app.routes}
    assert request(app, "GET", path).status_code == 404


def test_foreign_host_is_denied(tmp_path):
    app = create_console_app(red_state_db=tmp_path / "red.db", require_login=False)
    assert request(app, "GET", "/api/health", headers={"Host": "foreign.example"}).status_code == 400
