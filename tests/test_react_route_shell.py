"""M10: React deep links never impersonate missing bundled assets."""
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

from dashboard.api.console import ReactRouteFiles


def test_spa_deep_links_and_asset_misses(tmp_path: Path) -> None:
    (tmp_path / "index.html").write_text("<html>MARS test shell</html>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log('ok')")
    app = FastAPI()
    app.mount("/dashboard", ReactRouteFiles(directory=tmp_path, html=True))
    with TestClient(app) as client:
        for route in ("/assessments", "/findings", "/remediation", "/reports/metrics", "/system", "/not-a-route"):
            response = client.get("/dashboard" + route)
            assert response.status_code == 200, route
            assert "MARS test shell" in response.text
            assert response.headers["content-type"].startswith("text/html")
        assert client.get("/dashboard/assets/app.js").status_code == 200
        for asset in ("/assets/missing.js", "/assets/missing.css", "/favicon.ico", "/assets/missing"):
            response = client.get("/dashboard" + asset)
            assert response.status_code == 404
            assert "MARS test shell" not in response.text
