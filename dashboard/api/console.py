"""Local MARS application: authentication, health and deterministic Red assessment."""
from __future__ import annotations

import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from dashboard.api.blue_investigations import register_blue_investigations
from dashboard.api.blue_monitoring import register_blue_monitoring
from dashboard.api.blue_offline_preview import register_offline_previews
from dashboard.api.blue_operator import register_blue_fixture_operator
from dashboard.api.local_auth import install_local_auth
from dashboard.api.red_operator import register_red_operator
from services.blue.investigation_import import InvestigationImports
from services.blue.offline_previews import preview_directory
from services.blue.retained_monitoring import monitoring_db
from services.blue.sessions import BlueFixtureSessions
from services.red_runtime import RedRuntime
from services.target_registry import TargetRegistry

ALLOWED_ORIGINS = frozenset({
    "http://127.0.0.1:8090", "http://localhost:8090",
    "http://127.0.0.1:5173", "http://localhost:5173",
})
REACT_DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"


class ReactRouteFiles(StaticFiles):
    """Only extension-free React routes receive the SPA shell on a 404."""

    async def get_response(self, path: str, scope: dict) -> Response:
        try:
            response = await super().get_response(path, scope)
        except StarletteHTTPException as exc:
            if exc.status_code != 404:
                raise
            response = None
        if response is not None and response.status_code != 404:
            return response
        # Missing assets must remain 404; never return HTML as JavaScript or CSS.
        segments = path.strip("/").split("/")
        if (
            scope.get("method") not in {"GET", "HEAD"}
            or not all(
                segment and segment.replace("-", "").replace("_", "").isalnum()
                for segment in segments
            )
            or segments[0] == "assets"
            or any("." in segment for segment in segments)
        ):
            raise HTTPException(status_code=404)
        return FileResponse(
            Path(self.directory) / "index.html",
            media_type="text/html",
            headers={"Cache-Control": "no-store"},
        )


def create_console_app(
    *, red_state_db: str | Path | None = None, require_login: bool = True,
    blue_fixture_sessions: BlueFixtureSessions | None = None,
    blue_fixture_example_session_id: UUID | None = None,
    blue_monitoring_db: Path | None = None,
) -> FastAPI:
    if blue_fixture_sessions is not None and (red_state_db is not None or not require_login):
        raise ValueError("The Blue fixture console requires login and excludes Red state.")
    if blue_fixture_example_session_id is not None and blue_fixture_sessions is None:
        raise ValueError("The Overview example requires the Blue fixture console.")
    if blue_monitoring_db is not None and (blue_fixture_sessions is not None or not require_login):
        raise ValueError("Retained Blue monitoring requires the authenticated normal console.")
    project_root = Path(__file__).resolve().parents[2]
    red_db = Path(red_state_db) if red_state_db is not None else (
        Path.home() / ".local/state/mars/red_assessments.sqlite3"
    )
    registry = None if blue_fixture_sessions is not None else TargetRegistry.from_directories(
        targets_dir=project_root / "config/targets",
        security_tests_dir=project_root / "config/security_tests",
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        assert registry is not None
        try:
            if red_state_db is None:
                # Only the default directory is owned and provisioned by the console.
                red_db.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            runtime = RedRuntime(root=project_root, state_db=red_db, registry=registry)
        except (OSError, sqlite3.Error) as exc:
            raise RuntimeError(f"Cannot initialize MARS state at {red_db}: {exc}") from exc
        runtime.start()
        try:
            yield
        finally:
            runtime.stop()

    app = FastAPI(title="MARS", docs_url=None, redoc_url=None, openapi_url=None,
                  lifespan=lifespan if blue_fixture_sessions is None else None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
    app.add_middleware(
        CORSMiddleware, allow_origins=sorted(ALLOWED_ORIGINS),
        allow_methods=["GET", "POST"],
        allow_headers=["Authorization", "Content-Type", "X-Blue-CSRF",
                       *(["X-Red-CSRF"] if blue_fixture_sessions is None else [])],
        allow_credentials=True,
    )
    if require_login:
        install_local_auth(
            app, allowed_origins=ALLOWED_ORIGINS, blue_fixture=blue_fixture_sessions is not None,
        )

    @app.get("/api/health")
    async def health() -> dict:
        return {"status": "ok"}

    if blue_fixture_sessions is not None:
        app.include_router(register_blue_fixture_operator(
            blue_fixture_sessions, allowed_origins=ALLOWED_ORIGINS,
            example_session_id=blue_fixture_example_session_id,
        ))
    else:
        assert registry is not None
        if require_login:
            app.include_router(register_blue_investigations(
                InvestigationImports(red_db, registry), allowed_origins=ALLOWED_ORIGINS,
            ))
            app.include_router(register_blue_monitoring(
                blue_monitoring_db or monitoring_db(red_db.parent), allowed_origins=ALLOWED_ORIGINS,
            ))
            app.include_router(register_offline_previews(
                preview_directory(red_db.parent), allowed_origins=ALLOWED_ORIGINS,
            ))
        app.include_router(register_red_operator(
            state_db=red_db, allowed_origins=ALLOWED_ORIGINS, registry=registry,
        ))
    if (REACT_DIST / "index.html").is_file():
        app.mount("/dashboard", ReactRouteFiles(directory=REACT_DIST, html=True))
    else:
        @app.get("/dashboard/")
        async def missing_build(response: Response) -> dict:
            response.status_code = 503
            return {"detail": "Build the React dashboard: cd dashboard/frontend && npm run build"}

    @app.get("/", include_in_schema=False)
    async def index() -> RedirectResponse:
        return RedirectResponse("/dashboard/", status_code=307)

    return app


app = create_console_app()
