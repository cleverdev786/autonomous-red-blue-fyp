"""Authenticated reads of retained passive captures for the normal console."""

from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from services.blue.retained_monitoring import MonitoringUnavailable, RetainedMonitoring


def register_blue_monitoring(path: Path, *, allowed_origins: frozenset[str]) -> APIRouter:
    router = APIRouter(prefix="/api/blue/monitoring/captures")
    store = RetainedMonitoring(path)

    def response(content: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(content, status_code=status, headers={"Cache-Control": "no-store"})

    def denied_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        return origin is not None and origin not in allowed_origins

    @router.get("")
    def list_captures(request: Request) -> JSONResponse:
        if denied_origin(request):
            return response({"detail": "invalid_origin"}, 403)
        try:
            items = store.list_recent(request.state.local_operator)
        except MonitoringUnavailable:
            return response({"detail": "monitoring_unavailable"}, 503)
        return response({"items": [item.model_dump(mode="json") for item in items]})

    @router.get("/{session_id}")
    def capture_detail(request: Request, session_id: str) -> JSONResponse:
        if denied_origin(request):
            return response({"detail": "invalid_origin"}, 403)
        try:
            session = UUID(session_id)
        except ValueError:
            return response({"detail": "capture_not_found"}, 404)
        try:
            capture = store.read(request.state.local_operator, session)
        except MonitoringUnavailable:
            return response({"detail": "monitoring_unavailable"}, 503)
        if capture is None:
            return response({"detail": "capture_not_found"}, 404)
        return response(capture.model_dump(mode="json"))

    return router
