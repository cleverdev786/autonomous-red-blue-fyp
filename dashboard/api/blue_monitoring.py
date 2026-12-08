"""Retained passive capture reads and operator dismissals for the normal console."""

from hmac import compare_digest, digest
from pathlib import Path
from secrets import token_bytes
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from dashboard.api.command_json import CommandTooLarge, decode_command
from services.blue.retained_monitoring import (
    DismissalReason,
    InvestigationReviewDenied,
    MonitoringUnavailable,
    RetainedMonitoring,
)


class DismissInvestigation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: DismissalReason


def register_blue_monitoring(path: Path, *, allowed_origins: frozenset[str]) -> APIRouter:
    router = APIRouter(prefix="/api/blue/monitoring/captures")
    store = RetainedMonitoring(path)
    csrf_key = token_bytes(32)

    def response(content: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(content, status_code=status, headers={"Cache-Control": "no-store"})

    def denied_origin(request: Request) -> bool:
        origin = request.headers.get("origin")
        return origin is not None and origin not in allowed_origins

    def csrf(operator: str) -> str:
        return digest(csrf_key, operator.encode(), "sha256").hex()

    def review_denied(error: InvestigationReviewDenied) -> JSONResponse:
        code = str(error)
        return response({"detail": code}, 404 if code == "investigation_not_found" else 409)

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

    @router.get("/{session_id}/investigations/{group_id}/dismissal")
    def read_dismissal(request: Request, session_id: UUID, group_id: UUID) -> JSONResponse:
        if denied_origin(request):
            return response({"detail": "invalid_origin"}, 403)
        operator = request.state.local_operator
        try:
            decision = store.read_dismissal(operator, session_id, group_id)
        except InvestigationReviewDenied as error:
            return review_denied(error)
        except MonitoringUnavailable:
            return response({"detail": "monitoring_unavailable"}, 503)
        return response(
            {
                "dismissal": decision.model_dump(mode="json") if decision is not None else None,
                "csrf_token": csrf(operator),
            }
        )

    @router.post("/{session_id}/investigations/{group_id}/dismissal")
    async def dismiss(request: Request, session_id: UUID, group_id: UUID) -> JSONResponse:
        if request.headers.get("origin") not in allowed_origins:
            return response({"detail": "invalid_origin"}, 403)
        operator = request.state.local_operator
        if not compare_digest(
            request.headers.get("x-blue-csrf", "").encode(), csrf(operator).encode()
        ):
            return response({"detail": "invalid_csrf"}, 403)
        if (
            request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            return response({"detail": "invalid_content_type"}, 415)
        try:
            command = await decode_command(request, DismissInvestigation, limit=2048)
        except CommandTooLarge:
            return response({"detail": "oversized_request"}, 413)
        except (ValueError, RecursionError):
            return response({"detail": "invalid_request"}, 422)
        try:
            decision = await run_in_threadpool(
                store.dismiss, operator, session_id, group_id, command.reason
            )
        except InvestigationReviewDenied as error:
            return review_denied(error)
        except MonitoringUnavailable:
            return response({"detail": "monitoring_unavailable"}, 503)
        return response(decision.model_dump(mode="json"))

    return router
