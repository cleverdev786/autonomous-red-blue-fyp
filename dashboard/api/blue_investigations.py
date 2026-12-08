"""Authenticated review-only access to imported Blue investigations."""

from hmac import compare_digest, digest
from secrets import token_bytes
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from starlette.concurrency import run_in_threadpool

from dashboard.api.command_json import CommandTooLarge, decode_command
from schemas.common import Identifier
from services.blue.investigation_import import (
    EvidenceRevision,
    ImportDenied,
    InvestigationImports,
    InvestigationsUnavailable,
    ManualReviewDenied,
)


class ImportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: Identifier
    finding_id: Identifier


class ReferForManualReview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_revision: EvidenceRevision


def register_blue_investigations(
    store: InvestigationImports, *, allowed_origins: frozenset[str]
) -> APIRouter:
    router = APIRouter(prefix="/api/blue/investigations")
    key = token_bytes(32)

    def respond(content: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(content, status_code=status, headers={"Cache-Control": "no-store"})

    def failure(code: str, status: int) -> JSONResponse:
        return respond({"detail": code}, status)

    def csrf(owner: str) -> str:
        return digest(key, owner.encode(), "sha256").hex()

    def source_denied(exc: ImportDenied) -> JSONResponse:
        code = str(exc)
        return failure(code, 404 if code == "assessment_not_found" else 409)

    @router.get("/csrf")
    def read_csrf(request: Request) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and origin not in allowed_origins:
            return failure("invalid_origin", 403)
        return respond({"csrf_token": csrf(request.state.local_operator)})

    @router.get("")
    def list_imports(request: Request) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and origin not in allowed_origins:
            return failure("invalid_origin", 403)
        owner = request.state.local_operator
        try:
            items = store.list(owner)
        except InvestigationsUnavailable:
            return failure("investigations_unavailable", 503)
        return respond({"items": [item.model_dump(mode="json") for item in items]})

    @router.get("/from/{assessment_id}")
    def list_source(
        request: Request,
        assessment_id: Identifier,
        offset: int = Query(default=0, ge=0, le=100_000),
    ) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and origin not in allowed_origins:
            return failure("invalid_origin", 403)
        try:
            items, total = store.list_source(assessment_id, offset=offset, limit=50)
        except ImportDenied as exc:
            return source_denied(exc)
        return respond({"items": [item.model_dump(mode="json") for item in items], "total": total})

    @router.get("/{investigation_id}")
    def read_import(request: Request, investigation_id: UUID) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and origin not in allowed_origins:
            return failure("invalid_origin", 403)
        try:
            item = store.read(request.state.local_operator, investigation_id)
        except InvestigationsUnavailable:
            return failure("investigations_unavailable", 503)
        if item is None:
            return failure("investigation_not_found", 404)
        return respond(item.model_dump(mode="json"))

    def authorize_mutation(request: Request) -> JSONResponse | None:
        if request.headers.get("origin") not in allowed_origins:
            return failure("invalid_origin", 403)
        owner = request.state.local_operator
        if not compare_digest(
            request.headers.get("x-blue-csrf", "").encode(), csrf(owner).encode()
        ):
            return failure("invalid_csrf", 403)
        if (
            request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            return failure("invalid_content_type", 415)
        return None

    @router.post("")
    async def import_finding(request: Request) -> JSONResponse:
        denied = authorize_mutation(request)
        if denied is not None:
            return denied
        try:
            command = await decode_command(request, ImportFinding, limit=2048)
        except CommandTooLarge:
            return failure("oversized_request", 413)
        except (ValueError, RecursionError):
            return failure("invalid_request", 422)
        try:
            item = await run_in_threadpool(
                store.import_finding,
                request.state.local_operator,
                command.assessment_id,
                command.finding_id,
            )
        except ImportDenied as exc:
            return source_denied(exc)
        except InvestigationsUnavailable:
            return failure("investigations_unavailable", 503)
        return respond(item.model_dump(mode="json"))

    @router.post("/{investigation_id}/manual-review")
    async def refer_for_manual_review(request: Request, investigation_id: UUID) -> JSONResponse:
        denied = authorize_mutation(request)
        if denied is not None:
            return denied
        try:
            command = await decode_command(request, ReferForManualReview, limit=2048)
        except CommandTooLarge:
            return failure("oversized_request", 413)
        except (ValueError, RecursionError):
            return failure("invalid_request", 422)
        try:
            item = await run_in_threadpool(
                store.refer_for_manual_review,
                request.state.local_operator,
                investigation_id,
                command.evidence_revision,
            )
        except ManualReviewDenied as exc:
            code = str(exc)
            return failure(code, 404 if code == "investigation_not_found" else 409)
        except InvestigationsUnavailable:
            return failure("investigations_unavailable", 503)
        return respond(item.model_dump(mode="json"))

    return router
