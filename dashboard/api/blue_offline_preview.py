"""Authenticated reads of the latest offline Blue qualification bundle."""

from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from services.blue.offline_previews import BundleStore, PreviewUnavailable


def register_offline_previews(directory: Path, *, allowed_origins: frozenset[str]) -> APIRouter:
    router = APIRouter(prefix="/api/blue/offline-preview")
    store = BundleStore(directory)

    def respond(data: dict, status: int = 200) -> JSONResponse:
        return JSONResponse(data, status_code=status, headers={"Cache-Control": "no-store"})

    def read(request: Request, bundle_id: UUID | None = None) -> JSONResponse:
        origin = request.headers.get("origin")
        if origin is not None and origin not in allowed_origins:
            return respond({"detail": "invalid_origin"}, 403)
        try:
            bundle = store.read(request.state.local_operator, bundle_id)
        except PreviewUnavailable:
            return respond({"detail": "offline_preview_unavailable"}, 503)
        if bundle is None:
            return respond({"detail": "offline_preview_not_found"}, 404)
        return respond(bundle.model_dump(mode="json", exclude={"owner"}))

    @router.get("")
    def latest(request: Request) -> JSONResponse:
        return read(request)

    @router.get("/{bundle_id}")
    def detail(request: Request, bundle_id: UUID) -> JSONResponse:
        return read(request, bundle_id)

    return router
