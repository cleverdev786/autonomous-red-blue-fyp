"""Authenticated Blue fixture session reads and commands."""

import json
import secrets
import sqlite3
from typing import TypeVar
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from schemas.blue_monitoring import FixtureMonitoringCommand
from schemas.blue_team import (
    BlueFixtureCommand,
    CreateBlueFixtureSession,
    RejectBlueFixtureCandidate,
)
from services.blue.crs_monitoring import BlueCRSCollector
from services.blue.investigations import BlueFixtureInvestigations
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.remediation_policy import assess_fixture_risk
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions
from verification.blue_verification import (
    DEMO_FIXTURE_CANDIDATE,
    FixtureGateStatus,
    demo_fixture_report,
)

Command = TypeVar("Command", bound=BaseModel)


def unique_json_members(pairs: list[tuple[str, object]]) -> dict[str, object]:
    members = dict(pairs)
    if len(members) != len(pairs):
        raise ValueError("Duplicate JSON member")
    return members


def response(content: dict, status: int = 200) -> JSONResponse:
    return JSONResponse(content, status_code=status, headers={"Cache-Control": "no-store"})


def error(status: int, code: str) -> JSONResponse:
    return response({"error": {"code": code}}, status)


def denied_response(denied: BlueFixtureDenied) -> JSONResponse:
    status = {
        "monitor_already_started": 409,
        "monitor_not_found": 404,
        "rejection_conflict": 409,
        "request_conflict": 409,
        "review_unavailable": 409,
        "session_not_found": 404,
        "stale_candidate": 409,
        "stale_revision": 409,
    }.get(denied.code, 403)
    return error(status, denied.code)


def register_blue_fixture_operator(
    sessions: BlueFixtureSessions,
    *,
    allowed_origins: frozenset[str],
) -> APIRouter:
    router = APIRouter(prefix="/api/blue")
    csrf_token = secrets.token_urlsafe(32)
    monitoring = BlueFixtureMonitoring(sessions)
    crs = BlueCRSCollector(monitoring)
    investigations = BlueFixtureInvestigations(crs)

    def read_origin_allowed(request: Request) -> bool:
        origin = request.headers.get("origin")
        return origin is None or origin in allowed_origins

    @router.get("/operator/csrf")
    async def csrf(request: Request) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        return response({"csrf_token": csrf_token})

    @router.get("/sessions")
    def list_sessions(request: Request) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        try:
            records = sessions.list_recent(request.state.local_operator)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response({"items": [record.model_dump(mode="json") for record in records]})

    @router.get("/sessions/{session_id}")
    def read_session(request: Request, session_id: UUID) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        try:
            record = sessions.read(request.state.local_operator, session_id)
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(record.model_dump(mode="json"))

    async def command_body(request: Request, model: type[Command]) -> Command | JSONResponse:
        if request.headers.get("origin") not in allowed_origins:
            return error(403, "invalid_origin")
        submitted = request.headers.get("x-blue-csrf", "")
        if not secrets.compare_digest(submitted.encode(), csrf_token.encode()):
            return error(403, "invalid_csrf")
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return error(415, "invalid_content_type")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > 2048:
                return error(413, "oversized_request")
            body.extend(chunk)
        try:
            # Conflicting values cannot establish explicit authorization.
            json.loads(body.decode("utf-8"), object_pairs_hook=unique_json_members)
            return model.model_validate_json(body)
        except (ValueError, RecursionError):
            return error(422, "invalid_request")

    @router.post("/sessions")
    async def create_session(request: Request) -> JSONResponse:
        command = await command_body(request, CreateBlueFixtureSession)
        if isinstance(command, JSONResponse):
            return command
        try:
            session, created = await run_in_threadpool(
                sessions.create,
                request.state.local_operator,
                command,
            )
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(session.model_dump(mode="json"), 201 if created else 200)

    @router.post("/sessions/{session_id}/commands")
    async def submit_command(request: Request, session_id: UUID) -> JSONResponse:
        command = await command_body(request, BlueFixtureCommand)
        if isinstance(command, JSONResponse):
            return command
        try:
            await run_in_threadpool(
                sessions.submit, request.state.local_operator, session_id, command
            )
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response({"action": command.action, "fixture_only": True})

    @router.get("/sessions/{session_id}/monitoring")
    def read_monitoring(request: Request, session_id: UUID) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        try:
            record = monitoring.read(request.state.local_operator, session_id)
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(record.model_dump(mode="json"))

    @router.get("/sessions/{session_id}/monitoring/coverage")
    def read_coverage(request: Request, session_id: UUID) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        try:
            record = crs.coverage(request.state.local_operator, session_id)
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(record.model_dump(mode="json"))

    @router.get("/sessions/{session_id}/investigations")
    def read_investigations(request: Request, session_id: UUID) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        try:
            report = investigations.read(request.state.local_operator, session_id)
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(report.model_dump(mode="json"))

    @router.get("/sessions/{session_id}/verification-report")
    def read_verification_report(request: Request, session_id: UUID) -> JSONResponse:
        if not read_origin_allowed(request):
            return error(403, "invalid_origin")
        candidate = DEMO_FIXTURE_CANDIDATE
        try:
            can_reject, rejection, attempt_history = sessions.review(
                request.state.local_operator, session_id, candidate.patch_sha256
            )
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")

        report = demo_fixture_report()
        patch_risk = assess_fixture_risk(
            report,
            {
                "footprint": 0,
                "behavioral_impact": 0,
                "strategy_maturity": 0,
                "interaction": 1,
                "residual_uncertainty": 0,
            },
        )
        return response(
            {
                "fixture_only": True,
                "eligible": report.eligible,
                "candidate": {
                    "paths": candidate.paths,
                    "insertions": candidate.insertions,
                    "deletions": candidate.deletions,
                    "diff": candidate.patch.decode(),
                },
                "review": {"can_reject": can_reject, "rejection": jsonable_encoder(rejection)},
                "attempt_history": jsonable_encoder(attempt_history),
                "patch_risk": jsonable_encoder(patch_risk),
                "identity": jsonable_encoder(report.identity),
                "gates": [
                    {
                        "gate": gate.gate,
                        "status": gate.status,
                        "reason": gate.reason,
                        "checks": [
                            {
                                "check_id": check.check_id,
                                "status": FixtureGateStatus.FIXTURE_PASS
                                if check.passed
                                else check.status,
                            }
                            for check in gate.checks
                        ],
                    }
                    for gate in report.gates
                ],
            }
        )

    @router.post("/sessions/{session_id}/verification-report/rejection")
    async def reject_candidate(request: Request, session_id: UUID) -> JSONResponse:
        command = await command_body(request, RejectBlueFixtureCandidate)
        if isinstance(command, JSONResponse):
            return command
        try:
            rejection = await run_in_threadpool(
                sessions.reject_candidate,
                request.state.local_operator,
                session_id,
                DEMO_FIXTURE_CANDIDATE.patch_sha256,
                command,
            )
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(rejection.model_dump(mode="json"))

    @router.post("/sessions/{session_id}/monitoring")
    async def submit_monitoring(request: Request, session_id: UUID) -> JSONResponse:
        command = await command_body(request, FixtureMonitoringCommand)
        if isinstance(command, JSONResponse):
            return command
        try:
            record = await run_in_threadpool(
                monitoring.submit, request.state.local_operator, session_id, command.root
            )
        except BlueFixtureDenied as denied:
            return denied_response(denied)
        except (sqlite3.Error, ValidationError):
            return error(503, "fixture_store_unavailable")
        return response(record.model_dump(mode="json"))

    return router
