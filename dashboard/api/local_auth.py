"""Small in-memory login boundary for the loopback-only MARS console."""

from __future__ import annotations

import secrets
import time

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Receive, Scope, Send

from dashboard.api.local_credentials import (
    MAX_PASSWORD_LENGTH,
    MAX_USERNAME_LENGTH,
    hash_password,
    load_login,
)

COOKIE = "mars_session"
SESSION_SECONDS = 12 * 60 * 60


class LoginCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=MAX_USERNAME_LENGTH)
    password: str = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)


class LocalSessions:
    def __init__(self) -> None:
        self.tokens: dict[str, tuple[float, str, bytes | None]] = {}

    def create(self, operator: str, revision: bytes | None = None) -> str:
        token = secrets.token_urlsafe(32)
        self.tokens[token] = (time.monotonic() + SESSION_SECONDS, operator, revision)
        return token

    def operator(self, token: str | None) -> str | None:
        if token is None:
            return None
        record = self.tokens.get(token)
        if record is None:
            return None
        expires, operator, revision = record
        if expires <= time.monotonic():
            self.tokens.pop(token, None)
            return None
        if revision is not None:
            current = load_login()
            if current is None or current[1] != revision:
                self.tokens.pop(token, None)
                return None
        return operator

    def remove(self, token: str | None) -> None:
        if token:
            self.tokens.pop(token, None)


class AuthRoute(APIRoute):
    def get_route_handler(self):
        handle = super().get_route_handler()

        async def redact_validation(request: Request) -> Response:
            try:
                return await handle(request)
            except RequestValidationError:
                # FastAPI's default validation response may include submitted passwords.
                return JSONResponse({"detail": "Invalid authentication request."}, status_code=422)

        return redact_validation


class RequireLocalSession:
    def __init__(self, app: ASGIApp, sessions: LocalSessions) -> None:
        self.app = app
        self.sessions = sessions

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if (
            scope["type"] == "http"
            and path.startswith("/api/")
            and not path.startswith("/api/auth/")
            and path != "/api/health"
        ):
            operator = self.sessions.operator(Request(scope).cookies.get(COOKIE))
            if operator is None:
                await JSONResponse(
                    {"error": {"code": "login_required", "message": "Login required."}},
                    status_code=401,
                    headers={"Cache-Control": "no-store"},
                )(scope, receive, send)
                return
            scope.setdefault("state", {})["local_operator"] = operator
        await self.app(scope, receive, send)


def install_local_auth(
    app: FastAPI,
    *,
    allowed_origins: frozenset[str],
    blue_fixture: bool = False,
) -> None:
    sessions = LocalSessions()
    app.add_middleware(RequireLocalSession, sessions=sessions)
    router = APIRouter(prefix="/api/auth", tags=["Authentication"], route_class=AuthRoute)

    def approved_origin(request: Request) -> bool:
        return request.headers.get("origin") in allowed_origins

    def profile(operator: str) -> dict:
        data = {"authenticated": True, "username": operator}
        if blue_fixture:
            data["blue_fixture"] = True
        return data

    @router.get("/session")
    async def session(request: Request) -> JSONResponse:
        operator = sessions.operator(request.cookies.get(COOKIE))
        if operator is None:
            return JSONResponse({"authenticated": False}, status_code=401)
        return JSONResponse(profile(operator))

    @router.post("/login")
    async def login(command: LoginCommand, request: Request) -> JSONResponse:
        if not approved_origin(request):
            return JSONResponse({"error": "Login unavailable."}, status_code=403)
        authenticated = authenticate(command)
        if authenticated is None:
            return JSONResponse({"error": "Invalid username or password."}, status_code=401)
        operator, revision = authenticated
        response = JSONResponse(profile(operator))
        response.set_cookie(
            COOKIE,
            sessions.create(operator, revision),
            max_age=SESSION_SECONDS,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return response

    @router.post("/logout", status_code=204)
    async def logout(request: Request) -> Response:
        if not approved_origin(request):
            return JSONResponse({"error": "Logout unavailable."}, status_code=403)
        sessions.remove(request.cookies.get(COOKIE))
        response = Response(status_code=204)
        response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict")
        return response

    app.include_router(router)


def authenticate(command: LoginCommand) -> tuple[str, bytes | None] | None:
    configured = load_login()
    if configured is None:
        return None
    verifier, revision = configured
    try:
        actual = hash_password(command.password, verifier.salt)
        same_operator = secrets.compare_digest(
            command.username.encode(), verifier.username.encode()
        )
    except ValueError:
        return None
    same_password = secrets.compare_digest(actual, bytes.fromhex(verifier.digest))
    if same_operator and same_password:
        return verifier.username, revision
    return None
