"""Small in-memory login boundary for the loopback-only MARS console."""

from __future__ import annotations

import hashlib
import os
import secrets
import time

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field
from starlette.types import ASGIApp, Receive, Scope, Send

COOKIE = "mars_session"
SESSION_SECONDS = 12 * 60 * 60
MAX_USERNAME_LENGTH = 100


class LoginCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=MAX_USERNAME_LENGTH)
    password: str = Field(min_length=1, max_length=200)


class LocalSessions:
    def __init__(self) -> None:
        self.tokens: dict[str, tuple[float, str]] = {}

    def create(self, operator: str) -> str:
        token = secrets.token_urlsafe(32)
        self.tokens[token] = (time.monotonic() + SESSION_SECONDS, operator)
        return token

    def operator(self, token: str | None) -> str | None:
        if token is None:
            return None
        record = self.tokens.get(token)
        if record is None:
            return None
        expires, operator = record
        if expires <= time.monotonic():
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
        operator = authenticate(command)
        if operator is None:
            return JSONResponse({"error": "Invalid username or password."}, status_code=401)
        response = JSONResponse(profile(operator))
        response.set_cookie(
            COOKIE,
            sessions.create(operator),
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


def authenticate(command: LoginCommand) -> str | None:
    operator = os.getenv("MARS_LOGIN_USERNAME", "")
    salt = os.getenv("MARS_LOGIN_PASSWORD_SALT", "")
    digest = os.getenv("MARS_LOGIN_PASSWORD_HASH", "")
    if (
        not operator.strip()
        or not operator.isprintable()
        or len(operator) > MAX_USERNAME_LENGTH
        or not salt.strip()
        or len(digest) != 128
    ):
        return None

    try:
        expected = bytes.fromhex(digest)
        if len(expected) != 64:
            return None
        actual = hashlib.scrypt(command.password.encode(), salt=salt.encode(), n=2**14, r=8, p=1)
        same_operator = secrets.compare_digest(command.username.encode(), operator.encode())
    except ValueError:
        return None
    if same_operator and secrets.compare_digest(actual, expected):
        return operator
    return None
