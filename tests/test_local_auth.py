"""Application-wide local login contract."""

import hashlib
import logging
import os
from types import SimpleNamespace

import pytest

from dashboard.api import local_auth
from dashboard.api.console import create_console_app
from services.blue.sessions import BlueFixtureSessions
from tests.http_support import request

ORIGIN = {"Origin": "http://127.0.0.1:8090"}
PROTECTED = "/api/red/operator/csrf"


@pytest.fixture
def credentials(monkeypatch):
    username = "test-user"
    salt = "test-salt"
    password = "disposable-test-password"
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1).hex()
    monkeypatch.setenv("MARS_LOGIN_USERNAME", username)
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", salt)
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", digest)
    return {"username": username, "password": password}


@pytest.mark.parametrize(
    "changes",
    [
        dict.fromkeys(
            ("MARS_LOGIN_USERNAME", "MARS_LOGIN_PASSWORD_SALT", "MARS_LOGIN_PASSWORD_HASH")
        ),
        {"MARS_LOGIN_USERNAME": None},
        {"MARS_LOGIN_PASSWORD_SALT": None},
        {"MARS_LOGIN_PASSWORD_HASH": None},
        {"MARS_LOGIN_USERNAME": " "},
        {"MARS_LOGIN_PASSWORD_SALT": " "},
        {"MARS_LOGIN_PASSWORD_HASH": "x" * 128},
        {"MARS_LOGIN_PASSWORD_HASH": "ab " * 42 + "ab"},
        {"MARS_LOGIN_PASSWORD_HASH": "deadbeef" * 2},
    ],
    ids=[
        "missing",
        "no-user",
        "no-salt",
        "no-hash",
        "blank-user",
        "blank-salt",
        "non-hex",
        "spaced-digest",
        "short-digest",
    ],
)
def test_invalid_configuration_denies_login_before_hashing(
    tmp_path,
    monkeypatch,
    credentials,
    changes,
    caplog,
):
    caplog.set_level(logging.DEBUG)
    for key, value in changes.items():
        if value is None:
            monkeypatch.delenv(key)
        else:
            monkeypatch.setenv(key, value)

    def unexpected_hash(*args, **kwargs):
        pytest.fail("Invalid configuration reached the password verifier")

    monkeypatch.setattr(local_auth.hashlib, "scrypt", unexpected_hash)
    app = create_console_app(red_state_db=tmp_path / "red.db")
    assert request(app, "GET", "/api/health").json() == {"status": "ok"}
    response = request(app, "POST", "/api/auth/login", json=credentials, headers=ORIGIN)
    assert response.status_code == 401
    assert response.json() == {"error": "Invalid username or password."}
    assert "set-cookie" not in response.headers
    assert request(app, "GET", PROTECTED).status_code == 401
    for value in (
        *credentials.values(),
        os.getenv("MARS_LOGIN_PASSWORD_SALT", ""),
        os.getenv("MARS_LOGIN_PASSWORD_HASH", ""),
    ):
        if value.strip():
            assert value not in response.text and value not in caplog.text


def test_missing_configuration_keeps_blue_fixture_protected(monkeypatch, credentials):
    monkeypatch.delenv("MARS_LOGIN_PASSWORD_HASH")
    with BlueFixtureSessions() as sessions:
        app = create_console_app(blue_fixture_sessions=sessions)
        response = request(app, "POST", "/api/auth/login", json=credentials, headers=ORIGIN)
        assert response.status_code == 401
        assert "set-cookie" not in response.headers
        assert request(app, "GET", "/api/blue/sessions").status_code == 401


def test_login_protects_application_api_with_http_only_session(tmp_path, credentials):
    app = create_console_app(red_state_db=tmp_path / "red.db")

    assert request(app, "GET", PROTECTED).status_code == 401
    assert (
        request(
            app,
            "POST",
            "/api/auth/login",
            json={
                **credentials,
                "password": "wrong",
            },
            headers=ORIGIN,
        ).status_code
        == 401
    )

    logged_in = request(app, "POST", "/api/auth/login", json=credentials, headers=ORIGIN)
    assert logged_in.status_code == 200
    cookie = logged_in.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    cookie_header = {"Cookie": f"mars_session={logged_in.cookies['mars_session']}"}
    assert request(app, "GET", "/api/auth/session", headers=cookie_header).json() == {
        "authenticated": True,
        "username": credentials["username"],
    }
    assert request(app, "GET", PROTECTED, headers=cookie_header).status_code == 200
    assert request(app, "POST", "/api/auth/logout", headers=cookie_header).status_code == 403
    logged_out = request(app, "POST", "/api/auth/logout", headers={**cookie_header, **ORIGIN})
    assert logged_out.status_code == 204
    assert "Max-Age=0" in logged_out.headers["set-cookie"]
    assert request(app, "GET", PROTECTED, headers=cookie_header).status_code == 401


def test_session_keeps_authenticated_identity_until_expiry(tmp_path, monkeypatch, credentials):
    now = [1000.0]
    monkeypatch.setattr(local_auth, "time", SimpleNamespace(monotonic=lambda: now[0]))
    app = create_console_app(red_state_db=tmp_path / "red.db")
    login = request(app, "POST", "/api/auth/login", json=credentials, headers=ORIGIN)
    headers = {"Cookie": f"mars_session={login.cookies['mars_session']}"}
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "replacement-user")
    session = request(app, "GET", "/api/auth/session", headers=headers)
    assert session.json()["username"] == credentials["username"]
    now[0] += local_auth.SESSION_SECONDS
    assert request(app, "GET", "/api/auth/session", headers=headers).status_code == 401
    assert request(app, "GET", PROTECTED, headers=headers).status_code == 401


def test_malformed_login_does_not_echo_credentials(tmp_path, credentials, caplog):
    caplog.set_level(logging.DEBUG)
    app = create_console_app(red_state_db=tmp_path / "red.db")
    password = credentials["password"] * 10
    response = request(
        app,
        "POST",
        "/api/auth/login",
        json={**credentials, "password": password},
        headers=ORIGIN,
    )
    assert response.status_code == 422
    assert credentials["password"] not in response.text
    assert credentials["password"] not in caplog.text


def test_login_supports_unicode_operator_and_uppercase_hex(tmp_path, monkeypatch, credentials):
    username = "opérateur"
    monkeypatch.setenv("MARS_LOGIN_USERNAME", username)
    digest = hashlib.scrypt(
        credentials["password"].encode(),
        salt=b"test-salt",
        n=2**14,
        r=8,
        p=1,
    ).hex()
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", digest.upper())
    app = create_console_app(red_state_db=tmp_path / "red.db")
    response = request(
        app,
        "POST",
        "/api/auth/login",
        json={**credentials, "username": username},
        headers=ORIGIN,
    )
    assert response.status_code == 200
    assert response.json()["username"] == username


def test_login_rejects_foreign_origin(tmp_path, credentials):
    app = create_console_app(red_state_db=tmp_path / "red.db")
    response = request(
        app,
        "POST",
        "/api/auth/login",
        json=credentials,
        headers={"Origin": "https://foreign.example"},
    )
    assert response.status_code == 403
