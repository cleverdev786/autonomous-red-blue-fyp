import asyncio
import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from dashboard.api import console
from dashboard.api.console import create_console_app
from services.blue.sessions import BlueFixtureSessions
from tests.http_support import ASGIClient

ORIGIN = "http://127.0.0.1:8090"
SESSIONS = "/api/blue/sessions"


@pytest.fixture
def fixture_console(monkeypatch):
    salt = "blue-test-salt"
    password = "blue-test-password"
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1).hex()
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "fixture-operator")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", salt)
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", digest)
    now = [datetime(2026, 12, 3, tzinfo=UTC)]

    def login(client, username="fixture-operator"):
        response = client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
            headers={"Origin": ORIGIN},
        )
        assert response.status_code == 200
        headers = {"Origin": ORIGIN, "Cookie": f"mars_session={response.cookies['mars_session']}"}
        csrf = client.get("/api/blue/operator/csrf", headers=headers)
        assert csrf.status_code == 200
        return {**headers, "X-Blue-CSRF": csrf.json()["csrf_token"]}

    with BlueFixtureSessions(clock=lambda: now[0]) as sessions:

        def make_client():
            return ASGIClient(create_console_app(blue_fixture_sessions=sessions))

        payload = {
            "request_id": "request-1",
            "confirmed": True,
            "scope": {
                "target_id": "blue-fixture",
                "source_snapshot": "blue-fixture-v1",
                "mode": "manual",
                "expires_at": (now[0] + timedelta(minutes=20)).isoformat(),
            },
        }
        yield make_client, login, payload, now


def test_authorized_fixture_session_survives_app_recreation(fixture_console):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    created = client.post(SESSIONS, json=payload, headers=login(client))
    assert created.status_code == 201
    session = created.json()
    assert session["scope"] == {
        **payload["scope"],
        "expires_at": "2026-12-03T00:20:00Z",
    }
    assert session["operator"] == "fixture-operator"
    assert session["fixture_only"] is True
    assert session["revision"] == 1

    restarted = make_client()
    replay = restarted.post(SESSIONS, json=payload, headers=login(restarted))
    assert replay.status_code == 200
    assert replay.json() == session


def test_reads_report_persisted_scope_and_never_create_work(fixture_console):
    make_client, login, payload, now = fixture_console
    client = make_client()
    assert client.get(SESSIONS).status_code == 401
    headers = login(client)
    assert client.get(SESSIONS, headers=headers).json() == {"items": []}
    assert client.get(SESSIONS, headers=headers).json() == {"items": []}
    assert client.get("/api/auth/session", headers=headers).json()["blue_fixture"] is True
    assert (
        client.get(SESSIONS, headers={**headers, "Origin": "https://invalid.test"}).status_code
        == 403
    )
    session = client.post(SESSIONS, headers=headers, json=payload).json()
    path = f"{SESSIONS}/{session['session_id']}"
    restarted = make_client()
    headers = login(restarted)
    detail = restarted.get(path, headers=headers)
    assert detail.headers["cache-control"] == "no-store"
    assert detail.json() == {"session": session, "status": "active", "revision": 1}
    assert restarted.get(SESSIONS, headers=headers).json() == {"items": [detail.json()]}
    assert restarted.get(path + "/commands", headers=headers).status_code == 405
    now[0] += timedelta(minutes=20)
    assert restarted.get(path, headers=headers).json()["status"] == "expired"
    expired = restarted.post(
        path + "/commands", headers=headers, json={"action": "revoke", "expected_revision": 1}
    )
    assert expired.status_code == 403
    assert expired.json()["error"]["code"] == "scope_expired"


def test_reads_hide_foreign_scopes_and_revision_tracks_revocation(fixture_console, monkeypatch):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    session = client.post(SESSIONS, json=payload, headers=owner).json()
    path = f"{SESSIONS}/{session['session_id']}"
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    other = login(client, "other-operator")
    assert client.get(SESSIONS, headers=other).json() == {"items": []}
    assert client.get(path, headers=other).status_code == 404
    assert client.get(f"{SESSIONS}/unknown", headers=owner).status_code == 422
    command = {"action": "revoke", "expected_revision": 1}
    assert client.post(path + "/commands", json=command, headers=owner).status_code == 200
    projected = client.get(path, headers=owner).json()
    assert projected == {"session": session, "status": "revoked", "revision": 2}
    stale = client.post(path + "/commands", json=command, headers=owner)
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "stale_revision"
    assert client.get(path, headers=owner).json() == projected


def test_concurrent_create_retries_return_same_session(fixture_console):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    headers = login(client)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(client.post, SESSIONS, json=payload, headers=headers)
        second = pool.submit(client.post, SESSIONS, json=payload, headers=headers)
        results = first.result(), second.result()
    assert sorted(result.status_code for result in results) == [200, 201]
    assert results[0].json() == results[1].json()


@pytest.mark.parametrize(
    ("action", "expected_status"),
    [("check_scope", 200), ("start", 422), ("monitor", 422), ("verify", 422), ("commit", 422)],
)
def test_fixture_admits_only_scope_commands(fixture_console, action, expected_status):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    headers = login(client)
    session = client.post(SESSIONS, json=payload, headers=headers).json()
    result = client.post(
        f"{SESSIONS}/{session['session_id']}/commands", json={"action": action}, headers=headers
    )
    assert result.status_code == expected_status


def test_scope_expires_and_revocation_survives_app_recreation(fixture_console):
    make_client, login, payload, now = fixture_console
    client = make_client()
    headers = login(client)
    first = client.post(SESSIONS, json=payload, headers=headers).json()
    second = client.post(
        SESSIONS, json={**payload, "request_id": "request-2"}, headers=headers
    ).json()
    first_url = f"{SESSIONS}/{first['session_id']}/commands"
    second_url = f"{SESSIONS}/{second['session_id']}/commands"
    assert client.post(first_url, json={"action": "revoke"}, headers=headers).status_code == 200

    restarted = make_client()
    headers = login(restarted)
    revoked = restarted.post(first_url, json={"action": "check_scope"}, headers=headers)
    assert revoked.status_code == 403
    assert revoked.json()["error"]["code"] == "scope_revoked"
    assert restarted.post(SESSIONS, json=payload, headers=headers).status_code == 403

    now[0] += timedelta(minutes=20)
    expired = restarted.post(second_url, json={"action": "check_scope"}, headers=headers)
    assert expired.status_code == 403
    assert expired.json()["error"]["code"] == "scope_expired"


def test_only_session_owner_can_issue_commands(fixture_console, monkeypatch):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    session = client.post(SESSIONS, json=payload, headers=owner).json()
    path = f"{SESSIONS}/{session['session_id']}/commands"

    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    other = login(client, "other-operator")
    assert client.post(path, json={"action": "revoke"}, headers=other).status_code == 404
    assert client.post(path, json={"action": "check_scope"}, headers=owner).status_code == 200


def test_create_requires_login_origin_csrf_and_explicit_valid_scope(fixture_console):
    make_client, login, payload, now = fixture_console
    client = make_client()
    assert client.post(SESSIONS, json=payload).status_code == 401
    headers = login(client)
    assert (
        client.post(SESSIONS, json=payload, headers={**headers, "X-Blue-CSRF": "wrong"}).status_code
        == 403
    )
    assert (
        client.post(
            SESSIONS, json=payload, headers={**headers, "Origin": "https://untrusted.test"}
        ).status_code
        == 403
    )

    assert (
        client.post(SESSIONS, json={**payload, "confirmed": False}, headers=headers).status_code
        == 403
    )
    assert (
        client.post(SESSIONS, json={**payload, "confirmed": 1}, headers=headers).status_code == 422
    )
    for field, value in (
        ("target_id", "vulnerable-store"),
        ("source_snapshot", "actual-source"),
        ("allow_execution", True),
    ):
        assert (
            client.post(
                SESSIONS,
                json={**payload, "scope": {**payload["scope"], field: value}},
                headers=headers,
            ).status_code
            == 422
        )
    for expiry in (now[0], now[0] + timedelta(hours=2)):
        assert (
            client.post(
                SESSIONS,
                headers=headers,
                json={**payload, "scope": {**payload["scope"], "expires_at": expiry.isoformat()}},
            ).status_code
            == 403
        )
    assert (
        client.post(SESSIONS, json={**payload, "extra": "x" * 2048}, headers=headers).status_code
        == 413
    )
    assert client.post(SESSIONS, json=payload, headers=headers).status_code == 201
    changed = {**payload, "scope": {**payload["scope"], "mode": "autonomous"}}
    assert client.post(SESSIONS, json=changed, headers=headers).status_code == 409


def test_fixture_console_excludes_red_and_cannot_disable_login(fixture_console, tmp_path):
    make_client, login, _, _ = fixture_console
    client = make_client()
    assert client.get("/api/red/operator/csrf", headers=login(client)).status_code == 404
    red_only = ASGIClient(create_console_app(red_state_db=tmp_path / "red.db", require_login=False))
    assert red_only.get("/api/red/operator/csrf").status_code == 200
    assert red_only.get("/api/blue/operator/csrf").status_code == 404
    with BlueFixtureSessions() as sessions:
        with pytest.raises(ValueError):
            create_console_app(blue_fixture_sessions=sessions, require_login=False)
        with pytest.raises(ValueError):
            create_console_app(blue_fixture_sessions=sessions, red_state_db=tmp_path / "red.db")


def test_fixture_lifespan_never_initializes_red(monkeypatch):
    def deny_red_runtime(**_kwargs):
        pytest.fail("The fixture app initialized the Red runtime")

    monkeypatch.setattr(console, "RedRuntime", deny_red_runtime)
    with BlueFixtureSessions() as sessions:
        app = create_console_app(blue_fixture_sessions=sessions)

        async def run_lifespan():
            async with app.router.lifespan_context(app):
                pass

        asyncio.run(run_lifespan())
