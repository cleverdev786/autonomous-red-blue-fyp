import asyncio
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from dashboard.api import console
from dashboard.api.console import create_console_app
from services.blue.sessions import BlueFixtureSessions
from tests.http_support import ASGIClient

ORIGIN = "http://127.0.0.1:8090"
SESSIONS = "/api/blue/sessions"


@pytest.fixture
def fixture_store():
    now = [datetime(2026, 12, 3, tzinfo=UTC)]
    with BlueFixtureSessions(clock=lambda: now[0]) as sessions:
        yield sessions, now


@pytest.fixture
def fixture_console(monkeypatch, fixture_store):
    salt = "blue-test-salt"
    password = "blue-test-password"
    digest = hashlib.scrypt(password.encode(), salt=salt.encode(), n=2**14, r=8, p=1).hex()
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "fixture-operator")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", salt)
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", digest)
    sessions, now = fixture_store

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

    with ExitStack() as clients:

        def make_client(*, reopen=False, example_session_id=None):
            store = (
                clients.enter_context(
                    BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0])
                )
                if reopen
                else sessions
            )
            return ASGIClient(create_console_app(
                blue_fixture_sessions=store, blue_fixture_example_session_id=example_session_id,
            ))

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


def test_overview_exposes_only_the_explicit_owned_fixture_pair(
    fixture_console, fixture_store, monkeypatch
):
    make_client, login, payload, _ = fixture_console
    store, _ = fixture_store
    original = make_client()
    headers = login(original)
    paired = original.post(SESSIONS, json=payload, headers=headers).json()["session_id"]
    newer = original.post(
        SESSIONS, json={**payload, "request_id": "newer-unpaired"}, headers=headers
    ).json()["session_id"]
    baseline = store.database_path.read_bytes()

    linked = make_client(reopen=True, example_session_id=UUID(paired))
    assert linked.get(SESSIONS).status_code == 401
    owner = login(linked)
    page = linked.get(SESSIONS, headers=owner).json()
    assert [item["session"]["session_id"] for item in page["items"]] == [newer, paired]
    assert page["example_session_id"] == paired
    report = linked.get(f"{SESSIONS}/{paired}/verification-report", headers=owner).json()
    assert report["fixture_only"] is True and report["eligible"] is False
    assert linked.get("/api/red/operator/csrf", headers=owner).status_code == 404

    absent = make_client(example_session_id=uuid4())
    assert absent.get(SESSIONS, headers=login(absent)).json()["example_session_id"] is None
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    other = login(linked, "other-operator")
    assert linked.get(SESSIONS, headers=other).json() == {"items": [], "example_session_id": None}
    assert linked.get(f"{SESSIONS}/{paired}", headers=other).status_code == 404
    assert store.database_path.read_bytes() == baseline


def test_overview_pair_lookup_does_not_observe_expiry_outside_recent_history(
    fixture_console, fixture_store
):
    make_client, login, payload, now = fixture_console
    store, _ = fixture_store
    original = make_client()
    headers = login(original)
    paired = original.post(SESSIONS, headers=headers, json={
        **payload, "scope": {**payload["scope"], "expires_at": (now[0] + timedelta(minutes=5)).isoformat()},
    }).json()["session_id"]
    for index in range(25):
        assert original.post(SESSIONS, headers=headers, json={
            **payload, "request_id": f"unpaired-{index}",
        }).status_code == 201

    now[0] += timedelta(minutes=6)
    baseline = store.database_path.read_bytes()
    linked = make_client(example_session_id=UUID(paired))
    page = linked.get(SESSIONS, headers=login(linked)).json()
    assert len(page["items"]) == 25
    assert paired not in {item["session"]["session_id"] for item in page["items"]}
    assert page["example_session_id"] == paired
    assert store.database_path.read_bytes() == baseline


def test_b26_rejection_retains_the_demo_attempt_and_stops(fixture_console):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    session = client.post(SESSIONS, headers=owner, json=payload).json()
    page = f"{SESSIONS}/{session['session_id']}/verification-report"
    report = client.get(page, headers=owner).json()
    assert report["attempt_history"] is None
    command = {
        "patch_sha256": report["identity"]["patch_sha256"],
        "expected_revision": 1,
        "reason": "Decline the fixture candidate.",
    }
    rejection = client.post(page + "/rejection", headers=owner, json=command)
    assert rejection.status_code == 200
    assert client.post(page + "/rejection", headers=owner, json=command).json() == rejection.json()

    restarted = make_client(reopen=True)
    history = restarted.get(page, headers=login(restarted)).json()["attempt_history"]
    assert history["fixture_only"] is True
    assert history["unresolved"]["code"] == "no_supported_alternative"
    assert len(history["attempts"]) == 1
    attempt = history["attempts"][0]
    assert attempt["patch_sha256"] == command["patch_sha256"]
    assert attempt["outcome"] == "rejected"
    assert attempt["recorded_at"] == rejection.json()["rejected_at"]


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


def test_b19_report_is_a_read_only_owner_scoped_fixture(fixture_console, monkeypatch, tmp_path):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(SESSIONS, json=payload, headers=owner)
    assert created.status_code == 201
    session_path = f"{SESSIONS}/{created.json()['session_id']}"
    path = session_path + "/verification-report"
    before = client.get(session_path, headers=owner).json()

    assert client.get(path).status_code == 401
    assert (
        client.get(path, headers={**owner, "Origin": "https://untrusted.test"}).status_code == 403
    )
    result = client.get(path, headers=owner)
    assert result.status_code == 200
    assert result.headers["cache-control"] == "no-store"
    report = result.json()
    assert report["fixture_only"] is True
    assert report["eligible"] is False
    risk = report["patch_risk"]
    assert risk["level"] == "medium"
    assert risk["policy_version"] == "blue-fixture-risk-v1"
    assert risk["factors"][3] == {
        "dimension": "interaction",
        "score": 1,
        "reason": "Shared dependencies.",
    }
    assert "severity" not in risk
    assert report["identity"]["baseline"]["target_id"] == "blue-fixture"
    assert report["identity"]["candidate_tree"] != report["identity"]["base_tree"]
    assert len(report["identity"]["patch_sha256"]) == 64
    assert len(report["identity"]["generated_tests"]) == 1
    assert [(gate["gate"], gate["status"]) for gate in report["gates"]] == [
        (f"G{index}", "fixture_pass") for index in range(1, 13)
    ]
    assert len(report["gates"][8]["checks"]) == 8
    assert all(check["status"] == "fixture_pass" for check in report["gates"][8]["checks"])
    assert client.post(path, headers=owner, json=report).status_code == 405
    assert client.get(session_path, headers=owner).json() == before
    restarted = make_client()
    assert restarted.get(path, headers=login(restarted)).json() == report

    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    assert client.get(path, headers=login(client, "other-operator")).status_code == 404
    red_only = ASGIClient(create_console_app(red_state_db=tmp_path / "red.db", require_login=False))
    assert red_only.get(path).status_code == 404


@pytest.mark.parametrize("mode", ["manual", "autonomous"])
def test_b19_all_fixture_passes_cannot_authorize_candidate_actions(
    fixture_console, fixture_store, mode
):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(
        SESSIONS, json={**payload, "scope": {**payload["scope"], "mode": mode}}, headers=owner
    )
    assert created.status_code == 201
    session_path = f"{SESSIONS}/{created.json()['session_id']}"
    path = session_path + "/verification-report"
    report = client.get(path, headers=owner).json()
    assert report["eligible"] is False
    assert report["patch_risk"]["level"] == "medium"
    assert all(gate["status"] == "fixture_pass" for gate in report["gates"])
    before = client.get(session_path, headers=owner).json()
    store, _ = fixture_store
    retained = store.database_path.read_bytes()

    forged = {
        "fixture_only": False,
        "eligible": True,
        "identity": report["identity"],
        "gates": [{"gate": gate["gate"], "status": "pass"} for gate in report["gates"]],
    }
    for action in ("approve", "accept", "auto_accept", "commit", "retry"):
        request = {"action": action, "expected_revision": 1}
        for body in (request, {**request, "report": forged}):
            denied = client.post(session_path + "/commands", json=body, headers=owner)
            assert denied.status_code == 422
            assert denied.json()["error"]["code"] == "invalid_request"

    scope_check = {"action": "check_scope", "expected_revision": 1}
    assert (
        client.post(session_path + "/commands", json=scope_check, headers=owner).status_code == 200
    )
    with_report = {**scope_check, "report": forged}
    assert (
        client.post(session_path + "/commands", json=with_report, headers=owner).status_code == 422
    )
    assert client.get(session_path, headers=owner).json() == before
    assert client.get(path, headers=owner).json() == report
    assert store.database_path.read_bytes() == retained


@pytest.mark.parametrize("mode", ["manual", "autonomous"])
def test_b60_denied_commands_leave_fixture_store_unchanged(
    fixture_console, fixture_store, monkeypatch, mode
):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(
        SESSIONS, json={**payload, "scope": {**payload["scope"], "mode": mode}}, headers=owner
    )
    assert created.status_code == 201
    session = created.json()
    path = f"{SESSIONS}/{session['session_id']}"
    report_path = path + "/verification-report"
    report = client.get(report_path, headers=owner).json()
    reject = {
        "reason": "Requires further review",
        "expected_revision": 1,
        "patch_sha256": report["identity"]["patch_sha256"],
    }
    monitor = {
        "action": "start",
        "request_id": "start-monitor",
        "confirmed": True,
        "expected_revision": 0,
        "expires_at": session["scope"]["expires_at"],
        "sources": ["fixture-application"],
    }
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    foreign = login(client, "other-operator")
    store, _ = fixture_store
    retained = store.database_path.read_bytes()

    # Each body can cause a fixture write if the request boundary is bypassed.
    for endpoint, body in (
        (path + "/commands", {"action": "revoke", "expected_revision": 1}),
        (path + "/monitoring", monitor),
        (report_path + "/rejection", reject),
    ):
        for headers, status, code in (
            ({}, 401, "login_required"),
            ({**owner, "Origin": "https://untrusted.test"}, 403, "invalid_origin"),
            ({**owner, "X-Blue-CSRF": "invalid"}, 403, "invalid_csrf"),
            (foreign, 404, "session_not_found"),
        ):
            denied = client.post(endpoint, json=body, headers=headers)
            assert denied.status_code == status
            assert denied.json()["error"]["code"] == code
        denied = client.post(endpoint, json={**body, "padding": "x" * 2048}, headers=owner)
        assert denied.status_code == 413
        assert denied.json()["error"]["code"] == "oversized_request"

    for endpoint, body in (
        (path + "/monitoring", {**monitor, "sources": ["red-application"]}),
        (report_path + "/rejection", {**reject, "report": {"eligible": True}}),
    ):
        denied = client.post(endpoint, json=body, headers=owner)
        assert denied.status_code == 422
        assert denied.json()["error"]["code"] == "invalid_request"

    assert store.database_path.read_bytes() == retained


@pytest.mark.parametrize(
    ("member", "conflict"),
    [
        ('"confirmed": true', '"confirmed": false'),
        ('"target_id": "blue-fixture"', '"target_id": "other"'),
    ],
    ids=["confirmation", "nested-target"],
)
def test_b60_rejects_ambiguous_fixture_authorization(
    fixture_console, fixture_store, member, conflict
):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    headers = {**login(client), "Content-Type": "application/json"}
    body = json.dumps(payload).replace(member, f"{conflict}, {member}")

    store, _ = fixture_store
    retained = store.database_path.read_bytes()
    denied = client.post(SESSIONS, content=body, headers=headers)
    assert denied.status_code == 422
    assert denied.json()["error"]["code"] == "invalid_request"
    assert store.database_path.read_bytes() == retained
    assert client.post(SESSIONS, json=payload, headers=headers).status_code == 201


def test_fixture_json_boundary_rejects_invalid_media_and_bodies(fixture_console, fixture_store):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    headers = login(client)
    store, _ = fixture_store
    retained = store.database_path.read_bytes()
    body = json.dumps(payload).encode().ljust(2048)
    for content, media_type, status, code in (
        (body, "text/plain", 415, "invalid_content_type"),
        (b"{invalid json", "application/json", 422, "invalid_request"),
    ):
        denied = client.post(
            SESSIONS, headers={**headers, "Content-Type": media_type}, content=content
        )
        assert denied.status_code == status
        assert denied.json() == {"error": {"code": code}}
        assert store.database_path.read_bytes() == retained

    async def oversized_chunks():
        yield body[:1024]
        yield body[1024:] + b" "

    oversized = client.post(
        SESSIONS,
        headers={**headers, "Content-Type": "application/json"},
        content=oversized_chunks(),
    )
    assert oversized.status_code == 413
    assert oversized.json() == {"error": {"code": "oversized_request"}}
    assert store.database_path.read_bytes() == retained

    accepted = client.post(
        SESSIONS,
        headers={**headers, "Content-Type": "application/json; charset=utf-8"},
        content=body,
    )
    assert accepted.status_code == 201


@pytest.mark.parametrize("mode", ["manual", "autonomous"])
def test_b22_fixture_review_binds_diff_and_retains_rejection(fixture_console, mode):
    make_client, login, payload, _ = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(
        SESSIONS, json={**payload, "scope": {**payload["scope"], "mode": mode}}, headers=owner
    )
    page = f"{SESSIONS}/{created.json()['session_id']}/verification-report"
    report = client.get(page, headers=owner).json()
    candidate = report["candidate"]
    assert candidate["diff"].startswith("diff --git ")
    assert (
        hashlib.sha256(candidate["diff"].encode()).hexdigest() == report["identity"]["patch_sha256"]
    )
    assert candidate["paths"] == ["fixtures/summary.py", "generated_tests/test_example.py"]
    assert candidate["insertions"] == 5
    assert candidate["deletions"] == 1
    assert report["review"] == {"can_reject": True, "rejection": None}
    rejection = {
        "patch_sha256": report["identity"]["patch_sha256"],
        "expected_revision": 1,
        "reason": "  Review <example> output first.  ",
    }
    command = page + "/rejection"
    assert (
        client.post(
            command, headers=owner, json={**rejection, "patch_sha256": "0" * 64}
        ).status_code
        == 409
    )
    assert (
        client.post(command, headers=owner, json={**rejection, "expected_revision": 2}).status_code
        == 409
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [
            pool.submit(client.post, command, headers=owner, json=rejection) for _ in range(2)
        ]
        results = [request.result() for request in requests]
    assert [result.status_code for result in results] == [200, 200]
    record = results[0].json()
    assert results[1].json() == record
    assert record["reason"] == "Review <example> output first."
    assert record["rejected_at"] == "2026-12-03T00:00:00Z"
    assert record["patch_sha256"] == rejection["patch_sha256"]
    assert client.post(command, headers=owner, json=rejection).json() == record
    assert (
        client.post(command, headers=owner, json={**rejection, "reason": "Replace it"}).status_code
        == 409
    )
    restarted = make_client(reopen=True)
    historical = restarted.get(page, headers=login(restarted)).json()
    assert historical["eligible"] is False
    assert historical["review"] == {"can_reject": False, "rejection": record}
    other = restarted.post(
        SESSIONS, headers=login(restarted), json={**payload, "request_id": "other"}
    ).json()
    other_page = f"{SESSIONS}/{other['session_id']}/verification-report"
    assert restarted.get(other_page, headers=login(restarted)).json()["review"] == {
        "can_reject": True,
        "rejection": None,
    }


@pytest.mark.parametrize("ended_by", ["revocation", "expiry"])
def test_b22_rejection_requires_current_owner_scope_and_valid_reason(
    fixture_console, monkeypatch, ended_by
):
    make_client, login, payload, now = fixture_console
    client = make_client()
    owner = login(client)
    session = client.post(SESSIONS, json=payload, headers=owner).json()
    path = f"{SESSIONS}/{session['session_id']}"
    page = path + "/verification-report"
    command = page + "/rejection"
    report = client.get(page, headers=owner).json()
    body = {
        "reason": "Needs review",
        "patch_sha256": report["identity"]["patch_sha256"],
        "expected_revision": 1,
    }
    assert client.post(command, json=body).status_code == 401
    assert (
        client.post(command, json=body, headers={**owner, "X-Blue-CSRF": "wrong"}).status_code
        == 403
    )
    assert (
        client.post(
            command, json=body, headers={**owner, "Origin": "https://outside.test"}
        ).status_code
        == 403
    )
    for reason in ("  ", "x" * 301, "bad\x00reason"):
        assert (
            client.post(command, json={**body, "reason": reason}, headers=owner).status_code == 422
        )
    assert client.post(command, json={**body, "eligible": True}, headers=owner).status_code == 422
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "another-reviewer")
    assert (
        client.post(command, json=body, headers=login(client, "another-reviewer")).status_code
        == 404
    )
    if ended_by == "revocation":
        assert (
            client.post(path + "/commands", json={"action": "revoke"}, headers=owner).status_code
            == 200
        )
        body["expected_revision"] = 2
    else:
        now[0] += timedelta(minutes=20)
    assert client.post(command, json=body, headers=owner).status_code == 403
    assert client.get(page, headers=owner).json()["review"] == {
        "can_reject": False,
        "rejection": None,
    }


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


def test_monitoring_requires_explicit_scope_and_authentication(fixture_console):
    make_client, login, payload, now = fixture_console
    client = make_client()
    headers = login(client)
    session = client.post(SESSIONS, json=payload, headers=headers).json()
    path = f"{SESSIONS}/{session['session_id']}/monitoring"
    start = {
        "action": "start",
        "request_id": "start-monitor",
        "expected_revision": 0,
        "confirmed": True,
        "sources": ["fixture-application", "fixture-server"],
        "expires_at": (now[0] + timedelta(minutes=10)).isoformat(),
    }
    assert client.get(path, headers=headers).status_code == 404
    assert client.post(path, json=start).status_code == 401
    assert (
        client.post(path, json=start, headers={**headers, "X-Blue-CSRF": "invalid"}).status_code
        == 403
    )
    assert (
        client.post(
            path, json=start, headers={**headers, "Origin": "https://untrusted.test"}
        ).status_code
        == 403
    )
    for changes, status in (
        ({"confirmed": False}, 403),
        ({"sources": []}, 422),
        ({"sources": ["fixture-server", "fixture-server"]}, 422),
        ({"sources": ["/var/log/server.log"]}, 422),
        ({"expires_at": now[0].isoformat()}, 403),
        ({"expires_at": (now[0] + timedelta(minutes=21)).isoformat()}, 403),
    ):
        assert client.post(path, json={**start, **changes}, headers=headers).status_code == status
    assert client.get(path, headers=headers).status_code == 404

    created = client.post(path, json=start, headers=headers)
    assert created.status_code == 200
    view = created.json()
    assert view["session_id"] == session["session_id"]
    assert view["status"] == "active"
    assert view["revision"] == 1
    assert view["sources"] == {
        "fixture-application": {"cursor": 0, "status": "pending"},
        "fixture-server": {"cursor": 0, "status": "pending"},
    }

    restarted = make_client()
    headers = login(restarted)
    assert restarted.get(path, headers=headers).json() == view
    assert restarted.post(path, json=start, headers=headers).json() == view


@pytest.mark.parametrize(
    ("transition", "expected"),
    [("stop", "stopped"), ("cancel", "cancelled"), ("expiry", "expired"), ("revoke", "revoked")],
)
def test_monitoring_terminal_transitions_preserve_progress(
    fixture_console, monkeypatch, transition, expected
):
    make_client, login, payload, now = fixture_console
    client = make_client()
    headers = login(client)
    session = client.post(SESSIONS, json=payload, headers=headers).json()
    session_path = f"{SESSIONS}/{session['session_id']}"
    path = f"{session_path}/monitoring"
    start = {
        "action": "start",
        "request_id": "start-monitor",
        "expected_revision": 0,
        "confirmed": True,
        "sources": ["fixture-server"],
        "expires_at": (now[0] + timedelta(minutes=10)).isoformat(),
    }
    active = client.post(path, headers=headers, json=start).json()
    finish = {"action": transition, "request_id": "finish-monitor", "expected_revision": 1}

    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-operator")
    other = login(client, "other-operator")
    assert client.get(path, headers=other).status_code == 404
    assert client.post(path, json=start, headers=other).status_code == 404

    if transition == "expiry":
        now[0] += timedelta(minutes=10)
        denied = client.post(path, headers=headers, json={**finish, "action": "stop"})
        assert denied.json()["error"]["code"] == "monitor_expired"
    elif transition == "revoke":
        result = client.post(session_path + "/commands", headers=headers, json=finish)
        assert result.status_code == 422  # Fixture scope commands have their own contract.
        result = client.post(
            session_path + "/commands",
            headers=headers,
            json={"action": "revoke", "expected_revision": 1},
        )
        assert result.status_code == 200
    else:
        assert (
            client.post(path, headers=headers, json={**finish, "expected_revision": 2}).status_code
            == 409
        )
        finished = client.post(path, headers=headers, json=finish)
        assert finished.status_code == 200
        assert finished.json()["revision"] == 2
        assert client.post(path, headers=headers, json=finish).json() == finished.json()

    terminal = client.get(path, headers=headers).json()
    assert terminal["status"] == expected
    assert terminal["sources"] == active["sources"]
    assert client.post(path, headers=headers, json=start).status_code >= 400
    assert client.get(path, headers=headers).json() == terminal


def test_b32_coverage_get_is_authenticated_and_read_only(fixture_console, monkeypatch):
    make_client, login, payload, now = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(SESSIONS, headers=owner, json=payload)
    monitor = f"{SESSIONS}/{created.json()['session_id']}/monitoring"
    coverage = f"{monitor}/coverage"
    assert client.get(coverage).status_code == 401
    assert client.get(coverage, headers=owner).status_code == 404
    command = {
        "action": "start",
        "request_id": "with-crs",
        "confirmed": True,
        "expected_revision": 0,
        "sources": ["fixture-crs"],
        "expires_at": (now[0] + timedelta(minutes=2)).isoformat(),
    }
    assert client.post(monitor, headers=owner, json=command).status_code == 422
    command["sources"] = ["fixture-application", "fixture-crs"]
    assert client.post(monitor, headers=owner, json=command).status_code == 200
    before = client.get(monitor, headers=owner).json()
    read = client.get(coverage, headers=owner)
    assert read.status_code == 200
    assert read.json()["status"] == "missing"
    assert read.json()["direct_traffic_covered"] is False
    assert read.headers["cache-control"] == "no-store"
    assert client.get(monitor, headers=owner).json() == before
    assert (
        client.get(coverage, headers={**owner, "Origin": "https://external.test"}).status_code
        == 403
    )

    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-user")
    assert client.get(coverage, headers=login(client, "other-user")).status_code == 404


def test_b33_investigations_get_is_owner_scoped_and_read_only(fixture_console, monkeypatch):
    make_client, login, payload, now = fixture_console
    client = make_client()
    owner = login(client)
    created = client.post(SESSIONS, headers=owner, json=payload)
    session = f"{SESSIONS}/{created.json()['session_id']}"
    path = f"{session}/investigations"
    assert client.get(path).status_code == 401
    assert client.get(path, headers=owner).status_code == 404
    command = {
        "action": "start",
        "request_id": "start-app",
        "confirmed": True,
        "expected_revision": 0,
        "sources": ["fixture-application"],
        "expires_at": (now[0] + timedelta(minutes=2)).isoformat(),
    }
    started = client.post(f"{session}/monitoring", headers=owner, json=command)
    assert started.status_code == 200
    report = client.get(path, headers=owner)
    assert report.status_code == 200
    assert report.headers["cache-control"] == "no-store"
    assert report.json()["fixture_only"] is True
    assert report.json()["groups"] == []
    assert report.json()["crs_status"] == "out_of_scope"
    assert report.json()["application_progress"]["status"] == "pending"
    assert client.get(f"{session}/monitoring", headers=owner).json() == started.json()
    assert client.get(path, headers={**owner, "Origin": "https://external.test"}).status_code == 403
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "other-user")
    assert client.get(path, headers=login(client, "other-user")).status_code == 404
