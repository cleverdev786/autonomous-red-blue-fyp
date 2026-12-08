import json
import sqlite3
import sys
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from dashboard.api.console import create_console_app
from dashboard.api.local_credentials import hash_password
from infrastructure.blue.monitoring_source import LOG_TAIL, SourceUnavailable, StdoutRecord
from scripts import blue_passive_monitor as cli
from services.blue.retained_monitoring import (
    MonitoringDenied,
    MonitoringUnavailable,
    RetainedMonitoring,
)
from services.blue.sessions import BlueFixtureSessions

START = datetime(2026, 12, 7, 8, tzinfo=UTC)
RUNTIME = "a" * 64
ORIGIN = "http://127.0.0.1:8090"
PASSWORD = "disposable-monitoring-password"


class InertSource:
    def __init__(self, lines=()):
        self.lines = lines
        self.reads = 0
        self.identities = 0
        self.unregistered = False
        self.unavailable = False
        self.on_read = lambda: None

    def identity(self, runtime, session):
        self.identities += 1
        if self.unregistered or runtime != RUNTIME:
            raise SourceUnavailable
        return START.isoformat()

    def records(self, runtime, session, started, since, require_active):
        require_active()
        self.reads += 1
        self.on_read()
        if self.unavailable:
            raise SourceUnavailable
        return self.lines


@pytest.fixture
def monitoring(tmp_path):
    now = [START]
    ticks = [("boot", 1000)]
    path = tmp_path / "blue-monitoring" / "captures.sqlite3"
    store = RetainedMonitoring(path, clock=lambda: now[0], boot_clock=lambda: ticks[0])
    return store, path, now, ticks


def line(second, payload):
    return StdoutRecord(f"2026-12-07T08:00:{second:02}.000000000Z", payload)


@pytest.mark.parametrize("legacy", [False, True], ids=["inspector", "legacy"])
def test_host_capture_reopens_in_normal_console_and_only_its_owner_can_read(
    monitoring, monkeypatch, tmp_path, legacy
):
    store, path, now, _ = monitoring
    session = uuid4()
    source = InertSource(
        (
            line(0, b"outside"),
            line(
                2,
                b'{"component":"vulnerable-store","schema_version":"1.0",'
                b'"event_type":"http_request","route_name":"health","status_code":503,'
                b'"event_id":"event-a","request_id":"private-request","body":"private-payload"}',
            ),
            line(
                3,
                b'{"component":"vulnerable-store","schema_version":"1.0",'
                b'"event_type":"http_request","route_name":"health","status_code":503,'
                b'"event_id":"event-a","request_id":"private-request"}',
            ),
            line(4, b'{"component":'),
        )
    )
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    report = store.capture("alice", session, source)
    store.capture("alice", session, source)
    assert source.reads == 1

    if legacy:
        # Recreate the previous persisted format with its own valid digest.
        document = report.model_dump(mode="json", round_trip=True)
        for observation in document["observations"]:
            observation.pop("event_type")
            observation.pop("status_code")
        payload = json.dumps(document)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "UPDATE captures SET report = ?, report_sha256 = ? WHERE session_id = ?",
                (payload, sha256(payload.encode()).hexdigest(), str(session)),
            )

    app = create_console_app(red_state_db=tmp_path / "red.sqlite3", blue_monitoring_db=path)
    uri = f"/api/blue/monitoring/captures/{session}"
    before = path.read_bytes()
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", hash_password(PASSWORD, "disposable").hex())
    for owner in ("mallory", "alice"):
        monkeypatch.setenv("MARS_LOGIN_USERNAME", owner)
        client = TestClient(app)
        assert client.get(uri).status_code == 401
        assert (
            client.post(
                "/api/auth/login",
                headers={"origin": ORIGIN},
                json={"username": owner, "password": PASSWORD},
            ).status_code
            == 200
        )
        listed = client.get("/api/blue/monitoring/captures")
        assert listed.status_code == 200
        result = client.get(uri)
        if owner == "mallory":
            assert listed.json() == {"items": []}
            assert result.status_code == 404
            continue
        assert result.status_code == 200
        assert result.headers["cache-control"] == "no-store"
        assert client.post(uri).status_code == 405
        assert client.get(uri, headers={"origin": "http://example.test"}).status_code == 403
        assert listed.json()["items"][0]["session_id"] == str(session)
        capture = result.json()
        assert capture["counts"]["accepted"] == 1
        assert capture["counts"]["duplicates"] == 1
        assert capture["counts"]["malformed"] == 1
        assert capture["counts"]["dropped"] == 0
        (group,) = capture["groups"]
        assert group["classification"] == "suspicious"
        assert group["verification"] == "unconfirmed"
        assert capture["observations"] == [
            {
                "observation_id": group["observation_ids"][0],
                "observed_at": "2026-12-07T08:00:02Z",
                "event_type": None if legacy else "http_request",
                "status_code": None if legacy else 503,
            }
        ]
        assert "private-payload" not in result.text
        assert "private-request" not in result.text
        assert "event-a" not in result.text
    assert b"private-payload" not in before
    assert b"private-request" not in before
    assert path.read_bytes() == before


@pytest.mark.parametrize("reason", ["missing", "wrong_owner", "expired", "revoked", "reboot"])
def test_capture_denies_before_source_access(monitoring, reason):
    store, _, now, ticks = monitoring
    session = uuid4()
    source = InertSource()
    if reason != "missing":
        store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    if reason == "expired":
        ticks[0] = ("boot", 300_000_001_001)
    if reason == "revoked":
        store.revoke("alice", session)
    if reason == "reboot":
        ticks[0] = ("another-boot", 1000)
    now[0] += timedelta(seconds=5)
    with pytest.raises(MonitoringDenied):
        store.capture("mallory" if reason == "wrong_owner" else "alice", session, source)
    assert source.identities == source.reads == 0
    assert store.list_recent("alice") == []


def test_wrong_runtime_is_denied_and_failed_reads_show_missing_coverage(monitoring):
    store, _, now, _ = monitoring
    session = uuid4()
    source = InertSource()
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    source.unregistered = True
    with pytest.raises(MonitoringDenied):
        store.capture("alice", session, source)
    assert source.reads == 0
    source.unregistered = False
    source.unavailable = True
    store.capture("alice", session, source)
    capture = store.read("alice", session)
    assert capture.status == "unavailable"
    assert capture.counts is None


def test_expiry_during_read_rolls_back_the_capture(monitoring):
    store, _, now, _ = monitoring
    session = uuid4()
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    source = InertSource()
    source.on_read = lambda: now.__setitem__(0, START + timedelta(minutes=6))
    with pytest.raises(MonitoringDenied):
        store.capture("alice", session, source)
    assert store.list_recent("alice") == []


def test_full_tail_is_degraded_with_unknown_counts(monitoring):
    store, _, now, _ = monitoring
    session = uuid4()
    # Saturation means Docker may already have omitted records from this window.
    source = InertSource(tuple(line(1, str(index).encode()) for index in range(LOG_TAIL)))
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    report = store.capture("alice", session, source)
    assert report.status == "degraded"
    assert report.coverage_reason == "continuity_unknown"
    assert report.counts is None
    assert report.observations == report.groups == ()


def test_default_store_empty_and_fixture_routes_isolated(tmp_path, monkeypatch):
    path = tmp_path / "blue-monitoring" / "captures.sqlite3"
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "alice")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", hash_password(PASSWORD, "disposable").hex())
    uri = "/api/blue/monitoring/captures"
    for app, status in (
        (create_console_app(red_state_db=tmp_path / "red.db"), 200),
        (create_console_app(blue_fixture_sessions=BlueFixtureSessions()), 404),
    ):
        client = TestClient(app)
        assert (
            client.post(
                "/api/auth/login",
                headers={"origin": ORIGIN},
                json={"username": "alice", "password": PASSWORD},
            ).status_code
            == 200
        )
        result = client.get(uri)
        assert result.status_code == status
        if status == 200:
            assert result.json() == {"items": []}
    assert not path.parent.exists()
    assert TestClient(create_console_app(require_login=False)).get(uri).status_code == 404


def test_foreign_database_is_rejected_without_writes(monitoring):
    store, path, _, _ = monitoring
    path.parent.mkdir(mode=0o700)
    path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE foreign_state (value TEXT)")
    before = path.read_bytes()
    with pytest.raises(MonitoringUnavailable):
        store.list_recent("alice")
    with pytest.raises(MonitoringUnavailable):
        store.authorize("alice", uuid4(), RUNTIME, START + timedelta(minutes=5))
    assert path.read_bytes() == before


def test_host_authorization_requires_configured_operator_password(monkeypatch, tmp_path):
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "alice")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", hash_password(PASSWORD, "disposable").hex())
    monkeypatch.setattr(cli.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "blue_passive_monitor",
            "--session",
            str(uuid4()),
            "authorize",
            "--runtime",
            RUNTIME,
            "--minutes",
            "2",
            "--confirm-owner-approval",
        ],
    )
    monkeypatch.setattr("getpass.getpass", lambda prompt: "wrong-password")
    with pytest.raises(SystemExit) as denied:
        cli.main()
    assert denied.value.code == 1
    assert not (tmp_path / ".local").exists()
    monkeypatch.setattr("getpass.getpass", lambda prompt: PASSWORD)
    cli.main()
    assert (tmp_path / ".local/state/mars/blue-monitoring/captures.sqlite3").is_file()


@pytest.mark.parametrize("replacement", [" ", ""])
def test_reads_reject_modified_retained_report(monitoring, replacement):
    store, path, now, _ = monitoring
    session = uuid4()
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    source = InertSource()
    store.capture("alice", session, source)
    with closing(sqlite3.connect(path)) as db, db:
        # JSON whitespace survives schema validation. A blank report must not enable recapture.
        report = db.execute("SELECT report FROM captures").fetchone()[0]
        db.execute("UPDATE captures SET report = ?", (report + replacement if replacement else "",))
    before = path.read_bytes()
    with pytest.raises(MonitoringUnavailable):
        store.read("alice", session)
    with pytest.raises(MonitoringUnavailable):
        store.list_recent("alice")
    with pytest.raises(MonitoringUnavailable):
        store.capture("alice", session, source)
    assert source.reads == 1
    assert path.read_bytes() == before


def test_investigation_dismissal_is_owner_scoped_and_preserves_evidence(
    monitoring, monkeypatch, tmp_path
):
    store, path, now, _ = monitoring
    session = uuid4()
    store.authorize("alice", session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=5)
    report = store.capture(
        "alice",
        session,
        InertSource(
            (
                line(
                    1,
                    b'{"component":"vulnerable-store","schema_version":"1.0",'
                    b'"event_type":"http_request","route_name":"health","status_code":503}',
                ),
                line(
                    2,
                    b'{"component":"vulnerable-store","schema_version":"1.0",'
                    b'"event_type":"http_request","route_name":"documents","status_code":200}',
                ),
            )
        ),
    )
    alert = next(group for group in report.groups if group.classification == "suspicious")
    benign = next(group for group in report.groups if group.classification == "no_signal")
    foreign_session = uuid4()
    store.authorize("mallory", foreign_session, RUNTIME, START + timedelta(minutes=5))
    now[0] += timedelta(seconds=1)
    foreign_report = store.capture(
        "mallory",
        foreign_session,
        InertSource(
            (
                line(
                    6,
                    b'{"component":"vulnerable-store","schema_version":"1.0",'
                    b'"event_type":"http_request","route_name":"health","status_code":503}',
                ),
            )
        ),
    )
    app = create_console_app(red_state_db=tmp_path / "red.sqlite3", blue_monitoring_db=path)
    capture = f"/api/blue/monitoring/captures/{session}"
    action = f"{capture}/investigations/{alert.group_id}/dismissal"
    payload = {"reason": "expected_activity"}
    before = path.read_bytes()
    with closing(sqlite3.connect(path)) as db:
        evidence = db.execute("SELECT report, report_sha256 FROM captures").fetchone()
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_HASH", hash_password(PASSWORD, "disposable").hex())

    def sign_in(owner, application=app):
        monkeypatch.setenv("MARS_LOGIN_USERNAME", owner)
        client = TestClient(application)
        assert (
            client.post(
                "/api/auth/login",
                headers={"origin": ORIGIN},
                json={"username": owner, "password": PASSWORD},
            ).status_code
            == 200
        )
        return client

    assert TestClient(app).post(action, json=payload).status_code == 401
    client = sign_in("alice")
    initial = client.get(action)
    assert initial.status_code == 200
    assert initial.json()["dismissal"] is None
    headers = {"origin": ORIGIN, "X-Blue-CSRF": initial.json()["csrf_token"]}
    assert client.post(action, headers={"origin": ORIGIN}, json=payload).status_code == 403
    assert (
        client.post(
            action, headers={"X-Blue-CSRF": headers["X-Blue-CSRF"]}, json=payload
        ).status_code
        == 403
    )
    assert (
        client.post(
            action, headers={**headers, "origin": "http://example.test"}, json=payload
        ).status_code
        == 403
    )
    assert client.post(action, headers=headers, json={"reason": "other"}).status_code == 422
    assert (
        client.post(
            action.replace(str(alert.group_id), str(benign.group_id)), headers=headers, json=payload
        ).status_code
        == 409
    )
    assert (
        client.post(
            action.replace(str(alert.group_id), str(uuid4())), headers=headers, json=payload
        ).status_code
        == 404
    )
    foreign = sign_in("mallory")
    assert foreign.get(action).status_code == 404
    assert foreign.post(action, headers=headers, json=payload).status_code == 403
    foreign_action = (
        f"/api/blue/monitoring/captures/{foreign_session}/investigations/"
        f"{foreign_report.groups[0].group_id}/dismissal"
    )
    foreign_token = foreign.get(foreign_action).json()["csrf_token"]
    assert (
        foreign.post(
            action, headers={"origin": ORIGIN, "X-Blue-CSRF": foreign_token}, json=payload
        ).status_code
        == 404
    )
    assert path.read_bytes() == before

    client = sign_in("alice")
    first = client.post(action, headers=headers, json=payload)
    assert first.status_code == 200
    assert first.json()["operator"] == "alice"
    assert first.json()["reason"] == "expected_activity"
    saved = path.read_bytes()
    assert client.post(action, headers=headers, json=payload).json() == first.json()
    assert (
        client.post(action, headers=headers, json={"reason": "insufficient_evidence"}).status_code
        == 409
    )
    reopened = sign_in(
        "alice",
        create_console_app(red_state_db=tmp_path / "red.sqlite3", blue_monitoring_db=path),
    )
    assert reopened.get(action).json()["dismissal"] == first.json()
    assert reopened.get(capture).json() == report.model_dump(mode="json")
    assert path.read_bytes() == saved
    with closing(sqlite3.connect(path)) as db:
        assert db.execute("SELECT report, report_sha256 FROM captures").fetchone() == evidence
