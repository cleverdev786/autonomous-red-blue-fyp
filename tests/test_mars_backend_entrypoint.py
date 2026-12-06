"""Canonical backend entrypoint reuses the one application factory."""

import sqlite3
from contextlib import closing
from stat import S_IMODE

import pytest
from fastapi.testclient import TestClient

from backend.app import app, create_app
from dashboard.api import console


@pytest.fixture
def fresh_home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(console.RedRuntime, "start", lambda self: None)
    monkeypatch.setattr(console.RedRuntime, "stop", lambda self: None)
    return tmp_path


def test_backend_entrypoint():
    assert app is console.app
    assert create_app is console.create_console_app


def test_fresh_profile_startup_creates_private_state_and_reopens_it(fresh_home):
    state_dir = fresh_home / ".local/state/mars"
    db_path = state_dir / "red_assessments.sqlite3"
    application = create_app()
    assert not state_dir.exists()

    with TestClient(application) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        assert S_IMODE(state_dir.stat().st_mode) == 0o700
        assert db_path.is_file()
        with closing(sqlite3.connect(db_path)) as db, db:
            db.execute("CREATE TABLE retained_state (value TEXT)")
            db.execute("INSERT INTO retained_state VALUES ('existing data')")

    with TestClient(create_app()) as client:
        assert client.get("/api/health").status_code == 200
        with closing(sqlite3.connect(db_path)) as db:
            assert db.execute("SELECT value FROM retained_state").fetchone() == ("existing data",)


@pytest.mark.parametrize("blocked_location", ["parent", "database"])
def test_startup_reports_unusable_state_location(fresh_home, blocked_location):
    db_path = fresh_home / ".local/state/mars/red_assessments.sqlite3"
    if blocked_location == "parent":
        db_path.parent.parent.mkdir(parents=True)
        db_path.parent.write_text("existing file", encoding="utf-8")
    else:
        db_path.mkdir(parents=True)

    with (
        pytest.raises(RuntimeError, match="Cannot initialize MARS state") as error,
        TestClient(create_app()),
    ):
        pytest.fail("The application started with an unusable state location")

    assert str(db_path) in str(error.value)


def test_startup_uses_explicit_database_without_creating_default_state(fresh_home):
    db_path = fresh_home / "custom.sqlite3"
    with TestClient(create_app(red_state_db=db_path)) as client:
        assert client.get("/api/health").status_code == 200
        assert db_path.is_file()
        assert not (fresh_home / ".local/state/mars").exists()
