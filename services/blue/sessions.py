"""Own the isolated B10 fixture session store."""

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Self
from uuid import UUID, uuid4

from schemas.blue_team import BlueFixtureCommand, BlueFixtureSession, CreateBlueFixtureSession


class BlueFixtureDenied(Exception):
    """The requested fixture session operation is ineligible."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class BlueFixtureSessions:
    """Keep authorization durable for the lifetime of an owned fixture directory."""

    def __init__(self, *, clock: Callable[[], datetime] = lambda: datetime.now(UTC)) -> None:
        self._clock = clock
        self._directory: TemporaryDirectory[str] | None = None

    def __enter__(self) -> Self:
        if self._directory is not None:
            raise RuntimeError("The fixture store is already open.")
        directory = self._directory = TemporaryDirectory(prefix="mars-blue-fixture-")
        try:
            with self._connect(create=True) as db:
                db.executescript("""
                    CREATE TABLE sessions (
                        session_id TEXT PRIMARY KEY,
                        operator TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        authorization TEXT NOT NULL,
                        UNIQUE (operator, request_id)
                    );
                    CREATE TABLE revocations (
                        session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                        revoked_at TEXT NOT NULL
                    );
                """)
        except BaseException:
            self._directory = None
            directory.cleanup()
            raise
        return self

    def __exit__(self, *_exc_info) -> None:
        directory, self._directory = self._directory, None
        if directory is not None:
            directory.cleanup()

    @contextmanager
    def _connect(self, *, create: bool = False) -> Iterator[sqlite3.Connection]:
        directory = self._directory
        if directory is None:
            raise sqlite3.OperationalError("The fixture store is closed.")
        path = Path(directory.name) / "sessions.sqlite3"
        # After initialization, losing the fixture store must not silently reset grants.
        uri = f"{path.as_uri()}?mode={'rwc' if create else 'rw'}"
        with closing(sqlite3.connect(uri, uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            yield db

    def create(
        self, operator: str, command: CreateBlueFixtureSession
    ) -> tuple[BlueFixtureSession, bool]:
        if not command.confirmed:
            raise BlueFixtureDenied("confirmation_required")
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            remaining = command.scope.expires_at - self._clock()
            # This ceiling applies only to the disposable fixture authorization.
            if remaining <= timedelta(0) or remaining > timedelta(hours=1):
                raise BlueFixtureDenied("invalid_expiry")
            existing = db.execute(
                """
                SELECT authorization, revocations.session_id AS revoked
                FROM sessions LEFT JOIN revocations USING (session_id)
                WHERE operator = ? AND request_id = ?
                """,
                (operator, command.request_id),
            ).fetchone()
            if existing is not None:
                session = BlueFixtureSession.model_validate_json(existing["authorization"])
                if session.scope != command.scope:
                    raise BlueFixtureDenied("request_conflict")
                if existing["revoked"] is not None:
                    raise BlueFixtureDenied("scope_revoked")
                return session, False

            session = BlueFixtureSession(session_id=uuid4(), operator=operator, scope=command.scope)
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?)",
                (str(session.session_id), operator, command.request_id, session.model_dump_json()),
            )
            return session, True

    def submit(self, operator: str, session_id: UUID, command: BlueFixtureCommand) -> None:
        with self._authorized_transaction(operator, session_id) as (db, _, now):
            if command.action == "revoke":
                db.execute(
                    "INSERT INTO revocations VALUES (?, ?)", (str(session_id), now.isoformat())
                )
            elif command.action != "check_scope":
                raise BlueFixtureDenied("operation_denied")

    @contextmanager
    def _authorized_transaction(
        self,
        operator: str,
        session_id: UUID,
    ) -> Iterator[tuple[sqlite3.Connection, BlueFixtureSession, datetime]]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                """
                SELECT authorization, revocations.session_id AS revoked
                FROM sessions LEFT JOIN revocations USING (session_id)
                WHERE sessions.session_id = ? AND operator = ?
                """,
                (str(session_id), operator),
            ).fetchone()
            if row is None:
                raise BlueFixtureDenied("session_not_found")
            if row["revoked"] is not None:
                raise BlueFixtureDenied("scope_revoked")
            session = BlueFixtureSession.model_validate_json(row["authorization"])
            now = self._clock().astimezone(UTC)
            if session.scope.expires_at <= now:
                raise BlueFixtureDenied("scope_expired")
            yield db, session, now
