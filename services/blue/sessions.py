"""Own the isolated B10 fixture session store."""

import sqlite3
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Self
from uuid import UUID, uuid4

from schemas.blue_team import (
    BlueFixtureCommand,
    BlueFixtureRejection,
    BlueFixtureSession,
    BlueFixtureSessionStatus,
    CreateBlueFixtureSession,
    RejectBlueFixtureCandidate,
)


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
        self._database: Path | None = None

    def __enter__(self) -> Self:
        if self._database is not None:
            raise RuntimeError("The fixture store is already open.")
        directory = self._directory = TemporaryDirectory(prefix="mars-blue-fixture-")
        self._database = Path(directory.name) / "sessions.sqlite3"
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
                    CREATE TABLE fixture_monitors (
                        session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                        state TEXT NOT NULL,
                        last_command TEXT NOT NULL
                    );
                    CREATE TABLE lab_monitor_sources (
                        session_id TEXT PRIMARY KEY REFERENCES fixture_monitors(session_id),
                        container_id TEXT NOT NULL UNIQUE,
                        container_started_at TEXT NOT NULL,
                        since TEXT NOT NULL,
                        anchor TEXT
                    );
                    CREATE TABLE revocations (
                        session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                        revoked_at TEXT NOT NULL
                    );
                    CREATE TABLE fixture_rejections (
                        session_id TEXT NOT NULL REFERENCES sessions(session_id),
                        patch_sha256 TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        rejected_at TEXT NOT NULL,
                        PRIMARY KEY (session_id, patch_sha256)
                    );
                """)
        except BaseException:
            self._directory = None
            self._database = None
            directory.cleanup()
            raise
        return self

    def __exit__(self, *_exc_info) -> None:
        directory, self._directory = self._directory, None
        self._database = None
        if directory is not None:
            directory.cleanup()

    @property
    def database_path(self) -> Path:
        if self._database is None:
            raise sqlite3.OperationalError("The fixture store is closed.")
        return self._database

    @classmethod
    @contextmanager
    def reopen(
        cls, database: Path, *, clock: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> Iterator[Self]:
        """Borrow an existing, owner-controlled lab database without recreating it."""
        if not database.is_absolute():
            raise ValueError("The lab database path must be absolute.")
        store = cls(clock=clock)
        store._database = database
        try:
            with store._connect():
                pass
            yield store
        finally:
            store._database = None

    @contextmanager
    def _connect(self, *, create: bool = False) -> Iterator[sqlite3.Connection]:
        path = self.database_path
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
        with self._authorized_transaction(
            operator,
            session_id,
            expected_revision=command.expected_revision,
        ) as (db, _, now):
            if command.action == "revoke":
                db.execute(
                    "INSERT INTO revocations VALUES (?, ?)", (str(session_id), now.isoformat())
                )
            elif command.action != "check_scope":
                raise BlueFixtureDenied("operation_denied")

    @staticmethod
    def _review_available(db: sqlite3.Connection) -> bool:
        # Previously opened fixture stores remain readable without a schema migration.
        return (
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fixture_rejections'"
            ).fetchone()
            is not None
        )

    @staticmethod
    def _rejection(
        db: sqlite3.Connection, session_id: UUID, patch_sha256: str
    ) -> BlueFixtureRejection | None:
        row = db.execute(
            """SELECT patch_sha256, reason, rejected_at FROM fixture_rejections
               WHERE session_id = ? AND patch_sha256 = ?""",
            (str(session_id), patch_sha256),
        ).fetchone()
        return BlueFixtureRejection.model_validate(dict(row)) if row is not None else None

    def review(
        self, operator: str, session_id: UUID, patch_sha256: str
    ) -> tuple[bool, BlueFixtureRejection | None]:
        with self._connect() as db:
            db.execute("BEGIN")
            view = self._status(self._session_row(db, operator, session_id), self._clock())
            if not self._review_available(db):
                return False, None
            rejection = self._rejection(db, session_id, patch_sha256)
            return view.status == "active" and rejection is None, rejection

    def reject_candidate(
        self,
        operator: str,
        session_id: UUID,
        patch_sha256: str,
        command: RejectBlueFixtureCandidate,
    ) -> BlueFixtureRejection:
        with self._authorized_transaction(
            operator, session_id, expected_revision=command.expected_revision
        ) as (db, _, now):
            if command.patch_sha256 != patch_sha256:
                raise BlueFixtureDenied("stale_candidate")
            if not self._review_available(db):
                raise BlueFixtureDenied("review_unavailable")
            previous = self._rejection(db, session_id, patch_sha256)
            if previous is not None:
                if previous.reason != command.reason:
                    raise BlueFixtureDenied("rejection_conflict")
                return previous
            db.execute(
                """INSERT INTO fixture_rejections (session_id, patch_sha256, reason, rejected_at)
                   VALUES (?, ?, ?, ?)""",
                (str(session_id), patch_sha256, command.reason, now.isoformat()),
            )
            return BlueFixtureRejection(
                patch_sha256=patch_sha256, reason=command.reason, rejected_at=now
            )

    @staticmethod
    def _session_row(db: sqlite3.Connection, operator: str, session_id: UUID) -> sqlite3.Row:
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
        return row

    @staticmethod
    def _status(row: sqlite3.Row, now: datetime) -> BlueFixtureSessionStatus:
        session = BlueFixtureSession.model_validate_json(row["authorization"])
        if row["revoked"] is not None:
            return BlueFixtureSessionStatus(session=session, status="revoked", revision=2)
        status = "expired" if session.scope.expires_at <= now else "active"
        return BlueFixtureSessionStatus(session=session, status=status, revision=1)

    def read(self, operator: str, session_id: UUID) -> BlueFixtureSessionStatus:
        with self._connect() as db:
            return self._status(self._session_row(db, operator, session_id), self._clock())

    def list_recent(self, operator: str) -> list[BlueFixtureSessionStatus]:
        with self._connect() as db:
            rows = db.execute(
                """
                SELECT authorization, revocations.session_id AS revoked
                FROM sessions LEFT JOIN revocations USING (session_id)
                WHERE operator = ? ORDER BY sessions.rowid DESC LIMIT 25
                """,
                (operator,),
            )
            now = self._clock()
            return [self._status(row, now) for row in rows]

    @contextmanager
    def _authorized_transaction(
        self,
        operator: str,
        session_id: UUID,
        *,
        expected_revision: int | None = None,
    ) -> Iterator[tuple[sqlite3.Connection, BlueFixtureSession, datetime]]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = self._clock().astimezone(UTC)
            view = self._status(self._session_row(db, operator, session_id), now)
            if expected_revision is not None and expected_revision != view.revision:
                raise BlueFixtureDenied("stale_revision")
            if view.status == "revoked":
                raise BlueFixtureDenied("scope_revoked")
            if view.status == "expired":
                raise BlueFixtureDenied("scope_expired")
            yield db, view.session, now
