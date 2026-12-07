"""Own the isolated B10 fixture session store."""

import sqlite3
import time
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
    FixtureAttempt,
    FixtureAttemptHistory,
    FixtureAttemptResult,
    FixtureCaseEvent,
    FixtureUnresolved,
    FixtureUnresolvedCode,
    RejectBlueFixtureCandidate,
)

DEMO_FIXTURE_ROOT_CAUSE = "demo-fixture-review"
UNRESOLVED_GUIDANCE: dict[FixtureUnresolvedCode, str] = {
    "unsupported": "Refer the unsupported source pattern for manual remediation review.",
    "ambiguous": "Review the source evidence to establish a single root cause.",
    "no_supported_alternative": "Refer the case for manual remediation review.",
    "budget_exhausted": "Review the retained attempts with the operator.",
    "inconclusive": "Review the missing verification evidence with the operator.",
}


class BlueFixtureDenied(Exception):
    """The requested fixture session operation is ineligible."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _boot_clock() -> tuple[str, int] | None:
    """Use elapsed time including suspend, scoped to one Linux boot and time namespace."""
    try:
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        namespace = Path("/proc/self/ns/time").readlink()
        if boot_id:
            return f"{boot_id}:{namespace}", time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError, ValueError):
        pass
    return None


class BlueFixtureSessions:
    """Keep authorization durable for the lifetime of an owned fixture directory."""

    def __init__(
        self,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        boot_clock: Callable[[], tuple[str, int] | None] = _boot_clock,
    ) -> None:
        self._clock = clock
        self._boot_clock = boot_clock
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
                    CREATE TABLE fixture_scope_deadlines (
                        session_id TEXT PRIMARY KEY REFERENCES sessions(session_id),
                        clock_id TEXT NOT NULL,
                        issued_ns INTEGER NOT NULL,
                        deadline_ns INTEGER NOT NULL CHECK (deadline_ns > issued_ns),
                        expired INTEGER NOT NULL DEFAULT 0 CHECK (expired IN (0, 1))
                    );
                    CREATE TABLE fixture_rejections (
                        session_id TEXT NOT NULL REFERENCES sessions(session_id),
                        patch_sha256 TEXT NOT NULL,
                        reason TEXT NOT NULL,
                        rejected_at TEXT NOT NULL,
                        PRIMARY KEY (session_id, patch_sha256)
                    );
                    CREATE TABLE fixture_attempt_histories (
                        session_id TEXT NOT NULL REFERENCES sessions(session_id),
                        root_cause_id TEXT NOT NULL,
                        history TEXT NOT NULL,
                        PRIMARY KEY (session_id, root_cause_id)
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
        cls,
        database: Path,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        boot_clock: Callable[[], tuple[str, int] | None] = _boot_clock,
    ) -> Iterator[Self]:
        """Borrow an existing, owner-controlled lab database without recreating it."""
        if not database.is_absolute():
            raise ValueError("The lab database path must be absolute.")
        store = cls(clock=clock, boot_clock=boot_clock)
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
                if self._status(db, existing, self._clock()).status == "expired":
                    db.commit()
                    raise BlueFixtureDenied("scope_expired")
                return session, False

            tick = self._boot_clock()
            now = self._clock()
            if (
                tick is None
                or now.utcoffset() is None
                or not self._has_table(db, "fixture_scope_deadlines")
            ):
                raise BlueFixtureDenied("scope_clock_unavailable")
            remaining = command.scope.expires_at - now
            # This ceiling applies only to the disposable fixture authorization.
            if not timedelta(0) < remaining <= timedelta(hours=1):
                raise BlueFixtureDenied("invalid_expiry")

            session = BlueFixtureSession(session_id=uuid4(), operator=operator, scope=command.scope)
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?)",
                (str(session.session_id), operator, command.request_id, session.model_dump_json()),
            )
            clock_id, issued_ns = tick
            deadline_ns = issued_ns + (remaining // timedelta(microseconds=1)) * 1000
            db.execute(
                """INSERT INTO fixture_scope_deadlines
                   (session_id, clock_id, issued_ns, deadline_ns) VALUES (?, ?, ?, ?)""",
                (str(session.session_id), clock_id, issued_ns, deadline_ns),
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
    def _has_table(db: sqlite3.Connection, name: str) -> bool:
        # Previously opened fixture stores remain readable without a schema migration.
        return (
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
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

    @staticmethod
    def _attempt_history(
        db: sqlite3.Connection, session_id: UUID, root_cause_id: str
    ) -> FixtureAttemptHistory | None:
        row = db.execute(
            """SELECT history FROM fixture_attempt_histories
               WHERE session_id = ? AND root_cause_id = ?""",
            (str(session_id), root_cause_id),
        ).fetchone()
        return FixtureAttemptHistory.model_validate_json(row["history"]) if row else None

    @staticmethod
    def _save_attempt_history(
        db: sqlite3.Connection, session_id: UUID, history: FixtureAttemptHistory
    ) -> None:
        db.execute(
            """INSERT INTO fixture_attempt_histories VALUES (?, ?, ?)
               ON CONFLICT (session_id, root_cause_id) DO UPDATE SET history = excluded.history""",
            (str(session_id), history.root_cause_id, history.model_dump_json()),
        )

    def read_attempt_history(
        self, operator: str, session_id: UUID, root_cause_id: str
    ) -> FixtureAttemptHistory | None:
        with self._connect() as db:
            db.execute("BEGIN")
            self._session_row(db, operator, session_id)
            if not self._has_table(db, "fixture_attempt_histories"):
                return None
            return self._attempt_history(db, session_id, root_cause_id)

    def record_case_event(
        self, operator: str, session_id: UUID, event: FixtureCaseEvent
    ) -> FixtureAttemptHistory:
        with self._authorized_transaction(operator, session_id) as (db, _, now):
            if event.root_cause_id == DEMO_FIXTURE_ROOT_CAUSE:
                raise BlueFixtureDenied("reserved_fixture_case")
            if not self._has_table(db, "fixture_attempt_histories"):
                raise BlueFixtureDenied("attempt_history_unavailable")
            return self._record_case_event(db, session_id, event, now)

    def _record_case_event(
        self, db: sqlite3.Connection, session_id: UUID, event: FixtureCaseEvent, now: datetime
    ) -> FixtureAttemptHistory:
        history = self._attempt_history(db, session_id, event.root_cause_id)
        result = event.result
        attempts = history.attempts if history is not None else ()
        if isinstance(result, FixtureAttemptResult) and any(
            item.patch_sha256 == result.patch_sha256 for item in attempts
        ):
            raise BlueFixtureDenied("duplicate_diff")
        if history is not None and history.unresolved is not None:
            if history.unresolved.code == result and history.attempt_limit == event.attempt_limit:
                return history
            raise BlueFixtureDenied(history.unresolved.code)
        if history is not None and history.attempt_limit != event.attempt_limit:
            raise BlueFixtureDenied("attempt_budget_conflict")

        reason: FixtureUnresolvedCode | None
        if isinstance(result, FixtureAttemptResult):
            attempts += (FixtureAttempt(**result.model_dump(), recorded_at=now),)
            reason = None
            if result.outcome == "inconclusive":
                reason = "inconclusive"
            elif len(attempts) >= event.attempt_limit:
                reason = "budget_exhausted"
            elif not result.has_supported_alternative:
                reason = "no_supported_alternative"
        else:
            reason = result

        updated = FixtureAttemptHistory(
            root_cause_id=event.root_cause_id,
            attempt_limit=event.attempt_limit,
            attempts=attempts,
            unresolved=(
                FixtureUnresolved(code=reason, guidance=UNRESOLVED_GUIDANCE[reason])
                if reason is not None
                else None
            ),
        )
        self._save_attempt_history(db, session_id, updated)
        return updated

    def review(
        self, operator: str, session_id: UUID, patch_sha256: str
    ) -> tuple[bool, BlueFixtureRejection | None, FixtureAttemptHistory | None]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            view = self._status(db, self._session_row(db, operator, session_id), self._clock())
            if not self._has_table(db, "fixture_rejections"):
                return False, None, None
            rejection = self._rejection(db, session_id, patch_sha256)
            if not self._has_table(db, "fixture_attempt_histories"):
                return False, rejection, None
            history = self._attempt_history(db, session_id, DEMO_FIXTURE_ROOT_CAUSE)
            return view.status == "active" and rejection is None, rejection, history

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
            if not self._has_table(db, "fixture_rejections"):
                raise BlueFixtureDenied("review_unavailable")
            previous = self._rejection(db, session_id, patch_sha256)
            if previous is not None:
                if previous.reason != command.reason:
                    raise BlueFixtureDenied("rejection_conflict")
                return previous
            if not self._has_table(db, "fixture_attempt_histories"):
                raise BlueFixtureDenied("review_unavailable")
            db.execute(
                """INSERT INTO fixture_rejections (session_id, patch_sha256, reason, rejected_at)
                   VALUES (?, ?, ?, ?)""",
                (str(session_id), patch_sha256, command.reason, now.isoformat()),
            )
            self._record_case_event(
                db,
                session_id,
                FixtureCaseEvent(
                    root_cause_id=DEMO_FIXTURE_ROOT_CAUSE,
                    attempt_limit=3,
                    result=FixtureAttemptResult(
                        patch_sha256=patch_sha256,
                        outcome="rejected",
                        has_supported_alternative=False,
                    ),
                ),
                now,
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

    def _scope_elapsed(
        self, db: sqlite3.Connection, session: BlueFixtureSession, now: datetime
    ) -> bool:
        if now.utcoffset() is None or session.scope.expires_at <= now:
            return True
        # Earlier stores lack a trusted elapsed-time anchor. Preserve their history.
        if not self._has_table(db, "fixture_scope_deadlines"):
            return True
        row = db.execute(
            "SELECT * FROM fixture_scope_deadlines WHERE session_id = ?", (str(session.session_id),)
        ).fetchone()
        if row is None or row["expired"]:
            return True
        tick = self._boot_clock()
        return (
            tick is None
            or tick[0] != row["clock_id"]
            or not row["issued_ns"] <= tick[1] < row["deadline_ns"]
        )

    def _mark_expired(self, db: sqlite3.Connection, session_id: UUID) -> None:
        if self._has_table(db, "fixture_scope_deadlines"):
            db.execute(
                "UPDATE fixture_scope_deadlines SET expired = 1 WHERE session_id = ? AND expired = 0",
                (str(session_id),),
            )

    def _status(
        self, db: sqlite3.Connection, row: sqlite3.Row, now: datetime
    ) -> BlueFixtureSessionStatus:
        session = BlueFixtureSession.model_validate_json(row["authorization"])
        if row["revoked"] is not None:
            return BlueFixtureSessionStatus(session=session, status="revoked", revision=2)
        if self._scope_elapsed(db, session, now):
            self._mark_expired(db, session.session_id)
            return BlueFixtureSessionStatus(session=session, status="expired", revision=1)
        return BlueFixtureSessionStatus(session=session, status="active", revision=1)

    def read(self, operator: str, session_id: UUID) -> BlueFixtureSessionStatus:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            return self._status(db, self._session_row(db, operator, session_id), self._clock())

    def owns_session(self, operator: str, session_id: UUID) -> bool:
        """Resolve a navigation link without observing a new scope expiry."""
        with self._connect() as db:
            try:
                self._session_row(db, operator, session_id)
            except BlueFixtureDenied:
                return False
            return True

    def list_recent(self, operator: str) -> list[BlueFixtureSessionStatus]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            rows = db.execute(
                """
                SELECT authorization, revocations.session_id AS revoked
                FROM sessions LEFT JOIN revocations USING (session_id)
                WHERE operator = ? ORDER BY sessions.rowid DESC LIMIT 25
                """,
                (operator,),
            )
            now = self._clock()
            return [self._status(db, row, now) for row in rows]

    def _effect_time(self, db: sqlite3.Connection, session: BlueFixtureSession) -> datetime:
        now = self._clock()
        if self._scope_elapsed(db, session, now):
            raise BlueFixtureDenied("scope_expired")
        return now.astimezone(UTC)

    @contextmanager
    def _authorized_transaction(
        self,
        operator: str,
        session_id: UUID,
        *,
        expected_revision: int | None = None,
        observed_expiries: list[Callable[[sqlite3.Connection], None]] | None = None,
    ) -> Iterator[tuple[sqlite3.Connection, BlueFixtureSession, datetime]]:
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = self._clock()
            view = self._status(db, self._session_row(db, operator, session_id), now)
            if view.status == "expired":
                db.commit()
            if expected_revision is not None and expected_revision != view.revision:
                raise BlueFixtureDenied("stale_revision")
            if view.status == "revoked":
                raise BlueFixtureDenied("scope_revoked")
            if view.status == "expired":
                raise BlueFixtureDenied("scope_expired")
            db.execute("SAVEPOINT authorized_effect")
            try:
                yield db, view.session, now.astimezone(UTC)
                self._effect_time(db, view.session)
            except BaseException as error:
                expired = isinstance(error, BlueFixtureDenied) and error.code == "scope_expired"
                if expired or observed_expiries:
                    # Roll back the requested effect while retaining observed expiry decisions.
                    db.execute("ROLLBACK TO authorized_effect")
                    if expired:
                        self._mark_expired(db, session_id)
                    for retain_expiry in observed_expiries or ():
                        retain_expiry(db)
                    db.commit()
                raise
