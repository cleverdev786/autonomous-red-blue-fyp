"""Admit and reserve inert fixture records in the owned Blue database."""

import sqlite3
from datetime import UTC, timedelta
from uuid import UUID, uuid4

from schemas.blue_team_state import BlueFixtureJob, BlueFixtureJobRequest
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions

FIXTURE_JOB_BUDGET = 3
FIXTURE_LEASE_TIME = timedelta(seconds=30)


class BlueFixtureQueue:
    """Each fixture job represents one heavy reservation in this fixture store.

    The single fixture stage and first attempt are implicit in the job key.
    The persisted session operator owns the lease and must present its exact ID.
    """

    def __init__(self, sessions: BlueFixtureSessions) -> None:
        self._sessions = sessions
        with sessions._connect() as db:
            db.executescript("""
                BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS fixture_jobs (
                    operation_id TEXT NOT NULL PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES sessions(session_id),
                    subject TEXT NOT NULL,
                    input_version TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'queued',
                    lease_id TEXT,
                    lease_expires_at TEXT,
                    UNIQUE (session_id, subject, input_version),
                    CHECK (state IN ('queued', 'leased', 'completed', 'cancelled', 'expired')),
                    CHECK ((lease_id IS NULL) = (lease_expires_at IS NULL)),
                    CHECK (state NOT IN ('leased', 'completed', 'expired') OR lease_id IS NOT NULL),
                    CHECK (state != 'queued' OR lease_id IS NULL)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS fixture_heavy_slot
                ON fixture_jobs ((1)) WHERE state = 'leased';
            """)

    @staticmethod
    def _load(db: sqlite3.Connection, session_id: UUID, operation_id: UUID) -> BlueFixtureJob:
        row = db.execute(
            "SELECT * FROM fixture_jobs WHERE session_id = ? AND operation_id = ?",
            (str(session_id), str(operation_id)),
        ).fetchone()
        if row is None:
            raise BlueFixtureDenied("fixture_job_not_found")
        return BlueFixtureJob.model_validate(dict(row))

    def get(self, operator: str, session_id: UUID, operation_id: UUID) -> BlueFixtureJob:
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, _):
            return self._load(db, session_id, operation_id)

    def admit(
        self,
        operator: str,
        session_id: UUID,
        request: BlueFixtureJobRequest,
    ) -> BlueFixtureJob:
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, _):
            existing = db.execute(
                "SELECT * FROM fixture_jobs WHERE session_id = ? AND subject = ? AND input_version = ?",
                (str(session_id), request.subject, request.input_version),
            ).fetchone()
            if existing is not None:
                job = BlueFixtureJob.model_validate(dict(existing))
                if job.state == "cancelled":
                    raise BlueFixtureDenied("fixture_job_cancelled")
                return job
            count = db.execute(
                "SELECT count(*) FROM fixture_jobs WHERE session_id = ?",
                (str(session_id),),
            ).fetchone()[0]
            if count >= FIXTURE_JOB_BUDGET:
                raise BlueFixtureDenied("fixture_job_budget_exhausted")
            operation_id = uuid4()
            db.execute(
                """
                INSERT INTO fixture_jobs (operation_id, session_id, subject, input_version)
                VALUES (?, ?, ?, ?)
                """,
                (str(operation_id), str(session_id), request.subject, request.input_version),
            )
            return self._load(db, session_id, operation_id)

    def claim_next(self, operator: str, session_id: UUID) -> BlueFixtureJob | None:
        with self._sessions._authorized_transaction(operator, session_id) as (db, session, now):
            # There is no execution to reconcile. Retire the fixture lease without redelivery.
            db.execute("""
                UPDATE fixture_jobs SET state = 'cancelled'
                WHERE state = 'leased' AND session_id IN (SELECT session_id FROM revocations)
            """)
            db.execute(
                """
                UPDATE fixture_jobs SET state = 'expired'
                WHERE state = 'leased' AND lease_expires_at <= ?
                """,
                (now.isoformat(timespec="microseconds"),),
            )
            if db.execute("SELECT 1 FROM fixture_jobs WHERE state = 'leased'").fetchone():
                return None
            queued = db.execute(
                """
                SELECT operation_id FROM fixture_jobs
                WHERE session_id = ? AND state = 'queued' ORDER BY rowid LIMIT 1
                """,
                (str(session_id),),
            ).fetchone()
            if queued is None:
                return None

            operation_id = UUID(queued["operation_id"])
            expires_at = min(now + FIXTURE_LEASE_TIME, session.scope.expires_at)
            db.execute(
                """
                UPDATE fixture_jobs SET state = 'leased', lease_id = ?, lease_expires_at = ?
                WHERE operation_id = ? AND state = 'queued'
                """,
                (
                    str(uuid4()),
                    expires_at.astimezone(UTC).isoformat(timespec="microseconds"),
                    str(operation_id),
                ),
            )
            return self._load(db, session_id, operation_id)

    def complete(
        self,
        operator: str,
        session_id: UUID,
        operation_id: UUID,
        lease_id: UUID,
    ) -> BlueFixtureJob:
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, now):
            job = self._load(db, session_id, operation_id)
            if (
                job.state != "leased"
                or job.lease_id != lease_id
                or job.lease_expires_at is None
                or job.lease_expires_at <= now
            ):
                raise BlueFixtureDenied("fixture_lease_inactive")
            db.execute(
                """
                UPDATE fixture_jobs SET state = 'completed'
                WHERE operation_id = ? AND state = 'leased' AND lease_id = ?
                """,
                (str(operation_id), str(lease_id)),
            )
            return self._load(db, session_id, operation_id)

    def cancel(self, operator: str, session_id: UUID, operation_id: UUID) -> BlueFixtureJob:
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, _):
            job = self._load(db, session_id, operation_id)
            if job.state == "cancelled":
                return job
            if job.state not in {"queued", "leased"}:
                raise BlueFixtureDenied("fixture_job_terminal")
            db.execute(
                """
                UPDATE fixture_jobs SET state = 'cancelled'
                WHERE operation_id = ? AND state IN ('queued', 'leased')
                """,
                (str(operation_id),),
            )
            return self._load(db, session_id, operation_id)
