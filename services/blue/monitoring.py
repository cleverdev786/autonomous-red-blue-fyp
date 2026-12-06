"""Persist the scoped fixture monitor without opening any telemetry source."""

import sqlite3
from datetime import datetime
from uuid import UUID

from schemas.blue_monitoring import (
    FinishFixtureMonitoring,
    FixtureMonitoringCheckpoint,
    FixtureMonitoringCommand,
    FixtureMonitoringStatus,
    FixtureSourceProgress,
    StartFixtureMonitoring,
)
from schemas.blue_team import BlueFixtureSessionStatus
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions


class BlueFixtureMonitoring:
    def __init__(self, sessions: BlueFixtureSessions) -> None:
        self._sessions = sessions

    @staticmethod
    def _row(db: sqlite3.Connection, session_id: UUID) -> sqlite3.Row | None:
        return db.execute(
            "SELECT state, last_command FROM fixture_monitors WHERE session_id = ?",
            (str(session_id),),
        ).fetchone()

    @staticmethod
    def _effective_status(
        monitor: FixtureMonitoringStatus, session: BlueFixtureSessionStatus, now: datetime
    ) -> FixtureMonitoringStatus:
        if monitor.status == "active":
            if session.status == "revoked":
                return monitor.model_copy(update={"status": "revoked"})
            if session.status == "expired" or monitor.expires_at <= now:
                return monitor.model_copy(update={"status": "expired"})
        return monitor

    def read(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        with self._sessions._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            session = self._sessions._session_row(db, operator, session_id)
            row = self._row(db, session_id)
            if row is None:
                raise BlueFixtureDenied("monitor_not_found")
            monitor = FixtureMonitoringStatus.model_validate_json(row["state"])
            now = self._sessions._clock()
            return self._effective_status(monitor, self._sessions._status(db, session, now), now)

    def close_terminal(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        """Persist the terminal decision observed by an exiting lab collector."""
        with self._sessions._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            session = self._sessions._session_row(db, operator, session_id)
            row = self._row(db, session_id)
            if row is None:
                raise BlueFixtureDenied("monitor_not_found")
            recorded = FixtureMonitoringStatus.model_validate_json(row["state"])
            now = self._sessions._clock()
            effective = self._effective_status(
                recorded, self._sessions._status(db, session, now), now
            )
            if effective.status == "active":
                raise BlueFixtureDenied("monitor_active")
            if effective.status != recorded.status:
                effective = effective.model_copy(update={"revision": recorded.revision + 1})
                db.execute(
                    "UPDATE fixture_monitors SET state = ? WHERE session_id = ?",
                    (effective.model_dump_json(), str(session_id)),
                )
            return effective

    @staticmethod
    def _require_active(monitor: FixtureMonitoringStatus, now: datetime) -> None:
        if monitor.status != "active":
            raise BlueFixtureDenied("monitor_terminal")
        if monitor.expires_at <= now:
            raise BlueFixtureDenied("monitor_expired")

    def submit(
        self,
        operator: str,
        session_id: UUID,
        command: StartFixtureMonitoring | FinishFixtureMonitoring,
    ) -> FixtureMonitoringStatus:
        with self._sessions._authorized_transaction(operator, session_id) as (db, session, now):
            row = self._row(db, session_id)
            if row is None:
                if not isinstance(command, StartFixtureMonitoring):
                    raise BlueFixtureDenied("monitor_not_found")
                if not command.confirmed:
                    raise BlueFixtureDenied("confirmation_required")
                if not now < command.expires_at <= session.scope.expires_at:
                    raise BlueFixtureDenied("invalid_expiry")

                monitor = FixtureMonitoringStatus(
                    session_id=session_id,
                    status="active",
                    expires_at=command.expires_at,
                    revision=1,
                    sources={source: FixtureSourceProgress() for source in command.sources},
                )
                db.execute(
                    "INSERT INTO fixture_monitors VALUES (?, ?, ?)",
                    (str(session_id), monitor.model_dump_json(), command.model_dump_json()),
                )
                return monitor

            monitor = FixtureMonitoringStatus.model_validate_json(row["state"])
            previous = FixtureMonitoringCommand.model_validate_json(row["last_command"]).root
            if command.request_id == previous.request_id:
                if command != previous:
                    raise BlueFixtureDenied("request_conflict")
                if isinstance(command, StartFixtureMonitoring):
                    self._require_active(monitor, now)
                return monitor

            self._require_active(monitor, now)
            if isinstance(command, StartFixtureMonitoring):
                raise BlueFixtureDenied("monitor_already_started")
            if command.expected_revision != monitor.revision:
                raise BlueFixtureDenied("stale_revision")

            monitor = monitor.model_copy(
                update={
                    "status": "stopped" if command.action == "stop" else "cancelled",
                    "revision": monitor.revision + 1,
                }
            )
            db.execute(
                "UPDATE fixture_monitors SET state = ?, last_command = ? WHERE session_id = ?",
                (monitor.model_dump_json(), command.model_dump_json(), str(session_id)),
            )
            return monitor

    def record_checkpoint(
        self, operator: str, session_id: UUID, checkpoint: FixtureMonitoringCheckpoint
    ) -> FixtureMonitoringStatus:
        """Record progress from a trusted fixture caller, under the active grant."""
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, now):
            row = self._row(db, session_id)
            if row is None:
                raise BlueFixtureDenied("monitor_not_found")
            monitor = FixtureMonitoringStatus.model_validate_json(row["state"])
            self._require_active(monitor, now)
            previous = monitor.sources.get(checkpoint.source)
            if previous is None:
                raise BlueFixtureDenied("monitor_source_denied")
            if checkpoint.source == "fixture-crs":
                raise BlueFixtureDenied("monitor_source_denied")
            if (
                checkpoint.source == "fixture-application"
                and db.execute(
                    "SELECT 1 FROM lab_monitor_sources WHERE session_id = ?", (str(session_id),)
                ).fetchone()
            ):
                raise BlueFixtureDenied("monitor_source_conflict")
            if checkpoint.expected_revision != monitor.revision:
                raise BlueFixtureDenied("stale_revision")
            if checkpoint.cursor < previous.cursor:
                raise BlueFixtureDenied("cursor_regressed")

            progress = FixtureSourceProgress(cursor=checkpoint.cursor, status=checkpoint.status)
            if progress == previous:
                return monitor
            monitor = monitor.model_copy(
                update={
                    "sources": {**monitor.sources, checkpoint.source: progress},
                    "revision": monitor.revision + 1,
                }
            )
            db.execute(
                "UPDATE fixture_monitors SET state = ? WHERE session_id = ?",
                (monitor.model_dump_json(), str(session_id)),
            )
            return monitor
