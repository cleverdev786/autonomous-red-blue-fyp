"""Collect source progress for an explicitly registered disposable lab runtime."""

import sqlite3
from datetime import datetime
from time import sleep
from uuid import UUID

from infrastructure.blue.monitoring_source import (
    DockerLabMonitoringSource,
    SourceUnavailable,
    unseen_stdout,
)
from schemas.blue_monitoring import FixtureMonitoringStatus, FixtureSourceProgress
from schemas.blue_observation import ObservationReport
from services.blue.crs_monitoring import BlueCRSCollector
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.observations import load_ingestion, read_observations, retain_batch
from services.blue.sessions import BlueFixtureDenied

_SOURCE = "fixture-application"


class BlueLabCollector:
    """Host-only entry point. The fixture operator API cannot register a lab runtime."""

    def __init__(
        self, monitoring: BlueFixtureMonitoring, source: DockerLabMonitoringSource | None = None
    ) -> None:
        self._monitoring = monitoring
        self._sessions = monitoring._sessions
        self._source = DockerLabMonitoringSource() if source is None else source
        self.crs = BlueCRSCollector(monitoring)

    def _active(
        self, db: sqlite3.Connection, session_id: UUID, now: datetime
    ) -> FixtureMonitoringStatus:
        row = self._monitoring._row(db, session_id)
        if row is None:
            raise BlueFixtureDenied("monitor_not_found")
        monitor = FixtureMonitoringStatus.model_validate_json(row["state"])
        self._monitoring._require_active(monitor, now)
        if _SOURCE not in monitor.sources:
            raise BlueFixtureDenied("monitor_source_denied")
        return monitor

    @staticmethod
    def _binding(db: sqlite3.Connection, session_id: UUID) -> sqlite3.Row | None:
        return db.execute(
            "SELECT * FROM lab_monitor_sources WHERE session_id = ?", (str(session_id),)
        ).fetchone()

    def start(self, operator: str, session_id: UUID, container_id: str) -> None:
        with self._sessions._authorized_transaction(operator, session_id) as (db, scope, now):
            monitor = self._active(db, session_id, now)
            binding = self._binding(db, session_id)
            if binding is not None:
                if binding["container_id"] != container_id:
                    raise BlueFixtureDenied("monitor_source_conflict")
                return
            if monitor.sources[_SOURCE] != FixtureSourceProgress():
                raise BlueFixtureDenied("monitor_source_conflict")
            try:
                started = self._source.identity(container_id, session_id)
            except SourceUnavailable:
                raise BlueFixtureDenied("monitor_source_unavailable") from None
            self._monitoring._require_active(monitor, self._sessions._effect_time(db, scope))
            db.execute(
                "INSERT INTO lab_monitor_sources VALUES (?, ?, ?, ?, NULL)",
                (str(session_id), container_id, started, now.isoformat()),
            )

    def poll(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        monitor = self._poll_application(operator, session_id)
        if "fixture-crs" in monitor.sources:
            return self.crs.poll(operator, session_id)
        return monitor

    def _poll_application(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        # Serialize one short source read with stop/revocation. No reader survives the poll.
        with self._sessions._authorized_transaction(operator, session_id) as (db, scope, now):
            monitor = self._active(db, session_id, now)
            binding = self._binding(db, session_id)
            if binding is None:
                raise BlueFixtureDenied("monitor_source_unregistered")
            previous = monitor.sources[_SOURCE]
            anchor = binding["anchor"]

            def require_active() -> None:
                self._monitoring._require_active(monitor, self._sessions._effect_time(db, scope))

            key_id = str(session_id)
            state, key = load_ingestion(db, key_id)
            next_state = state
            try:
                records = self._source.records(
                    binding["container_id"],
                    session_id,
                    binding["container_started_at"],
                    binding["since"],
                    require_active,
                )
            except SourceUnavailable:
                progress = FixtureSourceProgress(cursor=previous.cursor, status="unavailable")
            else:
                pending, gap, watermark = unseen_stdout(records, anchor, state.watermark)
                counts = state.counts
                if gap and not state.gap_open:
                    counts = counts.model_copy(update={"coverage_gaps": counts.coverage_gaps + 1})
                if pending is None:
                    progress = FixtureSourceProgress(cursor=previous.cursor, status="unavailable")
                else:
                    counts = retain_batch(
                        db,
                        binding,
                        pending,
                        key=key,
                        counts=counts,
                        collected_at=self._sessions._clock(),
                        allow_server="fixture-server" in monitor.sources,
                    )
                    if pending:
                        anchor = pending[-1].fingerprint
                        watermark = max(watermark or "", *(record.timestamp for record in pending))
                    progress = FixtureSourceProgress(
                        cursor=previous.cursor + len(pending), status="available"
                    )
                next_state = state.model_copy(
                    update={
                        "watermark": watermark,
                        "gap_open": pending is None,
                        "counts": counts,
                    }
                )

            require_active()
            if next_state != state:
                db.execute(
                    "UPDATE lab_ingestion SET state = ? WHERE session_id = ?",
                    (next_state.model_dump_json(), key_id),
                )
            if progress == previous and next_state == state:
                return monitor
            monitor = monitor.model_copy(
                update={
                    "sources": {**monitor.sources, _SOURCE: progress},
                    "revision": monitor.revision + 1,
                }
            )
            db.execute(
                "UPDATE fixture_monitors SET state = ? WHERE session_id = ?",
                (monitor.model_dump_json(), str(session_id)),
            )
            db.execute(
                "UPDATE lab_monitor_sources SET anchor = ? WHERE session_id = ?",
                (anchor, str(session_id)),
            )
            return monitor

    def observations(self, operator: str, session_id: UUID) -> ObservationReport:
        """Read retained, sanitized data under the same ownership rule as monitor status."""
        with self._sessions._connect() as db:
            db.execute("BEGIN")
            self._sessions._session_row(db, operator, session_id)
            if self._binding(db, session_id) is None:
                raise BlueFixtureDenied("monitor_source_unregistered")
            row = self._monitoring._row(db, session_id)
            if row is None:
                raise BlueFixtureDenied("monitor_not_found")
            monitor = FixtureMonitoringStatus.model_validate_json(row["state"])
            return read_observations(db, str(session_id), monitor.sources[_SOURCE])

    def run(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        """Run only when called by the host and exit when the scope becomes terminal."""
        while True:
            try:
                self.poll(operator, session_id)
            except BlueFixtureDenied as denied:
                if denied.code not in {
                    "scope_expired",
                    "scope_revoked",
                    "monitor_expired",
                    "monitor_terminal",
                }:
                    raise
                return self._monitoring.close_terminal(operator, session_id)
            sleep(0.25)
