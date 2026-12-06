"""Collect passive proxy evidence and gate actions that depend on its coverage."""

import sqlite3
from collections import Counter, defaultdict
from datetime import datetime
from uuid import UUID

from pydantic import BaseModel

from agents.blue.crs_monitoring import parse_audit
from agents.blue.monitoring import MalformedObservation
from infrastructure.blue.crs_source import DockerCRSSource
from infrastructure.blue.monitoring_source import SourceUnavailable, unseen_stdout
from schemas.blue_crs import CRSAudit, CRSCoverage, CRSLink
from schemas.blue_monitoring import FixtureMonitoringStatus, FixtureSourceProgress
from schemas.blue_observation import ObservationCounts, ObservationReport
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.observations import load_ingestion, read_observations
from services.blue.sessions import BlueFixtureDenied

_SOURCE = "fixture-crs"
_APP = "fixture-application"
_MAX_AUDITS = 128


class _Checkpoint(BaseModel):
    anchor: str | None = None
    watermark: str | None = None
    gap_open: bool = False
    counts: ObservationCounts = ObservationCounts()
    audits: tuple[CRSAudit, ...] = ()


def _binding(db: sqlite3.Connection, session: str) -> sqlite3.Row | None:
    exists = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lab_crs_sources'"
    ).fetchone()
    if exists is None:
        return None
    return db.execute("SELECT * FROM lab_crs_sources WHERE session_id = ?", (session,)).fetchone()


class BlueCRSCollector:
    def __init__(self, monitoring: BlueFixtureMonitoring, source_factory=DockerCRSSource) -> None:
        self._monitoring = monitoring
        self._sessions = monitoring._sessions
        self._source_factory = source_factory

    def _monitor(self, db, session_id) -> FixtureMonitoringStatus:
        row = self._monitoring._row(db, session_id)
        if row is None:
            raise BlueFixtureDenied("monitor_not_found")
        return FixtureMonitoringStatus.model_validate_json(row["state"])

    def _origin(self, db, session):
        origin = db.execute(
            "SELECT container_id, container_started_at FROM lab_monitor_sources WHERE session_id = ?",
            (session,),
        ).fetchone()
        if origin is None:
            raise BlueFixtureDenied("monitor_source_unregistered")
        return self._source_factory(origin["container_id"], origin["container_started_at"])

    def start(self, operator: str, session_id: UUID, proxy_id: str) -> None:
        """Register an existing trusted host proxy. Never launch or re-route traffic."""
        session = str(session_id)
        with self._sessions._authorized_transaction(operator, session_id) as (db, scope, now):
            monitor = self._monitor(db, session_id)
            self._monitoring._require_active(monitor, now)
            if _SOURCE not in monitor.sources:
                raise BlueFixtureDenied("monitor_source_denied")
            binding = _binding(db, session)
            if binding is not None:
                if binding["proxy_id"] != proxy_id:
                    raise BlueFixtureDenied("monitor_source_conflict")
                return
            try:
                started = self._origin(db, session).identity(proxy_id, session_id)
            except SourceUnavailable:
                raise BlueFixtureDenied("crs_source_unavailable") from None
            self._monitoring._require_active(monitor, self._sessions._effect_time(db, scope))
            db.execute("""
                CREATE TABLE IF NOT EXISTS lab_crs_sources (
                    session_id TEXT PRIMARY KEY REFERENCES lab_monitor_sources(session_id),
                    proxy_id TEXT NOT NULL UNIQUE,
                    started TEXT NOT NULL,
                    since TEXT NOT NULL,
                    checkpoint TEXT NOT NULL
                )
            """)
            db.execute(
                "INSERT INTO lab_crs_sources VALUES (?, ?, ?, ?, ?)",
                (session, proxy_id, started, now.isoformat(), _Checkpoint().model_dump_json()),
            )

    def poll(self, operator: str, session_id: UUID) -> FixtureMonitoringStatus:
        session = str(session_id)
        with self._sessions._authorized_transaction(operator, session_id) as (db, scope, now):
            monitor = self._monitor(db, session_id)
            self._monitoring._require_active(monitor, now)
            binding = _binding(db, session)
            if _SOURCE not in monitor.sources or binding is None:
                return monitor

            def require_active():
                self._monitoring._require_active(monitor, self._sessions._effect_time(db, scope))

            before = _Checkpoint.model_validate_json(binding["checkpoint"])
            after = before
            previous = monitor.sources[_SOURCE]
            progress = previous.model_copy(update={"status": "unavailable"})
            try:
                records = self._origin(db, session).records(
                    binding["proxy_id"],
                    session_id,
                    binding["started"],
                    binding["since"],
                    require_active,
                )
            except SourceUnavailable:
                pass
            else:
                pending, gap, watermark = unseen_stdout(records, before.anchor, before.watermark)
                counts = Counter(before.counts.model_dump())
                audits = list(before.audits)
                anchor = before.anchor
                if gap and not before.gap_open:
                    counts["coverage_gaps"] += 1
                if pending is not None:
                    _, key = load_ingestion(db, session)
                    seen = {audit.source_digest for audit in audits}
                    for item in pending:
                        if not item.payload.lstrip().startswith((b"{", b"[")):
                            continue
                        try:
                            audit = parse_audit(item, binding["proxy_id"], key)
                        except MalformedObservation:
                            counts["malformed"] += 1
                            continue
                        if audit is None:
                            counts["dropped"] += 1
                            continue
                        if audit.source_digest in seen:
                            counts["duplicates"] += 1
                            continue
                        if len(audits) >= _MAX_AUDITS:
                            counts["dropped"] += 1
                            continue
                        seen.add(audit.source_digest)
                        audits.append(audit)
                        counts["accepted"] += 1
                    if pending:
                        anchor = pending[-1].fingerprint
                        watermark = max(watermark or "", *(item.timestamp for item in pending))
                    progress = FixtureSourceProgress(
                        cursor=previous.cursor + len(pending), status="available"
                    )
                after = _Checkpoint(
                    anchor=anchor,
                    watermark=watermark,
                    gap_open=pending is None,
                    counts=ObservationCounts.model_validate(dict(counts)),
                    audits=tuple(audits),
                )
            require_active()
            if progress == previous and after == before:
                return monitor
            monitor = monitor.model_copy(
                update={
                    "sources": {**monitor.sources, _SOURCE: progress},
                    "revision": monitor.revision + 1,
                }
            )
            db.execute(
                "UPDATE lab_crs_sources SET checkpoint = ? WHERE session_id = ?",
                (after.model_dump_json(), session),
            )
            db.execute(
                "UPDATE fixture_monitors SET state = ? WHERE session_id = ?",
                (monitor.model_dump_json(), session),
            )
            return monitor

    def coverage(self, operator: str, session_id: UUID) -> CRSCoverage:
        application, coverage = self.read_telemetry(operator, session_id)
        return correlate_coverage(application, coverage)

    def read_telemetry(
        self, operator: str, session_id: UUID
    ) -> tuple[ObservationReport, CRSCoverage]:
        """Read both sources from a single authorized snapshot before correlation."""
        session = str(session_id)
        with self._sessions._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            owner = self._sessions._session_row(db, operator, session_id)
            monitor = self._monitor(db, session_id)
            now = self._sessions._clock()
            effective = self._monitoring._effective_status(
                monitor, self._sessions._status(db, owner, now), now
            )
            application = read_observations(
                db, session, monitor.sources.get(_APP, FixtureSourceProgress())
            )
            binding = _binding(db, session)
            progress = monitor.sources.get(_SOURCE)
            if progress is None or binding is None:
                return application, CRSCoverage(
                    status="out_of_scope" if progress is None else "missing",
                    application_status=application.progress.status,
                )
            state = _Checkpoint.model_validate_json(binding["checkpoint"])
            status = progress.status
            if effective.status != "active":
                status = "inactive"
            elif status == "available" and (
                application.progress.status != "available"
                or application.counts.coverage_gaps
                or state.counts.coverage_gaps
                or state.counts.malformed
                or state.counts.dropped
            ):
                status = "degraded"
            return application, CRSCoverage(
                status=status,
                application_status=application.progress.status,
                cursor=progress.cursor,
                counts=state.counts,
                audits=state.audits,
            )

    def require_link(self, operator: str, session_id: UUID, application_id: UUID) -> CRSLink:
        try:
            self.poll(operator, session_id)
        except BlueFixtureDenied as error:
            if error.code not in {
                "scope_expired",
                "scope_revoked",
                "monitor_expired",
                "monitor_terminal",
            }:
                raise
            raise BlueFixtureDenied("crs_coverage_required") from None
        report = self.coverage(operator, session_id)
        if report.status == "available":
            for link in report.links:
                if link.application_id == application_id:
                    return link
        raise BlueFixtureDenied("crs_coverage_required")


def correlate_coverage(application: ObservationReport, coverage: CRSCoverage) -> CRSCoverage:
    """Attach historical telemetry links without granting coverage for an action."""
    requests = [
        item.observation
        for item in application.observations
        if item.observation.origin == "application"
        and item.observation.fields.event_type == "http_request"
    ]
    links = _links(requests, coverage.audits)
    return coverage.model_copy(
        update={"links": links, "unlinked_application": len(requests) - len(links)}
    )


def _links(requests, audits) -> tuple[CRSLink, ...]:
    applications = defaultdict(list)
    candidates = defaultdict(list)
    for request in requests:
        fields = request.fields
        applications[(fields.run_hint, fields.request_hint)].append(request)
    for audit in audits:
        candidates[(audit.run_hint, audit.request_hint)].append(audit)

    links = []
    for hints, matches in applications.items():
        records = candidates.get(hints, ())
        if None in hints or len(matches) != 1 or len(records) != 1:
            continue
        app, proxy = matches[0], records[0]
        elapsed = datetime.fromisoformat(proxy.observed_at) - datetime.fromisoformat(
            app.observed_at
        )
        if app.fields.status_code == proxy.status_code and abs(elapsed.total_seconds()) <= 5:
            links.append(CRSLink(application_id=app.observation_id, proxy_id=proxy.observation_id))
    return tuple(links)
