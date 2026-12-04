"""Read passive investigations and import synthetic Red handoffs in the fixture store."""

from collections.abc import Iterable
from hashlib import sha256
from uuid import UUID, uuid4

from pydantic import TypeAdapter, ValidationError

from agents.blue.triage import group_observations
from schemas.blue_handoff import RetainedFixtureHandoff, SyntheticRedHandoff
from schemas.blue_triage import TriageReport
from schemas.common import Identifier
from services.blue.crs_monitoring import BlueCRSCollector, correlate_coverage
from services.blue.evidence import prepare_fixture_evidence, verify_retained_evidence
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions

FIXTURE_HANDOFF_LIMIT = 64
_IDENTIFIER = TypeAdapter(Identifier)


class BlueFixtureInvestigations:
    def __init__(self, crs: BlueCRSCollector) -> None:
        self._crs = crs

    def read(self, operator: str, session_id: UUID) -> TriageReport:
        application, coverage = self._crs.read_telemetry(operator, session_id)
        groups = group_observations(session_id, application.observations, coverage.audits)
        return TriageReport(
            session_id=session_id,
            application_progress=application.progress,
            application_counts=application.counts,
            crs_status=coverage.status,
            crs_counts=coverage.counts,
            groups=groups,
            telemetry_links=correlate_coverage(application, coverage).links,
        )


class BlueFixtureHandoffs:
    def __init__(
        self, sessions: BlueFixtureSessions, records: Iterable[SyntheticRedHandoff]
    ) -> None:
        self._sessions = sessions
        self._records: dict[tuple[str, str], SyntheticRedHandoff] = {}
        for record in records:
            key = (record.assessment_scope.assessment_id, record.handoff.finding_id)
            if key in self._records:
                raise BlueFixtureDenied("fixture_handoff_source_conflict")
            self._records[key] = record
        with sessions._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS fixture_handoffs (
                    import_id TEXT NOT NULL PRIMARY KEY,
                    session_id TEXT NOT NULL REFERENCES sessions(session_id),
                    assessment_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    payload BLOB NOT NULL CHECK (length(payload) <= 4096),
                    payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
                    UNIQUE (session_id, assessment_id, finding_id)
                )
            """)

    @staticmethod
    def _retained(payload: bytes, expected_hash: str, session_id: UUID) -> RetainedFixtureHandoff:
        if not isinstance(payload, bytes) or sha256(payload).hexdigest() != expected_hash:
            raise BlueFixtureDenied("fixture_retained_evidence_integrity")
        try:
            record = RetainedFixtureHandoff.model_validate_json(payload)
        except ValidationError as exc:
            raise BlueFixtureDenied("fixture_retained_evidence_integrity") from exc
        if record.session_id != session_id:
            raise BlueFixtureDenied("fixture_retained_evidence_integrity")
        verify_retained_evidence(record)
        return record

    def read(self, operator: str, session_id: UUID, import_id: UUID) -> RetainedFixtureHandoff:
        with self._sessions._authorized_transaction(operator, session_id) as (db, _, _):
            row = db.execute(
                """
                SELECT payload, payload_sha256 FROM fixture_handoffs
                WHERE session_id = ? AND import_id = ?
                """,
                (str(session_id), str(import_id)),
            ).fetchone()
            if row is None:
                raise BlueFixtureDenied("fixture_handoff_unavailable")
            record = self._retained(row["payload"], row["payload_sha256"], session_id)
            if record.import_id != import_id:
                raise BlueFixtureDenied("fixture_retained_evidence_integrity")
            return record

    def import_finding(
        self,
        operator: str,
        session_id: UUID,
        assessment_id: str,
        finding_id: str,
    ) -> RetainedFixtureHandoff:
        try:
            key = (
                _IDENTIFIER.validate_python(assessment_id),
                _IDENTIFIER.validate_python(finding_id),
            )
        except ValidationError as exc:
            raise BlueFixtureDenied("fixture_handoff_invalid_reference") from exc
        with self._sessions._authorized_transaction(operator, session_id) as (db, session, now):
            row = db.execute(
                """
                SELECT import_id, payload, payload_sha256 FROM fixture_handoffs
                WHERE session_id = ? AND assessment_id = ? AND finding_id = ?
                """,
                (str(session_id), *key),
            ).fetchone()
            source = self._records.get(key)
            if row is not None:
                retained = self._retained(row["payload"], row["payload_sha256"], session_id)
                if (
                    str(retained.import_id) != row["import_id"]
                    or (
                        retained.manifest.assessment_scope.assessment_id,
                        retained.manifest.finding_id,
                    )
                    != key
                ):
                    raise BlueFixtureDenied("fixture_retained_evidence_integrity")
                if source is not None and source.original is not None:
                    manifest, _ = prepare_fixture_evidence(source, session.scope)
                    if manifest != retained.manifest:
                        raise BlueFixtureDenied("fixture_handoff_source_conflict")
                return retained
            if source is None:
                raise BlueFixtureDenied("fixture_handoff_unavailable")
            manifest, summary = prepare_fixture_evidence(source, session.scope)
            if (
                db.execute("SELECT count(*) FROM fixture_handoffs").fetchone()[0]
                >= FIXTURE_HANDOFF_LIMIT
            ):
                raise BlueFixtureDenied("fixture_evidence_quota")
            retained = RetainedFixtureHandoff(
                import_id=uuid4(),
                session_id=session_id,
                imported_at=now,
                manifest=manifest,
                summary=summary,
            )
            payload = retained.model_dump_json().encode()
            db.execute(
                "INSERT INTO fixture_handoffs VALUES (?, ?, ?, ?, ?, ?)",
                (
                    str(retained.import_id),
                    str(session_id),
                    *key,
                    payload,
                    sha256(payload).hexdigest(),
                ),
            )
            return retained
