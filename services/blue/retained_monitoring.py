"""Host-authorized, one-shot passive captures and their owner-scoped read models."""

import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from os import geteuid
from pathlib import Path
from secrets import token_bytes
from stat import S_IMODE, S_ISDIR, S_ISREG
from typing import Literal, Protocol
from uuid import UUID, uuid4

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError

from agents.blue.monitoring import MalformedObservation
from agents.blue.triage import group_observations
from infrastructure.blue.monitoring_source import SourceUnavailable, StdoutRecord, unseen_stdout
from schemas.blue_observation import BlueObservation, ObservationCounts, RetainedObservation
from schemas.blue_triage import TriageGroup
from schemas.logging import ApplicationEventType
from services.blue.observations import project_stdout
from services.blue.sessions import _boot_clock

MAX_CAPTURES = 32
MAX_WINDOW = timedelta(hours=1)
STORE_ID = 0x4D425043


def monitoring_db(state_dir: Path) -> Path:
    return state_dir / "blue-monitoring" / "captures.sqlite3"


class MonitoringDenied(Exception):
    """The operation has no eligible local grant."""


class MonitoringUnavailable(Exception):
    """The dedicated store cannot be safely read or written."""


class InvestigationReviewDenied(Exception):
    """The selected investigation cannot be dismissed."""


DismissalReason = Literal["expected_activity", "insufficient_evidence"]


class InvestigationDismissal(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    reason: DismissalReason
    operator: str
    dismissed_at: AwareDatetime


class CaptureSource(Protocol):
    def identity(self, container_id: str, session_id: UUID) -> str: ...

    def records(
        self,
        container_id: str,
        session_id: UUID,
        started: str,
        since: str,
        require_active: Callable[[], None],
    ) -> tuple[StdoutRecord, ...]: ...


class CaptureSummary(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: UUID
    window_start: AwareDatetime
    window_end: AwareDatetime
    source: Literal["application-stdout"] = "application-stdout"
    status: Literal["captured", "degraded", "unavailable"]
    coverage_reason: Literal["continuity_unknown", "source_unavailable"] | None = None
    counts: ObservationCounts | None = None


class CaptureObservation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    observation_id: UUID
    observed_at: AwareDatetime
    event_type: ApplicationEventType | None = None
    status_code: int | None = Field(default=None, strict=True, ge=100, le=599)


class CaptureReport(CaptureSummary):
    observations: tuple[CaptureObservation, ...] = ()
    groups: tuple[TriageGroup, ...] = ()


def _records_in_window(records, start, end):
    # Docker timestamps have nanosecond precision. Preserve it at both boundaries.
    lower, upper = (
        instant.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "000Z")
        for instant in (start, end)
    )
    return tuple(record for record in records if lower < record.timestamp <= upper)


class RetainedMonitoring:
    def __init__(
        self,
        path: Path,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        boot_clock: Callable[[], tuple[str, int] | None] = _boot_clock,
    ) -> None:
        self.path = path.absolute()
        self._clock = clock
        self._boot_clock = boot_clock

    @contextmanager
    def _database(
        self, *, write: bool = False, create: bool = False
    ) -> Iterator[sqlite3.Connection | None]:
        try:
            if create:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                parent = self.path.parent.lstat()
            except FileNotFoundError:
                yield None
                return
            if (
                not S_ISDIR(parent.st_mode)
                or parent.st_uid != geteuid()
                or S_IMODE(parent.st_mode) & 0o077
            ):
                raise MonitoringUnavailable
            if create:
                try:
                    self.path.touch(mode=0o600, exist_ok=False)
                except FileExistsError:
                    pass
            try:
                file = self.path.lstat()
            except FileNotFoundError:
                yield None
                return
            if (
                not S_ISREG(file.st_mode)
                or file.st_uid != parent.st_uid
                or S_IMODE(file.st_mode) & 0o077
                or file.st_nlink != 1
            ):
                raise MonitoringUnavailable
            uri = f"{self.path.as_uri()}?mode={'rw' if write else 'ro'}"
            with closing(sqlite3.connect(uri, uri=True, timeout=2)) as db, db:
                db.row_factory = sqlite3.Row
                db.execute("PRAGMA trusted_schema=OFF")
                if write:
                    db.execute("BEGIN IMMEDIATE")
                application_id = db.execute("PRAGMA application_id").fetchone()[0]
                if create and application_id == 0 and file.st_size == 0:
                    db.execute(f"PRAGMA application_id={STORE_ID}")
                    db.execute("""CREATE TABLE captures (
                        session_id TEXT PRIMARY KEY, owner TEXT NOT NULL, runtime TEXT NOT NULL,
                        issued TEXT NOT NULL, expires TEXT NOT NULL, boot TEXT NOT NULL,
                        initial_tick INTEGER NOT NULL, deadline INTEGER NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0, report TEXT,
                        report_sha256 TEXT
                    )""")
                if db.execute("PRAGMA application_id").fetchone()[0] != STORE_ID:
                    raise MonitoringUnavailable
                yield db
        except (OSError, sqlite3.Error, ValidationError):
            raise MonitoringUnavailable from None

    def authorize(self, owner: str, session: UUID, runtime: str, expires: datetime) -> None:
        issued = self._clock()
        boot = self._boot_clock()
        if (
            not owner
            or len(owner) > 256
            or not re.fullmatch(r"[0-9a-f]{64}", runtime)
            or expires.utcoffset() is None
            or not issued < expires <= issued + MAX_WINDOW
            or boot is None
        ):
            raise MonitoringDenied
        namespace, tick = boot
        duration = (expires - issued) // timedelta(microseconds=1)
        with self._database(write=True, create=True) as db:
            assert db is not None
            if db.execute("SELECT COUNT(*) FROM captures").fetchone()[0] >= MAX_CAPTURES:
                raise MonitoringDenied
            if db.execute(
                "SELECT 1 FROM captures WHERE session_id = ?", (str(session),)
            ).fetchone():
                raise MonitoringDenied
            db.execute(
                "INSERT INTO captures VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, NULL)",
                (
                    str(session),
                    owner,
                    runtime,
                    issued.isoformat(),
                    expires.isoformat(),
                    namespace,
                    tick,
                    tick + duration * 1000,
                ),
            )

    def revoke(self, owner: str, session: UUID) -> None:
        with self._database(write=True) as db:
            if (
                db is None
                or not db.execute(
                    "UPDATE captures SET revoked = 1 WHERE owner = ? AND session_id = ? AND report IS NULL",
                    (owner, str(session)),
                ).rowcount
            ):
                raise MonitoringDenied

    def capture(self, owner: str, session: UUID, source: CaptureSource) -> CaptureReport:
        with self._database(write=True) as db:
            row = self._owned_row(db, owner, session)
            if row is None or row["revoked"]:
                raise MonitoringDenied
            if row["report"] is not None:
                return _validated_report(row)
            issued = datetime.fromisoformat(row["issued"])
            expires = datetime.fromisoformat(row["expires"])

            def active_time() -> datetime:
                now = self._clock()
                boot = self._boot_clock()
                if (
                    not issued <= now < expires
                    or boot is None
                    or boot[0] != row["boot"]
                    or not row["initial_tick"] <= boot[1] < row["deadline"]
                ):
                    raise MonitoringDenied
                return now

            active_time()
            runtime = row["runtime"]
            try:
                started = source.identity(runtime, session)
                began = datetime.fromisoformat(started)
                if began.utcoffset() is None or began > issued:
                    raise MonitoringDenied
            except (SourceUnavailable, ValueError):
                raise MonitoringDenied from None
            end = active_time()

            def require_active() -> None:
                if active_time() < end:
                    raise MonitoringDenied

            try:
                records = source.records(runtime, session, started, row["issued"], require_active)
            except SourceUnavailable:
                report = CaptureReport(
                    session_id=session,
                    window_start=issued,
                    window_end=end,
                    status="unavailable",
                    coverage_reason="source_unavailable",
                )
            else:
                report = _build_report(session, runtime, started, issued, end, records)
            require_active()
            assert db is not None
            document = report.model_dump_json(round_trip=True)
            db.execute(
                "UPDATE captures SET report = ?, report_sha256 = ? WHERE session_id = ?",
                (document, sha256(document.encode()).hexdigest(), str(session)),
            )
            return report

    @staticmethod
    def _owned_row(db: sqlite3.Connection | None, owner: str, session: UUID):
        if db is None:
            return None
        return db.execute(
            "SELECT * FROM captures WHERE owner = ? AND session_id = ?", (owner, str(session))
        ).fetchone()

    def read(self, owner: str, session: UUID) -> CaptureReport | None:
        with self._database() as db:
            row = self._owned_row(db, owner, session)
            return _validated_report(row) if row and row["report"] is not None else None

    def read_dismissal(
        self, owner: str, session: UUID, group: UUID
    ) -> InvestigationDismissal | None:
        with self._database() as db:
            capture = self._dismissal_capture(db, owner, session, group)
            assert db is not None
            return self._dismissal(db, capture, group)

    def dismiss(
        self, owner: str, session: UUID, group: UUID, reason: DismissalReason
    ) -> InvestigationDismissal:
        with self._database(write=True) as db:
            capture = self._dismissal_capture(db, owner, session, group)
            assert db is not None
            existing = self._dismissal(db, capture, group)
            if existing is not None:
                if existing.reason != reason:
                    raise InvestigationReviewDenied("dismissal_conflict")
                return existing
            decision = InvestigationDismissal(
                reason=reason, operator=owner, dismissed_at=self._clock()
            )
            db.execute("""CREATE TABLE IF NOT EXISTS investigation_dismissals (
                session_id TEXT NOT NULL, group_id TEXT NOT NULL, report_sha256 TEXT NOT NULL,
                decision TEXT NOT NULL, PRIMARY KEY (session_id, group_id)
            )""")
            db.execute(
                "INSERT INTO investigation_dismissals VALUES (?, ?, ?, ?)",
                (str(session), str(group), capture["report_sha256"], decision.model_dump_json()),
            )
            return decision

    def _dismissal_capture(
        self, db: sqlite3.Connection | None, owner: str, session: UUID, group: UUID
    ) -> sqlite3.Row:
        capture = self._owned_row(db, owner, session)
        if capture is None or capture["report"] is None:
            raise InvestigationReviewDenied("investigation_not_found")
        report = _validated_report(capture)
        target = next((item for item in report.groups if item.group_id == group), None)
        if target is None:
            raise InvestigationReviewDenied("investigation_not_found")
        if (
            report.status != "captured"
            or target.classification != "suspicious"
            or target.verification != "unconfirmed"
        ):
            raise InvestigationReviewDenied("dismissal_unavailable")
        return capture

    @staticmethod
    def _dismissal(
        db: sqlite3.Connection, capture: sqlite3.Row, group: UUID
    ) -> InvestigationDismissal | None:
        if (
            db.execute(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'investigation_dismissals'"
            ).fetchone()
            is None
        ):
            return None
        row = db.execute(
            "SELECT report_sha256, decision FROM investigation_dismissals "
            "WHERE session_id = ? AND group_id = ?",
            (capture["session_id"], str(group)),
        ).fetchone()
        if row is None:
            return None
        decision = InvestigationDismissal.model_validate_json(row["decision"])
        if (
            row["report_sha256"] != capture["report_sha256"]
            or decision.operator != capture["owner"]
        ):
            raise MonitoringUnavailable
        return decision

    def list_recent(self, owner: str) -> list[CaptureSummary]:
        with self._database() as db:
            if db is None:
                return []
            rows = db.execute(
                "SELECT session_id, report, report_sha256 FROM captures WHERE owner = ? AND report IS NOT NULL "
                "ORDER BY json_extract(report, '$.window_end') DESC, session_id LIMIT ?",
                (owner, MAX_CAPTURES),
            )
            return [
                CaptureSummary.model_validate(
                    _validated_report(row).model_dump(exclude={"observations", "groups"})
                )
                for row in rows
            ]


def _validated_report(row: sqlite3.Row) -> CaptureReport:
    document, stored_digest = row["report"], row["report_sha256"]
    if (
        not isinstance(document, str)
        or not isinstance(stored_digest, str)
        or not stored_digest.isascii()
        or not compare_digest(sha256(document.encode()).hexdigest(), stored_digest)
    ):
        raise MonitoringUnavailable
    report = CaptureReport.model_validate_json(document)
    if str(report.session_id) != row["session_id"]:
        raise MonitoringUnavailable
    return report


def _build_report(session, runtime, started, issued, end, records) -> CaptureReport:
    scoped, gap, _ = unseen_stdout(records, None, None)
    if gap or scoped is None:
        return CaptureReport(
            session_id=session,
            window_start=issued,
            window_end=end,
            status="degraded",
            coverage_reason="continuity_unknown",
        )
    key = token_bytes(32)
    observations = []
    entries = []
    seen = set()
    counts = Counter()
    for record in _records_in_window(scoped, issued, end):
        try:
            projected = project_stdout(record, key, allow_server=False)
        except MalformedObservation:
            counts["malformed"] += 1
            continue
        if projected is None:
            counts["dropped"] += 1
            continue
        origin, fields, event_key = projected
        if event_key in seen:
            counts["duplicates"] += 1
            continue
        seen.add(event_key)
        observation = BlueObservation(
            observation_id=uuid4(),
            session_id=session,
            source="application-stdout",
            origin=origin,
            runtime_id=runtime,
            runtime_started_at=started,
            observed_at=record.timestamp,
            collected_at=end,
            fields=fields,
        )
        # Grouping can use normalized fields that the retained timeline does not expose.
        observations.append(
            RetainedObservation(
                observation=observation,
                sha256=sha256(observation.model_dump_json().encode()).hexdigest(),
            )
        )
        entries.append(
            CaptureObservation(
                observation_id=observation.observation_id,
                observed_at=datetime.fromisoformat(record.timestamp),
                event_type=fields.event_type,
                status_code=fields.status_code,
            )
        )
        counts["accepted"] += 1
    return CaptureReport(
        session_id=session,
        window_start=issued,
        window_end=end,
        status="captured",
        counts=ObservationCounts.model_validate(dict(counts)),
        observations=tuple(entries),
        groups=group_observations(session, tuple(observations), ()),
    )
