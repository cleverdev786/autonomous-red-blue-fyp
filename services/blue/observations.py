"""Persist sanitized observations atomically with the lab stdout checkpoint."""

import sqlite3
from collections import Counter
from contextlib import closing
from datetime import datetime
from hashlib import sha256
from hmac import digest
from secrets import token_bytes
from uuid import UUID, uuid4

from pydantic import BaseModel, ValidationError

from agents.blue.monitoring import MalformedObservation, normalize_stdout
from infrastructure.blue.monitoring_source import StdoutRecord
from schemas.blue_monitoring import FixtureSourceProgress
from schemas.blue_observation import (
    BlueObservation,
    ObservationCounts,
    ObservationReport,
    RetainedObservation,
)
from services.blue.sessions import BlueFixtureDenied

MAX_OBSERVATIONS = 512


class IngestionState(BaseModel):
    watermark: str | None = None
    gap_open: bool = False
    counts: ObservationCounts = ObservationCounts()


def _exists(db: sqlite3.Connection) -> bool:
    return (
        db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lab_ingestion'"
        ).fetchone()
        is not None
    )


def load_ingestion(db: sqlite3.Connection, session_id: str) -> tuple[IngestionState, bytes]:
    # Older disposable B30 stores can be borrowed without rebuilding their scope or cursor.
    if not _exists(db):
        db.execute("""
            CREATE TABLE lab_ingestion (
                session_id TEXT PRIMARY KEY REFERENCES lab_monitor_sources(session_id),
                state TEXT NOT NULL,
                correlation_key BLOB NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE lab_observations (
                session_id TEXT NOT NULL REFERENCES lab_ingestion(session_id),
                event_key TEXT NOT NULL,
                observation TEXT NOT NULL,
                digest TEXT NOT NULL,
                UNIQUE (session_id, event_key)
            )
        """)
    row = db.execute(
        "SELECT state, correlation_key FROM lab_ingestion WHERE session_id = ?", (session_id,)
    ).fetchone()
    if row is not None:
        return IngestionState.model_validate_json(row["state"]), row["correlation_key"]
    state, key = IngestionState(), token_bytes(32)
    db.execute(
        "INSERT INTO lab_ingestion VALUES (?, ?, ?)", (session_id, state.model_dump_json(), key)
    )
    return state, key


def project_stdout(record: StdoutRecord, key: bytes, *, allow_server: bool):
    normalized = normalize_stdout(record.payload, key)
    if normalized is None or (normalized[0] == "server" and not allow_server):
        return None
    origin, fields, event_key = normalized
    if event_key is None:
        # A line can recur legitimately at a different daemon timestamp.
        dedup_input = f"stdout:{record.fingerprint}"
    else:
        # An emitter-supplied ID alone cannot suppress a conflicting observation.
        dedup_input = f"event:{event_key}:{fields.model_dump_json()}"
    return origin, fields, digest(key, dedup_input.encode(), "sha256").hex()


def retain_batch(
    db: sqlite3.Connection,
    binding: sqlite3.Row,
    records: tuple[StdoutRecord, ...],
    *,
    key: bytes,
    counts: ObservationCounts,
    collected_at: datetime,
    allow_server: bool,
) -> ObservationCounts:
    session_id = binding["session_id"]
    total = Counter(counts.model_dump())
    for record in records:
        try:
            normalized = project_stdout(record, key, allow_server=allow_server)
        except MalformedObservation:
            total["malformed"] += 1
            continue
        if normalized is None:
            total["dropped"] += 1
            continue
        origin, fields, event_key = normalized
        if db.execute(
            "SELECT 1 FROM lab_observations WHERE session_id = ? AND event_key = ?",
            (session_id, event_key),
        ).fetchone():
            total["duplicates"] += 1
            continue
        if total["accepted"] >= MAX_OBSERVATIONS:
            total["dropped"] += 1
            continue
        observation = BlueObservation(
            observation_id=uuid4(),
            session_id=UUID(session_id),
            runtime_id=binding["container_id"],
            runtime_started_at=binding["container_started_at"],
            origin=origin,
            fields=fields,
            observed_at=record.timestamp,
            collected_at=collected_at,
        ).model_dump_json()
        db.execute(
            "INSERT INTO lab_observations VALUES (?, ?, ?, ?)",
            (session_id, event_key, observation, sha256(observation.encode()).hexdigest()),
        )
        total["accepted"] += 1
    return ObservationCounts.model_validate(dict(total))


def read_observations(
    db: sqlite3.Connection, session_id: str, progress: FixtureSourceProgress
) -> ObservationReport:
    rows = None
    if _exists(db):
        rows = db.execute(
            "SELECT state FROM lab_ingestion WHERE session_id = ?", (session_id,)
        ).fetchone()
    if rows is None:
        return ObservationReport(progress=progress, counts=ObservationCounts(), observations=())
    state = IngestionState.model_validate_json(rows["state"])
    observations = []
    with closing(
        db.execute(
            """SELECT observation, digest FROM lab_observations
        WHERE session_id = ? ORDER BY rowid LIMIT ?""",
            (session_id, MAX_OBSERVATIONS + 1),
        )
    ) as records:
        for row in records:
            if sha256(row["observation"].encode()).hexdigest() != row["digest"]:
                raise BlueFixtureDenied("observation_integrity")
            try:
                observation = BlueObservation.model_validate_json(row["observation"])
            except ValidationError:
                raise BlueFixtureDenied("observation_integrity") from None
            if str(observation.session_id) != session_id:
                raise BlueFixtureDenied("observation_integrity")
            observations.append(RetainedObservation(observation=observation, sha256=row["digest"]))
    if len(observations) != state.counts.accepted or len(observations) > MAX_OBSERVATIONS:
        raise BlueFixtureDenied("observation_integrity")
    return ObservationReport(
        progress=progress, counts=state.counts, observations=tuple(observations)
    )
