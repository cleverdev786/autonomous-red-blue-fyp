import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from schemas.blue_team import (
    CreateBlueFixtureSession,
    FixtureAttemptResult,
    FixtureCaseEvent,
    RejectBlueFixtureCandidate,
)
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions


@pytest.fixture
def fixture_scope():
    now = [datetime(2026, 12, 5, tzinfo=UTC)]
    with BlueFixtureSessions(clock=lambda: now[0]) as store:
        session, _ = store.create(
            "owner",
            CreateBlueFixtureSession.model_validate(
                {
                    "request_id": "fixture-attempts",
                    "confirmed": True,
                    "scope": {
                        "target_id": "blue-fixture",
                        "source_snapshot": "blue-fixture-v1",
                        "mode": "manual",
                        "expires_at": now[0] + timedelta(minutes=20),
                    },
                }
            ),
        )
        yield store, session.session_id, now


def attempt(digest, *, root="case", limit=3, alternate=True, outcome="failed"):
    return FixtureCaseEvent(
        root_cause_id=root,
        attempt_limit=limit,
        result=FixtureAttemptResult(
            patch_sha256=digest * 64, outcome=outcome, has_supported_alternative=alternate
        ),
    )


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_distinct_diff_budget_is_enforced_after_reopen(fixture_scope, limit):
    store, session, now = fixture_scope
    first = store.record_case_event("owner", session, attempt("a", limit=limit))
    with BlueFixtureSessions.reopen(store.database_path, clock=lambda: now[0]) as reopened:
        with pytest.raises(BlueFixtureDenied, match="duplicate_diff"):
            reopened.record_case_event("owner", session, attempt("a", limit=limit))
        assert reopened.read_attempt_history("owner", session, "case") == first
        for digest in "bc"[: limit - 1]:
            reopened.record_case_event("owner", session, attempt(digest, limit=limit))
        with pytest.raises(BlueFixtureDenied, match="budget_exhausted"):
            reopened.record_case_event("owner", session, attempt("d", limit=limit))

    history = store.read_attempt_history("owner", session, "case")
    assert [item.patch_sha256 for item in history.attempts] == [
        digest * 64 for digest in "abc"[:limit]
    ]
    assert all(item.outcome == "failed" for item in history.attempts)
    assert history.unresolved.code == "budget_exhausted"


@pytest.mark.parametrize(
    ("outcome", "alternate", "code"),
    [("failed", False, "no_supported_alternative"), ("inconclusive", True, "inconclusive")],
)
def test_attempt_outcome_stops_early_and_remains_readable(fixture_scope, outcome, alternate, code):
    store, session, now = fixture_scope
    closed = store.record_case_event(
        "owner", session, attempt("a", alternate=alternate, outcome=outcome)
    )
    assert closed.attempts[0].outcome == outcome
    assert closed.unresolved.code == code
    assert closed.unresolved.guidance
    with pytest.raises(BlueFixtureDenied, match=code):
        store.record_case_event("owner", session, attempt("b"))

    now[0] += timedelta(minutes=20)
    with pytest.raises(BlueFixtureDenied, match="scope_expired"):
        store.record_case_event("owner", session, attempt("b", root="fresh"))
    assert store.read_attempt_history("owner", session, "case") == closed


@pytest.mark.parametrize("code", ["unsupported", "ambiguous", "budget_exhausted"])
def test_unresolved_case_without_a_candidate(fixture_scope, code):
    store, session, _ = fixture_scope
    event = FixtureCaseEvent(
        root_cause_id="case", attempt_limit=0 if code == "budget_exhausted" else 3, result=code
    )
    closed = store.record_case_event("owner", session, event)
    assert closed.attempts == ()
    assert closed.unresolved.code == code
    assert closed.unresolved.guidance
    assert store.record_case_event("owner", session, event) == closed
    with pytest.raises(BlueFixtureDenied, match=code):
        store.record_case_event("owner", session, attempt("a"))


def test_attempt_history_is_owner_and_root_cause_scoped(fixture_scope):
    store, session, _ = fixture_scope
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        store.record_case_event("other", session, attempt("a"))
    assert store.read_attempt_history("owner", session, "case") is None
    first = store.record_case_event("owner", session, attempt("a", limit=2))
    with pytest.raises(BlueFixtureDenied, match="attempt_budget_conflict"):
        store.record_case_event("owner", session, attempt("b"))
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        store.read_attempt_history("other", session, "case")
    store.record_case_event("owner", session, attempt("a", root="another"))
    assert store.read_attempt_history("owner", session, "case") == first


def test_concurrent_records_cannot_overrun_the_remaining_budget(fixture_scope):
    store, session, _ = fixture_scope
    store.record_case_event("owner", session, attempt("a", limit=2))

    def record(digest):
        try:
            store.record_case_event("owner", session, attempt(digest, limit=2))
        except BlueFixtureDenied as denied:
            return denied.code
        return "recorded"

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(record, ["b", "c"])) == ["budget_exhausted", "recorded"]
    history = store.read_attempt_history("owner", session, "case")
    assert len(history.attempts) == 2
    assert history.unresolved.code == "budget_exhausted"


def test_legacy_store_stays_readable_without_schema_changes(fixture_scope):
    store, session, now = fixture_scope
    with sqlite3.connect(store.database_path) as db:
        db.execute("DROP TABLE fixture_attempt_histories")
    with BlueFixtureSessions.reopen(store.database_path, clock=lambda: now[0]) as reopened:
        assert reopened.read("owner", session).status == "active"
        assert reopened.read_attempt_history("owner", session, "case") is None
        with pytest.raises(BlueFixtureDenied, match="attempt_history_unavailable"):
            reopened.record_case_event("owner", session, attempt("a"))
        digest = "a" * 64
        command = RejectBlueFixtureCandidate(
            patch_sha256=digest, expected_revision=1, reason="Decline the fixture."
        )
        with pytest.raises(BlueFixtureDenied, match="review_unavailable"):
            reopened.reject_candidate("owner", session, digest, command)
        assert reopened.review("owner", session, digest) == (False, None, None)
    with sqlite3.connect(store.database_path) as db:
        assert (
            db.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'fixture_attempt_histories'"
            ).fetchone()
            is None
        )
