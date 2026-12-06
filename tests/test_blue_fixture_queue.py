import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime, timedelta
from multiprocessing import get_all_start_methods, get_context
from uuid import uuid4

import pytest
from pydantic import ValidationError

from schemas.blue_team import BlueFixtureCommand, BlueFixtureScope, CreateBlueFixtureSession
from schemas.blue_team_state import BlueFixtureJobRequest
from services.blue.queue import BlueFixtureQueue
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions


def confirmed_scope(expires_at):
    return CreateBlueFixtureSession(
        request_id="scope",
        confirmed=True,
        scope=BlueFixtureScope(
            target_id="blue-fixture",
            source_snapshot="blue-fixture-v1",
            mode="manual",
            expires_at=expires_at,
        ),
    )


@pytest.fixture
def fixture_queue():
    now = [datetime(2026, 12, 3, tzinfo=UTC)]
    with BlueFixtureSessions(clock=lambda: now[0]) as sessions:

        def authorize(operator):
            record, _ = sessions.create(
                operator,
                confirmed_scope(now[0] + timedelta(minutes=20)),
            )
            return operator, record.session_id

        yield sessions, BlueFixtureQueue(sessions), authorize, now


def job(subject):
    return BlueFixtureJobRequest(subject=subject)


def test_concurrent_admission_returns_one_durable_identity(fixture_queue):
    sessions, queue, authorize, _ = fixture_queue
    owner = authorize("alice")
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(queue.admit, *owner, job("one"))
        second = pool.submit(queue.admit, *owner, job("one"))
        created = first.result()
        assert second.result() == created
    recreated = BlueFixtureQueue(sessions)
    assert recreated.admit(*owner, job("one")) == created
    assert recreated.get(*owner, created.operation_id) == created


@pytest.mark.skipif(
    "fork" not in get_all_start_methods(), reason="requires Linux fixture inheritance"
)
def test_queued_job_and_active_lease_survive_process_restart(fixture_queue):
    sessions, _, authorize, _ = fixture_queue
    owner = authorize("alice")
    context = get_context("fork")

    def run_in_fixture_process(action):
        receiver, sender = context.Pipe(duplex=False)
        with receiver, sender:
            process = context.Process(
                target=lambda: sender.send(action(BlueFixtureQueue(sessions)))
            )
            process.start()
            try:
                sender.close()
                assert receiver.poll(10), "fixture process returned no result"
                result = receiver.recv()
                process.join(10)
                assert process.exitcode == 0
                return result
            finally:
                if process.is_alive():
                    process.terminate()
                    process.join(10)
                process.close()

    def admit(queue):
        queue.admit(*owner, job("one"))
        pending = queue.admit(*owner, job("two"))
        return queue.claim_next(*owner), pending

    active, pending = run_in_fixture_process(admit)

    def reopen(queue):
        return (
            queue.get(*owner, active.operation_id),
            queue.admit(*owner, job("two")),
            queue.claim_next(*owner),
        )

    assert run_in_fixture_process(reopen) == (active, pending, None)


def test_cancelled_work_is_not_readmitted_and_spent_budget_stays_spent(fixture_queue):
    _, queue, authorize, _ = fixture_queue
    owner = authorize("alice")
    first = queue.admit(*owner, job("one"))
    assert queue.cancel(*owner, first.operation_id).state == "cancelled"
    assert queue.cancel(*owner, first.operation_id).state == "cancelled"
    with pytest.raises(BlueFixtureDenied, match="fixture_job_cancelled"):
        queue.admit(*owner, job("one"))
    second = queue.admit(*owner, job("two"))
    queue.admit(*owner, job("three"))
    assert queue.admit(*owner, job("two")) == second
    with pytest.raises(BlueFixtureDenied, match="fixture_job_budget_exhausted"):
        queue.admit(*owner, job("four"))
    assert queue.claim_next(*owner).operation_id == second.operation_id


def test_one_heavy_lease_survives_recreation_and_stale_receipts_cannot_release_it(fixture_queue):
    sessions, queue, authorize, _ = fixture_queue
    alice = authorize("alice")
    bob = authorize("bob")
    by_owner = {owner: queue.admit(*owner, job("shared")) for owner in (alice, bob)}
    assert by_owner[alice].operation_id != by_owner[bob].operation_id
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda owner: queue.claim_next(*owner), (alice, bob)))
    assert sum(result is not None for result in results) == 1
    winner, waiting = (alice, bob) if results[0] is not None else (bob, alice)
    active = next(result for result in results if result is not None)
    restarted = BlueFixtureQueue(sessions)
    assert restarted.get(*winner, active.operation_id) == active
    assert restarted.claim_next(*waiting) is None
    with pytest.raises(BlueFixtureDenied, match="fixture_job_not_found"):
        restarted.complete(*waiting, active.operation_id, active.lease_id)
    with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
        restarted.complete(*winner, active.operation_id, uuid4())
    assert restarted.claim_next(*waiting) is None
    assert restarted.complete(*winner, active.operation_id, active.lease_id).state == "completed"
    next_job = restarted.claim_next(*waiting)
    assert next_job.operation_id == by_owner[waiting].operation_id
    with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
        restarted.complete(*winner, active.operation_id, active.lease_id)
    assert restarted.claim_next(*winner) is None


def test_lease_expiry_is_terminal_and_never_redelivers(fixture_queue):
    _, queue, authorize, now = fixture_queue
    owner = authorize("alice")
    first = queue.admit(*owner, job("one"))
    second = queue.admit(*owner, job("two"))
    leased = queue.claim_next(*owner)
    assert leased.operation_id == first.operation_id
    assert leased.lease_expires_at == now[0] + timedelta(seconds=30)
    now[0] += timedelta(seconds=30)
    with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
        queue.complete(*owner, leased.operation_id, leased.lease_id)
    assert queue.claim_next(*owner).operation_id == second.operation_id
    assert queue.get(*owner, first.operation_id).state == "expired"


@pytest.mark.parametrize("observe", ["get", "admit", "cancel", "complete"])
def test_elapsed_lease_stays_terminal_without_a_new_claim(fixture_queue, observe):
    sessions, queue, authorize, now = fixture_queue
    owner = authorize("alice")
    queue.admit(*owner, job("one"))
    leased = queue.claim_next(*owner)
    now[0] += timedelta(seconds=30)

    before = sessions.database_path.read_bytes()
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        queue.get("bob", owner[1], leased.operation_id)
    assert sessions.database_path.read_bytes() == before

    expired = leased.model_copy(update={"state": "expired"})
    if observe == "get":
        assert queue.get(*owner, leased.operation_id) == expired
    elif observe == "admit":
        assert queue.admit(*owner, job("one")) == expired
    elif observe == "cancel":
        with pytest.raises(BlueFixtureDenied, match="fixture_job_terminal"):
            queue.cancel(*owner, leased.operation_id)
    else:
        with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
            queue.complete(*owner, leased.operation_id, leased.lease_id)

    now[0] -= timedelta(seconds=1)
    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        queue = BlueFixtureQueue(reopened)
        assert queue.get(*owner, leased.operation_id) == expired
        assert queue.admit(*owner, job("one")) == expired
        with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
            queue.complete(*owner, leased.operation_id, leased.lease_id)
        assert queue.claim_next(*owner) is None


def test_failed_completion_rolls_back_and_reopen_preserves_the_committed_result(fixture_queue):
    sessions, queue, authorize, now = fixture_queue
    owner = authorize("alice")
    other = authorize("bob")
    admitted = queue.admit(*owner, job("one"))
    waiting = queue.admit(*other, job("two"))
    leased = queue.claim_next(*owner)

    with closing(sqlite3.connect(sessions.database_path)) as db, db:
        # FAIL leaves the statement's update in the transaction for the caller to roll back.
        db.execute("""
            CREATE TRIGGER fail_completion AFTER UPDATE OF state ON fixture_jobs
            WHEN NEW.state = 'completed'
            BEGIN SELECT RAISE(FAIL, 'fixture write fault'); END;
        """)
    with pytest.raises(sqlite3.IntegrityError, match="fixture write fault"):
        queue.complete(*owner, admitted.operation_id, leased.lease_id)

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        queue = BlueFixtureQueue(reopened)
        assert queue.get(*owner, admitted.operation_id) == leased
        assert queue.claim_next(*other) is None
        with closing(sqlite3.connect(sessions.database_path)) as db, db:
            db.execute("DROP TRIGGER fail_completion")
        # Simulate loss of the acknowledgement after the committed write.
        queue.complete(*owner, admitted.operation_id, leased.lease_id)

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        queue = BlueFixtureQueue(reopened)
        completed = leased.model_copy(update={"state": "completed"})
        assert queue.get(*owner, admitted.operation_id) == completed
        assert queue.admit(*owner, job("one")) == completed
        with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
            queue.complete(*owner, admitted.operation_id, leased.lease_id)
        assert queue.claim_next(*owner) is None
        assert queue.claim_next(*other).operation_id == waiting.operation_id


def test_revocation_and_expiry_are_rechecked_after_admission(fixture_queue):
    sessions, queue, authorize, now = fixture_queue
    alice = authorize("alice")
    bob = authorize("bob")
    queue.admit(*alice, job("one"))
    queue.admit(*bob, job("one"))
    now[0] += timedelta(minutes=19, seconds=59)
    leased = queue.claim_next(*alice)
    assert leased.lease_expires_at == now[0] + timedelta(seconds=1)
    sessions.submit(*alice, BlueFixtureCommand(action="revoke"))
    with pytest.raises(BlueFixtureDenied, match="scope_revoked"):
        queue.complete(*alice, leased.operation_id, leased.lease_id)
    with pytest.raises(BlueFixtureDenied, match="scope_revoked"):
        queue.admit(*alice, job("two"))
    now[0] += timedelta(seconds=1)
    with pytest.raises(BlueFixtureDenied, match="scope_expired"):
        queue.claim_next(*bob)


@pytest.mark.parametrize("observe", ["read", "list", "command", "complete"])
def test_scope_expiry_survives_rollback_and_releases_the_slot(fixture_queue, observe):
    sessions, queue, authorize, now = fixture_queue
    alice = authorize("alice")
    first = queue.admit(*alice, job("first"))
    completed = queue.claim_next(*alice)
    queue.complete(*alice, first.operation_id, completed.lease_id)
    now[0] += timedelta(minutes=19, seconds=59)
    bob = authorize("bob")
    waiting = queue.admit(*bob, job("waiting"))
    pending = queue.admit(*alice, job("pending"))
    queued = queue.admit(*alice, job("other"))
    lease = queue.claim_next(*alice)
    assert lease.operation_id == pending.operation_id
    assert lease.lease_expires_at == now[0] + timedelta(seconds=1)
    now[0] += timedelta(seconds=1)

    check_scope = BlueFixtureCommand(action="check_scope")
    if observe == "read":
        assert sessions.read(*alice).status == "expired"
    elif observe == "list":
        assert sessions.list_recent("alice")[0].status == "expired"
    else:
        with pytest.raises(BlueFixtureDenied, match="scope_expired"):
            if observe == "command":
                sessions.submit(*alice, check_scope)
            else:
                queue.complete(*alice, lease.operation_id, lease.lease_id)

    now[0] -= timedelta(seconds=1)
    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        queue = BlueFixtureQueue(reopened)
        assert reopened.read(*alice).status == "expired"
        with pytest.raises(BlueFixtureDenied, match="scope_expired"):
            reopened.submit(*alice, BlueFixtureCommand(action="revoke"))
        with pytest.raises(BlueFixtureDenied, match="scope_expired"):
            queue.claim_next(*alice)
        with pytest.raises(BlueFixtureDenied, match="scope_expired"):
            queue.complete(*alice, lease.operation_id, lease.lease_id)
        assert queue.claim_next(*bob).operation_id == waiting.operation_id
        # The stale slot is retired without altering the earlier completed job.
        with closing(sqlite3.connect(reopened.database_path)) as db:
            assert dict(
                db.execute(
                    "SELECT operation_id, state FROM fixture_jobs WHERE session_id = ?",
                    (str(alice[1]),),
                )
            ) == {
                str(first.operation_id): "completed",
                str(lease.operation_id): "expired",
                str(queued.operation_id): "queued",
            }


@pytest.mark.parametrize(
    "untrustworthy_tick",
    [("original-boot", 21_000_000_000), ("new-boot", 2_000_000_000), None, ("original-boot", 0)],
    ids=["elapsed-before-observation", "new-clock-epoch", "no-clock", "elapsed-clock-rewound"],
)
def test_reopened_scope_fails_closed_when_wall_time_cannot_prove_validity(untrustworthy_tick):
    now = datetime(2026, 12, 3, tzinfo=UTC)
    tick = [("original-boot", 1_000_000_000)]
    command = confirmed_scope(now + timedelta(seconds=20))
    with BlueFixtureSessions(clock=lambda: now, boot_clock=lambda: tick[0]) as sessions:
        grant, _ = sessions.create("alice", command)
        owner = ("alice", grant.session_id)
        queue = BlueFixtureQueue(sessions)
        queue.admit(*owner, job("write"))
        lease = queue.claim_next(*owner)
        assert lease.lease_expires_at == command.scope.expires_at
        tick[0] = untrustworthy_tick
        with BlueFixtureSessions.reopen(
            sessions.database_path,
            clock=lambda: now - timedelta(seconds=1),
            boot_clock=lambda: tick[0],
        ) as reopened:
            queue = BlueFixtureQueue(reopened)
            with pytest.raises(BlueFixtureDenied, match="scope_expired"):
                queue.complete(*owner, lease.operation_id, lease.lease_id)
            with pytest.raises(BlueFixtureDenied, match="scope_expired"):
                reopened.create("alice", command)

        tick[0] = ("original-boot", 1_000_000_000)
        assert sessions.read(*owner).status == "expired"


def test_legacy_scope_without_elapsed_anchor_is_readable_but_ineligible(fixture_queue):
    sessions, queue, authorize, _ = fixture_queue
    owner = authorize("alice")
    queued = queue.admit(*owner, job("historical"))
    with closing(sqlite3.connect(sessions.database_path)) as db, db:
        db.execute("DROP TABLE fixture_scope_deadlines")

    retained = sessions.database_path.read_bytes()
    assert sessions.read(*owner).status == "expired"
    with pytest.raises(BlueFixtureDenied, match="scope_expired"):
        queue.claim_next(*owner)
    with closing(sqlite3.connect(sessions.database_path)) as db:
        assert db.execute(
            "SELECT state FROM fixture_jobs WHERE operation_id = ?", (str(queued.operation_id),)
        ).fetchone() == ("queued",)
    assert sessions.database_path.read_bytes() == retained


def test_expiry_of_slot_owner_survives_failed_claim_by_another_owner(fixture_queue):
    sessions, queue, authorize, now = fixture_queue
    alice = authorize("alice")
    expires_at = sessions.read(*alice).session.scope.expires_at
    now[0] = expires_at - timedelta(seconds=1)
    bob = authorize("bob")
    bob_expiry = sessions.read(*bob).session.scope.expires_at
    queue.admit(*alice, job("active"))
    waiting = queue.admit(*bob, job("waiting"))
    active = queue.claim_next(*alice)
    assert active.lease_expires_at == expires_at

    samples = iter((expires_at, bob_expiry))
    with (
        BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: next(samples)) as reopened,
        pytest.raises(BlueFixtureDenied, match="scope_expired"),
    ):
        BlueFixtureQueue(reopened).claim_next(*bob)

    assert sessions.read(*alice).status == "expired"
    assert sessions.read(*bob).status == "expired"
    with closing(sqlite3.connect(sessions.database_path)) as db:
        assert db.execute(
            "SELECT operation_id, state, lease_id FROM fixture_jobs ORDER BY rowid"
        ).fetchall() == [
            (str(active.operation_id), "leased", str(active.lease_id)),
            (str(waiting.operation_id), "queued", None),
        ]


def test_elapsed_lease_survives_failed_claim_by_another_owner(fixture_queue):
    sessions, queue, authorize, now = fixture_queue
    alice = authorize("alice")
    bob_expiry = now[0] + timedelta(minutes=1)
    grant, _ = sessions.create("bob", confirmed_scope(bob_expiry))
    bob = ("bob", grant.session_id)
    queue.admit(*alice, job("active"))
    waiting = queue.admit(*bob, job("waiting"))
    active = queue.claim_next(*alice)
    assert active.lease_expires_at < bob_expiry < sessions.read(*alice).session.scope.expires_at

    samples = iter((active.lease_expires_at, bob_expiry))
    with (
        BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: next(samples)) as reopened,
        pytest.raises(BlueFixtureDenied, match="scope_expired"),
    ):
        BlueFixtureQueue(reopened).claim_next(*bob)

    # The original wall clock is still before the elapsed lease deadline.
    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        queue = BlueFixtureQueue(reopened)
        assert reopened.read(*alice).status == "active"
        assert reopened.read(*bob).status == "expired"
        assert queue.get(*alice, active.operation_id) == active.model_copy(
            update={"state": "expired"}
        )
        with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
            queue.complete(*alice, active.operation_id, active.lease_id)
        assert queue.claim_next(*alice) is None
        with closing(sqlite3.connect(reopened.database_path)) as db:
            assert db.execute(
                "SELECT state, lease_id, lease_expires_at FROM fixture_jobs WHERE operation_id = ?",
                (str(waiting.operation_id),),
            ).fetchone() == ("queued", None, None)


def test_job_requests_have_no_executable_fields(fixture_queue):
    _, queue, authorize, _ = fixture_queue
    owner = authorize("alice")
    original = queue.admit(*owner, job("one"))
    revised = queue.admit(*owner, BlueFixtureJobRequest(subject="one", input_version="2"))
    assert original.operation_id != revised.operation_id
    for field in ("target", "stage", "command", "tool", "worker"):
        with pytest.raises(ValidationError):
            BlueFixtureJobRequest.model_validate({"subject": "one", field: "untrusted"})


@pytest.mark.parametrize("stop", ["cancel", "revoke"])
def test_stopping_a_leased_fixture_releases_the_slot(fixture_queue, stop):
    sessions, queue, authorize, _ = fixture_queue
    alice = authorize("alice")
    bob = authorize("bob")
    queue.admit(*alice, job("one"))
    waiting = queue.admit(*bob, job("two"))
    active = queue.claim_next(*alice)
    if stop == "revoke":
        sessions.submit(*alice, BlueFixtureCommand(action="revoke"))
    else:
        queue.cancel(*alice, active.operation_id)
        with pytest.raises(BlueFixtureDenied, match="fixture_lease_inactive"):
            queue.complete(*alice, active.operation_id, active.lease_id)
    assert queue.claim_next(*bob).operation_id == waiting.operation_id
