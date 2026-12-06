from datetime import UTC, datetime, timedelta
from multiprocessing import get_all_start_methods, get_context

import pytest

from infrastructure.blue.monitoring_source import (
    DockerLabMonitoringSource,
    SourceUnavailable,
    StdoutRecord,
)
from schemas.blue_monitoring import (
    FinishFixtureMonitoring,
    FixtureMonitoringCheckpoint,
    StartFixtureMonitoring,
)
from schemas.blue_team import BlueFixtureCommand, BlueFixtureScope, CreateBlueFixtureSession
from services.blue.investigations import BlueFixtureHandoffs
from services.blue.lab_monitoring import BlueLabCollector
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions
from tests.test_blue_fixture_handoffs import synthetic_record

OPERATOR = "alice"


@pytest.fixture
def fixture_monitoring(request):
    now = [datetime(2026, 12, 4, tzinfo=UTC)]
    with BlueFixtureSessions(clock=lambda: now[0]) as sessions:
        session, _ = sessions.create(
            OPERATOR,
            CreateBlueFixtureSession(
                request_id="fixture-session",
                confirmed=True,
                scope=BlueFixtureScope(
                    target_id="blue-fixture",
                    source_snapshot="blue-fixture-v1",
                    mode="manual",
                    expires_at=now[0] + timedelta(minutes=20),
                ),
            ),
        )
        monitor = BlueFixtureMonitoring(sessions)
        started = monitor.submit(
            OPERATOR,
            session.session_id,
            StartFixtureMonitoring(
                action="start",
                request_id="start-monitoring",
                expected_revision=0,
                confirmed=True,
                sources=(
                    request.param
                    if isinstance(getattr(request, "param", None), tuple)
                    else (getattr(request, "param", "fixture-server"),)
                ),
                expires_at=now[0] + timedelta(minutes=10),
            ),
        )
        yield sessions, started, now


def checkpoint(
    monitor,
    session_id,
    revision,
    cursor,
    *,
    status="available",
    source="fixture-server",
    operator=OPERATOR,
):
    return monitor.record_checkpoint(
        operator,
        session_id,
        FixtureMonitoringCheckpoint(
            source=source, expected_revision=revision, cursor=cursor, status=status
        ),
    )


@pytest.mark.skipif(
    "fork" not in get_all_start_methods(), reason="requires Linux fixture inheritance"
)
def test_cursor_and_coverage_survive_separate_fixture_processes(fixture_monitoring):
    sessions, started, _ = fixture_monitoring
    session_id = started.session_id
    context = get_context("fork")

    def run_in_fixture_process(action):
        receiver, sender = context.Pipe(duplex=False)
        with receiver, sender:
            process = context.Process(
                target=lambda: sender.send(action(BlueFixtureMonitoring(sessions)))
            )
            process.start()
            try:
                sender.close()
                assert receiver.poll(5), "fixture process returned no result"
                result = receiver.recv()
                process.join(5)
                assert process.exitcode == 0
                return result
            finally:
                if process.is_alive():
                    process.terminate()
                    process.join(5)
                process.close()

    recorded = run_in_fixture_process(
        lambda monitor: checkpoint(monitor, session_id, 1, 17, status="unavailable")
    )
    reopened = run_in_fixture_process(lambda monitor: monitor.read(OPERATOR, session_id))
    assert reopened == recorded
    assert reopened.revision == 2
    assert reopened.sources["fixture-server"].cursor == 17
    assert reopened.sources["fixture-server"].status == "unavailable"


@pytest.mark.parametrize("terminal", ["stop", "cancel", "expire", "revoke"])
def test_checkpoints_require_current_scope_and_preserve_last_progress(fixture_monitoring, terminal):
    sessions, started, now = fixture_monitoring
    session_id = started.session_id
    monitor = BlueFixtureMonitoring(sessions)
    recorded = checkpoint(monitor, session_id, 1, 10)
    for revision, cursor, options, code in (
        (2, 20, {"operator": "bob"}, "session_not_found"),
        (2, 20, {"source": "fixture-application"}, "monitor_source_denied"),
        (1, 20, {}, "stale_revision"),
        (2, 9, {}, "cursor_regressed"),
    ):
        with pytest.raises(BlueFixtureDenied, match=code):
            checkpoint(monitor, session_id, revision, cursor, **options)
    assert monitor.read(OPERATOR, session_id) == recorded

    if terminal == "expire":
        now[0] = started.expires_at
        denial = "monitor_expired"
    elif terminal == "revoke":
        sessions.submit(OPERATOR, session_id, BlueFixtureCommand(action="revoke"))
        denial = "scope_revoked"
    else:
        monitor.submit(
            OPERATOR,
            session_id,
            FinishFixtureMonitoring(action=terminal, request_id="end", expected_revision=2),
        )
        denial = "monitor_terminal"
    with pytest.raises(BlueFixtureDenied, match=denial):
        checkpoint(monitor, session_id, 2, 20)
    assert monitor.read(OPERATOR, session_id).sources == recorded.sources


@pytest.mark.parametrize("action", ["stop", "cancel"])
def test_finishing_monitor_preserves_retained_evidence(fixture_monitoring, action):
    sessions, started, _ = fixture_monitoring
    owner = (OPERATOR, started.session_id)
    source = synthetic_record()
    handoffs = BlueFixtureHandoffs(sessions, (source,))
    retained = handoffs.import_finding(
        *owner, source.assessment_scope.assessment_id, source.finding.finding_id
    )

    BlueFixtureMonitoring(sessions).submit(
        *owner, FinishFixtureMonitoring(action=action, request_id="end", expected_revision=1)
    )
    assert BlueFixtureHandoffs(sessions, ()).read(*owner, retained.import_id) == retained


def test_lab_registration_cannot_widen_server_only_scope(fixture_monitoring):
    sessions, started, _ = fixture_monitoring
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions))
    with pytest.raises(BlueFixtureDenied, match="monitor_source_denied"):
        collector.start(OPERATOR, started.session_id, "a" * 64)


class FixtureLabSource(DockerLabMonitoringSource):
    def __init__(self):
        self.lines = ()
        self.reads = 0
        self.unavailable = False

    def identity(self, container_id, session_id):
        return "fixture-runtime-start"

    def records(self, container_id, session_id, started, since, require_active):
        require_active()
        self.reads += 1
        assert started == "fixture-runtime-start"
        assert since == "2026-12-04T00:00:00+00:00"
        if self.unavailable:
            raise SourceUnavailable
        return tuple(
            line
            if isinstance(line, StdoutRecord)
            else StdoutRecord("2026-12-04T00:00:01.000000000Z", line.encode())
            for line in self.lines
        )


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
def test_lab_source_recovery_fails_closed_when_anchor_is_missing(fixture_monitoring):
    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitor = BlueFixtureMonitoring(sessions)
    source = FixtureLabSource()
    collector = BlueLabCollector(monitor, source)
    with pytest.raises(BlueFixtureDenied, match="monitor_source_unregistered"):
        collector.poll(*owner)
    assert source.reads == 0
    collector.start(*owner, "a" * 64)
    with pytest.raises(BlueFixtureDenied, match="monitor_source_conflict"):
        collector.start(*owner, "b" * 64)
    source.lines = ("first", "anchor")
    recorded = collector.poll(*owner)
    assert recorded.sources["fixture-application"].cursor == 2
    with pytest.raises(BlueFixtureDenied, match="monitor_source_conflict"):
        checkpoint(monitor, owner[1], recorded.revision, 3, source="fixture-application")

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        resumed = BlueLabCollector(BlueFixtureMonitoring(reopened), source)
        resumed.start(*owner, "a" * 64)
        assert resumed.poll(*owner) == recorded
        for uncertain in (("gap", "elsewhere"), ("anchor", "duplicate", "duplicate")):
            source.lines = uncertain
            degraded = resumed.poll(*owner)
            assert degraded.sources["fixture-application"].status == "unavailable"
            assert degraded.sources["fixture-application"].cursor == 2
        source.lines = ("anchor", "recovered")
        assert resumed.poll(*owner).sources["fixture-application"].cursor == 3


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
@pytest.mark.parametrize("terminal", ["stop", "cancel", "expire", "revoke"])
def test_lab_worker_shuts_down_without_further_source_reads(fixture_monitoring, terminal):
    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitor = BlueFixtureMonitoring(sessions)
    source = FixtureLabSource()
    collector = BlueLabCollector(monitor, source)
    collector.start(*owner, "a" * 64)
    source.lines = ("anchor",)
    recorded = collector.poll(*owner)

    if terminal == "expire":
        now[0] = started.expires_at
        expected = "expired"
    elif terminal == "revoke":
        sessions.submit(*owner, BlueFixtureCommand(action="revoke"))
        expected = "revoked"
    else:
        monitor.submit(
            *owner,
            FinishFixtureMonitoring(
                action=terminal, request_id="end", expected_revision=recorded.revision
            ),
        )
        expected = "stopped" if terminal == "stop" else "cancelled"
    result = collector.run(*owner)
    assert result.status == expected
    assert result.sources == recorded.sources
    assert source.reads == 1
    if terminal == "expire":
        now[0] -= timedelta(minutes=1)
        assert monitor.read(*owner) == result


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
def test_b31_ingests_sanitized_application_observations(fixture_monitoring):
    sessions, started, _ = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    record = StdoutRecord(
        "2026-12-04T00:00:01.000000000Z",
        b'{"schema_version":"1.0","component":"vulnerable-store","event_type":"http_request",'
        b'"event_id":"secret-event-id","run_id":"secret-run-id","request_id":"secret-request-id",'
        b'"method":"GET","route_name":"health","status_code":200,'
        b'"attributes":{"cookie":"secret-cookie","authorization":"secret-auth"},'
        b'"body":"secret-body"}',
    )
    source.lines = (record,)
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    report = collector.observations(*owner)
    (item,) = report.observations
    assert item.observation.origin == "application"
    assert item.observation.source == "fixture-application"
    assert item.observation.runtime_id == "a" * 64
    assert item.observation.observed_at == record.timestamp
    assert item.observation.fields.status_code == 200
    assert item.observation.fields.route_name == "health"
    assert item.observation.fields.request_hint is not None
    assert "secret-" not in report.model_dump_json()
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        collector.observations("another-operator", owner[1])


def stdout(second, payload):
    return StdoutRecord(f"2026-12-04T00:00:{second:02}.000000000Z", payload)


def http_event(event_id):
    return (
        b'{"schema_version":"1.0","component":"vulnerable-store","event_type":"http_request",'
        b'"request_id":"same-request-id","event_id":"' + event_id + b'"}'
    )


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
def test_log_outage_preserves_observations_and_resumes_only_on_explicit_poll(fixture_monitoring):
    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    source.lines = (stdout(1, http_event(b"retained-event")),)
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    recorded = collector.observations(*owner)

    source.unavailable = True
    failed = collector.poll(*owner)
    assert failed.sources["fixture-application"].status == "unavailable"
    assert failed.sources["fixture-application"].cursor == 1
    assert source.reads == 2

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        monitor = BlueFixtureMonitoring(reopened)
        collector = BlueLabCollector(monitor, source)
        assert monitor.read(*owner) == failed
        unavailable = collector.observations(*owner)
        assert unavailable.progress == failed.sources["fixture-application"]
        assert unavailable.observations == recorded.observations
        assert unavailable.counts == recorded.counts
        assert source.reads == 2

        source.unavailable = False
        source.lines += (stdout(2, http_event(b"resumed-event")),)
        recovered = collector.poll(*owner)
        assert recovered.sources["fixture-application"].status == "available"
        assert recovered.sources["fixture-application"].cursor == 2
        report = collector.observations(*owner)
        assert report.observations[:1] == recorded.observations
        assert report.counts.accepted == 2
        assert report.counts.duplicates == 0
        assert source.reads == 3


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
def test_b33_groups_retained_alerts_and_keeps_forged_labels_out(fixture_monitoring):
    from services.blue.crs_monitoring import BlueCRSCollector
    from services.blue.investigations import BlueFixtureInvestigations

    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitoring = BlueFixtureMonitoring(sessions)
    source = FixtureLabSource()
    base = b',"method":"GET","route_name":"search","run_id":"case-label-private"'
    rejected = base + b',"status_code":422}'
    source.lines = (
        stdout(1, http_event(b"ordinary")[:-1] + base + b',"status_code":200}'),
        stdout(2, http_event(b"blocked")[:-1] + rejected),
        stdout(3, http_event(b"blocked")[:-1] + rejected),
        stdout(4, http_event(b"another")[:-1] + rejected),
        stdout(5, http_event(b"unmatched")),
        stdout(6, b'{"component":'),
        stdout(
            7,
            http_event(b"forged")[:-1] + base + b',"status_code":200,"verification":"confirmed",'
            b'"severity":"critical","ground_truth":"private-example"}',
        ),
        stdout(8, http_event(b"failure")[:-1] + base + b',"status_code":503}'),
    )
    collector = BlueLabCollector(monitoring, source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    report = BlueFixtureInvestigations(BlueCRSCollector(monitoring)).read(*owner)
    groups = {group.category: group for group in report.groups}
    alert = groups["validation_rejection"]
    assert alert.route_name == "search"
    assert alert.classification == "suspicious"
    assert alert.verification == "unconfirmed"
    assert (alert.severity, alert.confidence) == ("low", "low")
    assert alert.observation_count == 2
    assert len(set(alert.observation_ids)) == 2
    error = groups["server_error"]
    assert (error.severity, error.confidence, error.verification) == (
        "medium",
        "low",
        "unconfirmed",
    )
    assert groups["no_signal"].observation_count == 2
    assert groups["insufficient_metadata"].classification == "unknown"
    assert report.application_counts.duplicates == 1
    assert report.application_counts.malformed == 1
    assert report.telemetry_links == ()
    assert "private" not in report.model_dump_json()
    assert "critical" not in report.model_dump_json()
    assert source.reads == 1
    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        recovered = BlueFixtureInvestigations(BlueCRSCollector(BlueFixtureMonitoring(reopened)))
        assert recovered.read(*owner) == report
        with pytest.raises(BlueFixtureDenied, match="session_not_found"):
            recovered.read("foreign", owner[1])


@pytest.mark.parametrize(
    ("fixture_monitoring", "server_allowed"),
    [("fixture-application", False), (("fixture-application", "fixture-server"), True)],
    indirect=["fixture_monitoring"],
)
def test_b31_counts_malformed_oversized_duplicate_and_out_of_scope_lines(
    fixture_monitoring, server_allowed
):
    sessions, started, _ = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    source.lines = (
        stdout(1, http_event(b"event-a")),
        stdout(2, http_event(b"event-a")),
        stdout(3, http_event(b"event-b")),
        stdout(4, b'{"component":'),
        stdout(5, b'{"component":"unknown","body":"' + b"x" * 4096 + b'"}'),
        stdout(6, b'{"component":"another-service","body":"private-unknown-body"}'),
        stdout(
            7, b'INFO:     127.0.0.1:5001 - "GET /health?token=private-url HTTP/1.1" 204 No Content'
        ),
        stdout(8, b'{"component":"unknown","body":"first","body":"second"}'),
        stdout(9, b'{"component":"unknown","field":NaN}'),
        stdout(10, b'{"component":"unknown","field":"\xff"}'),
        stdout(11, http_event(b"event-a")[:-1] + b',"status_code":500}'),
    )
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    before = collector.poll(*owner)
    assert collector.poll(*owner) == before
    assert before.sources["fixture-application"].cursor == 11
    report = collector.observations(*owner)
    assert report.counts.model_dump() == {
        "accepted": 4 + server_allowed,
        "malformed": 4,
        "dropped": 1 + (not server_allowed),
        "duplicates": 1,
        "coverage_gaps": 0,
    }
    observations = [item.observation for item in report.observations]
    assert observations[0].fields.request_hint == observations[1].fields.request_hint
    assert observations[2].origin == "unknown"
    assert observations[-1].fields.status_code == 500
    assert all(obs.correlation_trusted is False for obs in observations)
    if server_allowed:
        assert observations[3].origin == "server"
        assert observations[3].fields.status_code == 204
    assert all(
        b"private-" not in data
        for data in (
            report.model_dump_json().encode(),
            sessions.database_path.read_bytes(),
        )
    )


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
def test_b31_rotation_requires_a_newer_daemon_window_and_keeps_dedup_after_reopen(
    fixture_monitoring,
):
    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    source.lines = (stdout(2, http_event(b"event-a")),)
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    report_before = collector.observations(*owner)

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        resumed = BlueLabCollector(BlueFixtureMonitoring(reopened), source)
        source.lines = (stdout(2, http_event(b"conflicting-event")),)
        uncertain = resumed.poll(*owner)
        assert uncertain.sources["fixture-application"].status == "unavailable"
        assert uncertain.sources["fixture-application"].cursor == 1
        degraded = resumed.observations(*owner)
        assert degraded.counts.coverage_gaps == 1
        assert degraded.progress.status == "unavailable"
        assert resumed.poll(*owner) == uncertain

        source.lines = (stdout(3, http_event(b"event-a")), stdout(4, http_event(b"event-b")))
        recovered = resumed.poll(*owner)
        report_after = resumed.observations(*owner)
        assert recovered.sources["fixture-application"].cursor == 3
        assert recovered.sources["fixture-application"].status == "available"
        assert report_after.counts.model_dump() == {
            "accepted": 2,
            "malformed": 0,
            "dropped": 0,
            "duplicates": 1,
            "coverage_gaps": 1,
        }
        assert report_after.observations[0] == report_before.observations[0]
        assert (
            report_after.observations[0].observation.fields.request_hint
            == report_after.observations[1].observation.fields.request_hint
        )


@pytest.mark.parametrize("fixture_monitoring", ["fixture-application"], indirect=True)
@pytest.mark.parametrize("deadline", ["monitor", "scope"])
def test_b31_retention_limit_and_failed_poll_leave_a_consistent_checkpoint(
    fixture_monitoring,
    monkeypatch,
    deadline,
):
    from services.blue import observations

    monkeypatch.setattr(observations, "MAX_OBSERVATIONS", 1)
    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    source.lines = (stdout(1, http_event(b"event-a")), stdout(2, http_event(b"event-b")))
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    progress = collector.poll(*owner)
    before = collector.observations(*owner)
    assert progress.sources["fixture-application"].cursor == 2
    assert before.counts.accepted == 1 and before.counts.dropped == 1

    fetch = source.records
    initial_time = now[0]
    expires_at = (
        started.expires_at
        if deadline == "monitor"
        else sessions.read(*owner).session.scope.expires_at
    )

    def expire_during_fetch(*args):
        value = fetch(*args)
        now[0] = expires_at
        return value

    monkeypatch.setattr(observations, "MAX_OBSERVATIONS", 2)
    source.lines += (stdout(3, http_event(b"event-c")),)
    monkeypatch.setattr(source, "records", expire_during_fetch)
    with pytest.raises(BlueFixtureDenied, match=f"{deadline}_expired"):
        collector.poll(*owner)
    assert collector.observations(*owner) == before
    assert BlueFixtureMonitoring(sessions).read(*owner).sources == progress.sources
    if deadline == "scope":
        now[0] = initial_time
        with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
            monitor = BlueFixtureMonitoring(reopened)
            assert monitor.read(*owner).status == "expired"
            reads = source.reads
            with pytest.raises(BlueFixtureDenied, match="scope_expired"):
                BlueLabCollector(monitor, source).poll(*owner)
            assert source.reads == reads


def test_b31_stdout_adapter_reassembles_frames_and_rejects_partial_lines(monkeypatch):
    from hashlib import sha256
    from uuid import uuid4

    from infrastructure.blue import monitoring_source

    def frame(payload):
        return b"\x01\0\0\0" + len(payload).to_bytes(4, "big") + payload

    line = b"2026-12-04T00:00:01.123456789Z body"
    source = DockerLabMonitoringSource()
    monkeypatch.setattr(source, "identity", lambda *_args: "start")

    def read(path):
        assert "stdout=1&stderr=0" in path and "since=1796342400.000000" in path
        return frame(line[:20]) + frame(line[20:] + b"\n")

    monkeypatch.setattr(monitoring_source, "_get", read)
    args = ("a" * 64, uuid4(), "start", "2026-12-04T00:00:00+00:00", lambda: None)
    (record,) = source.records(*args)
    assert record.timestamp == "2026-12-04T00:00:01.123456789Z"
    assert record.payload == b"body" and record.fingerprint == sha256(line).hexdigest()
    monkeypatch.setattr(monitoring_source, "_get", lambda _path: frame(line))
    with pytest.raises(monitoring_source.SourceUnavailable):
        source.records(*args)


@pytest.mark.parametrize(
    "fixture_monitoring", [("fixture-application", "fixture-server")], indirect=True
)
def test_b31_deduplicates_replayed_records_without_emitter_ids(fixture_monitoring):
    sessions, started, _ = fixture_monitoring
    owner = OPERATOR, started.session_id
    source = FixtureLabSource()
    server = b'INFO:     127.0.0.1:5001 - "GET /health HTTP/1.1" 200 OK'
    first, latest = stdout(1, server), stdout(2, server)
    source.lines = first, latest
    collector = BlueLabCollector(BlueFixtureMonitoring(sessions), source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    assert collector.observations(*owner).counts.accepted == 2

    source.lines = latest, first
    collector.poll(*owner)
    report = collector.observations(*owner)
    assert report.counts.accepted == 2
    assert report.counts.duplicates == 1


@pytest.mark.parametrize(
    "fixture_monitoring", [("fixture-application", "fixture-crs")], indirect=True
)
def test_b32_missing_proxy_keeps_application_active_and_blocks_dependent_links(fixture_monitoring):
    from services.blue.crs_monitoring import BlueCRSCollector

    sessions, started, _ = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitoring = BlueFixtureMonitoring(sessions)
    source = FixtureLabSource()
    source.lines = (stdout(1, http_event(b"direct-event")),)
    collector = BlueLabCollector(monitoring, source)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    evidence = collector.observations(*owner).observations[0].observation
    crs = BlueCRSCollector(monitoring)
    report = crs.coverage(*owner)
    assert report.status == "missing"
    assert report.unlinked_application == 1
    assert report.direct_traffic_covered is False
    with pytest.raises(BlueFixtureDenied, match="crs_coverage_required"):
        crs.require_link(*owner, evidence.observation_id)


def crs_audit(
    *, mode="DetectionOnly", request="same-request-id", interrupted=False, status=200, rule=True
):
    import json

    return json.dumps(
        {
            "transaction": {
                "producer": {"secrules_engine": mode},
                "is_interrupted": interrupted,
                "request": {
                    "headers": {
                        "X-FYP-Run-ID": "example-run",
                        "X-FYP-Request-ID": request,
                        "Cookie": "secret-cookie",
                    }
                },
                "response": {"http_code": status},
                "messages": (
                    [{"message": "secret-payload", "details": {"ruleId": "123456"}}] if rule else []
                ),
            }
        }
    ).encode()


@pytest.mark.parametrize(
    "fixture_monitoring", [("fixture-application", "fixture-crs")], indirect=True
)
def test_b33_proxy_associations_do_not_upgrade_scores_or_hide_unmatched_alerts(fixture_monitoring):
    from services.blue.crs_monitoring import BlueCRSCollector
    from services.blue.investigations import BlueFixtureInvestigations

    sessions, started, _ = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitoring = BlueFixtureMonitoring(sessions)
    app = FixtureLabSource()
    app.lines = (
        stdout(
            1,
            http_event(b"ordinary")[:-1]
            + b',"run_id":"example-run","route_name":"health","status_code":200}',
        ),
    )
    collector = BlueLabCollector(monitoring, app)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)

    proxy = FixtureLabSource()
    crs = BlueCRSCollector(monitoring, lambda *_: proxy)
    investigations = BlueFixtureInvestigations(crs)
    (app_group,) = investigations.read(*owner).groups
    assert app_group.classification == "no_signal"

    crs.start(*owner, "b" * 64)
    proxy.lines = (
        stdout(2, crs_audit()),
        stdout(3, crs_audit(request="unmatched")),
        stdout(4, crs_audit(mode="On")),
        stdout(5, crs_audit(request="ordinary-proxy-request", rule=False)),
    )
    crs.poll(*owner)
    report = investigations.read(*owner)
    assert report.crs_status == "degraded"
    assert report.crs_counts.malformed == 1
    assert app_group in report.groups
    alert = next(group for group in report.groups if group.category == "proxy_rule_match")
    assert alert.origin == "crs"
    assert alert.route_name is None
    assert alert.rule_ids == (123456,)
    assert alert.observation_count == 2
    assert alert.classification == "suspicious"
    assert alert.verification == "unconfirmed"
    assert alert.verification_reason == "independent_confirmation_required"
    assert any(group.origin == "crs" and group.category == "no_signal" for group in report.groups)
    (link,) = report.telemetry_links
    assert link.application_id in app_group.observation_ids
    assert link.proxy_id in alert.observation_ids
    assert link.attribution_confirmed is False
    assert "unmatched" not in report.model_dump_json()
    assert (app.reads, proxy.reads) == (1, 1)


@pytest.mark.parametrize(
    "fixture_monitoring", [("fixture-application", "fixture-crs")], indirect=True
)
def test_b32_links_detection_only_evidence_and_fails_closed_on_lost_source(fixture_monitoring):
    from services.blue.crs_monitoring import BlueCRSCollector

    sessions, started, now = fixture_monitoring
    owner = OPERATOR, started.session_id
    monitoring = BlueFixtureMonitoring(sessions)
    app = FixtureLabSource()
    common = b',"run_id":"example-run","status_code":200}'
    direct = http_event(b"direct")[:-1].replace(b"same-request-id", b"direct-request") + common
    proxied = http_event(b"proxied")[:-1] + common
    app.lines = stdout(1, proxied), stdout(2, direct)
    collector = BlueLabCollector(monitoring, app)
    collector.start(*owner, "a" * 64)
    collector.poll(*owner)
    proxied_id, direct_id = (
        item.observation.observation_id for item in collector.observations(*owner).observations
    )

    class Proxy:
        lines = ()
        unavailable = False

        def identity(self, proxy_id, session_id):
            assert (proxy_id, session_id) == ("b" * 64, started.session_id)
            return "trusted-proxy-start"

        def records(self, proxy_id, session_id, proxy_started, since, require_active):
            assert self.identity(proxy_id, session_id) == proxy_started
            require_active()
            if self.unavailable:
                raise SourceUnavailable
            return self.lines

    proxy = Proxy()

    def factory(origin, origin_started):
        assert (origin, origin_started) == ("a" * 64, "fixture-runtime-start")
        return proxy

    crs = BlueCRSCollector(monitoring, factory)
    collector.crs = crs
    crs.start(*owner, "b" * 64)
    assert crs.coverage(*owner).status == "pending"
    proxy.lines = stdout(2, crs_audit()), stdout(3, b"ordinary nginx access line")
    assert collector.poll(*owner).sources["fixture-crs"].status == "available"
    coverage = crs.coverage(*owner)
    assert coverage.status == "available"
    assert coverage.unlinked_application == 1
    assert coverage.audits[0].rule_ids == (123456,)
    assert coverage.audits[0].detection_only is True
    assert "secret-" not in coverage.model_dump_json()
    assert b"secret-" not in sessions.database_path.read_bytes()
    assert crs.require_link(*owner, proxied_id).attribution_confirmed is False
    with pytest.raises(BlueFixtureDenied, match="crs_coverage_required"):
        crs.require_link(*owner, direct_id)
    with pytest.raises(BlueFixtureDenied, match="session_not_found"):
        crs.coverage("foreign", started.session_id)
    with pytest.raises(BlueFixtureDenied, match="monitor_source_denied"):
        checkpoint(monitoring, started.session_id, 3, 99, source="fixture-crs")

    with BlueFixtureSessions.reopen(sessions.database_path, clock=lambda: now[0]) as reopened:
        resumed = BlueCRSCollector(BlueFixtureMonitoring(reopened), factory)
        assert resumed.coverage(*owner) == coverage
        proxy.unavailable = True
        with pytest.raises(BlueFixtureDenied, match="crs_coverage_required"):
            resumed.require_link(*owner, proxied_id)
        failed = resumed.coverage(*owner)
        assert failed.status == "unavailable"
        assert failed.application_status == "available"
        assert failed.cursor == coverage.cursor
        assert failed.audits == coverage.audits

    proxy.unavailable = False
    proxy.lines += (
        stdout(4, crs_audit(mode="On")),
        stdout(5, crs_audit(interrupted=True)),
        stdout(6, b"{" + b"x" * 16384),
        stdout(7, crs_audit(status=404)),
    )
    crs.poll(*owner)
    degraded = crs.coverage(*owner)
    assert degraded.status == "degraded"
    assert degraded.counts.malformed == 2
    assert degraded.counts.dropped == 1
    assert degraded.links == ()
    with pytest.raises(BlueFixtureDenied, match="crs_coverage_required"):
        crs.require_link(*owner, proxied_id)
