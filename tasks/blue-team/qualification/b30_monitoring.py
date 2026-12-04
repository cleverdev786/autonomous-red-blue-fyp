"""Verify B30 with the Store emitter in one disposable, networkless B07 container."""

import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from uuid import UUID, uuid4

from b04 import DOCKER, HARDEN, run

from infrastructure.blue.monitoring_source import DockerLabMonitoringSource, SourceUnavailable
from infrastructure.blue.runtime_observer import TARGET_IMAGE
from schemas.blue_monitoring import (
    FinishFixtureMonitoring,
    FixtureMonitoringStatus,
    StartFixtureMonitoring,
)
from schemas.blue_team import BlueFixtureCommand, BlueFixtureScope, CreateBlueFixtureSession
from services.blue.lab_monitoring import BlueLabCollector
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.sessions import BlueFixtureSessions

ROOT = Path(__file__).resolve().parents[3]
OPERATOR = "b30-lab-operator"
APP_SOURCE = "fixture-application"
EMITTER = """
import signal
import sys

sys.path.insert(0, "/source")
from dummy_apps.vulnerable_store.app.structured_logging import emit_structured_event
from schemas.logging import ApplicationEventType

def emit(*_):
    emit_structured_event(event_type=ApplicationEventType.HTTP_REQUEST, status_code=200)

signal.signal(signal.SIGUSR1, emit)
emit()
while True:
    signal.pause()
"""


def wait_for(check):
    deadline = monotonic() + 8
    while monotonic() < deadline:
        result = check()
        if result:
            return result
        sleep(0.1)
    raise AssertionError("Timed out waiting for disposable lab fixture")


def one_poll_in_fresh_process(sessions, session_id):
    result = run(
        sys.executable,
        "-B",
        __file__,
        "--poll",
        str(sessions.database_path),
        str(session_id),
        timeout=8,
    )
    return FixtureMonitoringStatus.model_validate_json(result)


def verify(transition: str):
    before = run(*DOCKER, "ps", "-aq", "--no-trunc").splitlines()
    with TemporaryDirectory(prefix="mars-b30-lab-") as work, BlueFixtureSessions() as sessions:
        source_path = Path(work) / "source"
        for file in (
            "schemas/common.py",
            "schemas/logging.py",
            "dummy_apps/vulnerable_store/app/structured_logging.py",
        ):
            staged = source_path / file
            staged.parent.mkdir(parents=True, exist_ok=True)
            copyfile(ROOT / file, staged)
        expires_at = datetime.now(UTC) + timedelta(seconds=10 if transition == "expire" else 120)
        session, _ = sessions.create(
            OPERATOR,
            CreateBlueFixtureSession(
                request_id="b30-session",
                confirmed=True,
                scope=BlueFixtureScope(
                    target_id="blue-fixture",
                    source_snapshot="blue-fixture-v1",
                    mode="manual",
                    expires_at=expires_at,
                ),
            ),
        )
        owner = OPERATOR, session.session_id
        container = (
            run(
                *DOCKER,
                "create",
                *HARDEN,
                "--ipc=none",
                "--user=10001:10001",
                "--cpus=0.5",
                "--memory=256m",
                "--memory-swap=256m",
                "--pids-limit=64",
                "--log-driver=json-file",
                "--log-opt=max-size=1m",
                "--log-opt=max-file=2",
                "--label",
                f"mars.blue.monitor-session={session.session_id}",
                "--mount",
                f"type=bind,src={source_path},dst=/source,readonly",
                "--entrypoint=/opt/venv/bin/python",
                TARGET_IMAGE,
                "-IB",
                "-c",
                EMITTER,
                timeout=15,
            )
            .decode()
            .strip()
        )
        try:
            run(*DOCKER, "start", container, timeout=10)
            wait_for(lambda: b'"event_type":"http_request"' in run(*DOCKER, "logs", container))
            source = DockerLabMonitoringSource()
            try:
                source.identity(container, uuid4())
            except SourceUnavailable:
                pass
            else:
                raise AssertionError("Collector accepted a container outside its session")

            monitoring = BlueFixtureMonitoring(sessions)
            monitoring.submit(
                *owner,
                StartFixtureMonitoring(
                    action="start",
                    request_id="b30-start",
                    expected_revision=0,
                    confirmed=True,
                    sources=(APP_SOURCE,),
                    expires_at=expires_at,
                ),
            )
            collector = BlueLabCollector(monitoring)
            collector.start(*owner, container)
            baseline = collector.poll(*owner)
            assert baseline.sources[APP_SOURCE].status == "available", baseline
            assert baseline.sources[APP_SOURCE].cursor == 0, baseline

            for number in (1, 2):
                run(*DOCKER, "kill", "--signal=USR1", container, timeout=5)
                wait_for(
                    lambda expected=number + 1: (
                        run(*DOCKER, "logs", container).count(b'"event_type":') == expected
                    )
                )
                recovered = one_poll_in_fresh_process(sessions, session.session_id)
                assert recovered.sources[APP_SOURCE].cursor == number, recovered
                assert recovered.sources[APP_SOURCE].status == "available", recovered
                assert collector.poll(*owner) == recovered

            with ThreadPoolExecutor(max_workers=1) as worker:
                running = worker.submit(collector.run, *owner)
                run(*DOCKER, "kill", "--signal=USR1", container, timeout=5)

                def third_checkpoint():
                    current = monitoring.read(*owner)
                    return current if current.sources[APP_SOURCE].cursor == 3 else None

                live = wait_for(third_checkpoint)
                if transition == "revoke":
                    sessions.submit(*owner, BlueFixtureCommand(action="revoke"))
                    expected = "revoked"
                elif transition == "expire":
                    expected = "expired"
                else:
                    monitoring.submit(
                        *owner,
                        FinishFixtureMonitoring(
                            action=transition,
                            request_id="b30-finish",
                            expected_revision=live.revision,
                        ),
                    )
                    expected = "stopped" if transition == "stop" else "cancelled"
                terminal = running.result(timeout=12)
            run(*DOCKER, "kill", "--signal=USR1", container, timeout=5)
            wait_for(lambda: run(*DOCKER, "logs", container).count(b'"event_type":') == 5)
            assert terminal.status == expected
            assert terminal.sources[APP_SOURCE].cursor == 3
            assert collector.run(*owner) == terminal
        finally:
            run(*DOCKER, "rm", "-f", container, timeout=10)
    assert sorted(before) == sorted(run(*DOCKER, "ps", "-aq", "--no-trunc").splitlines())
    print(
        f"B30 lab {transition}: exact runtime, pre-scope exclusion, cursor 0 → 1 → 2 → 3, shutdown."
    )


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--poll":
        with BlueFixtureSessions.reopen(Path(sys.argv[2])) as sessions:
            collector = BlueLabCollector(BlueFixtureMonitoring(sessions))
            print(collector.poll(OPERATOR, UUID(sys.argv[3])).model_dump_json())
    else:
        for transition in ("stop", "cancel", "expire", "revoke"):
            verify(transition)
