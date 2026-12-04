"""Accept B32 with ordinary traffic through a disposable, loopback-only B06 topology."""

import json
import subprocess
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from b04 import DOCKER, HARDEN, run
from b04_target import stage_source
from b30_monitoring import wait_for

from agents.blue.monitoring import correlation_hint
from infrastructure.blue.crs_source import CRS_IMAGE
from infrastructure.blue.runtime_observer import TARGET_IMAGE
from schemas.blue_monitoring import StartFixtureMonitoring
from schemas.blue_team import BlueFixtureScope, CreateBlueFixtureSession
from services.blue.lab_monitoring import BlueLabCollector
from services.blue.monitoring import BlueFixtureMonitoring
from services.blue.sessions import BlueFixtureDenied, BlueFixtureSessions

OPERATOR = "b32-lab-operator"
RUN = "b32-ordinary"
CASES = ("/health", "/search?q=Notebook", "/documents", "/files/1")
PATHS = {
    "HOME": "home",
    "TMPDIR": "tmp",
    "XDG_CACHE_HOME": "cache",
    "XDG_CONFIG_HOME": "config",
    "XDG_STATE_HOME": "state",
    "XDG_DATA_HOME": "data",
    "VULNERABLE_STORE_SEED_FILES_DIR": "seed",
    "VULNERABLE_STORE_SCENARIO_FILES_DIR": "scenario",
}
ORIGIN = """
import json, os, sys
from hashlib import sha256
from pathlib import Path

import uvicorn

source = Path("/source")
spec = json.loads((source / "fixture.json").read_bytes())
assert {file.relative_to(source).as_posix() for file in source.rglob("*") if file.is_file()} == {
    *spec["manifest"], "fixture.json",
}
for name, digest in spec["manifest"].items():
    assert sha256((source / name).read_bytes()).hexdigest() == digest
assert os.geteuid() == os.getegid() == 10001
assert sorted(row.split(":")[0].strip()
              for row in Path("/proc/net/dev").read_text().splitlines()[2:]) == ["lo"]
runtime = Path("/runtime")
assert not list(runtime.iterdir())
for key, directory in spec["paths"].items():
    assert os.environ[key] == str(runtime / directory)
    (runtime / directory).mkdir()
assert os.environ["VULNERABLE_STORE_DATABASE_URL"] == "sqlite:////runtime/store.db"

sys.path.insert(0, str(source))
from dummy_apps.vulnerable_store.app.main import app

paths = {path.encode() for method, path, payload in spec["cases"] if method == "GET" and payload is None}

async def guarded_app(scope, receive, send):
    if scope["type"] == "http":
        target = scope["raw_path"]
        if scope["query_string"]:
            target += b"?" + scope["query_string"]
        headers = dict(scope["headers"])
        if (
            scope["method"] != "GET" or target not in paths
            or scope["client"][0] != "127.0.0.1"
            or headers.get(b"x-fyp-run-id") != spec["run"].encode()
            or not headers.get(b"x-fyp-request-id")
        ):
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
    await app(scope, receive, send)

uvicorn.run(guarded_app, host="127.0.0.1", port=18080, access_log=False, proxy_headers=False)
"""

CLIENT = """
import json, socket, sys, time
from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
from pathlib import Path

action, batch = sys.argv[1:]
if action == "ready":
    for port in (18080, 8080):
        with socket.create_connection(("127.0.0.1", port), timeout=.35):
            pass
    print("ready")
else:
    spec = json.loads(Path("/source/fixture.json").read_bytes())
    assert action in ("pairs", "after-stop", "overflow")
    legs = {
        "pairs": (("direct", 18080), ("proxy", 8080)),
        "after-stop": (("direct", 18080),),
        "overflow": (("proxy", 8080),),
    }[action]
    cases = spec["cases"]
    if action == "overflow":
        assert cases[0] == ["GET", "/health", None]
        cases = cases[:1] * 68
    elif action == "after-stop":
        cases = cases[:1]
    results = {}
    for index, (method, path, body) in enumerate(cases):
        assert method == "GET" and body is None
        for leg, port in legs:
            request = f"b32-{batch}-{index}-{leg}"
            with closing(HTTPConnection("127.0.0.1", port, timeout=5)) as client:
                client.request(method, path, headers={
                    "X-FYP-Run-ID": spec["run"], "X-FYP-Request-ID": request,
                })
                with client.getresponse() as response:
                    content = response.read(65537)
                    assert len(content) <= 65536
                    results[request] = [
                        response.status, response.getheader("content-type"),
                        sha256(content).hexdigest(),
                    ]
        if action == "overflow":
            time.sleep(.04)
    print(json.dumps(results))
"""


def inventory():
    return (
        frozenset(run(*DOCKER, "ps", "-aq", "--no-trunc").splitlines()),
        frozenset(run(*DOCKER, "image", "ls", "-aq", "--no-trunc").splitlines()),
    )


def create(stack, owned, *args):
    container = run(*DOCKER, "create", *args, timeout=15).decode().strip()
    owned.add(container.encode())
    stack.callback(run, *DOCKER, "rm", "-f", container, timeout=10)
    run(*DOCKER, "start", container, timeout=10)
    return container


def traffic(origin, action, batch):
    return run(
        *DOCKER,
        "exec",
        origin,
        "/opt/venv/bin/python",
        "-IB",
        "-c",
        CLIENT,
        action,
        str(batch),
        timeout=25,
    )


def assert_blocked(collector, owner, observation_id):
    try:
        collector.crs.require_link(*owner, observation_id)
    except BlueFixtureDenied as error:
        assert error.code == "crs_coverage_required"
    else:
        raise AssertionError("CRS admitted an observation without sufficient coverage")


def verify():
    before = inventory()
    owned = set()
    try:
        with (
            TemporaryDirectory(prefix="mars-b32-lab-") as work,
            BlueFixtureSessions() as sessions,
            ExitStack() as containers,
        ):
            source = Path(work) / "source"
            manifest = stage_source(source)
            (source / "fixture.json").write_text(
                json.dumps(
                    {
                        "manifest": manifest,
                        "cases": [("GET", path, None) for path in CASES],
                        "run": RUN,
                        "paths": PATHS,
                    }
                )
            )
            expiry = datetime.now(UTC) + timedelta(minutes=3)
            grant, _ = sessions.create(
                OPERATOR,
                CreateBlueFixtureSession(
                    request_id="b32-live",
                    confirmed=True,
                    scope=BlueFixtureScope(
                        target_id="blue-fixture",
                        source_snapshot="blue-fixture-v1",
                        mode="manual",
                        expires_at=expiry,
                    ),
                ),
            )
            owner = OPERATOR, grant.session_id
            label = f"--label=mars.blue.monitor-session={grant.session_id}"
            suffix = uuid4().hex[:12]
            environment = tuple(f"--env={key}=/runtime/{name}" for key, name in PATHS.items())
            origin = create(
                containers,
                owned,
                f"--name=mars-b32-origin-{suffix}",
                *HARDEN,
                "--ipc=none",
                "--user=10001:10001",
                "--cpus=0.5",
                "--memory=256m",
                "--memory-swap=256m",
                "--pids-limit=64",
                "--tmpfs=/runtime:rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=10001,gid=10001",
                "--log-driver=json-file",
                "--log-opt=max-size=1m",
                "--log-opt=max-file=2",
                f"--mount=type=bind,src={source},dst=/source,readonly",
                "--env=VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
                *environment,
                label,
                "--entrypoint=/opt/venv/bin/python",
                TARGET_IMAGE,
                "-IB",
                "-c",
                ORIGIN,
            )
            proxy = create(
                containers,
                owned,
                f"--name=mars-b32-crs-{suffix}",
                f"--network=container:{origin}",
                "--pull=never",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--ipc=private",
                "--memory=256m",
                "--pids-limit=64",
                "--log-driver=json-file",
                "--log-opt=max-size=1m",
                "--log-opt=max-file=2",
                "--env=PORT=8080",
                "--env=BACKEND=http://127.0.0.1:18080",
                "--env=MODSEC_RULE_ENGINE=DetectionOnly",
                "--env=MODSEC_AUDIT_ENGINE=On",
                "--env=MODSEC_AUDIT_LOG_PARTS=ABHZ",
                label,
                CRS_IMAGE,
            )

            last_readiness = ""

            def ready():
                nonlocal last_readiness
                try:
                    last_readiness = traffic(origin, "ready", 0).decode()
                    return last_readiness == "ready\n"
                except RuntimeError as error:
                    last_readiness = str(error)
                    return False

            try:
                wait_for(ready)
            except AssertionError as error:
                # Read diagnostics only before the driver sends any HTTP requests.
                startup = {}
                for name, container in (("origin", origin), ("proxy", proxy)):
                    startup[name] = {
                        "state": json.loads(
                            run(*DOCKER, "inspect", "--format={{json .State}}", container)
                        ),
                        "log": subprocess.run(
                            (*DOCKER, "logs", "--tail=12", container),
                            stderr=subprocess.STDOUT,
                            stdout=subprocess.PIPE,
                            check=True,
                            text=True,
                            timeout=5,
                        ).stdout,
                    }
                raise RuntimeError(
                    f"Loopback fixture failed to start: {last_readiness}; {startup}"
                ) from error
            monitoring = BlueFixtureMonitoring(sessions)
            monitoring.submit(
                *owner,
                StartFixtureMonitoring(
                    action="start",
                    request_id="b32-live-start",
                    confirmed=True,
                    expected_revision=0,
                    sources=("fixture-application", "fixture-crs"),
                    expires_at=expiry,
                ),
            )
            collector = BlueLabCollector(monitoring)
            collector.start(*owner, origin)
            assert collector.crs.coverage(*owner).status == "missing"
            collector.crs.start(*owner, proxy)
            assert collector.crs.coverage(*owner).status == "pending"
            collector.poll(*owner)

            for batch in range(2):
                pairs = json.loads(traffic(origin, "pairs", batch))
                assert len(pairs) == 2 * len(CASES)
                for index in range(len(CASES)):
                    direct = pairs[f"b32-{batch}-{index}-direct"]
                    proxied = pairs[f"b32-{batch}-{index}-proxy"]
                    assert direct == proxied and direct[0] == 200
                expected = (batch + 1) * len(CASES)

                def ingested(expected=expected):
                    collector.poll(*owner)
                    observed = collector.crs.coverage(*owner)
                    return observed if len(observed.links) == expected else None

                coverage = wait_for(ingested)
                assert coverage.status == "available", coverage.model_dump_json()
                assert coverage.counts.accepted == expected
                assert coverage.unlinked_application == expected
                assert coverage.direct_traffic_covered is False

            # Compare actual linked IDs to the independently driven request labels.
            with sessions._connect() as db:
                key = db.execute(
                    "SELECT correlation_key FROM lab_ingestion WHERE session_id = ?",
                    (str(owner[1]),),
                ).fetchone()["correlation_key"]
            app = collector.observations(*owner)
            applications = {
                item.observation.observation_id: item.observation for item in app.observations
            }
            audits = {item.observation_id: item for item in coverage.audits}
            expected_proxy = {
                correlation_hint(key, "request", f"b32-{batch}-{index}-proxy")
                for batch in range(2)
                for index in range(len(CASES))
            }
            assert {
                applications[link.application_id].fields.request_hint for link in coverage.links
            } == expected_proxy
            assert {audit.request_hint for audit in coverage.audits} == expected_proxy
            for link in coverage.links:
                assert link.attribution_confirmed is False
                assert audits[link.proxy_id].detection_only is True
                assert audits[link.proxy_id].runtime_id == proxy
            linked = coverage.links[0].application_id
            assert collector.crs.require_link(*owner, linked).application_id == linked
            direct = next(
                item
                for item in applications.values()
                if item.fields.request_hint == correlation_hint(key, "request", "b32-0-0-direct")
            )
            assert_blocked(collector, owner, direct.observation_id)

            burst = json.loads(traffic(origin, "overflow", "overflow"))
            assert len(burst) == 68
            assert all(item == pairs["b32-1-0-direct"] for item in burst.values())
            collector.poll(*owner)
            degraded = collector.crs.coverage(*owner)
            assert degraded.status == "degraded", degraded.status
            assert degraded.counts.coverage_gaps == 1
            assert degraded.audits[: len(coverage.audits)] == coverage.audits
            assert_blocked(collector, owner, linked)
            before_stop = collector.observations(*owner).progress.cursor

            run(*DOCKER, "stop", "--time=2", proxy, timeout=10)
            post = json.loads(traffic(origin, "after-stop", 2))
            assert post["b32-2-0-direct"] == pairs["b32-1-0-direct"]
            collector.poll(*owner)
            lost = collector.crs.coverage(*owner)
            assert lost.status == "unavailable" and lost.application_status == "available"
            assert lost.cursor == degraded.cursor and lost.audits == degraded.audits
            assert lost.unlinked_application == degraded.unlinked_application + 1
            assert collector.observations(*owner).progress.cursor == before_stop + 1
            assert_blocked(collector, owner, linked)
    finally:
        after = inventory()
        assert owned.isdisjoint(after[0]), "A disposable B32 container remained after cleanup"
        print(
            f"Docker inventory unchanged: containers={after[0] == before[0]}, images={after[1] == before[1]}"
        )

    print(
        "B32 live passed: 8/8 equivalent direct/proxy response pairs, 8/8 proxied links, "
        "0/8 direct links, read-window degradation and proxy-loss gates closed, "
        "and direct collection continued."
    )


if __name__ == "__main__":
    verify()
