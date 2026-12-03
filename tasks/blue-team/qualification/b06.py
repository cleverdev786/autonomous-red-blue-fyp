"""B06 passive visibility for eight fixed ordinary requests in a disposable lab."""

import json
import re
import statistics
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from b04 import DOCKER, HARDEN, docker_json, run
from b04_target import REVISION, install_context, stage_source
from b05 import require_isolated_paths

CRS = (
    "owasp/modsecurity-crs@sha256:108ce7127569c9680bb1b581a705f5d001a6db3922c6be9310bf9f9e502a2775"
)
LOGIN = {"username": "student1", "password": "demo-pass-1"}
CASES = (
    ("GET", "/health", None),
    ("POST", "/login", LOGIN),
    ("GET", "/search?q=Notebook", None),
    ("GET", "/documents", None),
    ("GET", "/files/1", None),
    ("POST", "/scenarios/sql-injection/login", LOGIN),
    ("GET", "/scenarios/xss/search?q=notebook", None),
    ("GET", "/scenarios/path-traversal/read?path=guide.txt", None),
)
RUN_ID = "b06-benign"


def json_lines(data):
    rows = []
    malformed = 0
    for line in data.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            malformed += 1
        else:
            if isinstance(row, dict):
                rows.append(row)
            else:
                malformed += 1
    return rows, malformed


def read_events(path, cursor):
    try:
        with path.open("rb") as stream:
            from os import fstat

            stat = fstat(stream.fileno())
            key = (stat.st_dev, stat.st_ino)
            state, offset = "available", 0
            if cursor:
                identity, original_offset = cursor
                if key != identity:
                    state = "rotated"
                elif stat.st_size < original_offset:
                    state = "truncated"
                else:
                    offset = original_offset
            stream.seek(offset)
            data = stream.read(65537)
    except FileNotFoundError:
        return "missing", cursor, [], 0
    except OSError:
        return "unavailable", cursor, [], 0
    complete = data[:65536].rfind(b"\n") + 1
    if not complete and len(data) > 65536:
        return "record_limit", cursor, [], 0
    rows, malformed = json_lines(data[:complete])
    return state, (key, offset + complete), rows, malformed


def cursor_checks(work):
    source = work / "events.jsonl"
    assert read_events(source, None)[0] == "missing"
    assert read_events(work, None)[0] == "unavailable"
    source.write_bytes(b'{"n":1}\n{"n":')
    state, cursor, rows, malformed = read_events(source, None)
    assert (state, rows, malformed) == ("available", [{"n": 1}], 0)
    with source.open("ab") as stream:
        stream.write(b"2}\ninvalid-json\n")
    state, cursor, rows, malformed = read_events(source, cursor)
    assert (state, rows, malformed) == ("available", [{"n": 2}], 1)
    source.rename(work / "old.jsonl")
    source.write_bytes(b'{"n":3}\n')
    state, cursor, rows, malformed = read_events(source, cursor)
    assert (state, rows, malformed) == ("rotated", [{"n": 3}], 0)
    source.write_bytes(b"{}\n")
    state, _, rows, malformed = read_events(source, cursor)
    assert (state, rows, malformed) == ("truncated", [{}], 0)
    print(
        "Cursor checks: missing, unavailable, partial line, malformed, rotation and truncation passed."
    )


ORIGIN = r"""
import asyncio, json, os, sys
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx

source = Path("/source")
spec = json.loads((source / "fixture.json").read_bytes())
assert {file.relative_to(source).as_posix() for file in source.rglob("*") if file.is_file()} == {
    *spec["manifest"], "fixture.json",
}
for name, digest in spec["manifest"].items():
    assert sha256((source / name).read_bytes()).hexdigest() == digest
assert os.geteuid() == os.getegid() == 10001
assert sorted(row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]) == ["lo"]
runtime = Path("/runtime")
assert not list(runtime.iterdir())
for key, directory in spec["paths"].items():
    assert os.environ[key] == str(runtime / directory)
    (runtime / directory).mkdir()
assert os.environ["VULNERABLE_STORE_DATABASE_URL"] == "sqlite:////runtime/store.db"
sys.path.insert(0, str(source))
from dummy_apps.vulnerable_store.app.main import app


class FixedRequests(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def forward(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 4096:
            self.send_error(400)
            return
        try:
            body = json.loads(self.rfile.read(length)) if length else None
        except ValueError:
            self.send_error(400)
            return
        if [self.command, self.path, body] not in spec["cases"]:
            self.send_error(404)
            return
        assert self.headers["X-FYP-Run-ID"] == spec["run"]

        async def normal_request():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://fixture.invalid", trust_env=False) as client:
                return await client.request(self.command, self.path, json=body, headers={
                    key: self.headers[key] for key in ("X-FYP-Run-ID", "X-FYP-Request-ID")
                })

        reply = asyncio.run(normal_request())
        self.send_response(reply.status_code)
        self.send_header("Content-Type", reply.headers["content-type"])
        self.send_header("Content-Length", str(len(reply.content)))
        self.end_headers()
        self.wfile.write(reply.content)

    do_GET = do_POST = forward


HTTPServer(("127.0.0.1", 18080), FixedRequests).serve_forever()
"""

DRIVER = r"""
import json, socket, time
from hashlib import sha256
from pathlib import Path

import httpx

spec = json.loads(Path("/source/fixture.json").read_bytes())
for port in (18080, 8080):
    for _ in range(80):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.25):
                break
        except OSError:
            time.sleep(.25)
    else:
        raise RuntimeError(f"fixture port {port} never opened")
results = []
with httpx.Client(trust_env=False, timeout=5, follow_redirects=False) as client:
    for repeat in range(5):
        for index, (method, target, payload) in enumerate(spec["cases"]):
            legs = (("direct", 18080), ("proxy", 8080))
            for leg, port in legs[::(-1 if repeat % 2 else 1)]:
                request = f"b06-{repeat}-{index}-{leg}"
                start = time.monotonic_ns()
                reply = client.request(method, f"http://127.0.0.1:{port}{target}", json=payload,
                                       headers={"X-FYP-Run-ID": spec["run"], "X-FYP-Request-ID": request})
                results.append({
                    "request": request, "leg": leg, "status": reply.status_code,
                    "content_type": reply.headers.get("content-type"),
                    "digest": sha256(reply.content).hexdigest(), "latency_ms": (time.monotonic_ns()-start)/1e6,
                })
print(json.dumps(results))
"""


def registered_paths():
    registry = json.loads(run("git", "show", f"{REVISION}:config/targets/vulnerable-store.json"))
    paths = [item["path"] for item in registry["endpoints"]]
    assert len(paths) == len(CASES) == 8
    for (_, target, _), path in zip(CASES, paths, strict=True):
        assert re.fullmatch(
            re.escape(path).replace(r"\{document_id\}", r"[0-9]+"), target.split("?")[0]
        )
    return registry["log_sources"]


def report_results(results, application_bytes, proxy_bytes):
    assert len(results) == len(CASES) * 5 * 2
    by_request = {row["request"]: row for row in results}
    assert len(by_request) == len(results)
    for iteration in range(5):
        for index in range(len(CASES)):
            direct, proxy = (
                by_request[f"b06-{iteration}-{index}-{leg}"] for leg in ("direct", "proxy")
            )
            for key in ("status", "content_type", "digest"):
                assert direct[key] == proxy[key], (iteration, index, key)
            assert direct["status"] == 200
    app, _ = json_lines(application_bytes)
    request_events = [
        record
        for record in app
        if record.get("event_type") == "http_request" and record.get("run_id") == RUN_ID
    ]
    assert len(request_events) == len(results)
    assert {item["request_id"]: item["status_code"] for item in request_events} == {
        key: value["status"] for key, value in by_request.items()
    }
    proxy_rows, _ = json_lines(proxy_bytes)
    ids = {}
    for row in proxy_rows:
        transaction = row.get("transaction", {})
        headers = {
            name.lower(): value
            for name, value in transaction.get("request", {}).get("headers", {}).items()
        }
        if headers.get("x-fyp-run-id") != RUN_ID:
            continue
        request = headers["x-fyp-request-id"]
        assert request not in ids
        assert transaction["producer"]["secrules_engine"] == "DetectionOnly"
        assert not transaction["is_interrupted"]
        ids[request] = transaction["response"]["http_code"]
    assert ids == {key: val["status"] for key, val in by_request.items() if val["leg"] == "proxy"}
    assert b"demo-pass-1" not in application_bytes and b"demo-pass-1" not in proxy_bytes

    for leg in ("direct", "proxy"):
        latency = sorted(row["latency_ms"] for row in results if row["leg"] == leg)
        print(
            f"{leg}: n={len(latency)} median={statistics.median(latency):.3f} ms p95={latency[37]:.3f} ms"
        )
    print(
        "80/80 correlated application records, 40/40 audit records on the CRS path, 0/40 direct requests at CRS."
    )
    print(
        "40/40 pairs preserved status, content type and body; no CRS interruptions or fixture passwords in observed logs."
    )


def live(work, wheels):
    assert registered_paths() == ["data/logs/vulnerable-store.jsonl"]
    source = work / "source"
    manifest = stage_source(source)
    build = work / "build"
    install_context(build, wheels, source)
    paths = {
        "HOME": "home",
        "TMPDIR": "tmp",
        "XDG_CACHE_HOME": "cache",
        "XDG_CONFIG_HOME": "config",
        "XDG_STATE_HOME": "state",
        "XDG_DATA_HOME": "data",
        "VULNERABLE_STORE_SEED_FILES_DIR": "seed",
        "VULNERABLE_STORE_SCENARIO_FILES_DIR": "scenario",
    }
    (source / "fixture.json").write_text(
        json.dumps(
            {
                "manifest": manifest,
                "cases": CASES,
                "run": RUN_ID,
                "paths": paths,
            }
        )
    )
    name = f"mars-b06-{uuid4().hex[:12]}"
    proxy = f"{name}-crs"
    image = f"{name}:deps"
    env = [
        item
        for key, name_part in paths.items()
        for item in ("--env", f"{key}=/runtime/{name_part}")
    ]
    try:
        run(
            *DOCKER,
            "build",
            "--platform",
            "linux/amd64",
            "--network",
            "none",
            "--pull=false",
            "--tag",
            image,
            build,
            timeout=900,
        )
        origin = (
            run(
                *DOCKER,
                "run",
                "-d",
                "--name",
                name,
                *HARDEN,
                "--user",
                "10001:10001",
                "--cpus",
                "0.5",
                "--memory",
                "256m",
                "--pids-limit",
                "64",
                "--tmpfs",
                "/runtime:rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=10001,gid=10001",
                "--mount",
                f"type=bind,src={source},dst=/source,readonly",
                "--env",
                "VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
                *env,
                image,
                "/opt/venv/bin/python",
                "-B",
                "-c",
                ORIGIN,
            )
            .decode()
            .strip()
        )
        crs = (
            run(
                *DOCKER,
                "run",
                "-d",
                "--name",
                proxy,
                "--network",
                f"container:{origin}",
                "--pull",
                "never",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--memory",
                "256m",
                "--pids-limit",
                "64",
                "--env",
                "PORT=8080",
                "--env",
                "BACKEND=http://127.0.0.1:18080",
                "--env",
                "MODSEC_RULE_ENGINE=DetectionOnly",
                "--env",
                "MODSEC_AUDIT_ENGINE=On",
                "--env",
                "MODSEC_AUDIT_LOG_PARTS=ABHZ",
                CRS,
            )
            .decode()
            .strip()
        )
        for identity, network in ((origin, "none"), (crs, f"container:{origin}")):
            host = docker_json("inspect", identity)["HostConfig"]
            assert (
                host["NetworkMode"] == network
                and not host["PortBindings"]
                and not host["Privileged"]
            )
        results = json.loads(
            run(*DOCKER, "exec", "-i", origin, "/opt/venv/bin/python", "-B", "-c", DRIVER)
        )
        report_results(results, run(*DOCKER, "logs", origin), run(*DOCKER, "logs", crs))
    except (AssertionError, RuntimeError):
        for container in (name, proxy):
            state = subprocess.run(
                (*DOCKER, "inspect", "--format", "{{json .State}}", container),
                check=False,
                capture_output=True,
            )
            print(f"{container}: {state.stdout.decode().strip()}", file=sys.stderr)
        raise
    finally:
        for args in (("rm", "-f", proxy), ("rm", "-f", name), ("image", "rm", image)):
            subprocess.run((*DOCKER, *args), check=False, capture_output=True, timeout=60)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) > 2:
        raise SystemExit("Pass cached wheels only for the approved disposable Docker comparison")
    require_isolated_paths()
    with TemporaryDirectory(prefix="mars-b06-") as directory:
        work = Path(directory)
        if len(sys.argv) == 2:
            live(work, Path(sys.argv[1]).resolve())
        else:
            cursor_checks(work)
