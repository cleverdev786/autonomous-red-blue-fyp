"""Qualify the protected normal-behavior oracle against disposable, offline inputs."""

import json
import os
import subprocess
import sys
from functools import cache
from hashlib import sha256
from importlib import import_module
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

import httpx
from b04 import BASE, DOCKER, HARDEN, docker_json, run
from b04_target import REVISION, install_context, stage_source

# Add only the trusted checkout to the verifier process, after the fixture guard.
ROOT = Path(__file__).resolve().parents[3]
BASELINE_URL = "http://vulnerable-store:8000"
RESPONSES = (
    {"status": "ok"},
    {"authenticated": True},
    [{"name": "Web Testing Notebook"}],
    [{}, {}],
    "Welcome",
    {"authenticated": True},
    "Search term: notebook",
    "Public scenario guide",
)
ORACLE_FILES = {
    "verification/__init__.py": "e478dab5610294ab02a7817b014adc768b2fda2aad010ce3ed0bc22594280cdf",
    "verification/functional.py": "e5d728ad203b1722df827aa34199bba4b7ba2778b0c80ceb5d1bce44212818c7",
}
SCHEMA_PATHS = (
    "schemas/__init__.py",
    "schemas/common.py",
    "schemas/verification.py",
)


def require_isolated_paths():
    home = Path(os.environ["HOME"]).resolve()
    root = home.parent
    assert root.parent == Path("/tmp") and root.name.startswith("mars-qualification-")
    assert root.is_dir() and home == root / "home"
    assert os.environ["VULNERABLE_STORE_DATABASE_URL"] == f"sqlite:///{root / 'store.db'}"
    for key, name in (
        ("VULNERABLE_STORE_SEED_FILES_DIR", "seed"),
        ("VULNERABLE_STORE_SCENARIO_FILES_DIR", "scenario"),
        ("TMPDIR", "tmp"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_DATA_HOME", "data"),
    ):
        path = Path(os.environ[key])
        assert path.resolve() == root / name and path.is_dir(), key


@cache
def trusted_oracle():
    for file, digest in ORACLE_FILES.items():
        assert sha256((ROOT / file).read_bytes()).hexdigest() == digest, file
    for file in SCHEMA_PATHS:
        assert (ROOT / file).read_bytes() == run("git", "-C", ROOT, "show", f"{REVISION}:{file}")
    functional = import_module("verification.functional")
    assert Path(functional.__file__).resolve() == ROOT / "verification/functional.py"
    return functional


def oracle(transport):
    functional = trusted_oracle()

    assert functional.BASE_URL == BASELINE_URL
    return functional.run_functional_checks(transport=httpx.MockTransport(transport))


def description(request):
    return {
        "method": request.method,
        "target": request.url.raw_path.decode(),
        "body": json.loads(request.content) if request.content else None,
    }


def offline_requests():
    requests = []

    def well_formed(request):
        requests.append(description(request))
        result = RESPONSES[len(requests) - 1]
        if isinstance(result, str):
            return httpx.Response(200, text=result)
        return httpx.Response(200, json=result)

    passed, _, _, results = oracle(well_formed)
    assert passed and len(results) == len(requests) == 8
    assert all(check.status.value == "passed" for check in results)

    for error in (
        httpx.ReadTimeout("fixture timeout"),
        httpx.ConnectError("fixture transport error"),
    ):

        def broken(_request, failure=error):
            raise failure

        passed, details, _, results = oracle(broken)
        assert not passed and type(error).__name__ in details
        assert [check.status.value for check in results] == ["failed"] + ["not_run"] * 7

    passed, _, _, results = oracle(lambda _: httpx.Response(200, json={"passed": True}))
    assert not passed and results[0].status.value == "failed"
    print(
        "Offline oracle: eight expected responses passed; timeout, transport error and forged pass failed."
    )
    return requests


def check_identity(actual, *, container, image, manifest):
    if (
        actual["Id"] != container
        or actual["Image"] != image
        or actual["Config"]["Labels"].get("mars.b05.source") != manifest
    ):
        raise ValueError("Verifier observation is bound to the wrong container, image or source")


def run_bound_checks(identity, inspect_runtime, observe, requests):
    container = identity["container"]
    check_identity(inspect_runtime(container), **identity)
    raw = observe(container)
    after = inspect_runtime(container)
    check_identity(after, **identity)
    if after["State"]["Status"] != "exited" or after["State"]["ExitCode"] != 0:
        raise ValueError("Verifier runtime did not finish successfully")
    replies = json.loads(raw)
    assert len(replies) == len(requests) == 8
    for reply in replies:
        assert set(reply) == {"status", "body"}
        assert type(reply["status"]) is int and 100 <= reply["status"] <= 599
        assert isinstance(reply["body"], str) and len(reply["body"]) < 65536

    sequence = iter(zip(requests, replies, strict=True))

    def response(request):
        wanted, observed = next(sequence)
        assert description(request) == wanted
        return httpx.Response(observed["status"], text=observed["body"])

    result = oracle(response)
    if result[0]:
        assert next(sequence, None) is None
    return result


def offline_binding(requests):
    expected = {"container": "container-a", "image": "image-a", "manifest": "source-a"}

    def observed(container, image, manifest):
        return {
            "Id": container,
            "Image": image,
            "Config": {"Labels": {"mars.b05.source": manifest}},
            "State": {"Status": "exited", "ExitCode": 0},
        }

    check_identity(observed(*expected.values()), **expected)
    for values in (
        ("container-b", "image-a", "source-a"),
        ("container-a", "image-b", "source-a"),
        ("container-a", "image-a", "source-b"),
    ):
        try:
            check_identity(observed(*values), **expected)
        except ValueError:
            continue
        raise AssertionError("A mismatched binding was accepted")
    print("Offline binding: distinct container, image and source mismatches denied.")

    replies = json.dumps(
        [
            {"status": 200, "body": item if isinstance(item, str) else json.dumps(item)}
            for item in RESPONSES
        ]
    ).encode()
    valid = observed(*expected.values())
    stale = observed("container-b", "image-a", "source-a")
    for inspections, expected_reads in (((stale,), 0), ((valid, stale), 1), ((valid, valid), 1)):
        states = iter(inspections)
        reads = []

        def inspect_runtime(container, sequence=states):
            assert container == expected["container"]
            return next(sequence)

        def read_runtime(container, calls=reads):
            assert container == expected["container"]
            calls.append(container)
            return replies

        if stale in inspections:
            try:
                run_bound_checks(expected, inspect_runtime, read_runtime, requests)
            except ValueError:
                pass
            else:
                raise AssertionError("A valid-looking response was accepted for a stale runtime")
        else:
            assert run_bound_checks(expected, inspect_runtime, read_runtime, requests)[0]
        assert len(reads) == expected_reads
    print(
        "Bound transport: wrong launch skipped collection; late identity change discarded valid-looking responses."
    )


WORKER = r"""
import asyncio, contextlib, json, os, sys
from hashlib import sha256
from pathlib import Path

import httpx

assert os.geteuid() == os.getegid() == 10001
assert sorted(row.split(":")[0].strip() for row in Path("/proc/net/dev").read_text().splitlines()[2:]) == ["lo"]
runtime = Path("/runtime")
assert not list(runtime.iterdir())
for key, name in (
    ("HOME", "home"), ("TMPDIR", "tmp"), ("XDG_CACHE_HOME", "cache"),
    ("XDG_CONFIG_HOME", "config"), ("XDG_STATE_HOME", "state"), ("XDG_DATA_HOME", "data"),
    ("VULNERABLE_STORE_SEED_FILES_DIR", "seed"), ("VULNERABLE_STORE_SCENARIO_FILES_DIR", "scenario"),
):
    assert os.environ[key] == str(runtime / name)
    (runtime / name).mkdir()
assert os.environ["VULNERABLE_STORE_DATABASE_URL"] == "sqlite:////runtime/store.db"
assert not Path("/oracle").exists() and not Path("/source/verification").exists()
source = Path("/source")
contract = json.loads((source / "functional-requests.json").read_text())
assert len(contract["requests"]) == 8
assert {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()} == {
    *contract["manifest"], "functional-requests.json",
}
for name, digest in contract["manifest"].items():
    assert sha256((source / name).read_bytes()).hexdigest() == digest
sys.path.insert(0, str(source))

async def check(app):
    answers = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                 base_url="http://fixture.invalid", trust_env=False) as client:
        for request in contract["requests"]:
            response = await client.request(request["method"], request["target"], json=request["body"])
            answers.append({"status": response.status_code, "body": response.text})
    return answers

with contextlib.redirect_stdout(sys.stderr):
    from dummy_apps.vulnerable_store.app.main import app
    answers = asyncio.run(check(app))
print(json.dumps(answers))
"""


def generated_phase():
    script = r"""
from pathlib import Path
assert not Path('/oracle').exists() and not Path('/source').exists()
Path('/runtime/generated-verdict').write_text('passed')
print('{"passed": true}')
"""
    fake = run(
        *DOCKER,
        "run",
        "--rm",
        *HARDEN,
        "--user",
        "10001:10001",
        "--tmpfs",
        "/runtime:size=8m,uid=10001,gid=10001,mode=0700",
        BASE,
        "python",
        "-B",
        "-c",
        script,
    )
    assert json.loads(fake) == {"passed": True}
    print(
        "Generated phase emitted a synthetic pass and wrote its own state; no oracle or source mount."
    )


def live_checks(work, wheels, requests):
    stage = work / "source"
    manifest = stage_source(stage)
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    digest = sha256(canonical).hexdigest()
    context = work / "build"
    install_context(context, wheels, stage)
    (stage / "functional-requests.json").write_text(
        json.dumps({"manifest": manifest, "requests": requests})
    )
    name = f"mars-b05-{uuid4().hex[:12]}"
    image = f"{name}:deps"
    args = []
    for key, directory in (
        ("HOME", "home"),
        ("TMPDIR", "tmp"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_STATE_HOME", "state"),
        ("XDG_DATA_HOME", "data"),
        ("VULNERABLE_STORE_SEED_FILES_DIR", "seed"),
        ("VULNERABLE_STORE_SCENARIO_FILES_DIR", "scenario"),
    ):
        args.extend(("--env", f"{key}=/runtime/{directory}"))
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
            context,
            timeout=900,
        )
        image_id = docker_json("image", "inspect", image)["Id"]
        generated_phase()
        container = (
            run(
                *DOCKER,
                "create",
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
                f"type=bind,src={stage},dst=/source,readonly",
                "--label",
                f"mars.b05.source={digest}",
                "--env",
                "VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
                *args,
                image,
                "/opt/venv/bin/python",
                "-B",
                "-c",
                WORKER,
            )
            .decode()
            .strip()
        )
        identity = {"container": container, "image": image_id, "manifest": digest}
        actual = docker_json("inspect", container)
        check_identity(actual, **identity)
        host = actual["HostConfig"]
        assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"]
        assert not any(host[key] for key in ("Privileged", "PortBindings", "PidMode"))
        binds = [mount for mount in actual["Mounts"] if mount["Type"] == "bind"]
        assert [(item["Source"], item["Destination"], item["RW"]) for item in binds] == [
            (str(stage), "/source", False)
        ]
        passed, details, _, checks = run_bound_checks(
            identity,
            lambda runtime: docker_json("inspect", runtime),
            lambda runtime: run(*DOCKER, "start", "--attach", runtime, timeout=45),
            requests,
        )
        assert passed, details
        assert all(check.status.value == "passed" for check in checks)
        print(
            "Actual Store: all eight protected normal checks passed on independently collected responses."
        )
        print(f"Bound observation container {container}, image {image_id}, source {digest}.")
    finally:
        for arguments in (("rm", "-f", name), ("image", "rm", image)):
            subprocess.run((*DOCKER, *arguments), check=False, capture_output=True, timeout=45)


def main():
    if not __debug__ or len(sys.argv) > 2:
        raise SystemExit(
            "Run with assertions enabled and pass the cached wheels only for approved Docker checks"
        )
    require_isolated_paths()
    sys.path.insert(0, str(ROOT))
    requests = offline_requests()
    offline_binding(requests)
    if len(sys.argv) == 2:
        with TemporaryDirectory(prefix="mars-b05-verifier-") as directory:
            live_checks(Path(directory), Path(sys.argv[1]).resolve(), requests)


if __name__ == "__main__":
    main()
