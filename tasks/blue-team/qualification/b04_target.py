"""Qualify a pinned, inert in-process Store startup without publishing any service."""

import ast
import json
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from shutil import copyfile, copytree
from tempfile import TemporaryDirectory
from time import monotonic
from uuid import uuid4

from b04 import BASE, DOCKER, HARDEN, LOCK_SHA256, run

REVISION = "5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f"
APP = "dummy_apps/vulnerable_store/app"
SOURCE = (
    "dummy_apps/__init__.py",
    "dummy_apps/vulnerable_store/__init__.py",
    "schemas/__init__.py",
    "schemas/logging.py",
    "schemas/common.py",
    *(
        f"{APP}/{name}.py"
        for name in (
            "__init__",
            "api_schemas",
            "config",
            "database",
            "main",
            "models",
            "scenario_routes",
            "security",
            "seed",
            "structured_logging",
        )
    ),
)


def stage_source(source):
    tracked = run("git", "ls-tree", "-r", REVISION, "--", *SOURCE).decode().splitlines()
    assert {line.split("\t")[1] for line in tracked} == set(SOURCE)
    assert all(line.startswith("100644 blob ") for line in tracked)
    manifest = {}
    shared = set()
    for name in SOURCE:
        data = run("git", "show", f"{REVISION}:{name}")
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        manifest[name] = sha256(data).hexdigest()
        for node in ast.walk(ast.parse(data, name)):
            if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("schemas."):
                shared.add(node.module)
    assert shared == {"schemas.logging", "schemas.common"}, shared
    return manifest


def install_context(context, wheels, source):
    context.mkdir()
    lock = run("git", "show", f"{REVISION}:requirements/isolated-py313-linux-amd64.lock")
    assert sha256(lock).hexdigest() == LOCK_SHA256
    (context / "requirements.lock").write_bytes(lock)
    (context / "wheels").mkdir()
    valid = set(re.findall(rb"--hash=sha256:([a-f0-9]{64})", lock))
    wheel_files = sorted(wheels.glob("*.whl"))
    assert len(wheel_files) == len(valid)
    assert {sha256(file.read_bytes()).hexdigest().encode() for file in wheel_files} == valid
    for wheel in wheel_files:
        copyfile(wheel, context / "wheels" / wheel.name)
    copytree(source, context / "source")
    (context / "Dockerfile").write_text(
        f"FROM {BASE}\n"
        "RUN --network=none --mount=type=bind,target=/inputs "
        "python -m venv /opt/venv && /opt/venv/bin/pip --disable-pip-version-check "
        "install --no-index --only-binary=:all: --no-cache-dir --require-hashes "
        "--find-links=/inputs/wheels -r /inputs/requirements.lock && /opt/venv/bin/pip check\n"
        "RUN --network=none --mount=type=bind,source=source,target=/source "
        "--mount=type=tmpfs,target=/compile "
        "PYTHONPYCACHEPREFIX=/compile /opt/venv/bin/python -m compileall -q /source\n"
    )


def probe(wheels, work):
    stage = work / "source"
    manifest = stage_source(stage)
    assert {
        item.relative_to(stage).as_posix() for item in stage.rglob("*") if item.is_file()
    } == set(manifest)
    manifest_text = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    (stage / "manifest.json").write_bytes(manifest_text)
    print(
        f"Revision {REVISION}, {len(manifest)} source files, manifest SHA-256 {sha256(manifest_text).hexdigest()}."
    )
    install_context(work / "build", wheels, stage)
    image = f"mars-b04-target-{uuid4().hex[:12]}:deps"
    container = image.split(":")[0]
    runtime_code = r"""
import asyncio, httpx, json, os, sys
from hashlib import sha256
from pathlib import Path
from time import monotonic

source = Path("/source")
manifest = json.loads((source / "manifest.json").read_bytes())
assert {p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()} == set(manifest) | {"manifest.json"}
for name, digest in manifest.items():
    assert sha256((source / name).read_bytes()).hexdigest() == digest
    compile((source / name).read_bytes(), name, "exec")
assert os.getuid() == os.getgid() == 10001
assert sorted(line.split(":")[0].strip() for line in Path("/proc/net/dev").read_text().splitlines()[2:]) == ["lo"]
sys.path.insert(0, str(source))
started = monotonic()
from dummy_apps.vulnerable_store.app.main import app
startup_ms = round((monotonic() - started) * 1000)

async def smoke():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://fixture.invalid") as client:
        async def read_baseline():
            health = (await client.get("/health")).raise_for_status().json()
            assert health["status"] == "ok"
            docs = (await client.get("/documents")).raise_for_status().json()
            assert isinstance(docs, list) and docs and all(row["id"] for row in docs)
        for _ in range(8):
            await asyncio.gather(*(read_baseline() for _ in range(8)))

started = monotonic()
asyncio.run(smoke())
wall_ms = round((monotonic() - started) * 1000)
cgroup = Path("/sys/fs/cgroup")
assert (cgroup / "memory.max").read_text().strip() == "268435456"
assert (cgroup / "cpu.max").read_text().strip() == "50000 100000"
assert (cgroup / "pids.max").read_text().strip() == "64"
peak = int((cgroup / "memory.peak").read_text())
pids = int((cgroup / "pids.peak").read_text())
memory_events = dict(line.split() for line in (cgroup / "memory.events").read_text().splitlines())
assert memory_events["oom"] == memory_events["oom_kill"] == "0"
disk = os.statvfs("/runtime")
used = (disk.f_blocks - disk.f_bfree) * disk.f_frsize
assert startup_ms < 15000 and wall_ms < 15000 and 0 < peak < 268435456
assert 0 < pids < 64 and 0 < used < 8 * 1024 * 1024
print(json.dumps({"startup_ms": startup_ms, "128_responses_ms": wall_ms,
                  "memory_peak_bytes": peak, "pids_peak": pids, "runtime_tmpfs_bytes": used}, sort_keys=True))
"""
    started = monotonic()
    try:
        run(
            *DOCKER,
            "build",
            "--platform",
            "linux/amd64",
            "--network",
            "none",
            "--pull=false",
            "--no-cache",
            "--tag",
            image,
            str(work / "build"),
            timeout=900,
        )
        print(
            f"Offline installation and target-only compile completed in {monotonic() - started:.1f}s."
        )
        output = (
            run(
                *DOCKER,
                "run",
                "--name",
                container,
                "--rm",
                *HARDEN,
                "--user",
                "10001:10001",
                "--cpus",
                "0.5",
                "--memory",
                "256m",
                "--memory-swap",
                "256m",
                "--pids-limit",
                "64",
                "--tmpfs",
                "/tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777",
                "--tmpfs",
                "/runtime:rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=10001,gid=10001",
                "--mount",
                f"type=bind,src={stage},dst=/source,readonly",
                "--env",
                "VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
                "--env",
                "VULNERABLE_STORE_SEED_FILES_DIR=/runtime/seed",
                "--env",
                "VULNERABLE_STORE_SCENARIO_FILES_DIR=/runtime/scenario",
                image,
                "/opt/venv/bin/python",
                "-B",
                "-c",
                runtime_code,
                timeout=45,
            )
            .decode()
            .splitlines()
        )
        print(output[-1])
    finally:
        for cmd in (("rm", "-f", container), ("image", "rm", image)):
            subprocess.run((*DOCKER, *cmd), check=False, capture_output=True, timeout=45)


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 2:
        raise SystemExit("Run with assertions enabled and pass the approved wheel directory")
    with TemporaryDirectory(prefix="mars-b04-target-") as directory:
        probe(Path(sys.argv[1]).resolve(), Path(directory))
