"""Observe the B04 runtime profile through the qualified local Docker daemon."""

import json
import subprocess

from services.blue.baseline_records import BaselineRecord
from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked, verify_mounted_source

# B07's restored target dependency image, with no application or oracle source.
TARGET_IMAGE = "sha256:b16d5ddf5a175e348fc7f8d63daa9f0d42e83d80235c6bd176d0f27ac70a5424"
TARGET_BUILD_PROFILE = "4cf1719f5b7705d54b7f91298165f0c1f6b24a0bdbad2e0b881ed679184fd314"
DOCKER = ("/usr/bin/docker", "--host=unix:///var/run/docker.sock")
TMPFS = {
    "/tmp": "rw,nosuid,nodev,noexec,size=16m,mode=1777",
    "/runtime": "rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=10001,gid=10001",
}
BASELINE_ENTRYPOINT = "/opt/venv/bin/python"
BASELINE_ENV = (
    "VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
    "VULNERABLE_STORE_SEED_FILES_DIR=/runtime/seed",
    "VULNERABLE_STORE_SCENARIO_FILES_DIR=/runtime/scenario",
)
_IMAGE_ENV = {
    "PATH=/usr/local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305",
    "PYTHON_VERSION=3.13.16",
    "PYTHON_SHA256=f4b1bfb3c79b5bb11b8d228a12504163b4c0dab4d679828d8f5f26b6cb6ab35d",
}
BASELINE_COMMAND = (
    "-I",
    "-B",
    "-c",
    """import sys
from pathlib import Path
from time import sleep

sys.path.insert(0, "/source")
from dummy_apps.vulnerable_store.app.main import app

health = next(route.endpoint for route in app.routes if getattr(route, "path", None) == "/health")
if health().status != "ok":
    raise RuntimeError("baseline health check failed")
Path("/runtime/.b14-ready").touch()
print("B14 baseline ready", flush=True)
sleep(90)
""",
)
_MOUNT_DIGEST_COMMAND = """import json
import stat
from hashlib import sha256
from pathlib import Path

if not Path("/runtime/.b14-ready").is_file():
    raise RuntimeError("baseline workload is not ready")
root = Path("/source")
remaining = 4 * 1024 * 1024
entries = []
for path in sorted(root.rglob("*"), key=lambda entry: entry.as_posix()):
    info = path.lstat()
    if stat.S_ISDIR(info.st_mode):
        continue
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o7111:
        raise RuntimeError("invalid mounted source")
    if info.st_size > remaining:
        raise RuntimeError("source bound exceeded")
    with path.open("rb") as stream:
        data = stream.read(info.st_size + 1)
    if len(data) != info.st_size:
        raise RuntimeError("source size drift")
    remaining -= len(data)
    entries.append((path.relative_to(root).as_posix(), "100644", sha256(data).hexdigest()))
print(sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest())
"""


def _docker_output(*args: str) -> bytes:
    try:
        return subprocess.run(
            [*DOCKER, *args],
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise SnapshotBlocked("baseline_runtime_unavailable") from None


def observe_baseline(record: BaselineRecord) -> BaselineIdentity:
    """Read the exact protected container identity and check its isolation settings."""
    identity = record.identity
    identity.validate()
    if identity.image_id != TARGET_IMAGE:
        raise SnapshotBlocked("unqualified_baseline_image")
    if identity.build_context_sha256 != TARGET_BUILD_PROFILE:
        raise SnapshotBlocked("unqualified_baseline_build")
    try:
        output = _docker_output(
            "container", "inspect", "--format", "{{json .}}", identity.container_id
        )
        if len(output) > 64 * 1024:
            raise SnapshotBlocked("invalid_runtime_observation")
        actual = json.loads(output)
        state, config, host = actual["State"], actual["Config"], actual["HostConfig"]
        labels = config["Labels"]
        mounts = actual["Mounts"]
        if (
            actual["Id"] != identity.container_id
            or actual["Image"] != TARGET_IMAGE
            or state["Running"] is not True
            or state["Paused"] is not False
            or state["StartedAt"] != record.started_at
            or actual["RestartCount"] != 0
            or config["User"] != "10001:10001"
            or config["WorkingDir"] != "/"
            or config["Entrypoint"] != [BASELINE_ENTRYPOINT]
            or config["Cmd"] != list(BASELINE_COMMAND)
            or actual["Path"] != BASELINE_ENTRYPOINT
            or actual["Args"] != list(BASELINE_COMMAND)
            or set(config["Env"]) != _IMAGE_ENV.union(BASELINE_ENV)
            or labels["mars.blue.scope"] != str(record.scope_id)
            or labels["mars.blue.confirmation"] != str(record.confirmation_id)
            or host["NetworkMode"] != "none"
            or set(actual["NetworkSettings"]["Networks"] or {}) - {"none"}
            or host["PortBindings"]
            or host["PublishAllPorts"] is not False
            or host["Privileged"] is not False
            or host["ReadonlyRootfs"] is not True
            or host["PidMode"] != ""
            or host["IpcMode"] != "private"
            or host["UTSMode"] != ""
            or host["CgroupnsMode"] != "private"
            or host["RestartPolicy"]["Name"] != "no"
            or host["CapDrop"] != ["ALL"]
            or host["CapAdd"]
            or host["SecurityOpt"]
            not in (
                ["no-new-privileges"],
                ["no-new-privileges:true"],
            )
            or host["Devices"]
            or host["DeviceRequests"]
            or host["DeviceCgroupRules"]
            or host["VolumesFrom"]
            or host["NanoCpus"] != 500_000_000
            or host["Memory"] != 256 * 1024 * 1024
            or host["MemorySwap"] != host["Memory"]
            or host["PidsLimit"] != 64
            or host["Tmpfs"] != TMPFS
            or host["LogConfig"]
            != {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "2"}}
            or len(mounts) != 1
            or mounts[0]["Type"] != "bind"
            or mounts[0]["Source"] != str(record.source_mount)
            or mounts[0]["Destination"] != "/source"
            or mounts[0]["RW"] is not False
            or mounts[0]["Propagation"] != "rprivate"
        ):
            raise SnapshotBlocked("baseline_runtime_mismatch")
        observed = BaselineIdentity(
            target_id=labels["mars.blue.target"],
            commit=labels["mars.blue.commit"],
            tree=labels["mars.blue.tree"],
            source_sha256=labels["mars.blue.source"],
            build_context_sha256=labels["mars.blue.build"],
            image_id=actual["Image"],
            container_id=actual["Id"],
        )
    except (KeyError, TypeError, AttributeError, ValueError):
        raise SnapshotBlocked("baseline_runtime_unavailable") from None
    if observed != identity:
        raise SnapshotBlocked("baseline_identity_mismatch")
    verify_mounted_source(record.source_mount, observed)
    actual_digest = _docker_output(
        "container",
        "exec",
        observed.container_id,
        BASELINE_ENTRYPOINT,
        "-I",
        "-B",
        "-c",
        _MOUNT_DIGEST_COMMAND,
    )
    if actual_digest != (identity.source_sha256 + "\n").encode():
        raise SnapshotBlocked("baseline_mount_mismatch")
    return observed
