"""Opt-in benign isolation qualification of the generated Store draft."""

import errno
import json
import os
import re
import socket
from hashlib import sha256
from inspect import getsource
from pathlib import Path

import pytest

from infrastructure.blue.candidate_executor import candidate_source_mount
from infrastructure.blue.runtime_observer import (
    BASELINE_ENTRYPOINT,
    BASELINE_ENV,
    TARGET_IMAGE,
    TMPFS,
)
from tests.test_blue_baseline_gateway import _docker
from tests.test_blue_patch_generation import (
    staged_store_draft as staged_store_draft,  # noqa: PLC0414
)

ROOT = Path(__file__).resolve().parents[1]
PROTECTED = (
    "verification/__init__.py",
    "verification/functional.py",
    "verification/blue_verification.py",
    "schemas/__init__.py",
    "schemas/common.py",
    "schemas/verification.py",
)
LIMITS = {"cpu.max": "50000 100000", "memory.max": "268435456", "pids.max": "64"}
LOG_CONFIG = {"Type": "json-file", "Config": {"max-size": "1m", "max-file": "2"}}


def _manifest(root):
    files = sorted(path for path in root.rglob("*") if path.is_file())
    return {
        path.relative_to(root).as_posix(): sha256(path.read_bytes()).hexdigest() for path in files
    }


def _probe():
    import sys

    source = Path("/source")
    assert (os.getuid(), os.getgid()) == (10001, 10001)
    status = Path("/proc/self/status").read_text().splitlines()
    assert {"CapEff:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} <= set(status)
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    observed_limits = {name: (Path("/sys/fs/cgroup") / name).read_text().strip() for name in LIMITS}
    assert observed_limits == LIMITS
    assert not list(Path("/runtime").iterdir())
    for path in (
        "/oracle",
        "/verification",
        "/schemas",
        "/run/docker.sock",
        "/source/.git",
        "/source/verification",
        "/source/schemas/verification.py",
    ):
        assert not Path(path).exists(), path
    for root in (source, Path("/")):
        try:
            (root / ".b18-write-probe").touch(exist_ok=False)
        except OSError as error:
            assert error.errno == errno.EROFS
        else:
            raise AssertionError(f"{root} accepted a write")
    print(json.dumps({"manifest": _manifest(source), "limits": observed_limits}, sort_keys=True))
    sys.path.insert(0, str(source))
    from dummy_apps.vulnerable_store.app.main import app

    health = next(
        route.endpoint for route in app.routes if getattr(route, "path", None) == "/health"
    )
    assert health().status == "ok"


COMMAND = (
    "-IB",
    "-c",
    "\n".join(
        (
            "import errno, json, os, socket",
            "from hashlib import sha256",
            "from pathlib import Path",
            f"LIMITS = {LIMITS!r}",
            getsource(_manifest),
            getsource(_probe),
            "_probe()",
        )
    ),
)


def _inventory():
    return tuple(
        sorted(_docker(*args).splitlines())
        for args in (
            ("container", "ls", "-aq", "--no-trunc"),
            ("image", "ls", "-aq", "--no-trunc"),
            ("network", "ls", "-q", "--no-trunc"),
            ("volume", "ls", "-q"),
        )
    )


def _check_runtime(actual, container, labels, mount, image_env):
    config, host = actual["Config"], actual["HostConfig"]
    assert actual["Id"] == container and actual["Image"] == TARGET_IMAGE
    assert actual["RestartCount"] == 0
    assert actual["Path"] == BASELINE_ENTRYPOINT and actual["Args"] == list(COMMAND)
    assert config["User"] == "10001:10001" and config["WorkingDir"] == "/"
    assert set(config["Env"]) == set(image_env) | set(BASELINE_ENV)
    assert all(config["Labels"].get(name) == value for name, value in labels.items())
    assert host["NetworkMode"] == host["IpcMode"] == "none"
    assert set(actual["NetworkSettings"]["Networks"] or {}) <= {"none"}
    assert host["CgroupnsMode"] == "private" and host["ReadonlyRootfs"] is True
    assert host["PublishAllPorts"] is False and host["RestartPolicy"]["Name"] == "no"
    assert not any(
        host[key]
        for key in (
            "Privileged",
            "PidMode",
            "UTSMode",
            "PortBindings",
            "CapAdd",
            "Devices",
            "DeviceRequests",
            "DeviceCgroupRules",
            "VolumesFrom",
        )
    )
    assert host["CapDrop"] == ["ALL"] and host["SecurityOpt"] == ["no-new-privileges"]
    assert (host["NanoCpus"], host["Memory"], host["MemorySwap"], host["PidsLimit"]) == (
        500_000_000,
        268_435_456,
        268_435_456,
        64,
    )
    assert host["Tmpfs"] == TMPFS and host["LogConfig"] == LOG_CONFIG
    [binding] = actual["Mounts"]
    assert (
        binding["Type"],
        binding["Source"],
        binding["Destination"],
        binding["RW"],
        binding["Propagation"],
    ) == ("bind", mount["source"], mount["target"], False, "rprivate")


@pytest.mark.skipif(
    os.getenv("MARS_RUN_BLUE_B18_ISOLATION") != "1",
    reason="requires explicitly authorized disposable B18 Docker isolation",
)
def test_exact_b18_candidate_runtime_isolation(staged_store_draft):
    assert __debug__
    home = Path(os.environ["HOME"]).resolve()
    assert home.parent.parent == Path("/tmp") and home.parent.name.startswith("mars-qualification-")
    image = json.loads(_docker("image", "inspect", TARGET_IMAGE))[0]
    assert (image["Id"], image["Os"], image["Architecture"]) == (TARGET_IMAGE, "linux", "amd64")
    inventory = _inventory()
    protected = {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in PROTECTED}
    draft, candidate = staged_store_draft
    delta = draft.delta
    with candidate_source_mount(candidate, delta) as mount:
        assert mount["type"] == "bind" and mount["target"] == "/source" and mount["read_only"]
        assert mount["bind"] == {"create_host_path": False}
        source = Path(mount["source"])
        manifest = _manifest(source)
        [test] = delta.generated_tests
        assert manifest[test.path] == test.sha256
        manifest_sha256 = sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
        labels = {
            "mars.blue.b18.attempt": delta.branch_ref,
            "mars.blue.b18.baseline": delta.baseline.source_sha256,
            "mars.blue.b18.tree": delta.tree,
            "mars.blue.b18.patch": delta.patch_sha256,
            "mars.blue.b18.generated": test.sha256,
            "mars.blue.b18.source": manifest_sha256,
        }
        container = _docker(
            "create",
            "--pull",
            "never",
            "--network",
            "none",
            "--ipc",
            "none",
            "--cgroupns",
            "private",
            "--read-only",
            "--user",
            "10001:10001",
            "--workdir",
            "/",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--cpus",
            "0.5",
            "--memory",
            "256m",
            "--memory-swap",
            "256m",
            "--pids-limit",
            "64",
            "--log-driver",
            "json-file",
            "--log-opt",
            "max-size=1m",
            "--log-opt",
            "max-file=2",
            *(arg for path, value in TMPFS.items() for arg in ("--tmpfs", f"{path}:{value}")),
            *(arg for value in BASELINE_ENV for arg in ("--env", value)),
            *(arg for name, value in labels.items() for arg in ("--label", f"{name}={value}")),
            "--mount",
            f"type=bind,src={source},dst=/source,readonly,bind-propagation=rprivate",
            "--entrypoint",
            BASELINE_ENTRYPOINT,
            TARGET_IMAGE,
            *COMMAND,
        )
        assert re.fullmatch(r"[0-9a-f]{64}", container)
        try:
            before = json.loads(_docker("container", "inspect", container))[0]
            _check_runtime(before, container, labels, mount, image["Config"]["Env"])
            assert before["State"]["Status"] == "created"
            observed = json.loads(_docker("start", "--attach", container))
            after = json.loads(_docker("container", "inspect", container))[0]
            _check_runtime(after, container, labels, mount, image["Config"]["Env"])
            assert after["State"]["Status"] == "exited" and after["State"]["ExitCode"] == 0
            assert not after["State"]["OOMKilled"]
            assert observed == {"manifest": manifest, "limits": LIMITS}
            assert _manifest(source) == manifest
        finally:
            _docker("container", "rm", "-f", container)
    assert not source.exists()
    assert _inventory() == inventory
    assert protected == {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in PROTECTED}
    print(
        json.dumps(
            {
                "container": container,
                "image": TARGET_IMAGE,
                "base_tree": delta.base_tree,
                "baseline_revision": delta.baseline.commit,
                "started_at": after["State"]["StartedAt"],
                "source_files": len(manifest),
                "limits": observed["limits"],
                "protected": protected,
                "cleanup": "inventory unchanged, source export removed",
                **labels,
            },
            sort_keys=True,
        )
    )
