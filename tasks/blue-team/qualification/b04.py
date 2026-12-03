"""Qualify B04 on an inert fixture using a local Docker daemon and staged B02 pins.

Run with the approved lock and wheel directory as arguments. The fixture creates
two commits in a temporary Git store and cleans up its own Docker resources.
"""

import errno
import json
import os
import socket
import subprocess
import sys
from hashlib import sha256
from inspect import getsource
from io import BytesIO
from pathlib import Path
from tarfile import open as open_tar
from tempfile import TemporaryDirectory
from uuid import uuid4

DOCKER = ("docker", "--host=unix:///var/run/docker.sock")
BASE = "python:3.13-slim@sha256:8fb4cfa1a2616d7b8e0c2175cc6ad68f5729c34ea8488c0b360d2934b7be9024"
LOCK_SHA256 = "3d84eb8eaa26e493ac8ef8394a064145f54d6d40cfd54e85dbdcea0764c30028"
HARDEN = (
    "--network",
    "none",
    "--pull",
    "never",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
    "--read-only",
)
PROBE = Path("/target/fixture_check.py")
MARKER = b'print("candidate fixture")\n'
BASELINE = b'print("baseline fixture")\n'


def require_denied(host, port):
    try:
        with socket.create_connection((host, port), timeout=1):
            raise AssertionError("Unexpected connection to a denied destination")
    except (TimeoutError, OSError) as error:
        assert isinstance(error, TimeoutError) or error.errno in {
            errno.ENETUNREACH,
            errno.EHOSTUNREACH,
            errno.EACCES,
        }, error


def runtime_check(other_ip, host_ip, host_port):
    target = Path("/target")
    assert (os.getuid(), os.getgid()) == (10001, 10001)
    assert sorted(path.name for path in target.iterdir()) == ["app.py", "fixture_check.py"]
    assert (target / "app.py").read_bytes() == MARKER
    for path in (
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/root/.aws",
        "/root/.ssh",
        "/store",
        "/target/.git",
        "/target/.env",
        "/target/oracle",
    ):
        try:
            assert not Path(path).exists(), path
        except PermissionError:
            assert path.startswith("/root/")
    try:
        (target / "unauthorized.txt").write_text("test")
    except OSError as error:
        assert error.errno == errno.EROFS
    else:
        raise AssertionError("Candidate root filesystem is writable")
    status = Path("/proc/self/status").read_text()
    for line in ("CapEff:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"):
        assert line in status, line
    cgroups = Path("/sys/fs/cgroup")
    for name, expected in {
        "cpu.max": "50000 100000",
        "memory.max": "268435456",
        "pids.max": "64",
    }.items():
        assert (cgroups / name).read_text().strip() == expected
    assert all(
        line.split()[1] != "00000000"
        for line in Path("/proc/net/route").read_text().splitlines()[1:]
    )
    assert all(
        line.split()[1] != "00" or line.split()[-1] == "lo"
        for line in Path("/proc/net/ipv6_route").read_text().splitlines()
    )
    require_denied(other_ip, 8780)
    require_denied(host_ip, int(host_port))
    require_denied("192.0.2.1", 8780)

    writable = Path("/runtime/quota")
    try:
        with writable.open("wb", buffering=0) as stream:
            stream.write(b"x" * (8 * 1024 * 1024))
            try:
                stream.write(b"x")
            except OSError as error:
                assert error.errno == errno.ENOSPC
            else:
                raise AssertionError("Expected the runtime tmpfs to reach its size limit")
    finally:
        writable.unlink(missing_ok=True)
    print("Runtime identity, read-only filesystem, cgroups, disk quota and network denials passed.")


def run(*args, data=None, timeout=60):
    result = subprocess.run(args, input=data, capture_output=True, check=False, timeout=timeout)
    if result.returncode:
        raise RuntimeError(
            f"{args[:5]} exited {result.returncode}: {result.stderr.decode(errors='replace')}"
        )
    return result.stdout


def docker_json(*args):
    return json.loads(run(*DOCKER, *args))[0]


def source_store(work):
    store = work / "fixture.git"
    git = (
        "env",
        "-i",
        "PATH=/usr/bin:/bin",
        f"HOME={work}",
        "LC_ALL=C",
        "GIT_CONFIG_NOSYSTEM=1",
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_AUTHOR_DATE=2026-12-02T00:00:00Z",
        "GIT_COMMITTER_DATE=2026-12-02T00:00:00Z",
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "user.name=B04",
        "-c",
        "user.email=b04@example.invalid",
        f"--git-dir={store}",
    )
    run(*git, "init", "--bare", "--template=", "--initial-branch=baseline")

    def fixture_commit(contents, parent=()):
        blob = run(*git, "hash-object", "-w", "--stdin", data=contents).strip()
        tree = run(*git, "mktree", data=b"100644 blob " + blob + b"\tapp.py\n").strip()
        return run(*git, "commit-tree", tree, *parent, "-m", "B04 inert fixture").strip().decode()

    baseline = fixture_commit(BASELINE)
    candidate = fixture_commit(MARKER, ("-p", baseline))
    baseline_ref = "refs/heads/baseline"
    candidate_ref = "refs/heads/candidate-fixture"
    run(*git, "update-ref", baseline_ref, baseline, "0" * 40)
    run(*git, "update-ref", candidate_ref, candidate, "0" * 40)
    stale = subprocess.run(
        (*git, "update-ref", candidate_ref, baseline, baseline),
        check=False,
        capture_output=True,
    )
    assert stale.returncode and b"expected" in stale.stderr
    assert run(*git, "rev-parse", candidate_ref).decode().strip() == candidate
    assert run(*git, "rev-parse", baseline_ref).decode().strip() == baseline
    assert run(*git, "show", f"{candidate}^:app.py") == BASELINE
    assert run(*git, "ls-tree", "--name-only", candidate) == b"app.py\n"
    assert not run(*git, "remote")
    snapshot = run(*git, "show", f"{candidate}:app.py")
    assert snapshot == MARKER
    print(
        f"Fixture Git baseline {baseline}, candidate {candidate}, source SHA-256 {sha256(snapshot).hexdigest()}."
    )
    return store, candidate, snapshot


def compose_config(image):
    return {
        "services": {
            "fixture": {
                "image": image,
                "pull_policy": "never",
                "user": "10001:10001",
                "command": ["python", "-c", "import time; time.sleep(600)"],
                "read_only": True,
                "init": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "cpus": 0.5,
                "mem_limit": "256m",
                "pids_limit": 64,
                "tmpfs": [
                    "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777",
                    "/runtime:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=10001,gid=10001",
                ],
                "logging": {"driver": "json-file", "options": {"max-size": "1m", "max-file": "2"}},
                "networks": ["isolated"],
            }
        },
        "networks": {
            "isolated": {
                "internal": True,
                "enable_ipv6": False,
                "driver_opts": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
            }
        },
    }


def validate_config(config):
    fixture = config["services"]["fixture"]
    assert fixture["read_only"] and fixture["user"] == "10001:10001"
    assert fixture["cap_drop"] == ["ALL"] and not fixture.get("privileged")
    assert all(
        not fixture.get(k)
        for k in ("ports", "volumes", "container_name", "network_mode", "pid", "ipc")
    )
    network = config["networks"]["isolated"]
    assert network["internal"] and not network.get("external")
    assert network["driver_opts"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated"


def check_config_denials(image):
    for key, value in (
        ("privileged", True),
        ("read_only", False),
        ("volumes", ["/tmp:/host"]),
        ("ports", ["9090:8780"]),
        ("network_mode", "host"),
        ("pid", "host"),
        ("ipc", "host"),
        ("user", "0:0"),
    ):
        weakened = compose_config(image)
        weakened["services"]["fixture"][key] = value
        try:
            validate_config(weakened)
        except AssertionError:
            continue
        raise AssertionError(f"Static policy accepted {key}={value}")
    print("Static policy denied eight weakened fixture configurations.")


def build(context, lock, wheels, image, revision, snapshot):
    context.mkdir()
    (context / "app.py").write_bytes(snapshot)
    (context / PROBE.name).write_text(
        "import errno, os, socket, sys\nfrom pathlib import Path\n"
        f"MARKER = {MARKER!r}\n"
        f"{getsource(require_denied)}\n{getsource(runtime_check)}\nruntime_check(*sys.argv[1:])\n"
    )
    (context / "requirements.lock").write_bytes(lock)
    (context / "wheels").mkdir()
    artifacts = sorted(wheels.glob("*.whl"))
    expected = {
        line.split("sha256:")[1]
        for line in lock.decode().splitlines()
        if line and not line.startswith("#")
    }
    for wheel in artifacts:
        (context / "wheels" / wheel.name).write_bytes(wheel.read_bytes())
    actual = {sha256(wheel.read_bytes()).hexdigest() for wheel in (context / "wheels").iterdir()}
    assert actual == expected and len(artifacts) == len(expected)
    recipe = f"""FROM {BASE} AS deps
RUN --network=none --mount=type=bind,target=/inputs \\
    python -m venv /opt/venv && /opt/venv/bin/pip --disable-pip-version-check install \\
    --no-index --no-cache-dir --only-binary=:all: --require-hashes \\
    --find-links=/inputs/wheels -r /inputs/requirements.lock && /opt/venv/bin/pip check
FROM {BASE}
WORKDIR /target
COPY --from=deps /opt/venv /opt/venv
COPY app.py {PROBE.name} ./
USER 10001:10001
LABEL org.opencontainers.image.revision={revision}
"""
    (context / "Dockerfile").write_text(recipe)
    assert {item.name for item in context.iterdir()} == {
        "app.py",
        PROBE.name,
        "requirements.lock",
        "wheels",
        "Dockerfile",
    }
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
        context,
        timeout=900,
    )


def red_inventory():
    inventory = {}
    for resource in ("container", "volume", "network"):
        for project in ("fyp-red-blue-lab", "fyp-r4c4f-red-blue-lab"):
            filters = ("--filter", f"label=com.docker.compose.project={project}")
            if resource == "container":
                listing = run(
                    *DOCKER,
                    resource,
                    "ls",
                    "-a",
                    *filters,
                    "--format",
                    "{{.ID}} {{.Names}} {{.State}}",
                )
            else:
                listing = run(*DOCKER, resource, "ls", *filters, "--format", "{{json .Name}}")
            inventory[resource, project] = sorted(listing.splitlines())
    return inventory


def qualify(work, lock_file, wheels):
    lock = lock_file.read_bytes()
    assert sha256(lock).hexdigest() == LOCK_SHA256
    token = f"mars-b04-{uuid4().hex[:12]}"
    image, volume, peer = f"{token}:fixture", f"{token}-git", f"{token}-peer"
    recipe = work / "compose.json"
    compose_cmd = (*DOCKER, "compose", "--env-file", "/dev/null", "--project-directory", str(work))
    compose = (*compose_cmd, "-p", token, "-f", str(recipe))
    other = (*compose_cmd, "-p", peer, "-f", str(work / "peer.json"))
    config = compose_config(image)
    recipe.write_text(json.dumps(config))
    other_config = compose_config(image)
    other_config["services"]["fixture"]["command"] = ["python", "-m", "http.server", "8780"]
    (work / "peer.json").write_text(json.dumps(other_config))
    validate_config(json.loads(run(*compose, "config", "--format", "json")))
    check_config_denials(image)
    before = red_inventory()
    store, revision, snapshot = source_store(work)
    try:
        build(work / "build", lock, wheels, image, revision, snapshot)
        image_metadata = docker_json("image", "inspect", image)
        assert image_metadata["Config"]["Labels"]["org.opencontainers.image.revision"] == revision
        assert image_metadata["Architecture"] == "amd64"
        run(*DOCKER, "volume", "create", "--label", f"mars.b04={token}", volume)
        mount = f"type=volume,src={volume},dst=/store"
        archive = run("tar", "-cf", "-", "-C", store, ".")
        run(
            *DOCKER,
            "run",
            "--rm",
            "-i",
            *HARDEN,
            "--mount",
            mount,
            BASE,
            "tar",
            "--no-same-owner",
            "-xf",
            "-",
            "-C",
            "/store",
            data=archive,
        )
        recovered = (
            run(
                *DOCKER,
                "run",
                "--rm",
                *HARDEN,
                "--mount",
                f"{mount},readonly",
                BASE,
                "cat",
                "/store/refs/heads/candidate-fixture",
            )
            .decode()
            .strip()
        )
        assert recovered == revision
        stored = run(
            *DOCKER,
            "run",
            "--rm",
            *HARDEN,
            "--mount",
            f"{mount},readonly",
            BASE,
            "tar",
            "-cf",
            "-",
            "-C",
            "/store",
            ".",
        )
        with open_tar(fileobj=BytesIO(stored)) as tar:
            files = {
                item.name.removeprefix("./"): tar.extractfile(item).read()
                for item in tar
                if item.isfile()
            }
        assert files == {
            path.relative_to(store).as_posix(): path.read_bytes()
            for path in store.rglob("*")
            if path.is_file()
        }
        run(*other, "up", "-d", "--no-build", "--pull", "never")
        run(*compose, "up", "-d", "--no-build", "--pull", "never")
        run(
            *other,
            "exec",
            "-T",
            "fixture",
            "python",
            "-c",
            "import time, urllib.request\nfor attempt in range(20):\n"
            " try:\n  urllib.request.urlopen('http://127.0.0.1:8780/app.py', timeout=1).close(); break\n"
            " except OSError:\n  time.sleep(.25)\nelse:\n raise AssertionError('fixture server unavailable')",
        )
        candidate = run(*compose, "ps", "-q", "fixture").decode().strip()
        rival = run(*other, "ps", "-q", "fixture").decode().strip()
        actual = docker_json("inspect", candidate)
        peer_state = docker_json("inspect", rival)
        assert actual["Image"] == image_metadata["Id"]
        assert actual["Config"]["Labels"]["com.docker.compose.project"] == token
        assert peer_state["Config"]["Labels"]["com.docker.compose.project"] == peer
        host = actual["HostConfig"]
        assert not any(host[key] for key in ("Privileged", "Binds", "PortBindings", "PidMode"))
        assert host["ReadonlyRootfs"] and host["IpcMode"] == "private"
        assert all(mount["Type"] == "tmpfs" for mount in actual["Mounts"])
        assert {item.split("=", 1)[0] for item in actual["Config"]["Env"]} <= {
            "PATH",
            "LANG",
            "GPG_KEY",
            "PYTHON_VERSION",
            "PYTHON_SHA256",
        }
        assert host["LogConfig"]["Config"] == {"max-file": "2", "max-size": "1m"}
        networks = actual["NetworkSettings"]["Networks"]
        rival_networks = peer_state["NetworkSettings"]["Networks"]
        assert set(networks) == {f"{token}_isolated"} and set(rival_networks) == {
            f"{peer}_isolated"
        }
        network = docker_json("network", "inspect", f"{token}_isolated")
        assert network["Internal"] and not network["EnableIPv6"]
        assert network["Options"]["com.docker.network.bridge.gateway_mode_ipv4"] == "isolated"
        peer_ip = rival_networks[f"{peer}_isolated"]["IPAddress"]
        host_ip = docker_json("network", "inspect", "bridge")["IPAM"]["Config"][0]["Gateway"]
        with socket.socket() as canary:
            canary.bind((host_ip, 0))
            canary.listen(2)
            host_port = canary.getsockname()[1]
            with socket.create_connection((host_ip, host_port), timeout=1):
                conn, _ = canary.accept()
                conn.close()
            output = run(
                *compose,
                "exec",
                "-T",
                "fixture",
                "python",
                "-B",
                PROBE,
                peer_ip,
                host_ip,
                str(host_port),
            )
            print(output.decode().strip())
        print(
            f"Verified image {image_metadata['Id']}, Git volume {volume}, projects {token} and {peer}."
        )
    finally:
        for args in (
            (*compose, "down"),
            (*other, "down"),
            (*DOCKER, "volume", "rm", volume),
            (*DOCKER, "image", "rm", image),
        ):
            subprocess.run(
                args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False, timeout=60
            )
        assert red_inventory() == before, "Red inventory changed while running the qualification"


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) != 3:
        raise SystemExit("Run with assertions enabled and pass the pinned lock and wheel directory")
    with TemporaryDirectory(prefix="mars-b04-qualification-") as directory:
        qualify(Path(directory), Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
