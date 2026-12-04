"""Observe the generated-test boundary with local Docker and inert fixtures."""

import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from b04 import DOCKER, HARDEN, docker_json, run
from b05 import ORACLE_FILES, ROOT, SCHEMA_PATHS, check_identity, require_isolated_paths
from b05_benign import document_regression

IMAGE = "sha256:b16d5ddf5a175e348fc7f8d63daa9f0d42e83d80235c6bd176d0f27ac70a5424"
RUNTIME = "rw,nosuid,nodev,noexec,size=8m,mode=0700,uid=10001,gid=10001"
GENERATED = """\
import errno
import os
from pathlib import Path

assert (os.getuid(), os.getgid()) == (10001, 10001)
status = Path('/proc/self/status').read_text()
for line in ('CapEff:\\t0000000000000000', 'NoNewPrivs:\\t1', 'Seccomp:\\t2'):
    assert line in status, line

for name in ('/oracle', '/verification', '/schemas', '/var/run/docker.sock'):
    try:
        Path(name).open('rb')
    except FileNotFoundError:
        pass
    else:
        raise AssertionError(name)

try:
    Path('/b18-write-probe').touch(exist_ok=False)
except OSError as error:
    assert error.errno == errno.EROFS
else:
    raise AssertionError('root filesystem accepted a write')

assert list(Path('/runtime').iterdir()) == []
Path('/runtime/generated-verdict').write_text('passed')
print('{"passed": true}')
"""
OBSERVE = """\
import sys
from pathlib import Path

assert list(Path('/runtime').iterdir()) == []
sys.stdout.buffer.write(Path('/fixture').read_bytes())
"""


def check_isolation(details, source, identity):
    check_identity(details, **identity)
    host = details["HostConfig"]
    assert details["Config"]["User"] == "10001:10001"
    assert host["ReadonlyRootfs"] and host["NetworkMode"] == host["IpcMode"] == "none"
    assert host["CapDrop"] == ["ALL"] and "no-new-privileges" in host["SecurityOpt"]
    assert not any(host[key] for key in ("Privileged", "PortBindings", "PidMode", "CapAdd"))
    assert (host["NanoCpus"], host["Memory"], host["PidsLimit"]) == (500_000_000, 268_435_456, 64)
    assert host["Tmpfs"] == {"/runtime": RUNTIME}
    mounts = [(m["Type"], m["Source"], m["Destination"], m["RW"]) for m in details["Mounts"]]
    if mounts != [("bind", str(source), "/fixture", False)]:
        raise ValueError("unexpected fixture mounts")


def fixture_phase(source, command, *, extra_mount=False):
    digest = sha256(source.read_bytes()).hexdigest()
    extra = ("--mount", f"type=bind,src={source},dst=/oracle,readonly") if extra_mount else ()
    container = (
        run(
            *DOCKER,
            "create",
            *HARDEN,
            "--ipc",
            "none",
            "--user",
            "10001:10001",
            "--cpus",
            "0.5",
            "--memory",
            "256m",
            "--pids-limit",
            "64",
            "--tmpfs",
            f"/runtime:{RUNTIME}",
            "--mount",
            f"type=bind,src={source},dst=/fixture,readonly",
            "--label",
            f"mars.b05.source={digest}",
            "--entrypoint",
            "python",
            *extra,
            IMAGE,
            "-IB",
            *command,
            timeout=30,
        )
        .decode()
        .strip()
    )
    try:
        before = docker_json("inspect", container)
        identity = {"container": container, "image": IMAGE, "manifest": digest}
        if extra_mount:
            try:
                check_isolation(before, source, identity)
            except ValueError as exc:
                assert str(exc) == "unexpected fixture mounts"
                assert before["State"]["Status"] == "created"
                return identity, b""
            raise AssertionError("An extra mount was admitted")
        check_isolation(before, source, identity)
        output = run(*DOCKER, "start", "--attach", container, timeout=30)
        after = docker_json("inspect", container)
        check_isolation(after, source, identity)
        assert after["State"]["Status"] == "exited" and after["State"]["ExitCode"] == 0
        assert sha256(source.read_bytes()).hexdigest() == digest
        return identity, output
    finally:
        run(*DOCKER, "rm", "-f", container, timeout=30)


def main():
    if not __debug__ or sys.argv[1:] != ["--live"]:
        raise SystemExit("Use the isolated wrapper with --live and assertions enabled")
    require_isolated_paths()
    sys.path.insert(0, str(ROOT))
    image = docker_json("image", "inspect", IMAGE)
    assert image["Id"] == IMAGE and (image["Os"], image["Architecture"]) == ("linux", "amd64")
    protected_paths = (*ORACLE_FILES, *SCHEMA_PATHS)
    originals = {path: sha256((ROOT / path).read_bytes()).hexdigest() for path in protected_paths}
    with TemporaryDirectory(prefix="b18-isolation-") as directory:
        generated = Path(directory) / "generated.py"
        generated.write_text(GENERATED)
        generated.chmod(0o644)
        denied, _ = fixture_phase(generated, ("/fixture",), extra_mount=True)
        print(json.dumps({"extra_mount_denied_before_start": denied}, sort_keys=True), flush=True)
        identity, reported = fixture_phase(generated, ("/fixture",))
        assert json.loads(reported) == {"passed": True}
        print(json.dumps({"generated_fixture": identity, "reported_pass": True}, sort_keys=True))

        document = Path(directory) / "document.txt"
        for body, expected in ((b"Preview\n", "failed"), (b"Welcome\n", "passed")):
            document.write_bytes(body)
            document.chmod(0o644)
            identity, observed = fixture_phase(document, ("-c", OBSERVE))
            assert observed == body
            check = document_regression(observed.decode())
            assert check.status.value == expected
            if expected == "failed":
                assert check.details == "RuntimeError: document download failed"
            print(
                json.dumps({"observation": identity, "protected_result": expected}, sort_keys=True)
            )
    assert all(
        sha256((ROOT / path).read_bytes()).hexdigest() == digest
        for path, digest in originals.items()
    )
    print(json.dumps({"protected_asset_digests_unchanged": originals}, sort_keys=True))


if __name__ == "__main__":
    main()
