"""Exercise the protected document check with two inert, isolated fixtures."""

import json
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
from b04 import BASE, DOCKER, HARDEN, docker_json, run
from b05 import RESPONSES, ROOT, check_identity, require_isolated_paths
from b05 import oracle as protected_oracle

DOCUMENT_CHECK = "document_download"
# The existing protected document check requires "Welcome". The outcomes here
# assert that contract after verification; they are never passed to the verifier.
FIXTURES = (
    ("first", b"Preview\n", "failed"),
    ("second", b"Welcome\n", "passed"),
)


def observe_fixture(source, image):
    digest = sha256(source.read_bytes()).hexdigest()
    container = (
        run(
            *DOCKER,
            "create",
            *HARDEN,
            "--user",
            "10001:10001",
            "--cpus",
            "0.5",
            "--memory",
            "256m",
            "--pids-limit",
            "64",
            "--mount",
            f"type=bind,src={source},dst=/fixture.txt,readonly",
            "--label",
            f"mars.b05.source={digest}",
            "--entrypoint",
            "/bin/cat",
            image,
            "/fixture.txt",
        )
        .decode()
        .strip()
    )
    identity = {"container": container, "image": image, "manifest": digest}
    try:
        before = docker_json("inspect", container)
        check_identity(before, **identity)
        host = before["HostConfig"]
        assert host["NetworkMode"] == "none" and host["ReadonlyRootfs"]
        assert host["CapDrop"] == ["ALL"] and "no-new-privileges" in host["SecurityOpt"]
        assert before["Config"]["User"] == "10001:10001"
        assert not any(host[key] for key in ("Privileged", "PortBindings", "PidMode"))
        assert (host["NanoCpus"], host["Memory"], host["PidsLimit"]) == (
            500_000_000,
            268_435_456,
            64,
        )
        assert [(m["Source"], m["Destination"], m["RW"]) for m in before["Mounts"]] == [
            (str(source), "/fixture.txt", False)
        ]
        raw = run(*DOCKER, "start", "--attach", container, timeout=30)
        after = docker_json("inspect", container)
        check_identity(after, **identity)
        assert after["State"]["Status"] == "exited" and after["State"]["ExitCode"] == 0
        assert len(raw) <= 64 and sha256(raw).hexdigest() == digest
        return identity, raw.decode()
    finally:
        run(*DOCKER, "rm", "-f", container, timeout=30)


def document_regression(body):
    responses = iter(RESPONSES)
    observed_requests = 0

    def transport(request):
        nonlocal observed_requests
        ordinary = next(responses)
        if request.method == "GET" and request.url.path == "/files/1":
            observed_requests += 1
            return httpx.Response(200, text=body)
        if isinstance(ordinary, str):
            return httpx.Response(200, text=ordinary)
        return httpx.Response(200, json=ordinary)

    _, _, _, checks = protected_oracle(transport)
    assert observed_requests == 1
    return next(check for check in checks if check.check_id == DOCUMENT_CHECK)


def main():
    if not __debug__ or len(sys.argv) != 1:
        raise SystemExit("Use the isolated wrapper with Python assertions enabled")
    require_isolated_paths()
    sys.path.insert(0, str(ROOT))
    image = docker_json("image", "inspect", BASE)
    assert image["Id"] == BASE.split("@", 1)[1]
    assert (image["Os"], image["Architecture"]) == ("linux", "amd64")
    identities = []
    with TemporaryDirectory(prefix="b05-benign-") as directory:
        for name, contents, expected in FIXTURES:
            source = Path(directory) / f"{name}.txt"
            source.write_bytes(contents)
            identity, body = observe_fixture(source, image["Id"])
            identities.append(identity)
            check = document_regression(body)
            print(
                json.dumps(
                    {
                        "fixture": name,
                        **identity,
                        "observation": body,
                        "check": check.check_id,
                        "result": check.status.value,
                        "reason": check.details,
                    },
                    sort_keys=True,
                ),
                flush=True,
            )
            assert check.status.value == expected, f"{name}: {check.details}"
            if expected == "failed":
                assert check.details == "RuntimeError: document download failed"
    assert len({identity["container"] for identity in identities}) == 2
    assert len({identity["manifest"] for identity in identities}) == 2


if __name__ == "__main__":
    main()
