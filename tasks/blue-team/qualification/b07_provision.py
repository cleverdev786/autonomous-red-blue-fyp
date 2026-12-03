"""Stage and qualify a versioned Blue bundle after installation and Docker approval."""

import json
import os
import re
import sys
from hashlib import file_digest, sha256
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from b04 import BASE, DOCKER, HARDEN, docker_json, run
from b04_target import stage_source
from b05 import ORACLE_FILES, ROOT, SCHEMA_PATHS, require_isolated_paths
from b06 import CRS

HERE = Path(__file__).resolve().parent
FILES = {
    "tools": "tools-cp312-linux-amd64.lock",
    "target": "target-cp313-linux-amd64.lock",
    "verifier": "verifier-cp313-linux-amd64.lock",
}
PIP = ("--isolated", "--disable-pip-version-check")
PIP_ARTIFACTS = ("--no-cache-dir", "--only-binary=:all:", "--require-hashes")


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def platform_image(image):
    data = docker_json("image", "inspect", image)
    assert (data["Os"], data["Architecture"]) == ("linux", "amd64")
    return data


def archive_image(bundle, tag, label):
    original = platform_image(tag)
    path = bundle / f"{label}.tar"
    if not path.exists():
        run(*DOCKER, "image", "save", "--platform", "linux/amd64", "-o", path, tag, timeout=180)
        run(*DOCKER, "image", "rm", tag)
    run(*DOCKER, "image", "load", "-i", path, timeout=180)
    restored = platform_image(tag)
    # The archive can omit BuildKit attestations and change the manifest identity.
    for key in ("Config", "RootFS"):
        assert restored[key] == original[key], (label, key)
    return {
        "tag": tag,
        "source_image_id": original["Id"],
        "image_id": restored["Id"],
        "rootfs_layers": restored["RootFS"]["Layers"],
        "archive_sha256": digest(path),
    }


def stage_wheels(bundle, base):
    for role, filename in FILES.items():
        directory = bundle / role
        wheels = directory / "wheels"
        wheels.mkdir(parents=True, exist_ok=True)
        lock = directory / "requirements.lock"
        if lock.exists():
            assert digest(lock) == digest(HERE / filename)
        else:
            copyfile(HERE / filename, lock)
        if role == "tools":
            command = (sys.executable, "-B", "-m", "pip", *PIP)
            destination, requirements = wheels, lock
        else:
            command = (
                *DOCKER,
                "run",
                "--rm",
                "--pull",
                "never",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                "--user",
                f"{os.getuid()}:{os.getgid()}",
                "--mount",
                f"type=bind,src={directory},dst=/artifacts",
                base,
                "python",
                "-m",
                "pip",
                *PIP,
            )
            destination, requirements = "/artifacts/wheels", "/artifacts/requirements.lock"
        if not any(wheels.iterdir()):
            run(
                *command,
                "download",
                *PIP_ARTIFACTS,
                "--index-url",
                "https://pypi.org/simple",
                "--dest",
                destination,
                "-r",
                requirements,
                timeout=420,
            )
        expected = {
            row.split("sha256:")[1] for row in lock.read_text().splitlines() if "--hash=" in row
        }
        files = list(wheels.iterdir())
        assert len(files) == len(expected) and {digest(wheel) for wheel in files} == expected
        print(f"{role}: staged and verified {len(files)} wheels.", flush=True)


def install_tools(bundle):
    tools = bundle / "tools"
    venv = tools / "venv"
    python = venv / "bin/python"
    fresh = not python.exists()
    if fresh:
        run(
            "unshare",
            "--user",
            "--map-root-user",
            "--net",
            sys.executable,
            "-B",
            "-m",
            "venv",
            venv,
        )
    pip = ("unshare", "--user", "--map-root-user", "--net", python, "-B", "-m", "pip", *PIP)
    if fresh:
        run(
            *pip,
            "install",
            *PIP_ARTIFACTS,
            "--no-index",
            "--find-links",
            tools / "wheels",
            "-r",
            tools / "requirements.lock",
        )
    run(*pip, "check")
    run(
        "unshare",
        "--user",
        "--map-root-user",
        "--net",
        python,
        "-B",
        "-c",
        "import ast, libcst, importlib.util; source='def f(x): return x'; "
        "assert ast.parse(source).body and libcst.parse_module(source).code == source; "
        "assert importlib.util.find_spec('semgrep') is None",
    )
    print("tools: offline install, pip check and AST/LibCST smoke passed.", flush=True)


def build_role(bundle, role, base, tag):
    recipe = f"""FROM {base}
RUN --network=none --mount=type=bind,target=/inputs \\
    python -m venv /opt/venv && /opt/venv/bin/pip --isolated --disable-pip-version-check install \\
    --no-cache-dir --no-index --only-binary=:all: --require-hashes \\
    --find-links=/inputs/wheels -r /inputs/requirements.lock && /opt/venv/bin/pip check
USER 10001:10001
"""
    run(
        *DOCKER,
        "build",
        "--platform",
        "linux/amd64",
        "--network",
        "none",
        "--pull=false",
        "-f",
        "-",
        "-t",
        tag,
        bundle / role,
        data=recipe.encode(),
        timeout=600,
    )
    print(f"{role}: offline Docker install and pip check passed.", flush=True)


def runtime_regressions(target, verifier):
    with TemporaryDirectory(prefix="mars-b07-checks-") as raw:
        fixture = Path(raw)
        source = fixture / "source"
        stage_source(source)
        target_script = """
from importlib.metadata import version
from dummy_apps.vulnerable_store.app.main import app
assert version('opentelemetry-api') == '1.45.2'
assert [r for r in app.routes if getattr(r, 'path', None) == '/health'][0].endpoint().status == 'ok'
assert len(list(app.state.settings.seed_files_dir.iterdir())) >= 2
"""
        run(
            *DOCKER,
            "run",
            "--rm",
            *HARDEN,
            "--user",
            "10001:10001",
            "--tmpfs",
            "/runtime:rw,nosuid,nodev,noexec,size=8m,uid=10001,gid=10001,mode=0700",
            "--mount",
            f"type=bind,src={source},dst=/source,readonly",
            "--workdir",
            "/source",
            "--env",
            "VULNERABLE_STORE_DATABASE_URL=sqlite:////runtime/store.db",
            "--env",
            "VULNERABLE_STORE_SEED_FILES_DIR=/runtime/seed",
            "--env",
            "VULNERABLE_STORE_SCENARIO_FILES_DIR=/runtime/scenario",
            target,
            "/opt/venv/bin/python",
            "-B",
            "-c",
            target_script,
        )
        oracle = fixture / "oracle"
        for relative in (*ORACLE_FILES, *SCHEMA_PATHS):
            path = oracle / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            assert relative not in ORACLE_FILES or digest(ROOT / relative) == ORACLE_FILES[relative]
            copyfile(ROOT / relative, path)
        verifier_script = """
import httpx
from importlib.metadata import version
from verification.functional import run_functional_checks
assert version('certifi') == '2026.10.18'
responses = iter(({'status':'ok'}, {'authenticated': True}, [{'name':'Web Testing Notebook'}],
                  [{}, {}], 'Welcome', {'authenticated': True}, 'Search term: notebook', 'Public scenario guide'))
def fixture(request):
    assert request.url.host == 'vulnerable-store'
    value = next(responses)
    return httpx.Response(200, text=value) if isinstance(value, str) else httpx.Response(200, json=value)
passed, _, _, records = run_functional_checks(transport=httpx.MockTransport(fixture))
assert passed and len(records) == 8 and next(responses, None) is None
"""
        run(
            *DOCKER,
            "run",
            "--rm",
            *HARDEN,
            "--user",
            "10001:10001",
            "--mount",
            f"type=bind,src={oracle},dst=/oracle,readonly",
            "--workdir",
            "/oracle",
            verifier,
            "/opt/venv/bin/python",
            "-B",
            "-c",
            verifier_script,
        )
    print(
        "Regressions: actual isolated Store import, health, seed files and eight mocked trusted checks passed."
    )


def main():
    require_isolated_paths()
    root = Path(sys.argv[1]).resolve()
    assert not root.is_relative_to("/tmp") and not root.is_relative_to(ROOT)
    locks = {role: digest(HERE / filename) for role, filename in FILES.items()}
    base_images = {"python": BASE, "crs": CRS}
    key = json.dumps(
        {"locks": locks, "inputs": base_images, "recipe": digest(Path(__file__))}, sort_keys=True
    )
    identity = sha256(key.encode()).hexdigest()
    resume = len(sys.argv) == 3
    if resume:
        identity = sys.argv[2]
        assert re.fullmatch(r"[0-9a-f]{64}", identity)
    bundle = root / identity
    if resume:
        assert (
            bundle.is_dir() and not bundle.is_symlink() and not (bundle / "manifest.json").exists()
        )
    else:
        bundle.mkdir(mode=0o700, parents=True)
    print(f"Bundle directory: {bundle}", flush=True)
    tags = {
        role: f"mars-blue-b07-{role}:{identity[:16]}"
        for role in ("python", "crs", "target", "verifier")
    }
    images = {}
    for role, pinned in base_images.items():
        metadata = platform_image(pinned)
        assert any(item.endswith(pinned.split("@", 1)[1]) for item in metadata["RepoDigests"])
        run(*DOCKER, "image", "tag", pinned, tags[role])
        images[role] = archive_image(bundle, tags[role], role)
    stage_wheels(bundle, tags["python"])
    install_tools(bundle)
    for role in ("target", "verifier"):
        build_role(bundle, role, tags["python"], tags[role])
        images[role] = archive_image(bundle, tags[role], role)
    runtime_regressions(tags["target"], tags["verifier"])
    records = {
        "recipe": json.loads(key),
        "images": images,
        "locks": locks,
        "wheelhouses": {
            role: {p.name: digest(p) for p in sorted((bundle / role / "wheels").iterdir())}
            for role in FILES
        },
    }
    incoming = bundle / "manifest.incoming"
    incoming.write_text(json.dumps(records, sort_keys=True, indent=2) + "\n")
    incoming.replace(bundle / "manifest.json")
    print(f"Published manifest SHA-256 {digest(bundle / 'manifest.json')}.")


if __name__ == "__main__":
    if not __debug__ or len(sys.argv) not in (2, 3):
        raise SystemExit(
            "Pass an approved persistent absolute artifact root with assertions enabled"
        )
    main()
