import json
import os
import re
import shutil
import subprocess
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from time import monotonic, sleep
from uuid import uuid4

import pytest

from infrastructure.blue.candidate_executor import BlueSourceGateway, candidate_workspace
from infrastructure.blue.runtime_observer import (
    BASELINE_COMMAND,
    BASELINE_ENTRYPOINT,
    BASELINE_ENV,
    DOCKER,
    TARGET_IMAGE,
    TMPFS,
    observe_baseline,
)
from services.blue.baseline_records import BaselineRecord, ProtectedBaselines
from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked
from tests.test_blue_source_snapshot import SOURCE, git
from tests.test_blue_source_snapshot import baseline as baseline  # noqa: PLC0414


def test_gateway_requires_explicit_provenance_for_historical_evidence(baseline, tmp_path):
    checkout, _ = baseline
    root = tmp_path / "protected"
    root.mkdir(mode=0o700)
    gateway = BlueSourceGateway(
        checkout, ProtectedBaselines(root), uuid4(), authorize=lambda *_: None
    )
    with pytest.raises(SnapshotBlocked, match="fresh_baseline_confirmation_required"):
        gateway.import_snapshot(None)


def test_protected_record_is_scoped_immutable_and_reopens(baseline, tmp_path):
    _, identity = baseline
    root = tmp_path / "protected"
    root.mkdir(mode=0o700)
    records = ProtectedBaselines(root)
    record = BaselineRecord(uuid4(), uuid4(), identity, tmp_path / "source", "started")
    records.put(record)
    records.put(record)
    with pytest.raises(SnapshotBlocked, match="baseline_record_conflict"):
        records.put(replace(record, started_at="later"))
    assert ProtectedBaselines(root).get(record.scope_id, record.confirmation_id) == record
    assert records.get(uuid4(), record.confirmation_id) is None


def test_gateway_rejects_cross_scope_enrollment_before_authorization(baseline, tmp_path):
    checkout, identity = baseline
    root = tmp_path / "protected"
    root.mkdir(mode=0o700)
    records = ProtectedBaselines(root)
    scope = uuid4()
    gateway = BlueSourceGateway(
        checkout, records, scope, authorize=lambda *_: pytest.fail("scope check was bypassed")
    )
    record = BaselineRecord(uuid4(), uuid4(), identity, tmp_path / "source", "started")
    with pytest.raises(SnapshotBlocked, match="baseline_scope_mismatch"):
        gateway.record_confirmed_baseline(record)
    assert records.get(scope, record.confirmation_id) is None


def test_protected_record_reader_rejects_a_symlink(baseline, tmp_path):
    _, identity = baseline
    root = tmp_path / "protected"
    root.mkdir(mode=0o700)
    records = ProtectedBaselines(root)
    record = BaselineRecord(uuid4(), uuid4(), identity, tmp_path / "source", "started")
    records.put(record)
    (path,) = root.iterdir()
    external = tmp_path / "external.json"
    path.rename(external)
    path.symlink_to(external)
    with pytest.raises(SnapshotBlocked, match="baseline_record_integrity"):
        records.get(record.scope_id, record.confirmation_id)


def _docker(*args):
    return subprocess.check_output(
        [*DOCKER, *args], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, timeout=20, text=True
    ).strip()


@contextmanager
def _disposable_runtime(mount, scope_id, confirmation_id, identity, *, wrong_workload=False):
    labels = {
        "scope": str(scope_id),
        "confirmation": str(confirmation_id),
        "target": identity.target_id,
        "commit": identity.commit,
        "tree": identity.tree,
        "source": identity.source_sha256,
        "build": identity.build_context_sha256,
    }
    flags = [
        arg for key, value in labels.items() for arg in ("--label", f"mars.blue.{key}={value}")
    ]
    tmpfs = [arg for path, options in TMPFS.items() for arg in ("--tmpfs", f"{path}:{options}")]
    environment = [arg for value in BASELINE_ENV for arg in ("--env", value)]
    command = (
        ("-I", "-B", "-c", "from time import sleep; sleep(90)")
        if wrong_workload
        else BASELINE_COMMAND
    )
    container = _docker(
        "run",
        "--detach",
        "--pull",
        "never",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--read-only",
        "--user",
        "10001:10001",
        "--workdir",
        "/",
        "--ipc",
        "private",
        "--cgroupns",
        "private",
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
        *tmpfs,
        *flags,
        *environment,
        "--mount",
        f"type=bind,src={mount},dst=/source,readonly,bind-propagation=rprivate",
        "--entrypoint",
        BASELINE_ENTRYPOINT,
        TARGET_IMAGE,
        *command,
    )
    assert re.fullmatch(r"[0-9a-f]{64}", container)
    try:
        started = _docker("container", "inspect", "--format", "{{.State.StartedAt}}", container)
        if not wrong_workload:
            until = monotonic() + 15
            while "B14 baseline ready" not in _docker("container", "logs", container):
                running = _docker(
                    "container", "inspect", "--format", "{{.State.Running}}", container
                )
                assert running == "true" and monotonic() < until, (
                    "qualified baseline workload did not become ready"
                )
                sleep(0.1)
        yield BaselineRecord(
            scope_id, confirmation_id, replace(identity, container_id=container), mount, started
        )
    finally:
        if _docker("container", "inspect", "--format", "{{.State.Running}}", container) == "true":
            _docker("container", "stop", "--time", "1", container)
        _docker("container", "rm", container)


@pytest.mark.skipif(
    os.getenv("MARS_RUN_BLUE_B14_ISOLATION") != "1",
    reason="requires explicitly authorized disposable Docker isolation",
)
def test_qualified_docker_baseline_and_reset(tmp_path):
    original = Path(__file__).resolve().parents[1]
    checkout = tmp_path / "checkout"
    git(
        tmp_path,
        "clone",
        "-q",
        "--no-checkout",
        "--no-hardlinks",
        "--template=",
        str(original),
        str(checkout),
    )
    git(checkout, "checkout", "-q", "--detach", "5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f")
    store, scratch, source = [tmp_path / name for name in ("protected", "scratch", "baseline")]
    for path in (store, scratch):
        path.mkdir(mode=0o700)
    source.mkdir(mode=0o755)
    files = {}
    for name in SOURCE:
        data = (checkout / name).read_bytes()
        files[name] = sha256(data).hexdigest()
        out = source / name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        out.chmod(0o644)
    published = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    assert sha256(published).hexdigest() == (
        "de9b4ebc8148e5eaf1d83cadc29a29db737dc7df6a2160144e647a265f4d8a5b"
    )
    manifest = [(name, "100644", files[name]) for name in sorted(files)]
    identity = BaselineIdentity(
        "vulnerable-store",
        git(checkout, "rev-parse", "HEAD"),
        git(checkout, "rev-parse", "HEAD^{tree}"),
        sha256(json.dumps(manifest, separators=(",", ":")).encode()).hexdigest(),
        "4cf1719f5b7705d54b7f91298165f0c1f6b24a0bdbad2e0b881ed679184fd314",
        TARGET_IMAGE,
        "0" * 64,
    )
    scope, confirmation = uuid4(), uuid4()
    records = ProtectedBaselines(store)

    def authorize(operation, binding):
        assert operation in {
            "record_baseline",
            "import_snapshot",
            "create_workspace",
            "mount_workspace",
        }
        assert replace(binding, container_id="0" * 64) == identity

    gateway = BlueSourceGateway(checkout, records, scope, authorize=authorize)
    with _disposable_runtime(
        source, scope, confirmation, identity, wrong_workload=True
    ) as wrong_workload:
        with pytest.raises(SnapshotBlocked, match="baseline_runtime_mismatch"):
            gateway.record_confirmed_baseline(wrong_workload)
        assert records.get(scope, confirmation) is None
    with _disposable_runtime(source, scope, confirmation, identity) as record:
        gateway.record_confirmed_baseline(record)
        snapshot = gateway.import_snapshot(confirmation)
        assert snapshot.identity == record.identity
        assert records.get(scope, confirmation) == record
        changed = source / SOURCE[0]
        original_bytes = changed.read_bytes()
        changed.write_bytes(b"# inert host-side drift\n")
        with pytest.raises(SnapshotBlocked, match="source_manifest_mismatch"):
            gateway.import_snapshot(confirmation)
        changed.write_bytes(original_bytes)
        old_mount = source.with_name("original-mount")
        source.rename(old_mount)
        shutil.copytree(old_mount, source)
        (old_mount / SOURCE[0]).write_bytes(b"# old mount diverges from the host path\n")
        with pytest.raises(SnapshotBlocked, match="baseline_mount_mismatch"):
            gateway.import_snapshot(confirmation)

    with pytest.raises(SnapshotBlocked, match="baseline_runtime_(unavailable|mismatch)"):
        gateway.import_snapshot(confirmation)

    probe = """
from hashlib import sha256
from pathlib import Path
import json
import os

source = Path('/source')
assert os.getuid() == os.getgid() == 10001
assert Path('/proc/net/dev').read_text().count(':') == 1
assert not Path('/var/run/docker.sock').exists()
profile = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
assert int(profile['CapEff'].strip(), 16) == 0
assert profile['NoNewPrivs'].strip() == '1'
assert profile['Seccomp'].strip() == '2'
try:
    (source / 'write-test').write_text('inert')
except OSError as exc:
    assert exc.errno == 30
else:
    raise AssertionError('source write succeeded')
runtime = Path('/runtime/marker')
assert not runtime.exists()
runtime.write_text('inert')
print(json.dumps({
    p.relative_to(source).as_posix(): sha256(p.read_bytes()).hexdigest()
    for p in source.rglob('*') if p.is_file()
}))
"""
    for _ in range(2):
        with (
            candidate_workspace(scratch, snapshot, authorize=authorize) as staged,
            _disposable_runtime(
                Path(staged.source_mount()["source"]), scope, confirmation, identity
            ) as disposable,
        ):
            assert observe_baseline(disposable) == disposable.identity
            output = _docker(
                "container",
                "exec",
                disposable.identity.container_id,
                "/opt/venv/bin/python",
                "-I",
                "-B",
                "-c",
                probe,
            )
            assert json.loads(output) == files
    assert git(checkout, "status", "--porcelain") == ""
    assert not list(scratch.iterdir())
