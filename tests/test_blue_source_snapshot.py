import json
import subprocess
from dataclasses import replace
from hashlib import sha256

import pytest

from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked, import_source_snapshot

APP = "dummy_apps/vulnerable_store/app"
SOURCE = (
    "dummy_apps/__init__.py",
    "dummy_apps/vulnerable_store/__init__.py",
    "schemas/__init__.py",
    "schemas/common.py",
    "schemas/logging.py",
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


def git(root, *args):
    return (
        subprocess.check_output(
            ["git", "-C", str(root), *args],
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            },
        )
        .decode()
        .strip()
    )


@pytest.fixture
def baseline(tmp_path):
    checkout = tmp_path / "origin"
    checkout.mkdir()
    git(checkout, "init", "-q", "--template=", "--object-format=sha1")
    content = b"# inert fixture\n"
    for name in (*SOURCE, f"{APP}/baseline.py", "verification/oracle.py"):
        path = checkout / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    git(checkout, "add", ".")
    git(checkout, "commit", "-qm", "Fixture")
    entries = [(name, "100644", sha256(content).hexdigest()) for name in sorted(SOURCE)]
    binding = BaselineIdentity(
        target_id="vulnerable-store",
        commit=git(checkout, "rev-parse", "HEAD"),
        tree=git(checkout, "rev-parse", "HEAD^{tree}"),
        source_sha256=sha256(json.dumps(entries, separators=(",", ":")).encode()).hexdigest(),
        build_context_sha256="b" * 64,
        image_id="sha256:" + "c" * 64,
        container_id="d" * 64,
    )
    return checkout, binding


def test_import_binds_qualified_files_to_verified_baseline(baseline):
    checkout, binding = baseline
    checks = []
    snapshot = import_source_snapshot(
        checkout,
        binding,
        lambda: binding,
        authorize=lambda operation, identity: checks.append((operation, identity)),
    )

    assert snapshot.identity == binding
    assert {blob.path for blob in snapshot.files} == set(SOURCE)
    assert {blob.content for blob in snapshot.files} == {b"# inert fixture\n"}
    assert checks and all(check == ("import_snapshot", binding) for check in checks)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("commit", "e" * 40),
        ("tree", "e" * 40),
        ("source_sha256", "e" * 64),
        ("build_context_sha256", "e" * 64),
        ("image_id", "sha256:" + "e" * 64),
        ("container_id", "e" * 64),
    ],
)
def test_mismatched_observation_cannot_authorize_import(baseline, field, value):
    checkout, binding = baseline
    with pytest.raises(SnapshotBlocked, match="baseline_identity_mismatch"):
        import_source_snapshot(
            checkout,
            binding,
            lambda: replace(binding, **{field: value}),
            authorize=lambda *_: None,
        )


def test_missing_historical_identity_requires_fresh_baseline_confirmation(baseline):
    checkout, _ = baseline
    with pytest.raises(SnapshotBlocked, match="fresh_baseline_confirmation_required"):
        import_source_snapshot(
            checkout,
            None,
            lambda: pytest.fail("missing provenance reached the observer"),
            authorize=lambda *_: pytest.fail("missing provenance reached authorization"),
        )


def test_import_blocks_when_runtime_changes_during_source_collection(baseline):
    checkout, binding = baseline
    observations = iter((binding, replace(binding, container_id="e" * 64)))
    with pytest.raises(SnapshotBlocked, match="baseline_identity_mismatch"):
        import_source_snapshot(
            checkout, binding, lambda: next(observations), authorize=lambda *_: None
        )


@pytest.mark.parametrize("drift", ["worktree", "index", "symlink", "hardlink", "mode"])
def test_import_rejects_dirty_or_unsafe_source(baseline, drift):
    checkout, binding = baseline
    path = checkout / APP / "main.py"
    original = path.read_bytes()
    if drift in {"worktree", "index"}:
        path.write_bytes(b"# changed source\n")
        if drift == "index":
            git(checkout, "add", str(path))
            path.write_bytes(original)
    elif drift == "mode":
        path.chmod(0o755)
    else:
        path.unlink()
        oracle = checkout / "verification/oracle.py"
        if drift == "symlink":
            path.symlink_to(oracle)
        else:
            path.hardlink_to(oracle)

    with pytest.raises(SnapshotBlocked, match="dirty_or_unsafe_source"):
        import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("tree", "e" * 40, "source_revision_mismatch"),
        ("source_sha256", "e" * 64, "source_manifest_mismatch"),
    ],
)
def test_import_checks_git_and_content_against_matching_bindings(baseline, field, value, reason):
    checkout, binding = baseline
    forged = replace(binding, **{field: value})
    with pytest.raises(SnapshotBlocked, match=reason):
        import_source_snapshot(checkout, forged, lambda: forged, authorize=lambda *_: None)


def test_workspace_recreates_a_target_only_copy_from_the_immutable_snapshot(baseline, tmp_path):
    from infrastructure.blue.candidate_executor import candidate_workspace

    checkout, binding = baseline
    storage = tmp_path / "workspace"
    storage.mkdir(mode=0o700)
    snapshot = import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)
    checks = []

    def authorize(operation, identity):
        checks.append((operation, identity))

    with candidate_workspace(storage, snapshot, authorize=authorize) as staged:
        workspace = staged.source
        original_copy = workspace
        assert workspace.is_relative_to(storage)
        assert staged.source_mount() == {
            "type": "bind",
            "source": str(workspace),
            "target": "/source",
            "read_only": True,
            "bind": {"create_host_path": False},
        }
        assert {
            p.relative_to(workspace).as_posix() for p in workspace.rglob("*") if p.is_file()
        } == (set(SOURCE))
        (workspace / APP / "main.py").write_bytes(b"# disposable change\n")
        with pytest.raises(SnapshotBlocked, match="workspace_source_mismatch"):
            staged.source_mount()

    assert not original_copy.exists()
    assert (checkout / APP / "main.py").read_bytes() == b"# inert fixture\n"
    with candidate_workspace(storage, snapshot, authorize=authorize) as staged:
        assert (staged.source / APP / "main.py").read_bytes() == b"# inert fixture\n"
    assert {operation for operation, identity in checks if identity == binding} == {
        "create_workspace",
        "mount_workspace",
    }


@pytest.mark.parametrize("alteration", ["traversal", "extra_file", "modified_blob"])
def test_workspace_rejects_changed_snapshot_before_writing(baseline, tmp_path, alteration):
    from infrastructure.blue.candidate_executor import candidate_workspace

    checkout, binding = baseline
    storage = tmp_path / "workspace"
    storage.mkdir(mode=0o700)
    snapshot = import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)
    first, *rest = snapshot.files
    if alteration == "traversal":
        files = (replace(first, path="../escape.py"), *rest)
    elif alteration == "extra_file":
        files = (*snapshot.files, replace(first, path="verification/oracle.py"))
    else:
        files = (replace(first, content=b"# other\n"), *rest)

    with (
        pytest.raises(SnapshotBlocked, match="unsafe_source_paths|source_manifest_mismatch"),
        candidate_workspace(storage, replace(snapshot, files=files), authorize=lambda *_: None),
    ):
        pytest.fail("corrupted snapshot reached the workspace")
    assert not list(storage.iterdir())


def test_workspace_removes_staged_copy_if_authorization_is_revoked(baseline, tmp_path):
    from infrastructure.blue.candidate_executor import candidate_workspace

    checkout, binding = baseline
    storage = tmp_path / "workspace"
    storage.mkdir(mode=0o700)
    snapshot = import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)

    def authorize(*_):
        if list(storage.iterdir()):
            raise SnapshotBlocked("revoked")

    with (
        pytest.raises(SnapshotBlocked, match="revoked"),
        candidate_workspace(storage, snapshot, authorize=authorize),
    ):
        pytest.fail("revoked workspace was exposed")
    assert not list(storage.iterdir())
