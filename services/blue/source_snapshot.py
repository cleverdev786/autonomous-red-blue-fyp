"""Import the B04-qualified Store source projection from a proven baseline."""

import json
import os
import re
import stat
import subprocess
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Literal

_APP = "dummy_apps/vulnerable_store/app"
# B04 qualified this exact import closure. The baseline and reset modules are excluded.
_SOURCE = tuple(
    sorted(
        (
            "dummy_apps/__init__.py",
            "dummy_apps/vulnerable_store/__init__.py",
            "schemas/__init__.py",
            "schemas/common.py",
            "schemas/logging.py",
            *(
                f"{_APP}/{name}.py"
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
    )
)
_SOURCE_LIMIT = 4 * 1024 * 1024
_GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_TERMINAL_PROMPT": "0",
}


class SnapshotBlocked(RuntimeError):
    """The requested source or workspace could not be proven safe."""


@dataclass(frozen=True, slots=True)
class BaselineIdentity:
    target_id: str
    commit: str
    tree: str
    source_sha256: str
    build_context_sha256: str
    image_id: str
    container_id: str

    def validate(self) -> None:
        if self.target_id != "vulnerable-store" or any(
            not isinstance(value, str) or re.fullmatch(pattern, value) is None
            for value, pattern in (
                (self.commit, r"[0-9a-f]{40}"),
                (self.tree, r"[0-9a-f]{40}"),
                (self.source_sha256, r"[0-9a-f]{64}"),
                (self.build_context_sha256, r"[0-9a-f]{64}"),
                (self.image_id, r"sha256:[0-9a-f]{64}"),
                (self.container_id, r"[0-9a-f]{64}"),
            )
        ):
            raise SnapshotBlocked("invalid_baseline_identity")


AuthorizeSource = Callable[
    [
        Literal["record_baseline", "import_snapshot", "create_workspace", "mount_workspace"],
        BaselineIdentity,
    ],
    None,
]


@dataclass(frozen=True, slots=True)
class SourceBlob:
    path: str
    content: bytes


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    identity: BaselineIdentity
    files: tuple[SourceBlob, ...]
    origin_checkout: Path

    def manifest(self) -> bytes:
        """Canonical ordered (path, Git mode, content digest) entries."""
        entries = [(blob.path, "100644", sha256(blob.content).hexdigest()) for blob in self.files]
        return json.dumps(entries, separators=(",", ":")).encode()

    def verify(self) -> None:
        self.identity.validate()
        if tuple(blob.path for blob in self.files) != _SOURCE:
            raise SnapshotBlocked("unsafe_source_paths")
        if any(type(blob.content) is not bytes for blob in self.files) or (
            sum(len(blob.content) for blob in self.files) > _SOURCE_LIMIT
        ):
            raise SnapshotBlocked("invalid_source_content")
        if sha256(self.manifest()).hexdigest() != self.identity.source_sha256:
            raise SnapshotBlocked("source_manifest_mismatch")

    def verify_copy(self, root: Path) -> None:
        """Compare the complete staged tree and file bytes to this snapshot."""
        self.verify()
        try:
            if _matches_source_paths(root) and all(
                _working_file(root, blob.path, len(blob.content)) == blob.content
                for blob in self.files
            ):
                return
        except (OSError, SnapshotBlocked):
            pass
        raise SnapshotBlocked("workspace_source_mismatch")


def _matches_source_paths(root: Path) -> bool:
    expected = {Path(name) for name in _SOURCE}
    expected.update(parent for path in tuple(expected) for parent in path.parents)
    expected.remove(Path("."))
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if relative not in expected:
            return False
        expected.remove(relative)
    return not expected


def _git(repo: Path, *args: str, index: Path | None = None) -> bytes:
    env = _GIT_ENV if index is None else {**_GIT_ENV, "GIT_INDEX_FILE": str(index)}
    try:
        return subprocess.run(
            ["git", "--no-replace-objects", f"--git-dir={repo}", *args],
            cwd=repo,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        raise SnapshotBlocked("source_git_unavailable") from None


def _working_file(checkout: Path, name: str, size: int) -> bytes:
    parts = name.split("/")
    try:
        with ExitStack() as handles:
            current = os.open(checkout, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            handles.callback(os.close, current)
            for part in parts[:-1]:
                current = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current
                )
                handles.callback(os.close, current)
            descriptor = os.open(
                parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current
            )
            with os.fdopen(descriptor, "rb") as file:
                info = os.fstat(file.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_mode & 0o7111
                    or info.st_size != size
                ):
                    raise SnapshotBlocked("dirty_or_unsafe_source")
                return file.read(size + 1)
    except OSError:
        raise SnapshotBlocked("dirty_or_unsafe_source") from None


def verify_mounted_source(root: Path, identity: BaselineIdentity) -> None:
    """Bind an inspected read-only mount to the exact allowed manifest."""
    try:
        resolved = root.resolve(strict=True)
    except (RuntimeError, OSError):
        raise SnapshotBlocked("baseline_mount_mismatch") from None
    try:
        if resolved != root or not _matches_source_paths(root):
            raise SnapshotBlocked("baseline_mount_mismatch")
        remaining = _SOURCE_LIMIT
        files = []
        for name in _SOURCE:
            size = (root / name).lstat().st_size
            if size > remaining:
                raise SnapshotBlocked("source_size_limit")
            data = _working_file(root, name, size)
            if len(data) != size:
                raise SnapshotBlocked("baseline_mount_mismatch")
            remaining -= size
            files.append(SourceBlob(name, data))
    except OSError:
        raise SnapshotBlocked("baseline_mount_mismatch") from None
    SourceSnapshot(identity, tuple(files), root).verify()


def import_source_snapshot(
    checkout: Path,
    expected: BaselineIdentity | None,
    observe_runtime: Callable[[], BaselineIdentity | None],
    *,
    authorize: AuthorizeSource,
) -> SourceSnapshot:
    """Compare a protected evidence binding with an independent trusted runtime observation.

    The protected evidence, registered checkout and observer come from the trusted gateway.
    A legacy Red registry fingerprint provides neither identity.
    """
    if expected is None:
        raise SnapshotBlocked("fresh_baseline_confirmation_required")
    expected.validate()

    def check_binding(binding: BaselineIdentity) -> None:
        authorize("import_snapshot", binding)
        observed = observe_runtime()
        if observed is None:
            raise SnapshotBlocked("fresh_baseline_confirmation_required")
        observed.validate()
        if binding != observed:
            raise SnapshotBlocked("baseline_identity_mismatch")

    check_binding(expected)
    try:
        checkout = checkout.resolve(strict=True)
    except (OSError, RuntimeError):
        raise SnapshotBlocked("unsupported_source_repository") from None
    git_dir = checkout / ".git"
    objects = git_dir / "objects"
    if (
        objects.resolve() != objects
        or not objects.is_dir()
        or (objects / "info" / "alternates").exists()
        or b"\n" in os.fsencode(objects)
    ):
        raise SnapshotBlocked("unsupported_source_repository")
    if _git(git_dir, "rev-parse", "--verify", "HEAD").strip() != expected.commit.encode():
        raise SnapshotBlocked("source_revision_mismatch")

    # The private Git context reads objects with no source config, hooks, filters or remotes.
    with TemporaryDirectory(prefix="blue-source-") as directory:
        reader = Path(directory)
        _git(reader, "init", "--quiet", "--bare", "--template=", "--object-format=sha1")
        (reader / "objects" / "info" / "alternates").write_bytes(os.fsencode(objects) + b"\n")
        tree = _git(reader, "rev-parse", "--verify", f"{expected.commit}^{{tree}}").strip()
        if tree != expected.tree.encode():
            raise SnapshotBlocked("source_revision_mismatch")
        blobs = []
        remaining = _SOURCE_LIMIT
        for name in _SOURCE:
            record = _git(reader, "ls-tree", "-z", expected.tree, "--", name)
            entry = re.fullmatch(
                rb"100644 blob ([0-9a-f]{40})\t" + re.escape(name.encode()) + rb"\x00", record
            )
            if entry is None:
                raise SnapshotBlocked("unsafe_source_entry")
            object_id = entry[1]
            index_record = _git(
                reader, "ls-files", "--stage", "-z", "--", name, index=git_dir / "index"
            )
            if index_record != b"100644 " + object_id + b" 0\t" + name.encode() + b"\x00":
                raise SnapshotBlocked("dirty_or_unsafe_source")
            size = int(_git(reader, "cat-file", "-s", object_id.decode()))
            if size < 0 or size > remaining:
                raise SnapshotBlocked("source_size_limit")
            remaining -= size
            data = _git(reader, "cat-file", "blob", object_id.decode())
            if len(data) != size or data != _working_file(checkout, name, size):
                raise SnapshotBlocked("dirty_or_unsafe_source")
            blobs.append(SourceBlob(name, data))

    if _git(git_dir, "rev-parse", "--verify", "HEAD").strip() != expected.commit.encode():
        raise SnapshotBlocked("source_revision_mismatch")
    snapshot = SourceSnapshot(expected, tuple(blobs), checkout)
    snapshot.verify()
    check_binding(expected)
    return snapshot
