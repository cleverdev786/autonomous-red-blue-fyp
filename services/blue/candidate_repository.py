"""Prepare and validate candidates in the independent target-only Git store."""

import json
import os
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
from fcntl import LOCK_EX, LOCK_NB, flock
from functools import partial
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from pydantic import ValidationError

from orchestrator.blue_policy import CandidateDenied, CandidateOperation, CandidateScope
from services.blue.source_snapshot import BaselineIdentity, SourceSnapshot

_TREE_LIMIT = 4 * 1024 * 1024
_CONFIG = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n"
_HEAD = b"ref: refs/heads/unused\n"
_STORE_ID = b"MARS Blue vulnerable-store target repository v1\n"
_GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "LC_ALL": "C",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
    "GIT_ATTR_NOSYSTEM": "1",
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_AUTHOR_NAME": "MARS Blue",
    "GIT_AUTHOR_EMAIL": "blue@example.invalid",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
    "GIT_COMMITTER_NAME": "MARS Blue",
    "GIT_COMMITTER_EMAIL": "blue@example.invalid",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
}
_DIFF = (
    "diff-tree",
    "-r",
    "--no-commit-id",
    "--no-renames",
    "--no-ext-diff",
    "--no-textconv",
    "--no-color",
)


@dataclass(frozen=True, slots=True)
class GeneratedTestDigest:
    path: str
    sha256: str


@dataclass(frozen=True, slots=True)
class CandidateDelta:
    branch_ref: str
    baseline: BaselineIdentity
    baseline_ref: str
    base_commit: str
    base_tree: str
    tree: str
    paths: tuple[str, ...]
    insertions: int
    deletions: int
    patch: bytes = field(repr=False)
    generated_tests: tuple[GeneratedTestDigest, ...] = ()

    @property
    def patch_sha256(self) -> str:
        return sha256(self.patch).hexdigest()


@dataclass(frozen=True, slots=True)
class BranchWorkspace:
    path: Path
    _validate: Callable[[tuple[str, ...]], CandidateDelta] = field(repr=False)
    _export: Callable[[CandidateDelta], AbstractContextManager[Path]] = field(repr=False)

    def validate(self, *, staged_tests: tuple[str, ...] = ()) -> CandidateDelta:
        """Validate and stage the complete tree using the trusted Git index."""
        return self._validate(staged_tests)


@dataclass(frozen=True, slots=True)
class StagedCandidate:
    path: Path
    delta: CandidateDelta
    _export: Callable[[], AbstractContextManager[Path]] = field(repr=False)

    def export(self, expected: CandidateDelta) -> AbstractContextManager[Path]:
        """Stage a fresh copy of the exact trusted draft while the workspace is open."""
        if expected.baseline != self.delta.baseline or expected.branch_ref != self.delta.branch_ref:
            raise CandidateDenied("candidate_export_scope_mismatch")
        if expected != self.delta:
            raise CandidateDenied("candidate_export_identity_mismatch")
        return self._export()


def _git(
    repository: Path, *args: str, data: bytes | None = None, env: dict[str, str] | None = None
) -> bytes:
    try:
        process = subprocess.run(
            [
                "/usr/bin/git",
                "--no-replace-objects",
                f"--git-dir={repository}",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "protocol.allow=never",
                *args,
            ],
            cwd=repository.parent,
            env=_GIT_ENV if env is None else {**_GIT_ENV, **env},
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=10,
        )
        return process.stdout
    except (OSError, subprocess.SubprocessError):
        raise CandidateDenied("candidate_git_failed") from None


def _prepare_tree(repository: Path, files: dict[str, bytes], env: dict[str, str]) -> str:
    entries = []
    for name, content in sorted(files.items()):
        oid = _git(
            repository, "hash-object", "-w", "--no-filters", "--stdin", data=content, env=env
        ).strip()
        entries.append((name.encode(), oid))
    index = b"".join(b"100644 " + oid + b"\t" + name + b"\0" for name, oid in entries)
    _git(repository, "update-index", "-z", "--index-info", data=index, env=env)
    tree = _git(repository, "write-tree", env=env).decode().strip()
    expected = b"".join(b"100644 blob " + oid + b"\t" + name + b"\0" for name, oid in entries)
    if _git(repository, "ls-tree", "-r", "-z", tree, env=env) != expected:
        raise CandidateDenied("staged_tree_mismatch")
    return tree


def _read_worktree(root: Path, allowed: set[str]) -> dict[str, bytes]:
    directories = {parent.as_posix() for name in allowed for parent in PurePosixPath(name).parents}
    remaining = _TREE_LIMIT
    files = {}
    try:
        if not stat.S_ISDIR(root.lstat().st_mode):
            raise CandidateDenied("unsafe_candidate_entry")
        for current, subdirs, names, directory_fd in os.fwalk(root, follow_symlinks=False):
            relative = Path(current).relative_to(root)
            for name in subdirs:
                if not stat.S_ISDIR(
                    os.stat(name, dir_fd=directory_fd, follow_symlinks=False).st_mode
                ):
                    raise CandidateDenied("unsafe_candidate_entry")
                if (relative / name).as_posix() not in directories:
                    raise CandidateDenied("untracked_candidate_entry")
            for name in names:
                key = (relative / name).as_posix()
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise CandidateDenied("unsafe_candidate_entry")
                if key not in allowed:
                    raise CandidateDenied("untracked_candidate_entry")
                if stat.S_IMODE(info.st_mode) != 0o644:
                    raise CandidateDenied("candidate_mode_change")
                if info.st_size > remaining:
                    raise CandidateDenied("candidate_tree_budget_exceeded")
                descriptor = os.open(
                    name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd
                )
                with os.fdopen(descriptor, "rb") as stream:
                    opened = os.fstat(stream.fileno())
                    if not os.path.samestat(info, opened) or (
                        opened.st_mode != info.st_mode or opened.st_nlink != 1
                    ):
                        raise CandidateDenied("unsafe_candidate_entry")
                    content = stream.read(info.st_size + 1)
                if len(content) != info.st_size:
                    raise CandidateDenied("candidate_file_changed_during_read")
                remaining -= len(content)
                files[key] = content
    except OSError:
        raise CandidateDenied("candidate_worktree_unavailable") from None
    if files.keys() != allowed:
        raise CandidateDenied("candidate_missing_path")
    return files


def _check_text(content: bytes) -> None:
    try:
        content.decode("utf-8")
    except UnicodeError:
        raise CandidateDenied("binary_candidate_change") from None
    if b"\0" in content:
        raise CandidateDenied("binary_candidate_change")


def _write_tree(root: Path, files: dict[str, bytes]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        path.write_bytes(content)
        path.chmod(0o644)


def _write_source_edit(root: Path, path: str, original: bytes, replacement: bytes) -> None:
    components = PurePosixPath(path).parts
    try:
        with ExitStack() as stack:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory = os.open(root, flags)
            stack.callback(os.close, directory)
            for part in components[:-1]:
                directory = os.open(part, flags, dir_fd=directory)
                stack.callback(os.close, directory)
            descriptor = os.open(
                components[-1], os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory
            )
            with os.fdopen(descriptor, "r+b") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o644
                    or stream.read(len(original) + 1) != original
                ):
                    raise CandidateDenied("candidate_edit_source_mismatch")
                stream.seek(0)
                stream.write(replacement)
                stream.truncate()
    except OSError:
        raise CandidateDenied("candidate_edit_source_unavailable") from None


def _write_generated_test(root: Path, path: str, content: bytes) -> None:
    parent, name = PurePosixPath(path).parts
    try:
        with ExitStack() as stack:
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            directory = os.open(root, flags)
            stack.callback(os.close, directory)
            os.mkdir(parent, dir_fd=directory)
            generated = os.open(parent, flags, dir_fd=directory)
            stack.callback(os.close, generated)
            descriptor = os.open(
                name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=generated
            )
            with os.fdopen(descriptor, "wb") as stream:
                os.fchmod(stream.fileno(), 0o644)
                stream.write(content)
    except OSError:
        raise CandidateDenied("generated_test_path_unavailable") from None


class CandidateRepository:
    """Gate candidate refs and draft trees beneath an externally provisioned private root."""

    def __init__(
        self, root: Path, *, authorize: Callable[[CandidateOperation, CandidateScope, Path], None]
    ) -> None:
        self._root = root
        self._repository = root / "target.git"
        self._authorize = authorize

    def draft_source_edit(
        self,
        snapshot: SourceSnapshot,
        scope: CandidateScope,
        *,
        path: str,
        original_sha256: str,
        replacement: bytes,
        generated_test: tuple[str, bytes] | None = None,
    ) -> CandidateDelta:
        """Apply one bounded edit to a fresh isolated branch workspace."""
        with self.staged_source_edit(
            snapshot,
            scope,
            path=path,
            original_sha256=original_sha256,
            replacement=replacement,
            generated_test=generated_test,
        ) as candidate:
            return candidate.delta

    @contextmanager
    def staged_source_edit(
        self,
        snapshot: SourceSnapshot,
        scope: CandidateScope,
        *,
        path: str,
        original_sha256: str,
        replacement: bytes,
        generated_test: tuple[str, bytes] | None = None,
    ) -> Iterator[StagedCandidate]:
        """Keep the validated draft's workspace open for a trusted handoff."""
        staged_tests = ()
        if generated_test is not None:
            test_path, content = generated_test
            staged_tests = (test_path,)
            if type(content) is not bytes or not content or len(content) > scope.max_diff_bytes:
                raise CandidateDenied("generated_test_size_invalid")
            _check_text(content)
        scope.check_delta({path}, set(staged_tests))
        original = next((blob.content for blob in snapshot.files if blob.path == path), None)
        if original is None or sha256(original).hexdigest() != original_sha256:
            raise CandidateDenied("candidate_edit_source_mismatch")
        if type(replacement) is not bytes or len(replacement) > _TREE_LIMIT:
            raise CandidateDenied("candidate_edit_size_exceeded")
        self._authorize("stage_source_edit", scope, self._root)
        if generated_test is not None:
            self._authorize("stage_generated_test", scope, self._root)
        with self.workspace(snapshot, scope) as workspace:
            self._authorize("stage_source_edit", scope, self._root)
            _write_source_edit(workspace.path, path, original, replacement)
            if generated_test is not None:
                self._authorize("stage_generated_test", scope, self._root)
                _write_generated_test(workspace.path, *generated_test)
            delta = workspace.validate(staged_tests=staged_tests)
            if generated_test is not None and delta.generated_tests != (
                GeneratedTestDigest(test_path, sha256(content).hexdigest()),
            ):
                raise CandidateDenied("generated_test_identity_mismatch")
            yield StagedCandidate(workspace.path, delta, partial(workspace._export, delta))

    def _check_root(self, snapshot: SourceSnapshot) -> None:
        try:
            info = self._root.lstat()
            origin = snapshot.origin_checkout.resolve(strict=True)
            if (
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077
                and self._root.resolve(strict=True) == self._root
                and not self._root.is_relative_to(origin)
                and not origin.is_relative_to(self._root)
                and b"\n" not in os.fsencode(self._root)
            ):
                return
        except (OSError, RuntimeError):
            pass
        raise CandidateDenied("unsafe_candidate_store")

    @contextmanager
    def _locked(self) -> Iterator[None]:
        try:
            descriptor = os.open(
                self._root / "store.lock",
                os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                0o600,
            )
            with os.fdopen(descriptor, "rb+") as lock:
                info = os.fstat(lock.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid != os.geteuid()
                ):
                    raise CandidateDenied("unsafe_candidate_store")
                try:
                    flock(lock.fileno(), LOCK_EX | LOCK_NB)
                except BlockingIOError:
                    raise CandidateDenied("candidate_store_busy") from None
                yield
        except OSError:
            raise CandidateDenied("candidate_store_unavailable") from None

    def _check_repository(self) -> None:
        repository = self._repository
        try:
            if not stat.S_ISDIR(repository.lstat().st_mode):
                raise CandidateDenied("candidate_repository_mismatch")
            for current, directories, files in os.walk(repository):
                for name in (*directories, *files):
                    info = (Path(current) / name).lstat()
                    if not (
                        stat.S_ISDIR(info.st_mode)
                        or (stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                    ):
                        raise CandidateDenied("candidate_repository_mismatch")
            for disallowed in (
                "commondir",
                "config.worktree",
                "info/attributes",
                "objects/info/alternates",
                "objects/info/http-alternates",
            ):
                if (repository / disallowed).exists():
                    raise CandidateDenied("candidate_repository_mismatch")
            if (
                (repository / "config").read_bytes() != _CONFIG
                or (repository / "HEAD").read_bytes() != _HEAD
                or (repository / "mars-blue-store").read_bytes() != _STORE_ID
            ):
                raise CandidateDenied("candidate_repository_mismatch")
        except OSError:
            raise CandidateDenied("candidate_repository_mismatch") from None

    def _read_ref(self, ref: str) -> str | None:
        loose = self._repository / ref
        if loose.is_file() and loose.read_bytes().startswith(b"ref:"):
            raise CandidateDenied("candidate_ref_mismatch")
        output = _git(
            self._repository, "for-each-ref", "--format=%(objectname) %(refname) %(symref)", ref
        )
        if not output:
            return None
        fields = output.decode().rstrip("\n").split(" ")
        if len(fields) != 3 or fields[1] != ref or fields[2]:
            raise CandidateDenied("candidate_ref_mismatch")
        return fields[0]

    def _allocate(
        self, snapshot: SourceSnapshot, scope: CandidateScope, sources: dict[str, bytes]
    ) -> tuple[str, str, str]:
        if not self._repository.exists() and not self._repository.is_symlink():
            with TemporaryDirectory(prefix=".git-init-", dir=self._root) as directory:
                staging = Path(directory) / "target.git"
                _git(
                    staging,
                    "init",
                    "--bare",
                    "--quiet",
                    "--template=",
                    "--object-format=sha1",
                    "--initial-branch=unused",
                )
                (staging / "mars-blue-store").write_bytes(_STORE_ID)
                staging.rename(self._repository)
        self._check_repository()
        origin = json.dumps(asdict(snapshot.identity), sort_keys=True, separators=(",", ":"))
        baseline_ref = "refs/blue/baselines/" + sha256(origin.encode()).hexdigest()
        with TemporaryDirectory(prefix=".base-index-", dir=self._root) as directory:
            base_tree = _prepare_tree(
                self._repository, sources, {"GIT_INDEX_FILE": str(Path(directory) / "index")}
            )
        base_commit = (
            _git(
                self._repository,
                "commit-tree",
                base_tree,
                data=f"MARS target baseline\n\n{origin}\n".encode(),
            )
            .decode()
            .strip()
        )
        commands = []
        for ref in (baseline_ref, scope.branch_ref):
            current = self._read_ref(ref)
            if current is not None and current != base_commit:
                raise CandidateDenied("candidate_ref_mismatch")
            commands.extend(
                (
                    "option no-deref",
                    f"verify {ref} {base_commit}" if current else f"create {ref} {base_commit}",
                )
            )
        self._authorize("allocate_branch", scope, self._root)
        _git(self._repository, "update-ref", "--stdin", data=("\n".join(commands) + "\n").encode())
        return baseline_ref, base_commit, base_tree

    @contextmanager
    def workspace(
        self, snapshot: SourceSnapshot, scope: CandidateScope
    ) -> Iterator[BranchWorkspace]:
        try:
            scope = CandidateScope.model_validate(scope)
        except ValidationError:
            raise CandidateDenied("invalid_candidate_scope") from None
        self._authorize("allocate_branch", scope, self._root)
        if scope.baseline != snapshot.identity:
            raise CandidateDenied("candidate_baseline_mismatch")
        snapshot.verify()
        sources = {blob.path: blob.content for blob in snapshot.files}
        scope.check_paths(set(sources))
        self._check_root(snapshot)
        with TemporaryDirectory(prefix="blue-branch-", dir=self._root) as directory:
            worktree = Path(directory) / "source"
            _write_tree(worktree, sources)
            with self._locked():
                baseline_ref, base_commit, base_tree = self._allocate(snapshot, scope, sources)

            def validate(staged_tests: tuple[str, ...], path: Path = worktree) -> CandidateDelta:
                self._authorize("validate_delta", scope, self._root)
                self._check_root(snapshot)
                with self._locked():
                    return self._validate(
                        scope, path, sources, staged_tests, baseline_ref, base_commit, base_tree
                    )

            @contextmanager
            def export(expected: CandidateDelta) -> Iterator[Path]:
                self._authorize("export_candidate", scope, self._root)
                self._check_root(snapshot)
                staged_tests = tuple(test.path for test in expected.generated_tests)
                files = _read_worktree(worktree, set(sources) | set(staged_tests))
                with TemporaryDirectory(prefix="export-", dir=directory) as staging:
                    source = Path(staging) / "source"
                    _write_tree(source, files)
                    if validate(staged_tests, source) != expected:
                        raise CandidateDenied("candidate_export_identity_mismatch")
                    self._authorize("export_candidate", scope, self._root)
                    self._check_root(snapshot)
                    if _read_worktree(source, set(files)) != files:
                        raise CandidateDenied("candidate_export_drift")
                    yield source

            yield BranchWorkspace(worktree, validate, export)

    def _validate(
        self,
        scope: CandidateScope,
        worktree: Path,
        sources: dict[str, bytes],
        staged_tests: tuple[str, ...],
        baseline_ref: str,
        base_commit: str,
        base_tree: str,
    ) -> CandidateDelta:
        self._check_repository()
        if (
            self._read_ref(baseline_ref) != base_commit
            or self._read_ref(scope.branch_ref) != base_commit
            or _git(self._repository, "rev-parse", f"{base_commit}^{{tree}}").decode().strip()
            != base_tree
        ):
            raise CandidateDenied("candidate_ref_mismatch")
        generated = set(staged_tests)
        if len(generated) != len(staged_tests):
            raise CandidateDenied("duplicate_staged_test")
        scope.check_delta(set(), generated)
        files = _read_worktree(worktree, set(sources) | generated)
        changed = {name for name, original in sources.items() if files[name] != original}
        scope.check_delta(changed, generated)
        expected = changed | generated
        if not expected:
            raise CandidateDenied("empty_candidate_delta")
        for name in expected:
            _check_text(files[name])
            _check_text(sources.get(name, b""))
        with TemporaryDirectory(prefix=".draft-index-", dir=self._root) as directory:
            stage = Path(directory)
            objects = stage / "objects"
            (objects / "info").mkdir(parents=True)
            (objects / "info" / "alternates").write_bytes(
                os.fsencode(self._repository / "objects") + b"\n"
            )
            env = {"GIT_INDEX_FILE": str(stage / "index"), "GIT_OBJECT_DIRECTORY": str(objects)}
            tree = _prepare_tree(self._repository, files, env)
            stats = _git(self._repository, *_DIFF, "--numstat", "-z", base_tree, tree, env=env)
            insertions = deletions = 0
            paths = set()
            for entry in stats.rstrip(b"\0").split(b"\0"):
                added, removed, name = entry.split(b"\t", 2)
                if not added.isdigit() or not removed.isdigit():
                    raise CandidateDenied("binary_candidate_change")
                paths.add(name.decode())
                insertions += int(added)
                deletions += int(removed)
            if paths != expected:
                raise CandidateDenied("staged_tree_mismatch")
            patch = _git(
                self._repository, *_DIFF, "--patch", "--full-index", base_tree, tree, env=env
            )
        scope.check_size(insertions, deletions, len(patch))
        if _read_worktree(worktree, set(files)) != files:
            raise CandidateDenied("candidate_worktree_drift")
        if (
            self._read_ref(baseline_ref) != base_commit
            or self._read_ref(scope.branch_ref) != base_commit
        ):
            raise CandidateDenied("candidate_ref_mismatch")
        self._authorize("validate_delta", scope, self._root)
        # Bind the files from the same checked bytes that produced the staged tree.
        generated_tests = tuple(
            GeneratedTestDigest(name, sha256(files[name]).hexdigest()) for name in sorted(generated)
        )
        return CandidateDelta(
            scope.branch_ref,
            scope.baseline,
            baseline_ref,
            base_commit,
            base_tree,
            tree,
            tuple(sorted(paths)),
            insertions,
            deletions,
            patch,
            generated_tests=generated_tests,
        )
