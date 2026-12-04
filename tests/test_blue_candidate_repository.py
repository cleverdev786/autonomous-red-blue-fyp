from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from orchestrator.blue_policy import CandidateDenied, CandidateScope
from services.blue.candidate_repository import CandidateRepository
from services.blue.source_snapshot import import_source_snapshot
from tests.test_blue_source_snapshot import APP, git
from tests.test_blue_source_snapshot import baseline as baseline  # noqa: PLC0414

SOURCE = f"{APP}/main.py"
GENERATED = "generated_tests/test_candidate.py"


@pytest.fixture
def candidate(baseline, tmp_path):
    checkout, binding = baseline
    snapshot = import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)
    root = tmp_path / "candidate-store"
    root.mkdir(mode=0o700)
    admitted = []
    repository = CandidateRepository(root, authorize=lambda *args: admitted.append(args))
    scope = CandidateScope(
        session_id=uuid4(),
        case_id=uuid4(),
        attempt_id=uuid4(),
        baseline=binding,
        application_paths=(SOURCE,),
        generated_paths=(GENERATED,),
    )
    return checkout, snapshot, root, repository, scope, admitted


def test_candidate_ref_is_separate_and_validation_leaves_origin_and_baseline_unchanged(candidate):
    checkout, snapshot, root, repository, scope, admitted = candidate
    original = git(checkout, "show-ref")
    with repository.workspace(snapshot, scope) as workspace:
        assert not (workspace.path / ".git").exists()
        assert not (workspace.path / "verification/oracle.py").exists()
        assert not workspace.path.is_relative_to(checkout)
        (workspace.path / SOURCE).write_text("# reviewed fixture change\n")
        test = workspace.path / GENERATED
        test.parent.mkdir()
        test.write_text("# generated fixture\n")
        test.chmod(0o644)
        receipt = workspace.validate(staged_tests=(GENERATED,))
        assert receipt.branch_ref.startswith("refs/heads/")
        assert receipt.base_commit != snapshot.identity.commit
        assert receipt.baseline == snapshot.identity
        assert receipt.patch_sha256 == sha256(receipt.patch).hexdigest()
        assert receipt.tree != receipt.base_tree
        assert receipt.paths == (SOURCE, GENERATED)
        [artifact] = receipt.generated_tests
        assert artifact.path == GENERATED
        assert artifact.sha256 == sha256(b"# generated fixture\n").hexdigest()
        assert receipt.insertions == 2
        assert receipt.deletions == 1
        assert receipt == workspace.validate(staged_tests=(GENERATED,))
        git_dir = root / "target.git"
        assert (
            git(root, f"--git-dir={git_dir}", "rev-parse", receipt.baseline_ref)
            == receipt.base_commit
        )
        assert (
            git(root, f"--git-dir={git_dir}", "rev-parse", receipt.branch_ref)
            == receipt.base_commit
        )
        assert git(
            root, f"--git-dir={git_dir}", "rev-parse", f"{receipt.base_commit}^{{tree}}"
        ) == (receipt.base_tree)
        assert git(root, f"--git-dir={git_dir}", "remote") == ""
        staged_directory = workspace.path

    assert not staged_directory.exists()
    assert git(checkout, "show-ref") == original
    assert git(checkout, "status", "--porcelain") == ""
    assert isinstance(staged_directory, Path)
    assert {operation for operation, _, _ in admitted} == {"allocate_branch", "validate_delta"}
    assert all(grant == scope and location == root for _, grant, location in admitted)


@pytest.mark.parametrize("changed_file", ["source", "generated"])
def test_generated_test_bytes_are_bound_to_the_validated_candidate(candidate, changed_file):
    _, snapshot, _, repository, scope, _ = candidate
    initial_test = b"# first fixture\n"
    updated_test = initial_test if changed_file == "source" else b"# second fixture\n"
    with repository.workspace(snapshot, scope) as workspace:
        source = workspace.path / SOURCE
        source.write_text("# ordinary fixture change\n")
        source_only = workspace.validate()
        assert source_only.generated_tests == ()
        test = workspace.path / GENERATED
        test.parent.mkdir()
        test.write_bytes(initial_test)
        test.chmod(0o644)
        first = workspace.validate(staged_tests=(GENERATED,))
        if changed_file == "source":
            source.write_text("# different ordinary fixture change\n")
        else:
            test.write_bytes(updated_test)
        second = workspace.validate(staged_tests=(GENERATED,))

    assert first.base_tree == second.base_tree
    assert first.tree != second.tree
    assert first.patch_sha256 != second.patch_sha256
    assert first.generated_tests[0].sha256 == sha256(initial_test).hexdigest()
    assert second.generated_tests[0].sha256 == sha256(updated_test).hexdigest()


@pytest.mark.parametrize("alias", ["symlink", "hardlink", "directory-symlink"])
def test_staged_generated_path_cannot_reference_protected_verifier(candidate, tmp_path, alias):
    _, snapshot, _, repository, scope, _ = candidate
    protected = tmp_path / "protected-verifier"
    protected.mkdir()
    oracle = protected / Path(GENERATED).name
    expectations = protected / "expectations.json"
    oracle.write_bytes(b"# protected verifier fixture\n")
    expectations.write_bytes(b'{"fixture": "expected"}\n')
    with repository.workspace(snapshot, scope) as workspace:
        assert not (workspace.path / "verification").exists()
        test = workspace.path / GENERATED
        if alias == "directory-symlink":
            test.parent.symlink_to(protected, target_is_directory=True)
        else:
            test.parent.mkdir()
            if alias == "symlink":
                test.symlink_to(oracle)
            else:
                test.hardlink_to(oracle)
        with pytest.raises(CandidateDenied, match="unsafe_candidate_entry"):
            workspace.validate(staged_tests=(GENERATED,))
    assert oracle.read_bytes() == b"# protected verifier fixture\n"
    assert expectations.read_bytes() == b'{"fixture": "expected"}\n'


def test_symbolic_candidate_ref_to_independent_main_is_denied(candidate):
    _, snapshot, root, repository, scope, _ = candidate
    with repository.workspace(snapshot, scope) as workspace:
        (workspace.path / SOURCE).write_text("# ordinary fixture change\n")
        receipt = workspace.validate()
        git_dir = f"--git-dir={root / 'target.git'}"
        git(root, git_dir, "update-ref", "refs/heads/main", receipt.base_commit)
        git(root, git_dir, "symbolic-ref", receipt.branch_ref, "refs/heads/main")
        with pytest.raises(CandidateDenied, match="candidate_ref_mismatch"):
            workspace.validate()
        assert git(root, git_dir, "rev-parse", "refs/heads/main") == receipt.base_commit


@pytest.mark.parametrize("same_bytes", [False, True], ids=["different-edits", "identical-edits"])
def test_distinct_attempts_have_separate_branch_refs(candidate, same_bytes):
    checkout, snapshot, root, repository, scope, _ = candidate
    second = scope.model_copy(update={"attempt_id": uuid4()})
    with (
        repository.workspace(snapshot, scope) as first,
        repository.workspace(snapshot, second) as other,
    ):
        baseline_bytes = (other.path / SOURCE).read_bytes()
        (first.path / SOURCE).write_text("# first draft\n")
        (other.path / SOURCE).write_text("# first draft\n" if same_bytes else "# second draft\n")
        one, two = first.validate(), other.validate()
        assert one.branch_ref != two.branch_ref
        assert one.base_commit == two.base_commit
        assert (one.tree == two.tree) == same_bytes
        assert (one.patch_sha256 == two.patch_sha256) == same_bytes
        assert first.path != other.path
        assert (checkout / SOURCE).read_bytes() == baseline_bytes
    git_dir = f"--git-dir={root / 'target.git'}"
    assert git(root, git_dir, "rev-parse", one.branch_ref, two.branch_ref).splitlines() == [
        one.base_commit,
        two.base_commit,
    ]
    assert not any(entry.name.startswith(".draft-index-") for entry in root.iterdir())


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("untracked", "untracked_candidate_entry"),
        ("untracked_test", "untracked_candidate_entry"),
        ("protected", "unauthorized_candidate_change"),
        ("other_source", "unauthorized_candidate_change"),
        ("rename", "untracked_candidate_entry"),
        ("deleted", "candidate_missing_path"),
        ("symlink", "unsafe_candidate_entry"),
        ("linked_directory", "unsafe_candidate_entry"),
        ("hardlink", "unsafe_candidate_entry"),
        ("executable", "candidate_mode_change"),
        ("binary", "binary_candidate_change"),
        ("oversize_tree", "candidate_tree_budget_exceeded"),
    ],
    ids=lambda value: value,
)
def test_rejects_unsafe_or_unscoped_full_tree_changes(candidate, change, reason):
    checkout, snapshot, _, repository, scope, _ = candidate
    with repository.workspace(snapshot, scope) as workspace:
        path = workspace.path / SOURCE
        if change == "untracked":
            (workspace.path / ".gitignore").write_text("ignored.py\n")
        elif change == "untracked_test":
            test = workspace.path / GENERATED
            test.parent.mkdir()
            test.write_text("# has permission only if explicitly staged\n")
        elif change == "protected":
            (workspace.path / APP / "seed.py").write_text("# modified seed\n")
        elif change == "other_source":
            (workspace.path / APP / "security.py").write_text("# outside this scope\n")
        elif change == "rename":
            path.rename(path.with_name("renamed.py"))
        elif change == "deleted":
            path.unlink()
        elif change == "symlink":
            path.unlink()
            path.symlink_to(checkout / SOURCE)
        elif change == "linked_directory":
            (workspace.path / "other").symlink_to(checkout, target_is_directory=True)
        elif change == "hardlink":
            path.unlink()
            path.hardlink_to(checkout / SOURCE)
        elif change == "executable":
            path.chmod(0o755)
        elif change == "binary":
            path.write_bytes(b"\x00")
        else:
            path.write_bytes(b" " * (4 * 1024 * 1024 + 1))
        with pytest.raises(CandidateDenied, match=reason):
            workspace.validate()
    assert git(checkout, "status", "--porcelain") == ""


@pytest.mark.parametrize(
    ("budget", "proposed"),
    [
        ("max_insertions", "ordinary\n" * 151),
        ("max_diff_bytes", "a" * (32 * 1024) + "\n"),
        ("max_deletions", "# replaces the baseline line\n"),
    ],
)
def test_rejects_diff_budget_overflows(candidate, budget, proposed):
    _, snapshot, _, repository, scope, _ = candidate
    if budget == "max_deletions":
        scope = scope.model_copy(update={"max_deletions": 0})
    with repository.workspace(snapshot, scope) as workspace:
        (workspace.path / SOURCE).write_text(proposed)
        with pytest.raises(CandidateDenied, match="candidate_diff_budget_exceeded"):
            workspace.validate()


@pytest.mark.parametrize("kind", ["source", "generated"])
def test_rejects_file_count_overflows(candidate, kind):
    _, snapshot, _, repository, scope, _ = candidate
    other = f"{APP}/security.py"
    scope = scope.model_copy(
        update={
            "application_paths": (SOURCE, other),
            "max_source_files": 1,
            "max_generated_files": 0,
        }
    )
    with repository.workspace(snapshot, scope) as workspace:
        if kind == "source":
            (workspace.path / SOURCE).write_text("# first file\n")
            (workspace.path / other).write_text("# second file\n")
            staged_tests = ()
        else:
            staged_tests = (GENERATED,)
        with pytest.raises(CandidateDenied, match="candidate_file_budget_exceeded"):
            workspace.validate(staged_tests=staged_tests)


@pytest.mark.parametrize(
    ("scope_update", "reason"),
    [
        ({"application_paths": (f"{APP}/seed.py",)}, "invalid_application_scope"),
        ({"application_paths": ("../source.py",)}, "invalid_application_scope"),
        ({"generated_paths": ("tests/test_trusted.py",)}, "invalid_generated_scope"),
        ({"generated_paths": ("generated_tests/../test_trusted.py",)}, "invalid_generated_scope"),
    ],
)
def test_bad_granted_paths_fail_before_repository_creation(candidate, scope_update, reason):
    _, snapshot, root, repository, scope, _ = candidate
    with (
        pytest.raises(CandidateDenied, match=reason),
        repository.workspace(snapshot, scope.model_copy(update=scope_update)),
    ):
        pytest.fail("unsafe granted path reached the worktree")
    assert not list(root.iterdir())


def test_baseline_mismatch_and_revocation_fail_before_side_effects(candidate):
    _, snapshot, root, repository, scope, _ = candidate
    forged = scope.model_copy(
        update={"baseline": replace(snapshot.identity, container_id="a" * 64)}
    )

    def blocked(*_):
        raise CandidateDenied("scope_revoked")

    denied = CandidateRepository(root, authorize=blocked)
    for gateway, grant, reason in (
        (repository, forged, "candidate_baseline_mismatch"),
        (denied, scope, "scope_revoked"),
    ):
        with pytest.raises(CandidateDenied, match=reason), gateway.workspace(snapshot, grant):
            pytest.fail("ineligible candidate reached the worktree")
    assert not list(root.iterdir())


def test_foreign_bare_repository_is_never_adopted(candidate):
    _, snapshot, root, repository, scope, _ = candidate
    foreign = root / "target.git"
    git(root, "init", "--bare", "--template=", "--initial-branch=unused", str(foreign))
    with (
        pytest.raises(CandidateDenied, match="candidate_repository_mismatch"),
        repository.workspace(snapshot, scope),
    ):
        pytest.fail("foreign store was adopted")
    assert git(root, f"--git-dir={foreign}", "for-each-ref") == ""


def test_forged_scope_cannot_widen_a_hard_ceiling(candidate):
    _, snapshot, root, repository, scope, _ = candidate
    forged = scope.model_copy(update={"max_insertions": 151})
    with (
        pytest.raises(CandidateDenied, match="invalid_candidate_scope"),
        repository.workspace(snapshot, forged),
    ):
        pytest.fail("widened scope was accepted")
    assert not list(root.iterdir())


def test_accepts_the_file_and_insertion_ceilings(candidate):
    _, snapshot, _, repository, scope, _ = candidate
    sources = (SOURCE, f"{APP}/database.py", f"{APP}/security.py")
    generated = (GENERATED, "generated_tests/test_second.py")
    scope = scope.model_copy(update={"application_paths": sources, "generated_paths": generated})
    with repository.workspace(snapshot, scope) as workspace:
        for name, count in zip(sources, (146, 1, 1), strict=True):
            target = workspace.path / name
            with target.open("a") as output:
                output.write("# ordinary line\n" * count)
        (workspace.path / "generated_tests").mkdir()
        for name in generated:
            path = workspace.path / name
            path.write_text("# generated fixture\n")
            path.chmod(0o644)
        result = workspace.validate(staged_tests=generated)
        assert (result.insertions, result.deletions, len(result.paths)) == (150, 0, 5)
