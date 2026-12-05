import ast
import sqlite3
import subprocess
import sys
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from types import CodeType, FunctionType, SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from agents.blue.contracts import SourceSite, SQLAlchemyBindingRegressionSpec
from agents.blue.patch_generation import generate_candidate, stage_candidate
from infrastructure.blue.candidate_executor import candidate_source_mount
from orchestrator.blue_policy import CandidateDenied, CandidateScope
from services.blue.candidate_repository import CandidateRepository
from tests.test_blue_code_analysis import (
    _analyze,
    _request,
    _route_source,
    _sqlalchemy_sources,
    pinned_store_snapshot,
)
from tests.test_blue_code_analysis import snapshot_factory as snapshot_factory  # noqa: PLC0414
from tests.test_blue_source_snapshot import APP
from tests.test_blue_source_snapshot import baseline as baseline  # noqa: PLC0414

pytest.importorskip("libcst")

OFFLINE_REGRESSION_PATH = "generated_tests/test_sqlalchemy_binding.py"
SQLITE_LOOKUP = "SELECT payload FROM notes WHERE label = ?"
SQLALCHEMY_LOOKUP = (
    "SELECT result FROM samples WHERE label = :mars_value_1 AND digest = :mars_value_2 LIMIT 1"
)


@pytest.mark.parametrize(
    ("statement", "parameters", "expected_statement", "expected_parameters"),
    [
        ("SELECT payload FROM notes WHERE label = 'Ordinary'", (), SQLITE_LOOKUP, ("Ordinary",)),
        (SQLITE_LOOKUP, ("different value",), SQLITE_LOOKUP, ("Ordinary",)),
        (SQLITE_LOOKUP, ("Ordinary", "extra value"), SQLITE_LOOKUP, ("Ordinary",)),
        (
            SQLALCHEMY_LOOKUP,
            {"mars_value_1": "ordinary digest", "mars_value_2": "Ordinary"},
            SQLALCHEMY_LOOKUP,
            {"mars_value_1": "Ordinary", "mars_value_2": "ordinary digest"},
        ),
    ],
    ids=["inlined-value", "wrong-value", "extra-value", "swapped-named-values"],
)
def test_binding_template_rejects_incorrect_driver_calls(
    statement, parameters, expected_statement, expected_parameters
):
    driver_execute = Mock()
    execute = _binding_template(driver_execute, expected_statement, expected_parameters)
    with pytest.raises(AssertionError):
        execute(statement, parameters)
    driver_execute.assert_not_called()


def _binding_template(execute, expected_statement, expected_parameters):
    def run(statement, parameters):
        assert str(statement) == expected_statement
        assert parameters == expected_parameters
        return execute(statement, parameters)

    return Mock(side_effect=run)


def _generate(snapshot, prepared, site, repository, scope, **options):
    request, findings = prepared
    confirmed = {item.finding_id: item for item in findings}
    return generate_candidate(
        snapshot,
        request,
        site,
        repository,
        scope,
        read_confirmed=lambda _scope, finding_id: confirmed.get(finding_id),
        authorize_analysis=lambda *_: None,
        **options,
    )


def _store(root, snapshot, request, site):
    root.mkdir(mode=0o700)
    repository = CandidateRepository(root, authorize=lambda *_: None)
    scope = CandidateScope(
        session_id=request.scope_id,
        case_id=uuid4(),
        attempt_id=uuid4(),
        baseline=snapshot.identity,
        application_paths=(site.path,),
    )
    return repository, scope


def _read_draft(snapshot, draft, root):
    path = root / draft.site.path
    original = next(blob.content for blob in snapshot.files if blob.path == draft.site.path)
    path.parent.mkdir(parents=True)
    path.write_bytes(original)
    subprocess.run(
        ["git", "apply", "--no-index", "--whitespace=nowarn", "-"],
        cwd=root,
        env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        input=draft.delta.patch,
        check=True,
        timeout=10,
    )
    return path.read_bytes()


def test_missing_qualified_tool_stops_before_candidate_staging(
    snapshot_factory, tmp_path, monkeypatch
):
    snapshot = snapshot_factory(**_sqlalchemy_sources())
    prepared = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    request, _ = prepared
    root = tmp_path / "store"
    repository, scope = _store(root, snapshot, request, cause.site)
    before = sorted(root.iterdir())
    staging = Mock(side_effect=AssertionError("candidate staging was reached"))
    monkeypatch.setattr(repository, "staged_source_edit", staging)
    monkeypatch.delitem(sys.modules, "infrastructure.blue.sql_value_binding", raising=False)
    monkeypatch.setitem(sys.modules, "libcst", None)

    with pytest.raises(CandidateDenied, match="qualified_libcst_unavailable"):
        _generate(snapshot, prepared, cause.site, repository, scope)
    staging.assert_not_called()
    assert sorted(root.iterdir()) == before


def test_supplied_binding_spec_is_rendered_and_bound_to_the_runtime_export(
    snapshot_factory, tmp_path
):
    snapshot = snapshot_factory(**_sqlalchemy_sources())
    prepared = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    report = _analyze(snapshot, prepared, authorize=lambda *_: None)
    [cause] = report.root_causes
    request, [finding] = prepared
    repository, scope = _store(tmp_path / "store", snapshot, request, cause.site)
    scope = scope.model_copy(update={"generated_paths": (OFFLINE_REGRESSION_PATH,)})
    spec = SQLAlchemyBindingRegressionSpec(
        template="sqlalchemy-driver-binding-v1",
        analysis_sha256=report.output_sha256,
        site=cause.site,
        expected_values=("Evaluation label", "Evaluation digest"),
    )
    with (
        stage_candidate(
            snapshot,
            request,
            cause.site,
            repository,
            scope,
            read_confirmed=lambda *_: finding,
            authorize_analysis=lambda *_: None,
            regression_spec=spec,
        ) as (draft, candidate),
        candidate_source_mount(candidate, draft.delta) as mount,
    ):
        artifact = (Path(mount["source"]) / OFFLINE_REGRESSION_PATH).read_bytes()
    assert (
        _generate(snapshot, prepared, cause.site, repository, scope, regression_spec=spec) == draft
    )
    [binding] = draft.delta.generated_tests
    assert binding.sha256 == sha256(artifact).hexdigest()
    assert report.output_sha256.encode() in artifact
    assert sha256(spec.model_dump_json().encode()).hexdigest().encode() in artifact
    assert b"sqlalchemy-driver-binding-v1" in artifact
    check_binding = _fixture_callable(artifact, "check_binding", {})
    expected = {"mars_value_1": "Evaluation label", "mars_value_2": "Evaluation digest"}
    check_binding(text(SQLALCHEMY_LOOKUP), expected)
    with pytest.raises(AssertionError, match="expected separate named values"):
        check_binding(text(SQLALCHEMY_LOOKUP), None)
    with pytest.raises(AssertionError, match="expected separate named values"):
        check_binding(text(SQLALCHEMY_LOOKUP), dict.fromkeys(expected, "Other value"))
    with pytest.raises(AssertionError, match="expected separate named values"):
        check_binding(text(SQLALCHEMY_LOOKUP).bindparams(**expected), expected)


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("receipt", "regression_evidence_binding_mismatch"),
        ("confirmation", "regression_evidence_binding_mismatch"),
        ("site", "regression_evidence_binding_mismatch"),
        ("version", "regression_spec_unsupported"),
        ("invalid_value", "regression_spec_unsupported"),
        ("same_values", "regression_spec_unsupported"),
        ("fixture_conflict", "regression_spec_unsupported"),
    ],
)
def test_supplied_binding_spec_denies_invalid_inputs_before_staging(
    snapshot_factory, tmp_path, change, reason
):
    snapshot = snapshot_factory(**_sqlalchemy_sources())
    request, [finding] = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    report = _analyze(snapshot, (request, [finding]), authorize=lambda *_: None)
    [cause] = report.root_causes
    root = tmp_path / "store"
    repository, scope = _store(root, snapshot, request, cause.site)
    scope = scope.model_copy(update={"generated_paths": (OFFLINE_REGRESSION_PATH,)})
    spec = SQLAlchemyBindingRegressionSpec(
        template="sqlalchemy-driver-binding-v1",
        analysis_sha256=report.output_sha256,
        site=cause.site,
        expected_values=("Evaluation label", "Evaluation digest"),
    )
    if change == "receipt":
        finding = finding.model_copy(update={"receipt_id": "replacement-receipt"})
    elif change == "confirmation":
        finding = finding.model_copy(update={"confirmation_id": uuid4()})
    elif change == "site":
        spec = spec.model_copy(update={"site": cause.site.model_copy(update={"function": "other"})})
    elif change == "version":
        spec = spec.model_copy(update={"template": "different-template"})
    elif change == "invalid_value":
        spec = spec.model_copy(update={"expected_values": ("line\nbreak", "Evaluation digest")})
    elif change == "same_values":
        spec = spec.model_copy(update={"expected_values": ("Evaluation label", "Evaluation label")})

    with pytest.raises(CandidateDenied, match=reason):
        _generate(
            snapshot,
            (request, [finding]),
            cause.site,
            repository,
            scope,
            regression_spec=spec,
            include_offline_regression=change == "fixture_conflict",
        )
    assert not list(root.iterdir())


def test_offline_sqlalchemy_regression_is_bound_to_the_draft(snapshot_factory, tmp_path):
    sources = _sqlalchemy_sources("models", "/items")
    snapshot = snapshot_factory(**sources)
    prepared = _request(snapshot, ("confirmed", "POST", "/audit/items", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)
    scope = scope.model_copy(update={"generated_paths": (OFFLINE_REGRESSION_PATH,)})

    def generate(evidence):
        return _generate(
            snapshot, evidence, cause.site, repository, scope, include_offline_regression=True
        )

    draft = generate(prepared)
    assert generate(prepared) == draft
    readback = tmp_path / "readback"
    candidate_source = _read_draft(snapshot, draft, readback)
    artifact = (readback / OFFLINE_REGRESSION_PATH).read_bytes()
    [binding] = draft.delta.generated_tests
    assert binding.path == OFFLINE_REGRESSION_PATH
    assert binding.sha256 == sha256(artifact).hexdigest()
    assert b"confirmed" not in artifact and b"/audit/items" not in artifact

    request, findings = prepared
    changed = generate((request, [findings[0].model_copy(update={"receipt_id": "other"})]))
    assert changed.delta.generated_tests != draft.delta.generated_tests
    assert changed.delta.tree != draft.delta.tree
    assert changed.delta.patch_sha256 != draft.delta.patch_sha256

    check_binding = _fixture_callable(artifact, "check_binding", {})
    parameters = {"mars_value_1": "B18 fixture label", "mars_value_2": "B18 fixture digest"}
    check_binding(text(SQLALCHEMY_LOOKUP), parameters)
    with pytest.raises(AssertionError):
        check_binding(
            text(SQLALCHEMY_LOOKUP),
            {"mars_value_1": "B18 fixture digest", "mars_value_2": "B18 fixture label"},
        )

    def observe(statement, bindings=None):
        check_binding(statement, bindings)
        return SimpleNamespace(mappings=lambda: SimpleNamespace(first=lambda: {"result": "ok"}))

    fixture_globals = {
        "Inputs": SimpleNamespace,
        "Session": Session,
        "Depends": lambda _: None,
        "get_session": None,
        "text": text,
        "hash_demo_password": lambda _: "B18 fixture digest",
    }
    payload = SimpleNamespace(key="B18 fixture label", secondary="ordinary")
    driver = SimpleNamespace(execute=observe)
    baseline = _fixture_callable(sources[cause.site.path], "lookup", fixture_globals)
    with pytest.raises(AssertionError, match="expected separate named values"):
        baseline(payload, driver)
    assert _fixture_callable(candidate_source, "lookup", fixture_globals)(payload, driver) == {
        "result": "ok"
    }


@pytest.mark.parametrize(
    ("failure", "reason"),
    [
        ("missing_evidence", "fresh_baseline_confirmation_required"),
        ("wrong_scope", "analysis_evidence_binding_mismatch"),
        ("missing_path", "unauthorized_candidate_change"),
        ("revoked", "fixture_revoked"),
        ("linked_path", "generated_test_path_unavailable"),
        ("changed_bytes", "generated_test_identity_mismatch"),
    ],
)
def test_offline_sqlalchemy_regression_denies_invalid_authority(
    snapshot_factory, tmp_path, failure, reason
):
    snapshot = snapshot_factory(**_sqlalchemy_sources())
    prepared = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    root = tmp_path / "store"
    _, scope = _store(root, snapshot, prepared[0], cause.site)
    if failure != "missing_path":
        scope = scope.model_copy(update={"generated_paths": (OFFLINE_REGRESSION_PATH,)})
    request, findings = prepared
    if failure == "missing_evidence":
        findings = ()
    elif failure == "wrong_scope":
        findings = (findings[0].model_copy(update={"scope_id": uuid4()}),)
    protected = tmp_path / "protected"
    protected.mkdir()
    protected_file = protected / Path(OFFLINE_REGRESSION_PATH).name
    protected_file.write_bytes(b"independent expectations")

    def authorize(operation, *_):
        branches = tuple(root.glob("blue-branch-*"))
        if operation == "validate_delta" and branches and failure == "changed_bytes":
            (branches[0] / "source" / OFFLINE_REGRESSION_PATH).write_bytes(b"# substituted\n")
        if operation != "stage_generated_test" or not branches:
            return
        if failure == "revoked":
            raise CandidateDenied("fixture_revoked")
        if failure == "linked_path":
            (branches[0] / "source" / "generated_tests").symlink_to(
                protected, target_is_directory=True
            )

    repository = CandidateRepository(root, authorize=authorize)
    with pytest.raises(RuntimeError, match=reason):
        _generate(
            snapshot,
            (request, findings),
            cause.site,
            repository,
            scope,
            include_offline_regression=True,
        )
    if failure in {"missing_evidence", "wrong_scope", "missing_path"}:
        assert not (root / "target.git").exists()
    assert not tuple(root.glob("blue-branch-*"))
    assert list(protected.iterdir()) == [protected_file]
    assert protected_file.read_bytes() == b"independent expectations"


def _fixture_callable(source, name, namespace):
    function = next(
        node
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.FunctionDef) and node.name == name
    )
    function.decorator_list = []
    module = ast.Module(body=[function], type_ignores=[])
    # Compile one synthetic callable and leave module-level statements unexecuted.
    compiled = compile(module, "<binding-fixture>", "exec")
    code = next(item for item in compiled.co_consts if isinstance(item, CodeType))
    return FunctionType(code, namespace)


@pytest.mark.parametrize("sqlalchemy", [False, True])
def test_generates_repeatable_scoped_binding_draft(snapshot_factory, tmp_path, sqlalchemy):
    if sqlalchemy:
        sources = _sqlalchemy_sources("models", "/items")
        method, route, value = "POST", "/audit/items", "key"
    else:
        sources = {f"{APP}/database.py": _route_source()}
        method, route, value = "GET", "/notes", "key"
    snapshot = snapshot_factory(**sources)
    prepared = _request(snapshot, ("confirmed", method, route, value))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)

    draft = _generate(snapshot, prepared, cause.site, repository, scope)
    repeated = _generate(snapshot, prepared, cause.site, repository, scope)

    assert draft == repeated
    assert draft.site == cause.site
    assert draft.delta.paths == (cause.site.path,)
    assert draft.delta.tree != draft.delta.base_tree
    if sqlalchemy:
        assert draft.strategy == "sqlalchemy-text-value-binding-v1"
        assert b'{"mars_value_1": payload.key, "mars_value_2": secondary}' in draft.delta.patch
        assert b"WHERE label = :mars_value_1 " in draft.delta.patch
    else:
        assert draft.strategy == "sqlite-value-binding-v1"
        assert (
            b'db.execute("SELECT payload FROM notes WHERE label = ?", (key,))' in draft.delta.patch
        )
    assert not any(
        Path(path).name.startswith("blue-branch-") for path in (tmp_path / "store").iterdir()
    )


def test_sqlite_binding_preserves_cursor_and_matches_legitimate_values(snapshot_factory, tmp_path):
    path = f"{APP}/database.py"
    fixture = _route_source(function="find_note").replace(
        "'{key}'\")", "'{key}'\")  # preserve trailing comment"
    )
    snapshot = snapshot_factory(**{path: fixture})
    prepared = _request(snapshot, ("lookup", "GET", "/notes", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)
    draft = _generate(snapshot, prepared, cause.site, repository, scope)
    source = _read_draft(snapshot, draft, tmp_path / "readback")
    assert b"# preserve trailing comment" in source
    lookup = _fixture_callable(source, "find_note", {"sqlite3": sqlite3})
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.execute("CREATE TABLE notes(label TEXT, payload TEXT)")
        connection.executemany(
            "INSERT INTO notes VALUES (?, ?)",
            [
                ("Ordinary", "second"),
                ("O'Neil", "first"),
                ("Málaga", "third"),
            ],
        )
        for key, expected in (
            ("O'Neil", ("first",)),
            ("Ordinary", ("second",)),
            ("Málaga", ("third",)),
            ("missing", None),
        ):
            execute = _binding_template(connection.execute, SQLITE_LOOKUP, (key,))
            cursor = lookup(SimpleNamespace(execute=execute), key)
            execute.assert_called_once()
            assert isinstance(cursor, sqlite3.Cursor)
            assert cursor.fetchone() == expected


def test_sqlalchemy_binding_preserves_mapping_and_split_query_comments(snapshot_factory, tmp_path):
    path = f"{APP}/scenario_routes.py"
    sources = _sqlalchemy_sources()
    before = sources[path].index('            "SELECT')
    end = sources[path].index("        )", before)
    sources[path] = (
        sources[path][:before]
        + """            "SELECT result FROM samples "
            "WHERE label = '"  # retain split literal note
            f"{payload.key}"
            "' AND digest = '"
            f"{secondary}"
            "' LIMIT 1"
"""
        + sources[path][end:]
    )
    snapshot = snapshot_factory(**sources)
    prepared = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)
    draft = _generate(snapshot, prepared, cause.site, repository, scope)
    source = _read_draft(snapshot, draft, tmp_path / "readback")
    assert b"# retain split literal note" in source

    def digest(value):
        return sha256(b"qualification" + value.encode()).hexdigest()

    lookup = _fixture_callable(
        source,
        "lookup",
        {
            "Inputs": SimpleNamespace,
            "Session": Session,
            "Depends": lambda _: None,
            "get_session": None,
            "text": text,
            "hash_demo_password": digest,
        },
    )
    with closing(create_engine("sqlite://").connect()) as connection:
        connection.execute(text("CREATE TABLE samples(label TEXT, digest TEXT, result TEXT)"))
        connection.execute(
            text("INSERT INTO samples VALUES (:label, :digest, :result)"),
            [
                {"label": "O'Neil", "digest": digest("normal value"), "result": "matched"},
                {"label": "Ordinary", "digest": digest("normal value"), "result": "second"},
                {"label": "Málaga", "digest": digest("normal value"), "result": "third"},
            ],
        )
        with Session(bind=connection) as session:
            for key, secondary, expected in (
                ("O'Neil", "normal value", {"result": "matched"}),
                ("Ordinary", "normal value", {"result": "second"}),
                ("Málaga", "normal value", {"result": "third"}),
                ("O'Neil", "other value", None),
                ("missing", "normal value", None),
            ):
                execute = _binding_template(
                    session.execute,
                    SQLALCHEMY_LOOKUP,
                    {"mars_value_1": key, "mars_value_2": digest(secondary)},
                )
                result = lookup(
                    SimpleNamespace(key=key, secondary=secondary), SimpleNamespace(execute=execute)
                )
                execute.assert_called_once()
                assert (dict(result) if result is not None else None) == expected


@pytest.mark.parametrize(
    "kind",
    [
        "already_bound",
        "ambiguous",
        "stale_site",
        "query_reused",
        "query_reflected",
        "query_frame",
        "wrong_scope",
    ],
)
def test_ineligible_draft_creates_no_candidate_workspace(snapshot_factory, tmp_path, kind):
    sources = _sqlalchemy_sources()
    path = f"{APP}/scenario_routes.py"
    if kind == "already_bound":
        sources[path] = sources[path].replace("text(statement)", "text(statement).bindparams()")
    elif kind == "ambiguous":
        sources[path] = sources[path].replace(
            "    return router",
            "    @router.post('/lookup')\n    def duplicate():\n        return None\n    return router",
        )
    elif kind == "query_reused":
        sources[path] = sources[path].replace("return row", "return row, statement")
    elif kind == "query_reflected":
        sources[path] = sources[path].replace("return row", "return row, locals()['statement']")
    elif kind == "query_frame":
        sources[path] = sources[path].replace(
            "return row", "return row, inspect.currentframe().f_locals['statement']"
        )
    snapshot = snapshot_factory(**sources)
    prepared = _request(snapshot, ("lookup", "POST", "/audit/lookup", "key"))
    report = _analyze(snapshot, prepared, authorize=lambda *_: None)
    if report.root_causes:
        [cause] = report.root_causes
        site = cause.site
    else:
        site = SourceSite(
            path=path,
            function="lookup",
            start_line=12,
            end_line=18,
            file_sha256=sha256(sources[path].encode()).hexdigest(),
        )
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], site)
    expected = "remediation_site_unresolved"
    if kind == "stale_site":
        site = site.model_copy(update={"file_sha256": "0" * 64})
    elif kind in {"query_reused", "query_reflected", "query_frame"}:
        expected = "remediation_query_escapes_site"
    elif kind == "wrong_scope":
        scope = scope.model_copy(update={"session_id": uuid4()})
        expected = "remediation_scope_mismatch"
    with pytest.raises(CandidateDenied, match=expected):
        _generate(snapshot, prepared, site, repository, scope)
    assert not list((tmp_path / "store").iterdir())


def test_pinned_store_draft_edits_only_query_and_bound_execution(tmp_path):
    snapshot = pinned_store_snapshot()
    prepared = _request(snapshot, ("lookup", "POST", "/scenarios/sql-injection/login", "username"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)
    draft = _generate(snapshot, prepared, cause.site, repository, scope)
    rewritten = _read_draft(snapshot, draft, tmp_path / "readback")
    original = next(blob.content for blob in snapshot.files if blob.path == cause.site.path)
    assert (
        rewritten.splitlines()[: cause.site.start_line - 1]
        == original.splitlines()[: cause.site.start_line - 1]
    )
    assert (
        rewritten.splitlines()[cause.site.end_line :]
        == original.splitlines()[cause.site.end_line :]
    )
    assert draft.delta.paths == (cause.site.path,)
    assert (draft.delta.insertions, draft.delta.deletions) == (3, 3)
    assert b'{"mars_value_1": payload.username, "mars_value_2": password_hash}' in rewritten


def test_supports_inline_sqlite_helper_without_reformatting(snapshot_factory, tmp_path):
    path = f"{APP}/database.py"
    snapshot = snapshot_factory(
        **{path: _route_source().replace("key):\n    return db.execute", "key): return db.execute")}
    )
    prepared = _request(snapshot, ("lookup", "GET", "/notes", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    repository, scope = _store(tmp_path / "store", snapshot, prepared[0], cause.site)
    draft = _generate(snapshot, prepared, cause.site, repository, scope)
    rewritten = _read_draft(snapshot, draft, tmp_path / "readback")
    assert b"key): return db.execute(" in rewritten
    assert (draft.delta.insertions, draft.delta.deletions) == (1, 1)


def test_scoped_writer_rejects_replaced_worktree_entry(snapshot_factory, tmp_path):
    path = f"{APP}/database.py"
    snapshot = snapshot_factory(**{path: _route_source()})
    prepared = _request(snapshot, ("lookup", "GET", "/notes", "key"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    root = tmp_path / "store"
    _, scope = _store(root, snapshot, prepared[0], cause.site)
    external = tmp_path / "protected.py"
    external.write_bytes(b"# protected fixture\n")

    def authorize(operation, _scope, storage):
        branches = list(storage.glob("blue-branch-*"))
        if operation == "stage_source_edit" and branches:
            [branch] = branches
            source = branch / "source" / path
            source.unlink()
            source.symlink_to(external)

    repository = CandidateRepository(root, authorize=authorize)
    with pytest.raises(CandidateDenied, match="candidate_edit_source_unavailable"):
        _generate(snapshot, prepared, cause.site, repository, scope)
    assert external.read_bytes() == b"# protected fixture\n"
    assert not list(root.glob("blue-branch-*"))


@pytest.fixture
def staged_store_draft(tmp_path):
    snapshot = pinned_store_snapshot()
    prepared = _request(snapshot, ("lookup", "POST", "/scenarios/sql-injection/login", "username"))
    [cause] = _analyze(snapshot, prepared, authorize=lambda *_: None).root_causes
    request, (finding,) = prepared
    repository, scope = _store(tmp_path / "store", snapshot, request, cause.site)
    scope = scope.model_copy(update={"generated_paths": (OFFLINE_REGRESSION_PATH,)})
    with stage_candidate(
        snapshot,
        request,
        cause.site,
        repository,
        scope,
        read_confirmed=lambda session, key: (
            finding if (session, key) == (request.scope_id, finding.finding_id) else None
        ),
        authorize_analysis=lambda *_: None,
        include_offline_regression=True,
    ) as (draft, candidate):
        yield draft, candidate


def test_staged_store_draft_can_be_handed_off_with_generated_test(staged_store_draft):
    draft, candidate = staged_store_draft
    with candidate_source_mount(candidate, draft.delta) as mount:
        source = Path(mount["source"])
        assert draft.delta.paths == (draft.site.path, OFFLINE_REGRESSION_PATH)
        [test] = draft.delta.generated_tests
        assert sha256((source / test.path).read_bytes()).hexdigest() == test.sha256
    assert not source.exists()
