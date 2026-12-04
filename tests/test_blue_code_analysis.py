from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from subprocess import CalledProcessError, check_output
from uuid import uuid4

import pytest

from agents.blue.code_analysis import analyze_source
from agents.blue.contracts import AnalysisRequest, ConfirmedRouteFinding, Route
from schemas.common import VulnerabilityClass
from services.blue.source_snapshot import (
    BaselineIdentity,
    SnapshotBlocked,
    SourceBlob,
    SourceSnapshot,
    import_source_snapshot,
)
from tests.test_blue_source_snapshot import APP, SOURCE
from tests.test_blue_source_snapshot import baseline as baseline  # noqa: PLC0414


def _route_source(method="get", path="/notes", function="lookup", expression=None):
    query = """db.execute(f"SELECT payload FROM notes WHERE label = '{key}'")"""
    return (
        "import sqlite3\n"
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n\n"
        f"def {function}(db: sqlite3.Connection, key):\n"
        f"    return {expression or query}\n\n"
        f"@app.{method}({path!r})\n"
        "def serve(key: str):\n"
        '    with sqlite3.connect("inventory.db") as db:\n'
        f"        return {function}(db, key).fetchone()\n"
    )


@pytest.fixture
def snapshot_factory(baseline):
    checkout, binding = baseline
    original = import_source_snapshot(checkout, binding, lambda: binding, authorize=lambda *_: None)

    def make(**sources):
        files = tuple(
            SourceBlob(blob.path, sources[blob.path].encode()) if blob.path in sources else blob
            for blob in original.files
        )
        snapshot = SourceSnapshot(original.identity, files, checkout)
        return replace(
            snapshot,
            identity=replace(
                snapshot.identity, source_sha256=sha256(snapshot.manifest()).hexdigest()
            ),
        )

    return make


def _request(snapshot, *rows):
    scope = uuid4()
    findings = tuple(
        ConfirmedRouteFinding(
            scope_id=scope,
            baseline=snapshot.identity,
            status="confirmed",
            finding_id=finding_id,
            receipt_id=f"receipt-{finding_id}",
            confirmation_id=uuid4(),
            family=VulnerabilityClass.SQL_INJECTION,
            route=Route(method=method, path=path, input_name=parameter),
        )
        for finding_id, method, path, parameter in rows
    )
    request = AnalysisRequest(
        scope_id=scope,
        operation_id="analyze-1",
        finding_ids=tuple(finding.finding_id for finding in findings),
    )
    return request, findings


def _analyze(snapshot, prepared, *, authorize):
    request, findings = prepared
    keyed = dict(zip(request.finding_ids, findings, strict=True))
    return analyze_source(
        snapshot,
        request,
        read_confirmed=lambda scope, finding: (
            keyed.get(finding) if scope == request.scope_id else None
        ),
        authorize=authorize,
    )


def test_localizes_and_groups_only_findings_for_the_same_evidence_backed_site(snapshot_factory):
    path = f"{APP}/main.py"
    snapshot = snapshot_factory(**{path: _route_source()})
    request = _request(snapshot, ("f1", "GET", "/notes", "key"), ("f2", "GET", "/notes", "key"))
    admissions = []

    report = _analyze(snapshot, request, authorize=lambda *args: admissions.append(args))

    assert report.status == "succeeded"
    [cause] = report.root_causes
    assert (cause.site.path, cause.site.function, cause.site.start_line, cause.site.end_line) == (
        path,
        "lookup",
        6,
        6,
    )
    assert {item.finding_id for item in cause.evidence} == {"f1", "f2"}
    assert report.baseline == snapshot.identity
    assert admissions and set(admissions) == {(request[0].scope_id, snapshot.identity)}
    assert (
        report.output_sha256 == _analyze(snapshot, request, authorize=lambda *_: None).output_sha256
    )


def test_alternate_location_and_distinct_routes_stay_separate(snapshot_factory):
    other = f"{APP}/database.py"
    alternate_source = _route_source(
        method="post",
        path="/tags",
        function="find_tag",
        expression="""conn.execute(f"SELECT title FROM tags WHERE name = '{label}'")""",
    ).replace("db: sqlite3.Connection, key", "conn: sqlite3.Connection, label")
    snapshot = snapshot_factory(
        **{
            f"{APP}/main.py": _route_source(),
            other: "\n\n" + alternate_source,
        }
    )
    request = _request(snapshot, ("f1", "GET", "/notes", "key"), ("f2", "POST", "/tags", "key"))
    report = _analyze(snapshot, request, authorize=lambda *_: None)
    assert report.status == "succeeded"
    assert len(report.root_causes) == 2
    [alternate] = [cause for cause in report.root_causes if cause.site.path == other]
    assert (alternate.site.function, alternate.site.start_line) == ("find_tag", 8)
    assert alternate.evidence[0].finding_id == "f2"


@pytest.mark.parametrize(
    "expression",
    [
        'db.execute("SELECT payload FROM notes WHERE label = ?", (key,))',
        "db.execute(key)",
        'db.execute(f"SELECT payload FROM {key}")',
    ],
)
def test_bound_query_and_unsupported_sql_stay_unresolved(snapshot_factory, expression):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source(expression=expression)})
    report = _analyze(
        snapshot, _request(snapshot, ("f1", "GET", "/notes", "key")), authorize=lambda *_: None
    )
    assert report.status == "inconclusive"
    assert not report.root_causes
    assert report.unresolved[0].reason == "unsupported_sql_form"


def test_ambiguous_routes_remain_unresolved_even_with_a_qualifying_site(snapshot_factory):
    snapshot = snapshot_factory(
        **{
            f"{APP}/main.py": _route_source(),
            f"{APP}/scenario_routes.py": _route_source(expression="db.execute(key)"),
        }
    )
    report = _analyze(
        snapshot, _request(snapshot, ("f1", "GET", "/notes", "key")), authorize=lambda *_: None
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == "ambiguous_route"


@pytest.mark.parametrize(
    ("method", "path", "input_name", "reason"),
    [
        ("POST", "/notes", "key", "route_unresolved"),
        ("GET", "/other", "key", "route_unresolved"),
        ("GET", "/notes", "other", "route_input_mismatch"),
    ],
)
def test_operational_route_and_input_must_both_match(
    snapshot_factory, method, path, input_name, reason
):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source()})
    report = _analyze(
        snapshot, _request(snapshot, ("f1", method, path, input_name)), authorize=lambda *_: None
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == reason


def test_ground_truth_checkout_and_source_comments_cannot_supply_locations(
    snapshot_factory, monkeypatch
):
    snapshot = snapshot_factory(**{f"{APP}/main.py": '"""Claim: /notes at main.py:999"""\n'})
    oracle = snapshot.origin_checkout / "verification/oracle.py"
    oracle.write_text(_route_source(), encoding="utf-8")

    def reject_file_io(*_args, **_kwargs):
        pytest.fail("analysis must use snapshot bytes only")

    monkeypatch.setattr(Path, "open", reject_file_io)
    report = _analyze(
        snapshot, _request(snapshot, ("f1", "GET", "/notes", "key")), authorize=lambda *_: None
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == "route_unresolved"


@pytest.mark.parametrize("change", ["scope", "runtime", "finding_id", "status"])
def test_wrong_scope_or_runtime_evidence_blocks_the_batch(snapshot_factory, change):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source()})
    request = _request(snapshot, ("f1", "GET", "/notes", "key"))
    analysis, (finding,) = request
    changes = {
        "scope": {"scope_id": uuid4()},
        "runtime": {"baseline": replace(finding.baseline, container_id="a" * 64)},
        "finding_id": {"finding_id": "wrong"},
        "status": {"status": "unconfirmed"},
    }
    broken = finding.model_copy(update=changes[change])
    with pytest.raises(SnapshotBlocked, match="analysis_evidence_binding_mismatch"):
        _analyze(
            snapshot,
            (analysis, (broken,)),
            authorize=lambda *_: None,
        )


def test_authorization_is_rechecked_before_analysis_results_are_released(snapshot_factory):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source()})
    request = _request(snapshot, ("f1", "GET", "/notes", "key"))
    calls = 0

    def authorize(*_):
        nonlocal calls
        calls += 1
        if calls > 1:
            raise SnapshotBlocked("scope_revoked")

    with pytest.raises(SnapshotBlocked, match="scope_revoked"):
        _analyze(snapshot, request, authorize=authorize)


@pytest.mark.parametrize("contents", ["def unfinished(", "#" * (128 * 1024 + 1)])
def test_unscannable_source_does_not_release_partial_candidates(snapshot_factory, contents):
    snapshot = snapshot_factory(
        **{
            f"{APP}/main.py": _route_source(),
            f"{APP}/scenario_routes.py": contents,
        }
    )
    report = _analyze(
        snapshot, _request(snapshot, ("f1", "GET", "/notes", "key")), authorize=lambda *_: None
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == "source_unscannable"


def test_other_vulnerability_families_remain_unresolved(snapshot_factory):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source()})
    request = _request(snapshot, ("f1", "GET", "/notes", "key"))
    analysis, (finding,) = request
    request = (analysis, (finding.model_copy(update={"family": VulnerabilityClass.XSS}),))
    report = _analyze(snapshot, request, authorize=lambda *_: None)
    assert not report.root_causes
    assert report.unresolved[0].reason == "unsupported_family"


def test_unknown_finding_needs_fresh_confirmation_before_source_is_scanned(snapshot_factory):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source()})
    request = AnalysisRequest(scope_id=uuid4(), operation_id="analysis", finding_ids=("missing",))
    with pytest.raises(SnapshotBlocked, match="fresh_baseline_confirmation_required"):
        analyze_source(snapshot, request, read_confirmed=lambda *_: None, authorize=lambda *_: None)


@pytest.mark.parametrize(
    "additional_source",
    [
        "\napp.add_api_route('/notes', serve)\n",
        "\n@app.get('/{name}')\ndef fallback(name):\n    return name\n",
        "\ndef configure():\n    global sqlite3\n",
        "\nfor sqlite3 in ():  # shadowed driver\n    pass\n",
    ],
)
def test_dynamic_dispatch_or_ambiguous_bindings_cannot_authorize_a_location(
    snapshot_factory, additional_source
):
    snapshot = snapshot_factory(**{f"{APP}/main.py": _route_source() + additional_source})
    report = _analyze(
        snapshot, _request(snapshot, ("f1", "GET", "/notes", "key")), authorize=lambda *_: None
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == "unsupported_sql_form"


def _sqlalchemy_sources(router_file="scenario_routes", route="/lookup"):
    return {
        f"{APP}/main.py": f"""from fastapi import FastAPI
from sqlalchemy import create_engine
from .{router_file} import make_routes
from .database import factory_for

def make_app():
    app = FastAPI()
    engine = create_engine("sqlite://")
    session_factory = factory_for(engine)
    def dependency():
        connection = session_factory()
        try:
            yield connection
        finally:
            connection.close()
    app.include_router(make_routes(get_session=dependency))
    return app

app = make_app()
""",
        f"{APP}/database.py": """from sqlalchemy.orm import sessionmaker

def factory_for(engine):
    return sessionmaker(bind=engine)
""",
        f"{APP}/api_schemas.py": """from pydantic import BaseModel

class Inputs(BaseModel):
    key: str
    secondary: str
""",
        f"{APP}/security.py": """import hashlib
_DEMO_NAMESPACE = b"qualification"

def hash_demo_password(value: str) -> str:
    return hashlib.sha256(_DEMO_NAMESPACE + value.encode("utf-8")).hexdigest()
""",
        f"{APP}/{router_file}.py": f"""from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session
from .api_schemas import Inputs
from .security import hash_demo_password

def make_routes(*, get_session):
    router = APIRouter(prefix="/audit")
    @router.post({route!r})
    def lookup(payload: Inputs, database: Session = Depends(get_session)):
        secondary = hash_demo_password(payload.secondary)
        statement = (
            "SELECT result FROM samples "
            f"WHERE label = '{{payload.key}}' "
            f"AND digest = '{{secondary}}' "
            "LIMIT 1"
        )
        row = database.execute(text(statement)).mappings().first()
        return row
    return router
""",
    }


@pytest.mark.parametrize(
    ("router_file", "route"),
    [
        ("scenario_routes", "/lookup"),
        ("models", "/other"),
    ],
)
def test_localizes_mounted_sqlalchemy_lookup(snapshot_factory, router_file, route):
    snapshot = snapshot_factory(**_sqlalchemy_sources(router_file, route))
    path = "/audit" + route
    report = _analyze(
        snapshot,
        _request(
            snapshot,
            ("first", "POST", path, "key"),
            ("second", "POST", path, "secondary"),
        ),
        authorize=lambda *_: None,
    )
    assert report.status == "succeeded"
    [cause] = report.root_causes
    assert cause.site.path == f"{APP}/{router_file}.py"
    assert (cause.site.function, cause.site.start_line, cause.site.end_line) == ("lookup", 12, 18)
    assert cause.cause == "sqlalchemy_text_interpolates_input"
    assert cause.strategy is None
    assert [item.finding_id for item in cause.evidence] == ["first", "second"]


@pytest.mark.parametrize(
    ("module", "old", "replacement"),
    [
        ("scenario_routes", "text(statement)", "text(statement).bindparams()"),
        ("scenario_routes", "WHERE label = '{payload.key}'", "WHERE label = :key"),
        ("scenario_routes", "payload.key", "payload.unverified"),
        ("scenario_routes", "database.execute", "other.execute"),
        ("scenario_routes", 'prefix="/audit"', "prefix=settings.prefix"),
        (
            "scenario_routes",
            "    return router",
            "    router.mount('/lookup', other)\n    return router",
        ),
        (
            "scenario_routes",
            "    return router",
            "    @router.post('/lookup')\n    def duplicate():\n        return None\n    return router",
        ),
        ("main", "    return app", "    app.mount('/audit', other)\n    return app"),
        ("main", "    return app", "    app.include_router(second_router)\n    return app"),
        ("main", "get_session=dependency", "get_session=unknown_provider"),
        ("database", "sessionmaker(bind=engine)", "sessionmaker(bind=engine, class_=Unknown)"),
        ("security", 'value.encode("utf-8")', "constant"),
        ("api_schemas", "key: str", "key: str = Field(alias='external')"),
        ("main", "FastAPI()", "FastAPI(dependencies=[custom_dependency])"),
        (
            "scenario_routes",
            "@router.post('/lookup')",
            "@router.post('/lookup', response_model=dynamic_response())",
        ),
        ("security", 'b"qualification"', "123"),
        (
            "main",
            "    app.include_router",
            "    if alternate:\n        return app\n    app.include_router",
        ),
        ("scenario_routes", "    return router", "    return router\n\ntext = replacement"),
        (
            "scenario_routes",
            "    return router",
            "    return router\n\nhash_demo_password = replacement",
        ),
        (
            "scenario_routes",
            "    return router",
            "    def lookup():\n        return None\n    return router",
        ),
    ],
)
def test_sqlalchemy_variants_stay_unresolved(snapshot_factory, module, old, replacement):
    sources = _sqlalchemy_sources()
    path = f"{APP}/{module}.py"
    assert old in sources[path]
    sources[path] = sources[path].replace(old, replacement, 1)
    snapshot = snapshot_factory(**sources)
    report = _analyze(
        snapshot,
        _request(snapshot, ("f1", "POST", "/audit/lookup", "key")),
        authorize=lambda *_: None,
    )
    assert report.status == "inconclusive"
    assert not report.root_causes


def test_sqlalchemy_evidence_must_name_a_qualified_input(snapshot_factory):
    snapshot = snapshot_factory(**_sqlalchemy_sources())
    report = _analyze(
        snapshot,
        _request(snapshot, ("f1", "POST", "/audit/lookup", "other")),
        authorize=lambda *_: None,
    )
    assert report.unresolved[0].reason == "route_input_mismatch"
    assert not report.root_causes


def test_sqlalchemy_parameter_binding_remains_unresolved(snapshot_factory):
    sources = _sqlalchemy_sources()
    path = f"{APP}/scenario_routes.py"
    start = sources[path].index("        statement = (")
    end = sources[path].index("        return row", start)
    sources[path] = (
        sources[path][:start]
        + """        statement = "SELECT result FROM samples WHERE label = :key AND digest = :digest LIMIT 1"
        row = database.execute(
            text(statement), {"key": payload.key, "digest": secondary}
        ).mappings().first()
"""
        + sources[path][end:]
    )
    snapshot = snapshot_factory(**sources)
    report = _analyze(
        snapshot,
        _request(snapshot, ("f1", "POST", "/audit/lookup", "key")),
        authorize=lambda *_: None,
    )
    assert not report.root_causes
    assert report.unresolved[0].reason == "unsupported_sql_form"


def pinned_store_snapshot():
    checkout = Path(__file__).resolve().parents[1]
    revision = "5d9c5d46f2e72070bdaf0f3ec716d0135fd2895f"

    def git(*args):
        return check_output(
            ["git", "--no-replace-objects", "-C", str(checkout), *args],
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
            timeout=10,
        )

    try:
        tree = git("rev-parse", "--verify", f"{revision}^{{tree}}").decode().strip()
    except CalledProcessError:
        pytest.skip("requires the historical B04 revision in the local Git object store")
    identity = BaselineIdentity(
        "vulnerable-store",
        revision,
        tree,
        "ac7a3d407ebb8917295d5e38a3878c4441917f6dce450d560d0b81a77919721f",
        "a" * 64,
        "sha256:" + "b" * 64,
        "c" * 64,
    )
    return SourceSnapshot(
        identity,
        tuple(SourceBlob(path, git("show", f"{revision}:{path}")) for path in sorted(SOURCE)),
        checkout,
    )


def test_sqlalchemy_localizes_pinned_store_source():
    snapshot = pinned_store_snapshot()
    route = "/scenarios/sql-injection/login"
    report = _analyze(
        snapshot,
        _request(
            snapshot,
            ("pinned-1", "POST", route, "username"),
            ("pinned-2", "POST", route, "password"),
        ),
        authorize=lambda *_: None,
    )
    assert report.status == "succeeded"
    assert report.scanned_files == 15
    [cause] = report.root_causes
    assert (cause.site.path, cause.site.function, cause.site.start_line, cause.site.end_line) == (
        f"{APP}/scenario_routes.py",
        "vulnerable_login",
        46,
        53,
    )
    assert cause.site.file_sha256 == (
        "f8675d5bed857138f49cdf717bd4c696aad7e4e42c5f14cd41b4623b140a6e5d"
    )
    assert cause.cause == "sqlalchemy_text_interpolates_input"
    assert cause.strategy is None
    assert len(cause.evidence) == 2
