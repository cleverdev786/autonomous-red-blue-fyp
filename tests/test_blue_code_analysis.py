from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

import pytest

from agents.blue.code_analysis import analyze_source
from agents.blue.contracts import AnalysisRequest, ConfirmedRouteFinding, Route
from schemas.common import VulnerabilityClass
from services.blue.source_snapshot import (
    SnapshotBlocked,
    SourceBlob,
    SourceSnapshot,
    import_source_snapshot,
)
from tests.test_blue_source_snapshot import APP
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
