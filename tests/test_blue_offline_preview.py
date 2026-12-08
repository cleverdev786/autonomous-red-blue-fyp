import json
import sys
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from dashboard.api.console import create_console_app
from dashboard.api.local_credentials import hash_password


def test_host_generates_three_previews_and_console_reads_exact_bundle(tmp_path, monkeypatch):
    pytest.importorskip("libcst")
    from scripts.blue_offline_preview import build_in_sandbox
    from services.blue.offline_previews import BundleStore, preview_directory

    path = preview_directory(tmp_path)
    store = BundleStore(path)
    bundle = store.publish("alice", build_in_sandbox())
    assert {case.family for case in bundle.cases if case.status == "preview"} == {
        "sqlite",
        "html",
        "path",
    }
    assert all(case.diff and case.diff.startswith("--- a/") for case in bundle.cases)
    assert "escape as" in bundle.cases[1].diff
    assert "is_relative_to" in bundle.cases[2].diff
    file = path / "latest.json"
    before = file.read_bytes()
    app = create_console_app(red_state_db=tmp_path / "red.sqlite3")
    endpoint = "/api/blue/offline-preview"
    detail = f"{endpoint}/{bundle.bundle_id}"
    assert TestClient(app).get(endpoint).status_code == 401

    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv(
        "MARS_LOGIN_PASSWORD_HASH", hash_password("disposable-preview-password", "disposable").hex()
    )
    for owner in ("other", "alice"):
        monkeypatch.setenv("MARS_LOGIN_USERNAME", owner)
        client = TestClient(app)
        assert (
            client.post(
                "/api/auth/login",
                headers={"origin": "http://127.0.0.1:8090"},
                json={
                    "username": owner,
                    "password": "disposable-preview-password",
                },
            ).status_code
            == 200
        )
        if owner == "other":
            assert client.get(detail).status_code == 404
            continue
        latest = client.get(endpoint)
        assert latest.status_code == 200
        assert latest.headers["cache-control"] == "no-store"
        assert (
            latest.json()
            == client.get(detail).json()
            == bundle.model_dump(mode="json", exclude={"owner"})
        )
        assert client.post(detail).status_code == 405
        assert client.get(detail, headers={"origin": "https://example.test"}).status_code == 403
    assert file.read_bytes() == before
    file.write_bytes(before.replace(b"SQLite", b"Other!", 1))
    assert client.get(detail).status_code == 503


def test_qualification_rejects_stale_source_and_reports_unsupported(tmp_path):
    pytest.importorskip("libcst")
    from infrastructure.blue.offline_preview_cases import CASES, analyze_case
    from orchestrator.blue_policy import CandidateDenied
    from services.blue.source_snapshot import SourceBlob

    case = CASES[0]
    unsupported = SourceBlob(case.blob.path, b"# no applicable source\n")
    with pytest.raises(CandidateDenied, match="source_mismatch"):
        analyze_case(case.family, unsupported, case.digest)
    result = analyze_case(case.family, unsupported, sha256(unsupported.content).hexdigest())
    assert result.status == "manual_review"
    assert result.diff is None


def test_read_rejects_checksum_valid_bundle_for_unapproved_source(tmp_path):
    from services.blue.offline_previews import (
        CASE_IDENTITIES,
        BundleStore,
        CasePreview,
        PreviewUnavailable,
    )

    store = BundleStore(tmp_path / "offline")
    cases = tuple(
        CasePreview(
            family=family,
            label=family,
            source_sha256=identity.digest,
            status="manual_review",
            rationale="Unsupported shape.",
        )
        for family, identity in CASE_IDENTITIES.items()
    )
    bundle = store.publish("owner", cases)
    assert store.read("owner") == bundle
    assert store.read("other") is None
    record = bundle.model_dump(mode="json")
    record["cases"][0]["source_sha256"] = "a" * 64
    data = json.dumps(record).encode()
    (store.directory / "latest.json").write_bytes(sha256(data).hexdigest().encode() + b"\n" + data)
    with pytest.raises(PreviewUnavailable):
        store.read("owner")
    alias = tmp_path / "alias"
    alias.symlink_to(store.directory, target_is_directory=True)
    with pytest.raises(PreviewUnavailable):
        BundleStore(alias / "nested").publish("owner", cases)
    assert not (store.directory / "nested").exists()


@pytest.mark.parametrize("approved", [False, True])
def test_host_denies_before_build_without_approval_or_valid_password(approved, monkeypatch):
    from scripts import blue_offline_preview as command

    monkeypatch.setattr(
        sys, "argv", ["blue_offline_preview", *(["--confirm-owner-approval"] if approved else [])]
    )
    monkeypatch.setenv("MARS_LOGIN_USERNAME", "owner")
    monkeypatch.setenv("MARS_LOGIN_PASSWORD_SALT", "disposable")
    monkeypatch.setenv(
        "MARS_LOGIN_PASSWORD_HASH",
        hash_password("disposable-preview-password", "disposable").hex(),
    )
    monkeypatch.setattr(command.getpass, "getpass", lambda _: "wrong-password")
    monkeypatch.setattr(
        command, "build_in_sandbox", lambda: pytest.fail("runner started without authorization")
    )
    with pytest.raises(SystemExit) as denied:
        command.main()
    assert denied.value.code == (1 if approved else 2)
