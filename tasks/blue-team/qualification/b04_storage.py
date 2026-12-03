"""Verify trusted publication, retention, and Docker log rotation with disposable volumes."""

import subprocess
import tarfile
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from b04 import BASE, DOCKER, HARDEN, run, source_store

MIB = 1024 * 1024
GIT_CAP = 4 * MIB
DB_CAP = 16 * MIB

GIT_PUBLISH = r"""
import os, resource, signal, sys
from pathlib import Path

limit = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
since = Path("/store/candidate.bundle")
stage = Path("/store/staged.bundle")
try:
    with stage.open("xb") as output:
        count = 0
        while block := sys.stdin.buffer.read(65536):
            count += len(block)
            if count > limit:
                raise ValueError("Git bundle exceeds publication limit")
            output.write(block)
        output.flush()
        os.fsync(output.fileno())
    stage.replace(since)
    directory = os.open("/store", os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
except ValueError:
    stage.unlink(missing_ok=True)
    raise SystemExit(23)
"""

EVIDENCE = r"""
import resource, signal, sqlite3, sys
from contextlib import closing
from pathlib import Path

database = Path("/store/evidence.sqlite3")
limit = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
with closing(sqlite3.connect(database)) as db:
    assert db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    db.execute("PRAGMA temp_store=MEMORY")
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    assert db.execute(f"PRAGMA max_page_count={limit // page_size}").fetchone()[0] == limit // page_size
    if sys.argv[2] == "restart":
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert db.execute("SELECT name FROM evidence ORDER BY name").fetchall() == [
            ("accepted",), ("boundary",), ("current",), ("in_use",),
        ]
        assert database.stat().st_size <= limit
        print("Evidence retention and quota persist after restart.")
        raise SystemExit
    with db:
        db.execute("CREATE TABLE evidence (name TEXT PRIMARY KEY, timestamp INTEGER, "
                   "protected INTEGER, active INTEGER, body BLOB)")
        now = 20 * 86400
        cutoff = now - 7 * 86400
        db.executemany("INSERT INTO evidence VALUES (?, ?, ?, ?, ?)", [
            ("expired", cutoff - 1, 0, 0, b"sanitized"),
            ("boundary", cutoff, 0, 0, b"sanitized"),
            ("current", now, 0, 0, b"sanitized"),
            ("accepted", cutoff - 1, 1, 0, b"protected provenance"),
            ("in_use", cutoff - 1, 0, 1, b"sanitized"),
        ])
        expired = db.execute(
            "DELETE FROM evidence WHERE timestamp < ? AND protected = 0 AND active = 0", (cutoff,)
        )
        assert expired.rowcount == 1
    try:
        with db:
            db.execute("INSERT INTO evidence VALUES ('quota', ?, 0, 0, zeroblob(?))", (now, limit))
    except sqlite3.OperationalError as error:
        assert error.sqlite_errorcode == sqlite3.SQLITE_FULL, error
    else:
        raise AssertionError("Oversized evidence write was accepted")
    assert db.execute("SELECT name FROM evidence WHERE name = 'quota'").fetchone() is None
    assert {file.name for file in database.parent.iterdir()} == {database.name}
    print("Expired raw evidence removed. Boundary, active and protected entries retained. SQLITE_FULL rolled back.")
"""


def volume_run(volume, *command, read_only=False, data=None):
    mode = ",readonly" if read_only else ""
    return run(
        *DOCKER,
        "run",
        "--rm",
        "-i",
        *HARDEN,
        "--user",
        "0:0",
        "--memory",
        "128m",
        "--pids-limit",
        "32",
        "--mount",
        f"type=volume,src={volume},dst=/store{mode}",
        BASE,
        *command,
        data=data,
    )


def check_git(work, volume):
    store, revision, _ = source_store(work)
    bundle = work / "fixture.bundle"
    run("git", f"--git-dir={store}", "bundle", "create", bundle, "--all")
    data = bundle.read_bytes()
    assert len(data) < GIT_CAP
    publish = ("python", "-c", GIT_PUBLISH, str(GIT_CAP))
    volume_run(volume, *publish, data=data)
    try:
        volume_run(volume, *publish, data=b"x" * (GIT_CAP + 1))
    except RuntimeError as error:
        assert "exited 23:" in str(error), error
    else:
        raise AssertionError("Oversized Git publication was accepted")
    tar = volume_run(volume, "tar", "-cf", "-", "-C", "/store", ".", read_only=True)
    with tarfile.open(fileobj=BytesIO(tar)) as archive:
        assert [name for name in archive.getnames() if name != "."] == ["./candidate.bundle"]
        recovered = archive.extractfile("./candidate.bundle").read()
    assert recovered == data
    snapshot = work / "readback.bundle"
    snapshot.write_bytes(recovered)
    mirror = work / "readback.git"
    run("git", "clone", "--mirror", snapshot, mirror)
    assert (
        run("git", f"--git-dir={mirror}", "rev-parse", "refs/heads/candidate-fixture")
        .decode()
        .strip()
        == revision
    )
    run("git", f"--git-dir={mirror}", "fsck", "--full")
    print(
        f"Git bundle persisted and restored ({len(data)} bytes). 4 MiB cap rejected overflow without ref loss."
    )


def check_log_rotation(name):
    try:
        run(
            *DOCKER,
            "run",
            "-d",
            "--name",
            name,
            *HARDEN,
            "--user",
            "10001:10001",
            "--log-driver",
            "json-file",
            "--log-opt",
            "max-size=1m",
            "--log-opt",
            "max-file=2",
            BASE,
            "python",
            "-u",
            "-c",
            "for i in range(4096): print(f'{i:04} ' + 'x'*1018)",
        )
        assert run(*DOCKER, "wait", name).strip() == b"0"
        ids = [int(line.split()[0]) for line in run(*DOCKER, "logs", name).splitlines()]
        assert 900 < len(ids) < 2048
        assert ids == list(range(ids[0], 4096))
        print(
            f"Docker emitted 4096 records, rotated old entries and retained {len(ids)} ordered tail records."
        )
    finally:
        subprocess.run((*DOCKER, "rm", "-f", name), capture_output=True, check=False, timeout=45)


def qualify(work):
    prefix = f"mars-b04-storage-{uuid4().hex[:12]}"
    git_volume, evidence_volume = f"{prefix}-git", f"{prefix}-evidence"
    created = []
    try:
        for volume in (git_volume, evidence_volume):
            run(*DOCKER, "volume", "create", "--label", f"mars.b04={prefix}", volume)
            created.append(volume)
        check_git(work, git_volume)
        for mode in ("fresh", "restart"):
            print(
                volume_run(evidence_volume, "python", "-c", EVIDENCE, str(DB_CAP), mode)
                .decode()
                .strip()
            )
        check_log_rotation(prefix)
    finally:
        for volume in created:
            run(*DOCKER, "volume", "rm", volume)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    with TemporaryDirectory(prefix="mars-b04-storage-") as path:
        qualify(Path(path))
