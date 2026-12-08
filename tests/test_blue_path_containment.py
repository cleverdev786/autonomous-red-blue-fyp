import os
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from textwrap import dedent

import pytest

from orchestrator.blue_policy import CandidateDenied
from services.blue.source_snapshot import SourceBlob

pytest.importorskip("libcst")

PATH = "views/files.py"


def sample(root: Path, *, name="read_notes", parameter="relative") -> bytes:
    return (
        '"""Read a packaged document."""\n'
        "from pathlib import Path\n\n"
        f"ROOT = Path({str(root)!r})\n\n"
        f"def {name}({parameter}: str) -> bytes:\n"
        "    # The packaged files are read as bytes.\n"
        f"    return (ROOT / {parameter}).read_bytes()  # Keep this note.\n"
    ).encode()


def preview(content, root, expected=None):
    from infrastructure.blue.path_containment import preview_path_containment

    return preview_path_containment(
        SourceBlob(PATH, content),
        expected_sha256=expected or sha256(content).hexdigest(),
        approved_root=root,
    )


def test_preview_refuses_writable_and_uncertain_roots(tmp_path):
    root = tmp_path / "documents"
    root.mkdir()
    with pytest.raises(CandidateDenied, match="read-only"):
        preview(sample(root), root)
    with pytest.raises(CandidateDenied, match="root"):
        preview(sample(root), None)
    with pytest.raises(CandidateDenied, match="root"):
        preview(sample(root), tmp_path)
    with pytest.raises(CandidateDenied, match="source_mismatch"):
        preview(sample(root), root, "0" * 64)


@pytest.mark.parametrize(
    "shape",
    [
        b"(ROOT / relative).read_text()",
        b"(ROOT / filename).read_bytes()",
        b"(ROOT / relative).read_bytes().strip()",
        b"(ROOT / relative).open('wb')",
    ],
)
def test_preview_declines_unqualified_read_shapes(tmp_path, shape):
    source = sample(tmp_path).replace(b"(ROOT / relative).read_bytes()", shape)
    with pytest.raises(CandidateDenied, match="require one isolated fixed-root byte read"):
        preview(source, tmp_path)


def test_preview_declines_multiline_return_that_could_lose_comments(tmp_path):
    source = sample(tmp_path).replace(
        b"(ROOT / relative).read_bytes()", b"(ROOT / relative  # Keep this too.\n    ).read_bytes()"
    )
    with pytest.raises(CandidateDenied, match="standalone return line"):
        preview(source, tmp_path)


def test_preview_and_read_on_isolated_readonly_tree(tmp_path):
    root = tmp_path / "documents"
    root.mkdir()
    (root / "nested").mkdir()
    (root / "notes.txt").write_bytes(b"ordinary\n")
    (root / "nested" / "copy.txt").write_bytes(b"nested\x00bytes\n")
    (root / "nested" / "contained.txt").symlink_to("../notes.txt")
    (root / "linked.txt").write_bytes(b"ordinary linked fixture")
    os.link(root / "linked.txt", root / "duplicate.txt")
    (root / "writable").mkdir()
    writable = tmp_path / "writable-fixture"
    writable.mkdir()
    (writable / "sample.txt").write_bytes(b"ordinary mutable fixture")
    outside = tmp_path / "separate.txt"
    outside.write_bytes(b"separate inert fixture")
    (root / "alternate.txt").symlink_to(outside)
    script = tmp_path / "qualify.py"
    script.write_text(
        dedent("""
        import os
        import sys
        from hashlib import sha256
        from pathlib import Path
        from types import CodeType, FunctionType

        from infrastructure.blue.path_containment import preview_path_containment
        from services.blue.source_snapshot import SourceBlob
        from tests.test_blue_path_containment import PATH, sample

        root = Path(sys.argv[1])
        outside = root.parent / "separate.txt"
        assert not os.statvfs(root / "writable").f_flag & os.ST_RDONLY
        for function, parameter in [("read_notes", "relative"), ("load_document", "filename")]:
            source = sample(root, name=function, parameter=parameter)
            blob = SourceBlob(PATH, source)
            kwargs = {"approved_root": root, "expected_sha256": sha256(source).hexdigest()}
            result = preview_path_containment(blob, **kwargs)
            assert result == preview_path_containment(blob, **kwargs)
            assert result.site.function == function
            assert result.site.file_sha256 == kwargs["expected_sha256"]
            assert result.strategy == "readonly-root-byte-read-v1"
            assert result.diff.startswith(b"--- a/views/files.py")
            assert b"# Keep this note." in result.replacement

            before = compile(source, PATH, "exec")
            after = compile(result.replacement, PATH, "exec")
            original = FunctionType(
                next(value for value in before.co_consts if isinstance(value, CodeType)),
                {"ROOT": root},
            )
            scope = {}
            # Execute only the inert rewritten fixture module authored in this test.
            exec(after, scope)
            scope["ROOT"] = outside.parent
            reader = scope[function]
            for name, expected in [
                ("notes.txt", b"ordinary\\n"),
                ("nested/copy.txt", b"nested\\x00bytes\\n"),
                ("nested/contained.txt", b"ordinary\\n"),
            ]:
                assert reader(name) == original(name) == expected
            for name, error in [
                ("alternate.txt", PermissionError),
                (str(outside), PermissionError),
                ("nested", PermissionError),
                ("writable/sample.txt", PermissionError),
                ("linked.txt", PermissionError),
                ("missing.txt", FileNotFoundError),
            ]:
                try:
                    reader(name)
                except error:
                    pass
                else:
                    raise AssertionError(name)
            print(result.diff.hex(), sha256(result.replacement).hexdigest())
    """)
    )
    output = subprocess.run(
        [
            "bwrap",
            "--unshare-user",
            "--unshare-net",
            "--unshare-pid",
            "--ro-bind",
            "/",
            "/",
            "--ro-bind",
            str(tmp_path),
            str(tmp_path),
            "--bind",
            str(writable),
            str(root / "writable"),
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            sys.executable,
            "-B",
            str(script),
            str(root),
        ],
        env={
            **os.environ,
            "PYTHONPATH": os.pathsep.join((str(Path.cwd()), os.environ.get("PYTHONPATH", ""))),
        },
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    assert output.returncode == 0, output.stderr
    target = tmp_path / PATH
    target.parent.mkdir()
    for name, parameter, line in zip(
        ("read_notes", "load_document"),
        ("relative", "filename"),
        output.stdout.splitlines(),
        strict=True,
    ):
        target.write_bytes(sample(root, name=name, parameter=parameter))
        diff, digest = line.split()
        subprocess.run(
            ["git", "apply", "--no-index", "-"],
            input=bytes.fromhex(diff),
            cwd=tmp_path,
            env={
                "PATH": "/usr/bin:/bin",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
            check=True,
            timeout=5,
        )
        assert sha256(target.read_bytes()).hexdigest() == digest
