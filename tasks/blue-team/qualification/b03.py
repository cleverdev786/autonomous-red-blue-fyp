"""Run B03 on generated source fixtures with the qualified B02 Python environment."""

import ast
import difflib
import hashlib
import json
import re
import sqlite3
import subprocess
import sys
from contextlib import closing
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from tempfile import TemporaryDirectory

import libcst as cst
from libcst.metadata import PositionProvider

# Each row specifies a caller and the exact expected defensive edit, if eligible.
CASES = (
    (
        "sql",
        "db: sqlite3.Connection, key",
        """db.execute(f"SELECT payload FROM notes WHERE label = '{key}'")""",
        """db.execute("SELECT payload FROM notes WHERE label = ?", (key,))""",
    ),
    (
        "sql",
        "conn: sqlite3.Connection, label",
        """conn.execute(f"SELECT title FROM tags WHERE name = '{label}'")""",
        """conn.execute("SELECT title FROM tags WHERE name = ?", (label,))""",
    ),
    ("html", "name", 'html_body(f"<p>{name}</p>")', 'html_body(f"<p>{escape(name)}</p>")'),
    (
        "html",
        "label",
        'html_body(f"<span>{label}</span>")',
        'html_body(f"<span>{escape(label)}</span>")',
    ),
    ("path", "root: Path, name", "root.joinpath(name).read_text()", "read_confined(root, name)"),
    (
        "path",
        "directory: Path, item",
        "directory.joinpath(item).read_text()",
        "read_confined(directory, item)",
    ),
    (
        None,
        "db: sqlite3.Connection, key",
        'db.execute("SELECT payload FROM notes WHERE label = ?", (key,))',
        None,
    ),
    (None, "label", 'html_body(f"<span>{escape(label)}</span>")', None),
    (None, "directory: Path, item", "read_confined(directory, item)", None),
    ("sql", "db: sqlite3.Connection, query", "db.execute(query)", None),
    ("html", "name", 'html_body(f"<script>{name}</script>")', None),
    ("path", "root, name", "root.joinpath(name).read_text()", None),
)

RULES = {
    "sql": "return $DB.execute($QUERY)",
    "html": "return html_body($TEXT)",
    "path": "return $ROOT.joinpath($NAME).read_text(...)",
}


def fixture(index, parameters, expression):
    return (
        f"# independent fixture {index}\n"
        "from html import escape\n"
        "from pathlib import Path\n"
        "import sqlite3\n\n"
        f"def sample_{index}({parameters}):\n"
        f"    return {expression}  # preserve this comment\n\n"
        'UNRELATED = "keep"\n'
    )


def structural_edit(source):
    functions = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)]
    if len(functions) != 1 or len(functions[0].body) != 1:
        return None
    [function] = functions
    [statement] = function.body
    if not isinstance(statement, ast.Return):
        return None
    annotations = {
        arg.arg: ast.unparse(arg.annotation) if arg.annotation else None
        for arg in function.args.args
    }
    match statement.value:
        case ast.Call(
            func=ast.Attribute(value=ast.Name(id=db), attr="execute"), args=[query], keywords=[]
        ):
            if annotations.get(db) == "sqlite3.Connection":
                match query:
                    case ast.JoinedStr(
                        values=[
                            ast.Constant(value=prefix),
                            ast.FormattedValue(
                                value=ast.Name(id=value), conversion=-1, format_spec=None
                            ),
                            ast.Constant(value="'"),
                        ]
                    ):
                        pattern = r"SELECT [A-Za-z_]+ FROM [A-Za-z_]+ WHERE [A-Za-z_]+ = '"
                        if value in annotations and re.fullmatch(pattern, prefix):
                            return (
                                "sql",
                                statement.lineno,
                                f'{db}.execute("{prefix[:-1]}?", ({value},))',
                            )
        case ast.Call(func=ast.Name(id="html_body"), args=[template], keywords=[]):
            match template:
                case ast.JoinedStr(
                    values=[
                        ast.Constant(value=start),
                        ast.FormattedValue(
                            value=ast.Name(id=value), conversion=-1, format_spec=None
                        ),
                        ast.Constant(value=end),
                    ]
                ):
                    if (
                        value in annotations
                        and {"<p>": "</p>", "<span>": "</span>"}.get(start) == end
                    ):
                        return (
                            "html",
                            statement.lineno,
                            f'html_body(f"{start}{{escape({value})}}{end}")',
                        )
        case ast.Call(
            func=ast.Attribute(
                value=ast.Call(
                    func=ast.Attribute(value=ast.Name(id=root), attr="joinpath"),
                    args=[ast.Name(id=name)],
                    keywords=[],
                ),
                attr="read_text",
            ),
            args=[],
            keywords=[],
        ):
            if annotations.get(root) == "Path" and name in annotations:
                return "path", statement.lineno, f"read_confined({root}, {name})"
    return None


def transform(source, line, replacement):
    class ReplaceReturn(cst.CSTTransformer):
        METADATA_DEPENDENCIES = (PositionProvider,)

        def leave_Return(self, original_node, updated_node):
            if self.get_metadata(PositionProvider, original_node).start.line == line:
                return updated_node.with_changes(value=cst.parse_expression(replacement))
            return updated_node

    return cst.MetadataWrapper(cst.parse_module(source)).visit(ReplaceReturn()).code


def read_confined(root, name):
    candidate = root.joinpath(name).resolve()
    if not candidate.is_relative_to(root.resolve()):
        raise ValueError("File is outside the fixture directory")
    return candidate.read_text()


def verify_behavior(result, filename, index, family, root):
    # Execute only generated source already checked against the expected defensive edit.
    repaired = root / filename
    repaired.write_text(result)
    spec = spec_from_file_location("b03_repaired", repaired)
    assert spec is not None and spec.loader is not None
    module = module_from_spec(spec)
    module.html_body = str
    module.read_confined = read_confined
    spec.loader.exec_module(module)
    sample = getattr(module, f"sample_{index}")
    if family == "sql":
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE TABLE notes (payload TEXT, label TEXT)")
            connection.execute("CREATE TABLE tags (title TEXT, name TEXT)")
            for statement in ("INSERT INTO notes VALUES (?, ?)", "INSERT INTO tags VALUES (?, ?)"):
                connection.execute(statement, ("expected", "O'Reilly"))
            assert sample(connection, "O'Reilly").fetchall() == [("expected",)]
    elif family == "html":
        tag = "p" if index == 3 else "span"
        assert sample("A & B") == f"<{tag}>A &amp; B</{tag}>"
    else:
        allowed = root / "allowed"
        allowed.mkdir(exist_ok=True)
        (allowed / "note.txt").write_text("expected")
        assert sample(allowed, "note.txt") == "expected"
        outside = root / "outside.txt"
        outside.write_text("outside the authorized fixture directory")
        try:
            sample(allowed, str(outside))
        except ValueError as error:
            assert str(error) == "File is outside the fixture directory"
        else:
            raise AssertionError(
                "The transformed call must reject a file outside its fixture directory"
            )


def semgrep_hints(root):
    config = root / "rules.yaml"
    config.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "id": name,
                        "pattern": pattern,
                        "message": "Inspect source context",
                        "languages": ["python"],
                        "severity": "INFO",
                    }
                    for name, pattern in RULES.items()
                ]
            }
        )
    )
    semgrep = Path(sys.executable).with_name("semgrep")
    result = subprocess.run(
        [
            semgrep,
            "scan",
            "--oss-only",
            "--metrics=off",
            "--disable-version-check",
            "--jobs",
            "1",
            "--json",
            "--no-rewrite-rule-ids",
            "--config",
            config,
            root / "src",
        ],
        check=False,
        cwd=root,
        env={"HOME": str(root), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    output = json.loads(result.stdout)
    assert not output["errors"], output["errors"]
    return {
        (Path(item["path"]).name, item["check_id"], item["start"]["line"])
        for item in output["results"]
    }


def qualify(root):
    sources = root / "src"
    sources.mkdir()
    expected_hints = set()
    patched = []
    for index, (hint, parameters, expression, replacement) in enumerate(CASES, 1):
        filename = f"fixture_{index:02}.py"
        source = fixture(index, parameters, expression)
        (sources / filename).write_text(source)
        if hint:
            expected_hints.add((filename, hint, 7))

        edit = structural_edit(source)
        if replacement is None:
            assert edit is None, filename
            continue

        assert edit is not None, f"{filename}: expected structural localization"
        family, line, new_expression = edit
        assert (family, line) == (hint, 7), (filename, edit)
        result = transform(source, line, new_expression)
        expected = fixture(index, parameters, replacement)
        assert result == expected, (filename, result, expected)
        assert structural_edit(result) is None, filename
        assert transform(source, line, new_expression) == result, filename
        verify_behavior(result, filename, index, family, root)
        patched.append(filename)
        digest = hashlib.sha256(source.encode()).hexdigest()
        print(f"{filename} {family} line {line} source SHA-256 {digest}")
        print(
            "".join(
                difflib.unified_diff(
                    source.splitlines(True),
                    result.splitlines(True),
                    fromfile=filename,
                    tofile=filename,
                )
            ),
            end="",
        )

    # Semgrep's HTML pattern also sees the already-encoded control.
    expected_hints.add(("fixture_08.py", "html", 7))
    observed_hints = semgrep_hints(root)
    assert observed_hints == expected_hints, (
        observed_hints - expected_hints,
        expected_hints - observed_hints,
    )
    print(
        f"{len(CASES)} fixtures, {len(observed_hints)} Semgrep hints, {len(patched)} deterministic edits"
    )


if __name__ == "__main__":
    with TemporaryDirectory(prefix="mars-b03-") as workdir:
        qualify(Path(workdir))
