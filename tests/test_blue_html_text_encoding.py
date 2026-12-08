import ast
import subprocess
from hashlib import sha256
from html import unescape
from types import CodeType, FunctionType

import pytest

from orchestrator.blue_policy import CandidateDenied
from services.blue.source_snapshot import SourceBlob

pytest.importorskip("libcst")

PATH = "views/message.py"
SOURCE = (
    b"# Message renderer\n"
    b'"""Render a paragraph."""\n\n'
    b"def message(label: str) -> str:\n"
    b"    # Preserve this comment.\n"
    b'    return f"<p>{label}</p>"  # Text slot\n'
)

VARIATION = b"def heading_copy(text: str) -> str: return f'<p>{text}</p>'\n"


def preview(content=SOURCE, *, expected=None, path=PATH):
    from infrastructure.blue.html_text_encoding import preview_html_text_encoding

    return preview_html_text_encoding(
        SourceBlob(path, content), expected_sha256=expected or sha256(content).hexdigest()
    )


@pytest.mark.parametrize(("source", "function"), [(SOURCE, "message"), (VARIATION, "heading_copy")])
def test_preview_encodes_one_paragraph_text_slot_deterministically(source, function, tmp_path):
    result = preview(source)
    assert result == preview(source)
    assert result.strategy == "html-paragraph-text-encoding-v1"
    assert result.site.function == function
    assert result.site.file_sha256 == sha256(source).hexdigest()
    assert result.diff.startswith(b"--- a/views/message.py\n+++ b/views/message.py\n")
    assert b"+from html import escape as _mars_escape_html_text" in result.diff
    assert b"{_mars_escape_html_text(" in result.diff
    target = tmp_path / PATH
    target.parent.mkdir()
    target.write_bytes(source)
    subprocess.run(
        ["git", "apply", "--no-index", "-"],
        input=result.diff,
        cwd=tmp_path,
        env={"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        check=True,
        timeout=5,
    )
    assert target.read_bytes() == result.replacement
    with pytest.raises(CandidateDenied, match="manual_review"):
        preview(result.replacement)
    if source == SOURCE:
        assert b'"""Render a paragraph."""\n' in result.replacement
        assert b"    # Preserve this comment.\n" in result.replacement
        assert result.replacement.endswith(b"  # Text slot\n")

    # Evaluate only the rewritten body of the trusted inert examples against a separate oracle.
    from html import escape

    module = compile(result.replacement, PATH, "exec")
    body = next(code for code in module.co_consts if isinstance(code, CodeType))
    render = FunctionType(body, {"_mars_escape_html_text": escape})
    for value, encoded in [
        ("Ordinary café", "Ordinary café"),
        ("A & B", "A &amp; B"),
        ("\"quoted\" and 'plain'", "&quot;quoted&quot; and &#x27;plain&#x27;"),
        ("a < b", "a &lt; b"),
    ]:
        assert render(value) == f"<p>{encoded}</p>"
        assert unescape(render(value)[3:-4]) == value


@pytest.mark.parametrize(
    "expression",
    [
        "f'<p>{escape(label)}</p>'",
        "f'<a title=\"{label}\">Label</a>'",
        "f'<a href=\"{label}\">Label</a>'",
        "f'<script>{label}</script>'",
        "f'<style>{label}</style>'",
        "f'<p>{label!r}</p>'",
        "f'<p>{label:>12}</p>'",
        "f'<p>{label}{label}</p>'",
        "f'<p>{other}</p>'",
        "f'<p>Title: {label}</p>'",
        "'<p>' f'{label}' '</p>'",
    ],
)
def test_preview_requires_an_exact_unencoded_text_slot(expression):
    content = f"def render(label: str) -> str:\n    return {expression}\n".encode()
    ast.parse(content)
    with pytest.raises(CandidateDenied, match="manual_review"):
        preview(content)


@pytest.mark.parametrize(
    "content",
    [
        b"escape = str\n" + SOURCE,
        b"from html import escape\n" + SOURCE,
        VARIATION + VARIATION,
        b"@decorator\n" + VARIATION,
        b"def render(_mars_escape_html_text: str) -> str: return f'<p>{_mars_escape_html_text}</p>'\n",
        b"def render(label): return f'<p>{label}</p>'\n",
        b"def __debug__(label: str) -> str: return f'<p>{label}</p>'\n",
        b"def render(__debug__: str) -> str: return f'<p>{__debug__}</p>'\n",
        b"def render(\n",
        b"#" * (128 * 1024) + b"\n" + VARIATION,
    ],
)
def test_preview_declines_unknown_scope_or_invalid_source(content):
    with pytest.raises(CandidateDenied, match="manual_review"):
        preview(content)


def test_preview_rejects_stale_source_and_unsafe_diff_paths():
    with pytest.raises(CandidateDenied, match="source_mismatch"):
        preview(expected="0" * 64)
    with pytest.raises(CandidateDenied, match="manual_review"):
        preview(path="../views/message.py")


@pytest.mark.parametrize("path", ["html.py", "html/__init__.py"])
def test_preview_declines_modules_that_may_shadow_the_encoder(path):
    with pytest.raises(CandidateDenied, match="may shadow"):
        preview(path=path)
