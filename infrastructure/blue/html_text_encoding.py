"""Offline preview for one static HTML paragraph text slot."""

import ast
import re
from dataclasses import dataclass
from difflib import diff_bytes, unified_diff
from hashlib import sha256
from pathlib import PurePosixPath

import libcst as cst
from libcst.codemod import CodemodContext
from libcst.codemod.visitors import AddImportsVisitor
from libcst.metadata import MetadataWrapper, PositionProvider

from agents.blue.contracts import SourceSite
from infrastructure.blue.analysis_adapter import SourceUnscannable, parse_source
from orchestrator.blue_policy import CandidateDenied
from services.blue.source_snapshot import SourceBlob

STRATEGY = "html-paragraph-text-encoding-v1"
_ESCAPE_ALIAS = "_mars_escape_html_text"


@dataclass(frozen=True, slots=True)
class HtmlTextEncodingPreview:
    strategy: str
    site: SourceSite
    rationale: str
    replacement: bytes
    diff: bytes


def _paragraph_slot(module: ast.Module) -> tuple[ast.FunctionDef, ast.Return, str]:
    body = module.body[1:] if ast.get_docstring(module) is not None else module.body
    match body:
        case [
            ast.FunctionDef(
                name=function_name,
                args=ast.arguments(
                    posonlyargs=[],
                    args=[ast.arg(arg=parameter, annotation=ast.Name(id="str"))],
                    vararg=None,
                    kwonlyargs=[],
                    kwarg=None,
                    defaults=[],
                ),
                body=[
                    ast.Return(
                        value=ast.JoinedStr(
                            values=[
                                ast.Constant(value="<p>"),
                                ast.FormattedValue(
                                    value=ast.Name(id=value), conversion=-1, format_spec=None
                                ),
                                ast.Constant(value="</p>"),
                            ]
                        )
                    ) as statement
                ],
                returns=ast.Name(id="str"),
                decorator_list=[],
            ) as function
        ] if parameter == value and _ESCAPE_ALIAS not in {function_name, parameter}:
            if not getattr(function, "type_params", ()):
                return function, statement, parameter
    raise CandidateDenied(
        "html_text_manual_review: require an isolated, unencoded paragraph text slot"
    )


class _EncodeTextSlot(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, site: SourceSite, parameter: str) -> None:
        self.site = site
        self.parameter = parameter
        self.edits = 0

    def visit_Return(self, node: cst.Return) -> None:
        if not isinstance(node.value, cst.FormattedString):
            raise CandidateDenied("html_text_manual_review: require a single formatted string")

    def leave_FormattedStringExpression(
        self, original: cst.FormattedStringExpression, updated: cst.FormattedStringExpression
    ) -> cst.FormattedStringExpression:
        position = self.get_metadata(PositionProvider, original)
        if (
            self.site.start_line <= position.start.line <= position.end.line <= self.site.end_line
            and isinstance(updated.expression, cst.Name)
            and updated.expression.value == self.parameter
            and updated.conversion is None
            and updated.format_spec is None
            and updated.equal is None
        ):
            self.edits += 1
            return updated.with_changes(
                expression=cst.Call(cst.Name(_ESCAPE_ALIAS), [cst.Arg(updated.expression)])
            )
        return updated


def preview_html_text_encoding(
    blob: SourceBlob, *, expected_sha256: str
) -> HtmlTextEncodingPreview:
    """Preview an authorized blob given plain strings, HTML fragment use, and stdlib html resolution."""
    actual_sha256 = sha256(blob.content).hexdigest()
    if actual_sha256 != expected_sha256:
        raise CandidateDenied("remediation_source_mismatch")
    path = PurePosixPath(blob.path)
    if (
        not re.fullmatch(r"[A-Za-z0-9_./-]+\.py", blob.path)
        or path.is_absolute()
        or ".." in path.parts
        or path.as_posix() != blob.path
        or not blob.content.endswith(b"\n")
        or b"\r" in blob.content.replace(b"\r\n", b"")
    ):
        raise CandidateDenied(
            "html_text_manual_review: require a relative Python file with a final newline"
        )
    if path.name == "html.py" or (path.name == "__init__.py" and path.parent.name == "html"):
        raise CandidateDenied(
            "html_text_manual_review: the module may shadow the standard HTML encoder"
        )
    try:
        function, statement, parameter = _paragraph_slot(parse_source(blob))
        site = SourceSite(
            path=blob.path,
            function=function.name,
            start_line=statement.lineno,
            end_line=statement.end_lineno,
            file_sha256=actual_sha256,
        )
        original = cst.parse_module(blob.content)
        editor = _EncodeTextSlot(site, parameter)
        rewritten = MetadataWrapper(original).visit(editor)
        if editor.edits != 1:
            raise CandidateDenied("html_text_manual_review: parsed source and edit site disagree")
        context = CodemodContext()
        AddImportsVisitor.add_needed_import(context, "html", "escape", asname=_ESCAPE_ALIAS)
        replacement = AddImportsVisitor(context).transform_module(rewritten).bytes
        compile(replacement, blob.path, "exec", dont_inherit=True)
    except (
        SourceUnscannable,
        cst.ParserSyntaxError,
        SyntaxError,
        ValueError,
        RecursionError,
    ) as exc:
        raise CandidateDenied("html_text_manual_review: source could not be parsed safely") from exc
    diff = b"".join(
        diff_bytes(
            unified_diff,
            blob.content.splitlines(keepends=True),
            replacement.splitlines(keepends=True),
            fromfile=f"a/{blob.path}".encode("ascii"),
            tofile=f"b/{blob.path}".encode("ascii"),
        )
    )
    return HtmlTextEncodingPreview(
        strategy=STRATEGY,
        site=site,
        rationale="Encode a plain string interpolated as the entire text of a static HTML paragraph.",
        replacement=replacement,
        diff=diff,
    )
