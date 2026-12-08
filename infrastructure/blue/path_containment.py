"""Offline containment preview for one trusted read-only directory."""

import ast
import os
import re
from pathlib import Path
from textwrap import dedent

import libcst as cst
from libcst.codemod import CodemodContext
from libcst.codemod.visitors import AddImportsVisitor
from libcst.metadata import MetadataWrapper, PositionProvider

from agents.blue.contracts import SourceSite
from infrastructure.blue.analysis_adapter import SourceUnscannable, parse_source
from infrastructure.blue.source_edit_preview import (
    SourceEditPreview,
    check_preview_source,
    source_edit_preview,
)
from orchestrator.blue_policy import CandidateDenied
from services.blue.source_snapshot import SourceBlob

STRATEGY = "readonly-root-byte-read-v1"
_RESERVED = {
    "Path",
    "ROOT",
    "bytes",
    "str",
    "type",
    "any",
    "TypeError",
    "PermissionError",
    "_mars_requested",
    "_mars_root",
    "_mars_directory",
    "_mars_target",
    "_mars_info",
    "_mars_statvfs",
    "_mars_readonly",
    "_mars_regular",
}


def _read_site(module: ast.Module) -> tuple[str, ast.FunctionDef, ast.Return, str]:
    body = module.body[1:] if ast.get_docstring(module) is not None else module.body
    match body:
        case [
            ast.ImportFrom(module="pathlib", level=0, names=[ast.alias(name="Path", asname=None)]),
            ast.Assign(
                targets=[ast.Name(id="ROOT")],
                value=ast.Call(
                    func=ast.Name(id="Path"), args=[ast.Constant(value=str() as root)], keywords=[]
                ),
            ),
            ast.FunctionDef(
                name=name,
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
                        value=ast.Call(
                            func=ast.Attribute(
                                value=ast.BinOp(
                                    left=ast.Name(id="ROOT"), op=ast.Div(), right=ast.Name(id=value)
                                ),
                                attr="read_bytes",
                            ),
                            args=[],
                            keywords=[],
                        )
                    ) as statement
                ],
                returns=ast.Name(id="bytes"),
                decorator_list=[],
            ) as function,
        ] if (
            parameter == value
            and not (_RESERVED & {name, parameter})
            and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", parameter)
            and not getattr(function, "type_params", ())
        ):
            return root, function, statement, parameter
    raise CandidateDenied(
        "path_containment_manual_review: require one isolated fixed-root byte read"
    )


def _check_root(literal: str, approved_root: Path | None) -> None:
    if (
        not isinstance(approved_root, Path)
        or not approved_root.is_absolute()
        or approved_root == Path("/")
        or str(approved_root) != literal
    ):
        raise CandidateDenied(
            "path_containment_manual_review: root is not the approved absolute directory"
        )
    try:
        canonical = approved_root.resolve(strict=True) == approved_root and approved_root.is_dir()
        readonly = canonical and all(
            os.statvfs(directory).f_flag & os.ST_RDONLY
            for directory in (approved_root, *approved_root.parents)
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise CandidateDenied(
            "path_containment_manual_review: cannot establish root identity"
        ) from exc
    if not canonical:
        raise CandidateDenied("path_containment_manual_review: root is not a canonical directory")
    if not readonly:
        raise CandidateDenied(
            "path_containment_manual_review: root and ancestors must be read-only"
        )


class _ContainByteRead(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, site: SourceSite, parameter: str, root: str) -> None:
        self.site = site
        self.parameter = parameter
        self.root = root
        self.edits = 0

    def leave_SimpleStatementLine(
        self, original: cst.SimpleStatementLine, updated: cst.SimpleStatementLine
    ) -> cst.SimpleStatementLine | cst.FlattenSentinel[cst.BaseStatement]:
        if len(original.body) != 1 or not isinstance(statement := original.body[0], cst.Return):
            return updated
        position = self.get_metadata(PositionProvider, statement)
        if (position.start.line, position.end.line) != (self.site.start_line, self.site.end_line):
            return updated
        guards = cst.parse_module(
            dedent(f"""
            if type({self.parameter}) is not str:
                raise TypeError("Expected a relative file name")
            _mars_requested = Path({self.parameter})
            if _mars_requested.is_absolute() or ".." in _mars_requested.parts:
                raise PermissionError("Expected a relative file name")
            _mars_root = Path({self.root!a})
            if _mars_root.resolve(strict=True) != _mars_root or not _mars_root.is_dir():
                raise PermissionError("File root is not canonical")
            if any(not _mars_statvfs(_mars_directory).f_flag & _mars_readonly
                   for _mars_directory in (_mars_root, *_mars_root.parents)):
                raise PermissionError("File root and ancestors must be read-only")
            _mars_requested = _mars_root / _mars_requested
            _mars_target = _mars_requested.resolve(strict=True)
            if not _mars_target.is_relative_to(_mars_root):
                raise PermissionError("File resolves outside the approved directory")
            if any(not _mars_statvfs(_mars_directory).f_flag & _mars_readonly
                   for _mars_directory in (_mars_target, *_mars_target.parents, *_mars_requested.parents)):
                raise PermissionError("File and ancestors must be read-only")
            _mars_info = _mars_target.stat()
            if not _mars_regular(_mars_info.st_mode) or _mars_info.st_nlink != 1:
                raise PermissionError("Expected one regular packaged file")
        """).lstrip()
        ).body
        first, *rest = guards
        self.edits += 1
        return cst.FlattenSentinel(
            [
                first.with_changes(leading_lines=updated.leading_lines),
                *rest,
                updated.with_changes(
                    leading_lines=(),
                    body=[
                        statement.with_changes(
                            value=cst.parse_expression("_mars_target.read_bytes()")
                        )
                    ],
                ),
            ]
        )


def preview_path_containment(
    blob: SourceBlob, *, expected_sha256: str, approved_root: Path | None
) -> SourceEditPreview:
    """Preview a trusted packaged tree with stable mounts, no writable aliases and stdlib imports."""
    path = check_preview_source(
        blob,
        expected_sha256,
        reason="path_containment_manual_review: require a relative Python file with a final newline",
    )
    if {path.stem, path.parent.name if path.name == "__init__.py" else ""} & {
        "pathlib",
        "os",
        "stat",
    }:
        raise CandidateDenied(
            "path_containment_manual_review: the module may shadow a standard import"
        )
    try:
        literal, function, statement, parameter = _read_site(parse_source(blob))
        if statement.lineno != statement.end_lineno:
            raise CandidateDenied(
                "path_containment_manual_review: require a standalone return line"
            )
        _check_root(literal, approved_root)
        site = SourceSite(
            path=blob.path,
            function=function.name,
            start_line=statement.lineno,
            end_line=statement.end_lineno,
            file_sha256=expected_sha256,
        )
        editor = _ContainByteRead(site, parameter, literal)
        rewritten = MetadataWrapper(cst.parse_module(blob.content)).visit(editor)
        if editor.edits != 1:
            raise CandidateDenied(
                "path_containment_manual_review: require a standalone return line"
            )
        context = CodemodContext()
        for module, symbol, alias in (
            ("os", "statvfs", "_mars_statvfs"),
            ("os", "ST_RDONLY", "_mars_readonly"),
            ("stat", "S_ISREG", "_mars_regular"),
        ):
            AddImportsVisitor.add_needed_import(context, module, symbol, asname=alias)
        replacement = AddImportsVisitor(context).transform_module(rewritten).bytes
        compile(replacement, blob.path, "exec", dont_inherit=True)
    except (
        SourceUnscannable,
        cst.ParserSyntaxError,
        SyntaxError,
        ValueError,
        RecursionError,
    ) as exc:
        raise CandidateDenied(
            "path_containment_manual_review: source could not be parsed safely"
        ) from exc
    return source_edit_preview(
        blob,
        site,
        replacement,
        strategy=STRATEGY,
        rationale="Canonically contain one regular-file byte read under an approved read-only root.",
    )
