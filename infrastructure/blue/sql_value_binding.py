"""LibCST edits for the SQL forms corroborated by the Blue AST localizers."""

import ast
import json
from hashlib import sha256

import libcst as cst
from libcst.metadata import MetadataWrapper, PositionProvider

from agents.blue.contracts import SourceSite
from orchestrator.blue_policy import CandidateDenied

_KEYS = ("mars_value_1", "mars_value_2")
_DYNAMIC_LOOKUP = {
    "_getframe",
    "currentframe",
    "eval",
    "exec",
    "f_locals",
    "globals",
    "locals",
    "vars",
}


def _string_leaves(value: cst.BaseExpression) -> list[cst.SimpleString | cst.FormattedString]:
    if isinstance(value, cst.ConcatenatedString):
        return _string_leaves(value.left) + _string_leaves(value.right)
    if isinstance(value, (cst.SimpleString, cst.FormattedString)):
        return [value]
    raise CandidateDenied("remediation_query_shape_unsupported")


def _interpolation_tokens(
    leaf: cst.SimpleString | cst.FormattedString,
) -> list[str | cst.BaseExpression]:
    if isinstance(leaf, cst.SimpleString):
        value = leaf.evaluated_value
        if isinstance(value, str):
            return [value]
    else:
        tokens = []
        for part in leaf.parts:
            if isinstance(part, cst.FormattedStringText):
                # Evaluate only the Python string token so escaped quote delimiters remain lossless.
                start = leaf.start.replace("f", "").replace("F", "")
                tokens.append(ast.literal_eval(start + part.value + leaf.end))
            elif part.conversion is None and part.format_spec is None:
                tokens.append(part.expression)
            else:
                raise CandidateDenied("remediation_query_shape_unsupported")
        return tokens
    raise CandidateDenied("remediation_query_shape_unsupported")


def _bind_literal(
    value: cst.BaseExpression, placeholders: tuple[str, ...]
) -> tuple[cst.BaseExpression, list[cst.BaseExpression]]:
    leaves = _string_leaves(value)
    tokens = []
    ranges = []
    for leaf in leaves:
        start = len(tokens)
        tokens.extend(token for token in _interpolation_tokens(leaf) if token != "")
        ranges.append(range(start, len(tokens)))
    values = [token for token in tokens if isinstance(token, cst.BaseExpression)]
    if len(values) != len(placeholders):
        raise CandidateDenied("remediation_query_shape_unsupported")

    occurrence = 0
    for i, token in enumerate(tokens):
        if isinstance(token, str):
            continue
        if i == 0 or i + 1 == len(tokens):
            raise CandidateDenied("remediation_query_shape_unsupported")
        before, after = tokens[i - 1], tokens[i + 1]
        if not (
            isinstance(before, str)
            and before.endswith("'")
            and isinstance(after, str)
            and after.startswith("'")
        ):
            raise CandidateDenied("remediation_query_shape_unsupported")
        tokens[i - 1] = before[:-1]
        tokens[i] = placeholders[occurrence]
        tokens[i + 1] = after[1:]
        occurrence += 1

    changed = {}
    for leaf, owned in zip(leaves, ranges, strict=True):
        text = "".join(tokens[i] for i in owned)
        if isinstance(leaf, cst.SimpleString) and leaf.evaluated_value == text:
            continue
        changed[leaf] = cst.SimpleString(json.dumps(text), lpar=leaf.lpar, rpar=leaf.rpar)

    def rebuild(node: cst.BaseExpression) -> cst.BaseExpression:
        if isinstance(node, cst.ConcatenatedString):
            return node.with_changes(left=rebuild(node.left), right=rebuild(node.right))
        return changed.get(node, node)

    return rebuild(value), values


def _sqlalchemy_call(node: cst.BaseExpression, query: str, mapping: cst.Dict) -> cst.BaseExpression:
    if not (
        isinstance(node, cst.Call)
        and isinstance(node.func, cst.Attribute)
        and node.func.attr.value == "first"
        and not node.args
    ):
        raise CandidateDenied("remediation_execution_shape_unsupported")
    mappings = node.func.value
    if not (
        isinstance(mappings, cst.Call)
        and isinstance(mappings.func, cst.Attribute)
        and mappings.func.attr.value == "mappings"
        and not mappings.args
    ):
        raise CandidateDenied("remediation_execution_shape_unsupported")
    execute = mappings.func.value
    if not (
        isinstance(execute, cst.Call)
        and isinstance(execute.func, cst.Attribute)
        and execute.func.attr.value == "execute"
        and len(execute.args) == 1
        and isinstance(text_call := execute.args[0].value, cst.Call)
        and isinstance(text_call.func, cst.Name)
        and text_call.func.value == "text"
        and len(text_call.args) == 1
        and isinstance(query_name := text_call.args[0].value, cst.Name)
        and query_name.value == query
    ):
        raise CandidateDenied("remediation_execution_shape_unsupported")
    bound = execute.with_changes(args=[*execute.args, cst.Arg(mapping)])
    return node.with_changes(
        func=node.func.with_changes(
            value=mappings.with_changes(func=mappings.func.with_changes(value=bound))
        )
    )


def _private_query_name(content: bytes, site: SourceSite, name: str) -> bool:
    handlers = [
        node
        for node in ast.walk(ast.parse(content))
        if isinstance(node, ast.FunctionDef)
        and node.name == site.function
        and node.lineno <= site.start_line <= site.end_line <= (node.end_lineno or node.lineno)
    ]
    if len(handlers) != 1:
        return False
    mentions = []
    for node in ast.walk(handlers[0]):
        if isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            return False
        if isinstance(node, ast.Attribute) and node.attr in _DYNAMIC_LOOKUP:
            return False
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, ast.Load) and node.id in _DYNAMIC_LOOKUP:
                return False
            if node.id == name:
                mentions.append(node.ctx)
    return len(mentions) == 2 and {type(item) for item in mentions} == {ast.Load, ast.Store}


class _Rewrite(cst.CSTTransformer):
    METADATA_DEPENDENCIES = (PositionProvider,)

    def __init__(self, content: bytes, site: SourceSite, sqlalchemy: bool) -> None:
        self.content = content
        self.site = site
        self.sqlalchemy = sqlalchemy
        self.edits = 0

    def leave_FunctionDef(
        self, original: cst.FunctionDef, updated: cst.FunctionDef
    ) -> cst.FunctionDef:
        position = self.get_metadata(PositionProvider, original)
        if (
            original.name.value != self.site.function
            or self.site.start_line < position.start.line
            or self.site.end_line > position.end.line
        ):
            return updated
        suite = original.body
        if isinstance(suite, cst.IndentedBlock):
            statements = [
                statement
                for line in suite.body
                if isinstance(line, cst.SimpleStatementLine)
                for statement in line.body
            ]
        else:
            statements = suite.body
        candidates = [
            (statement, self.get_metadata(PositionProvider, statement)) for statement in statements
        ]
        if self.sqlalchemy:
            replacements = self._sqlalchemy_edits(candidates)
        else:
            returns = [
                node
                for node, position in candidates
                if isinstance(node, cst.Return)
                and position.start.line == self.site.start_line
                and position.end.line == self.site.end_line
            ]
            if (
                len(returns) != 1
                or not isinstance(call := returns[0].value, cst.Call)
                or len(call.args) != 1
            ):
                raise CandidateDenied("remediation_statement_shape_unsupported")
            query, values = _bind_literal(call.args[0].value, ("?",))
            argument = call.args[0].with_changes(value=query)
            positional = cst.Tuple([cst.Element(values[0], comma=cst.Comma())])
            replacements = {
                returns[0]: returns[0].with_changes(
                    value=call.with_changes(args=[argument, cst.Arg(positional)])
                )
            }
        self.edits += 1
        if isinstance(suite, cst.SimpleStatementSuite):
            return updated.with_changes(
                body=suite.with_changes(body=[replacements.get(node, node) for node in suite.body])
            )
        body = [
            line.with_changes(body=[replacements.get(node, node) for node in line.body])
            if isinstance(line, cst.SimpleStatementLine)
            else line
            for line in suite.body
        ]
        return updated.with_changes(body=suite.with_changes(body=body))

    def _sqlalchemy_edits(self, candidates):
        assignments = [
            node
            for node, position in candidates
            if isinstance(node, cst.Assign)
            and position.start.line >= self.site.start_line
            and position.end.line <= self.site.end_line
        ]
        if len(assignments) != 2:
            raise CandidateDenied("remediation_statement_shape_unsupported")
        assignment, execution = assignments
        if len(assignment.targets) != 1 or not isinstance(
            target := assignment.targets[0].target, cst.Name
        ):
            raise CandidateDenied("remediation_statement_shape_unsupported")
        if not _private_query_name(self.content, self.site, target.value):
            raise CandidateDenied("remediation_query_escapes_site")
        query, values = _bind_literal(assignment.value, tuple(":" + key for key in _KEYS))
        mapping = cst.Dict(
            [
                cst.DictElement(cst.SimpleString(json.dumps(key)), value)
                for key, value in zip(_KEYS, values, strict=True)
            ]
        )
        return {
            assignment: assignment.with_changes(value=query),
            execution: execution.with_changes(
                value=_sqlalchemy_call(execution.value, target.value, mapping)
            ),
        }


def bind_sql_values(content: bytes, site: SourceSite, *, sqlalchemy: bool) -> bytes:
    if sha256(content).hexdigest() != site.file_sha256:
        raise CandidateDenied("remediation_source_mismatch")
    try:
        editor = _Rewrite(content, site, sqlalchemy)
        original = cst.parse_module(content)
        rewritten = MetadataWrapper(original).visit(editor)
        updated = rewritten.bytes
        if editor.edits != 1 or updated == content:
            raise CandidateDenied("remediation_site_unresolved")
        if _comments(original) != _comments(rewritten):
            raise CandidateDenied("remediation_comment_preservation_required")
        ast.parse(updated)
    except (cst.ParserSyntaxError, SyntaxError, ValueError, RecursionError) as exc:
        raise CandidateDenied("remediation_source_unsupported") from exc
    return updated


def _comments(module: cst.Module) -> list[str]:
    class Comments(cst.CSTVisitor):
        def __init__(self) -> None:
            self.values: list[str] = []

        def visit_Comment(self, node: cst.Comment) -> None:
            self.values.append(node.value)

    collector = Comments()
    module.visit(collector)
    return collector.values
