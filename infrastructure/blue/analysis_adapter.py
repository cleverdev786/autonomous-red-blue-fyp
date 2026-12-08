"""Read-only AST scanner for qualified SQLite and Store SQLAlchemy forms."""

import ast
import re
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from agents.blue.contracts import SourceSite
from infrastructure.blue.sqlalchemy_localization import ParsedModule, scan_mounted_sqlalchemy
from services.blue.source_snapshot import SourceBlob

_MAX_FILE_BYTES = 128 * 1024
_SQL_PREFIX = re.compile(r"SELECT [A-Za-z_]+ FROM [A-Za-z_]+ WHERE [A-Za-z_]+ = '")
_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}
_FRAMEWORK_PATHS = {"/docs", "/docs/oauth2-redirect", "/openapi.json", "/redoc"}


class SourceUnscannable(ValueError):
    """The bounded source scan could not be completed."""


@dataclass(frozen=True, slots=True)
class RouteMatch:
    site: SourceSite | None = None
    inputs: tuple[str, ...] = ()
    sqlalchemy: bool = False


def _names_bound(node: ast.AST) -> tuple[str, ...]:
    match node:
        case ast.Attribute(value=ast.Name(id=name), ctx=ast.Store() | ast.Del()):
            return (name,)
        case ast.Name(id=name, ctx=ast.Store() | ast.Del()) | ast.arg(arg=name):
            return (name,)
        case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name) | ast.ClassDef(name=name):
            return (name,)
        case ast.alias(name=name, asname=alias):
            return (alias or name.split(".")[0],)
        case ast.ExceptHandler(name=name) | ast.MatchAs(name=name) | ast.MatchStar(name=name) if (
            name
        ):
            return (name,)
        case ast.MatchMapping(rest=name) if name:
            return (name,)
        case ast.Global(names=names) | ast.Nonlocal(names=names):
            return tuple(names)
    return ()


def _framework_receivers(
    module: ast.Module, nodes: tuple[ast.AST, ...], bindings: Counter[str]
) -> set[str]:
    imports_fastapi = any(
        isinstance(statement, ast.ImportFrom)
        and statement.level == 0
        and statement.module == "fastapi"
        and any(alias.name == "FastAPI" and alias.asname is None for alias in statement.names)
        for statement in module.body
    )
    if not imports_fastapi or bindings["*"] or bindings["FastAPI"] != 1:
        return set()
    receivers = set()
    for statement in module.body:
        match statement:
            case ast.Assign(
                targets=[ast.Name(id=name)],
                value=ast.Call(func=ast.Name(id="FastAPI"), args=[], keywords=[]),
            ) if bindings[name] == 1:
                receivers.add(name)
    # Other uses of the receiver may change which function serves the registered route.
    static_uses = set()
    for statement in module.body:
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in statement.decorator_list:
            match decorator:
                case ast.Call(
                    func=ast.Attribute(value=ast.Name() as receiver, attr=method),
                    args=[ast.Constant(value=str() as path)],
                    keywords=[],
                ) if (
                    method in _HTTP_METHODS
                    and "{" not in path
                    and "}" not in path
                    and path not in _FRAMEWORK_PATHS
                ):
                    static_uses.add(receiver)
    return receivers - {
        node.id
        for node in nodes
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node not in static_uses
    }


def _sqlite_site(function: ast.FunctionDef, blob: SourceBlob) -> SourceSite | None:
    args = function.args
    if (
        args.posonlyargs
        or args.kwonlyargs
        or args.vararg
        or args.kwarg
        or args.defaults
        or len(args.args) != 2
        or len(function.body) != 1
    ):
        return None
    connection, parameter = args.args
    [statement] = function.body
    match statement:
        case ast.Return(
            value=ast.Call(
                func=ast.Attribute(value=ast.Name(id=receiver), attr="execute"),
                args=[
                    ast.JoinedStr(
                        values=[
                            ast.Constant(value=str() as prefix),
                            ast.FormattedValue(
                                value=ast.Name(id=value), conversion=-1, format_spec=None
                            ),
                            ast.Constant(value="'"),
                        ]
                    )
                ],
                keywords=[],
            )
        ):
            match connection.annotation:
                case ast.Attribute(value=ast.Name(id="sqlite3"), attr="Connection") if (
                    receiver == connection.arg
                    and value == parameter.arg
                    and _SQL_PREFIX.fullmatch(prefix)
                ):
                    return SourceSite(
                        path=blob.path,
                        function=function.name,
                        start_line=statement.lineno,
                        end_line=statement.end_lineno or statement.lineno,
                        file_sha256=sha256(blob.content).hexdigest(),
                    )
    return None


def _route_site(
    handler: ast.FunctionDef, helpers: dict[str, ast.FunctionDef], blob: SourceBlob
) -> RouteMatch:
    """Corroborate a direct positional handoff of the route input and SQLite connection."""
    args = handler.args
    if (
        args.posonlyargs
        or args.kwonlyargs
        or args.vararg
        or args.kwarg
        or args.defaults
        or len(args.args) != 1
        or len(handler.body) != 1
    ):
        return RouteMatch()
    annotation = args.args[0].annotation
    if not isinstance(annotation, ast.Name) or annotation.id != "str":
        return RouteMatch()
    [statement] = handler.body
    match statement:
        case ast.With(
            items=[
                ast.withitem(
                    context_expr=ast.Call(
                        func=ast.Attribute(value=ast.Name(id="sqlite3"), attr="connect"),
                        args=[ast.Constant(value=str())],
                        keywords=[],
                    ),
                    optional_vars=ast.Name(id=opened),
                )
            ],
            body=[
                ast.Return(
                    value=ast.Call(
                        func=ast.Attribute(
                            value=ast.Call(
                                func=ast.Name(id=helper_name),
                                args=[ast.Name(id=connection), ast.Name(id=input_name)],
                                keywords=[],
                            ),
                            attr="fetchone",
                        ),
                        args=[],
                        keywords=[],
                    )
                )
            ],
        ) if (
            connection == opened
            and input_name == args.args[0].arg
            and opened != input_name
            and helper_name in helpers
        ):
            site = _sqlite_site(helpers[helper_name], blob)
            if site is not None:
                return RouteMatch(site, (input_name,))
    return RouteMatch()


def parse_source(blob: SourceBlob) -> ast.Module:
    """Parse a bounded source blob without importing or executing it."""
    if len(blob.content) > _MAX_FILE_BYTES:
        raise SourceUnscannable()
    try:
        return ast.parse(blob.content, filename=blob.path)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise SourceUnscannable() from exc


def scan_routes(
    blobs: tuple[SourceBlob, ...], routes: set[tuple[str, str]]
) -> dict[tuple[str, str], list[RouteMatch]]:
    """Scan verified source bytes. The adapter receives neither paths to open nor evidence."""
    matches: dict[tuple[str, str], list[RouteMatch]] = {route: [] for route in routes}
    modules = {}
    for blob in blobs:
        module = parse_source(blob)
        nodes = tuple(ast.walk(module))
        bindings = Counter(bound for node in nodes for bound in _names_bound(node))
        modules[blob.path] = ParsedModule(blob, module, bindings)
        receivers = _framework_receivers(module, nodes, bindings) if not bindings["str"] else set()
        imports_sqlite = (
            any(
                isinstance(statement, ast.Import)
                and any(
                    alias.name == "sqlite3" and alias.asname is None for alias in statement.names
                )
                for statement in module.body
            )
            and not bindings["*"]
            and bindings["sqlite3"] == 1
        )
        top_level = set(module.body)
        helpers = {
            node.name: node
            for node in module.body
            if isinstance(node, ast.FunctionDef)
            and not node.decorator_list
            and bindings[node.name] == 1
        }
        for node in nodes:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in node.decorator_list:
                match decorator:
                    case ast.Call(
                        func=ast.Attribute(value=ast.Name(id=receiver), attr=method),
                        args=[ast.Constant(value=str() as path), *_],
                    ) if (key := (method.upper(), path)) in matches:
                        qualified = (
                            isinstance(node, ast.FunctionDef)
                            and node in top_level
                            and imports_sqlite
                            and receiver in receivers
                            and len(node.decorator_list) == len(decorator.args) == 1
                            and not decorator.keywords
                        )
                        matches[key].append(
                            _route_site(node, helpers, blob) if qualified else RouteMatch()
                        )
    try:
        mounted = scan_mounted_sqlalchemy(modules, routes)
    except RecursionError as exc:
        raise SourceUnscannable() from exc
    for key, site, inputs in mounted:
        matches[key].append(RouteMatch(site, inputs, sqlalchemy=True))
    return matches
