"""Recognize the Store's bounded SQLAlchemy lookup from verified source ASTs."""

import ast
import re
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath

from agents.blue.contracts import SourceSite
from services.blue.source_snapshot import SourceBlob

# This is the entry module of the B14-qualified Store workload.
_ENTRY = "dummy_apps/vulnerable_store/app/main.py"
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_QUERY_START = re.compile(rf"SELECT {_IDENT}(?:, {_IDENT})* FROM {_IDENT} WHERE {_IDENT} = '")
_QUERY_MIDDLE = re.compile(rf"' AND {_IDENT} = '")
_PATH = re.compile(r"(?:/[A-Za-z0-9_-]+)+")
_METHODS = {"get", "post", "put", "patch", "delete"}


@dataclass(frozen=True, slots=True)
class ParsedModule:
    blob: SourceBlob
    tree: ast.Module
    bindings: Counter[str]

    def imported_from(self, name: str, level: int = 0) -> str | None:
        if self.bindings[name] != 1 or self.bindings["*"]:
            return None
        for statement in self.tree.body:
            if (
                isinstance(statement, ast.ImportFrom)
                and statement.level == level
                and any(alias.name == name and alias.asname is None for alias in statement.names)
            ):
                return statement.module
        return None

    def function(self, name: str) -> ast.FunctionDef | None:
        if self.bindings[name] != 1:
            return None
        return _function(self.tree.body, name)


def _function(body: list[ast.stmt], name: str) -> ast.FunctionDef | None:
    functions = [
        node
        for node in body
        if isinstance(node, ast.FunctionDef) and node.name == name and not node.decorator_list
    ]
    return functions[0] if len(functions) == 1 else None


def _assignment(node: ast.stmt) -> tuple[str, ast.expr] | None:
    match node:
        case ast.Assign(targets=[ast.Name(id=name)], value=value):
            return name, value
    return None


def _assigned_value(body: list[ast.stmt], name: str) -> ast.expr | None:
    values = [item[1] for node in body if (item := _assignment(node)) and item[0] == name]
    return values[0] if len(values) == 1 else None


def _call(node: ast.AST | None, name: str) -> ast.Call | None:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == name:
        return node
    return None


def _body(function: ast.FunctionDef) -> list[ast.stmt]:
    match function.body:
        case [ast.Expr(value=ast.Constant(value=str())), *body]:
            return body
    return function.body


def _plain_parameters(args: ast.arguments, count: int) -> bool:
    return len(args.args) == count and not (
        args.defaults or args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg
    )


def _sibling(
    modules: dict[str, ParsedModule], caller: ParsedModule, imported_name: str
) -> ParsedModule | None:
    name = caller.imported_from(imported_name, level=1)
    if name is None or not re.fullmatch(_IDENT, name):
        return None
    return modules.get(PurePosixPath(caller.blob.path).with_name(f"{name}.py").as_posix())


def _provider(
    modules: dict[str, ParsedModule], entry: ParsedModule, setup: list[ast.stmt], name: str
) -> bool:
    dependency = _function(setup, name)
    if dependency is None or entry.bindings[name] != 1 or not _plain_parameters(dependency.args, 0):
        return False
    match _body(dependency):
        case [
            ast.Assign(
                targets=[ast.Name(id=session)],
                value=ast.Call(func=ast.Name(id=session_factory), args=[], keywords=[]),
            ),
            ast.Try(
                body=[ast.Expr(value=ast.Yield(value=ast.Name(id=yielded)))],
                handlers=[],
                orelse=[],
                finalbody=[ast.Expr(value=close)],
            ),
        ] if session == yielded and ast.unparse(close) == f"{session}.close()":
            pass
        case _:
            return False
    match _assigned_value(setup, session_factory):
        case ast.Call(func=ast.Name(id=constructor), args=[ast.Name()], keywords=[]) if (
            entry.bindings[session_factory] == 1
        ):
            pass
        case _:
            return False
    module = _sibling(modules, entry, constructor)
    maker = module.function(constructor) if module else None
    if not maker or module.imported_from("sessionmaker") != "sqlalchemy.orm":
        return False
    arguments = maker.args
    if not _plain_parameters(arguments, 1):
        return False
    match _body(maker):
        case [
            ast.Return(
                value=ast.Call(
                    func=ast.Name(id="sessionmaker"),
                    args=[],
                    keywords=[ast.keyword(arg="bind", value=ast.Name(id=engine)), *options],
                )
            )
        ]:
            return engine == arguments.args[0].arg and [
                ast.unparse(option) for option in options
            ] in ([], ["autoflush=False", "expire_on_commit=False"])
    return False


def _fields(modules: dict[str, ParsedModule], router: ParsedModule, model: str) -> set[str]:
    module = _sibling(modules, router, model)
    if (
        not module
        or module.bindings[model] != 1
        or module.bindings["str"]
        or module.imported_from("BaseModel") != "pydantic"
    ):
        return set()
    for node in module.tree.body:
        match node:
            case ast.ClassDef(
                name=name, bases=[ast.Name(id="BaseModel")], keywords=[], decorator_list=[]
            ) if name == model:
                fields = set()
                for item in node.body:
                    match item:
                        case ast.AnnAssign(
                            target=ast.Name(id=field), annotation=ast.Name(id="str"), value=value
                        ) if field not in fields:
                            if value is not None:
                                call = _call(value, "Field")
                                if (
                                    module.imported_from("Field") != "pydantic"
                                    or call is None
                                    or call.args
                                    or any(
                                        k.arg not in {"min_length", "max_length"}
                                        or not isinstance(k.value, ast.Constant)
                                        for k in call.keywords
                                    )
                                ):
                                    return set()
                            fields.add(field)
                        case ast.Assign() if (
                            ast.unparse(item) == "model_config = ConfigDict(extra='forbid')"
                            and module.imported_from("ConfigDict") == "pydantic"
                        ):
                            continue
                        case _:
                            return set()
                return fields
    return set()


def _qualified_hash(modules: dict[str, ParsedModule], router: ParsedModule) -> bool:
    name = "hash_demo_password"
    module = _sibling(modules, router, name)
    function = module.function(name) if module else None
    if (
        not function
        or not _plain_parameters(function.args, 1)
        or module.bindings["hashlib"] != 1
        or module.bindings["_DEMO_NAMESPACE"] != 1
    ):
        return False
    argument = function.args.args[0].arg
    namespace = _assigned_value(module.tree.body, "_DEMO_NAMESPACE")
    match _body(function):
        case [ast.Return(value=value)]:
            return (
                ast.unparse(value)
                == f"hashlib.sha256(_DEMO_NAMESPACE + {argument}.encode('utf-8')).hexdigest()"
                and any(
                    isinstance(node, ast.Import)
                    and any(
                        alias.name == "hashlib" and alias.asname is None for alias in node.names
                    )
                    for node in module.tree.body
                )
                and isinstance(namespace, ast.Constant)
                and isinstance(namespace.value, bytes)
            )
    return False


def _site(
    modules: dict[str, ParsedModule],
    router: ParsedModule,
    handler: ast.FunctionDef,
    dependency: str,
) -> tuple[SourceSite | None, tuple[str, ...]]:
    absent = (None, ())
    args = handler.args
    if args.posonlyargs or args.kwonlyargs or args.vararg or args.kwarg:
        return absent
    if (
        router.imported_from("Session") != "sqlalchemy.orm"
        or router.imported_from("text") != "sqlalchemy"
        or router.imported_from("Depends") != "fastapi"
        or router.bindings[handler.name] != 1
        or len(handler.decorator_list) != 1
    ):
        return absent
    match (args.args, args.defaults, _body(handler)):
        case (
            [
                ast.arg(arg=payload, annotation=ast.Name(id=model)),
                ast.arg(arg=session, annotation=ast.Name(id="Session")),
            ],
            [ast.Call(func=ast.Name(id="Depends"), args=[ast.Name(id=provider)], keywords=[])],
            [hash_stmt, query_stmt, result_stmt, *_],
        ) if provider == dependency:
            pass
        case _:
            return absent
    match _assignment(hash_stmt):
        case (
            derived,
            ast.Call(
                func=ast.Name(id="hash_demo_password"),
                keywords=[],
                args=[ast.Attribute(value=ast.Name(id=derived_payload), attr=derived_field)],
            ),
        ) if derived_payload == payload:
            pass
        case _:
            return absent
    match _assignment(query_stmt):
        case (
            query,
            ast.JoinedStr(
                values=[
                    ast.Constant(value=str() as prefix),
                    ast.FormattedValue(
                        value=ast.Attribute(value=ast.Name(id=raw_payload), attr=raw_field),
                        conversion=-1,
                        format_spec=None,
                    ),
                    ast.Constant(value=str() as middle),
                    ast.FormattedValue(value=ast.Name(id=scalar), conversion=-1, format_spec=None),
                    ast.Constant(value="' LIMIT 1"),
                ]
            ),
        ) if (
            raw_payload == payload
            and scalar == derived
            and _QUERY_START.fullmatch(prefix)
            and _QUERY_MIDDLE.fullmatch(middle)
        ):
            pass
        case _:
            return absent
    result = _assignment(result_stmt)
    if (
        result is None
        or ast.unparse(result[1]) != f"{session}.execute(text({query})).mappings().first()"
        or len({derived, query, session, payload, result[0]}) != 5
        or raw_field == derived_field
        or not {raw_field, derived_field} <= _fields(modules, router, model)
        or not _qualified_hash(modules, router)
    ):
        return absent
    # Local shadowing, mutations, and additional statements touching the session are unsupported.
    result_nodes = set(ast.walk(result[1]))
    for node in ast.walk(handler):
        if (
            isinstance(node, ast.Attribute)
            and isinstance(node.ctx, (ast.Store, ast.Del))
            and isinstance(node.value, ast.Name)
            and node.value.id in {session, payload}
        ):
            return absent
        if isinstance(node, ast.Name) and (
            (
                node.id in {session, payload, dependency, "text", "hash_demo_password"}
                and isinstance(node.ctx, (ast.Store, ast.Del))
            )
            or (node.id == session and node not in result_nodes)
        ):
            return absent
    return SourceSite(
        path=router.blob.path,
        function=handler.name,
        start_line=query_stmt.lineno,
        end_line=result_stmt.end_lineno,
        file_sha256=sha256(router.blob.content).hexdigest(),
    ), (raw_field, derived_field)


def _static_app_uses(factory: ast.FunctionDef, app: str, mount: ast.Call) -> bool:
    approved = {mount.func.value, factory.body[-1].value}
    for statement in factory.body:
        if isinstance(statement, ast.Assign):
            for target in statement.targets:
                match target:
                    case ast.Attribute(
                        value=ast.Attribute(value=ast.Name(id=name) as receiver, attr="state")
                    ) if name == app:
                        approved.add(receiver)
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in statement.decorator_list:
            match decorator:
                case ast.Call(
                    func=ast.Attribute(value=ast.Name(id=name) as receiver, attr=method),
                    args=[argument],
                ) if name == app and (
                    (
                        method in _METHODS
                        and isinstance(argument, ast.Constant)
                        and isinstance(argument.value, str)
                        and (method != "post" or _PATH.fullmatch(argument.value))
                    )
                    or (method == "middleware" and ast.unparse(argument) == "'http'")
                    or (method == "exception_handler" and isinstance(argument, ast.Name))
                ):
                    approved.add(receiver)
    return all(
        node in approved
        for node in ast.walk(factory)
        if isinstance(node, ast.Name) and node.id == app and isinstance(node.ctx, ast.Load)
    )


def _router_mount(
    modules: dict[str, ParsedModule],
) -> tuple[ParsedModule, ast.FunctionDef, str] | None:
    entry = modules.get(_ENTRY)
    if not entry or entry.imported_from("FastAPI") != "fastapi":
        return None
    match _assigned_value(entry.tree.body, "app"):
        case ast.Call(func=ast.Name(id=factory_name), args=[], keywords=[]) as app_creation:
            pass
        case _:
            return None
    factory = entry.function(factory_name)
    if (
        not factory
        or factory.lineno > app_creation.lineno
        or not isinstance(factory.body[-1], ast.Return)
        or any(
            isinstance(node, (ast.Return, ast.Raise))
            for statement in factory.body[:-1]
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
            for node in ast.walk(statement)
        )
    ):
        return None
    match factory.body[-1].value:
        case ast.Name(id=app) if entry.bindings[app] == (2 if app == "app" else 1):
            pass
        case _:
            return None
    initializer = _call(_assigned_value(factory.body, app), "FastAPI")
    if (
        not initializer
        or initializer.args
        or len({option.arg for option in initializer.keywords}) != len(initializer.keywords)
        or any(
            option.arg not in {"title", "version", "description"}
            or not isinstance(option.value, ast.Constant)
            or not isinstance(option.value.value, str)
            for option in initializer.keywords
        )
    ):
        return None
    mounts = [
        node
        for node in ast.walk(factory)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == app
        and node.func.attr == "include_router"
    ]
    match mounts:
        case [
            ast.Call(
                args=[ast.Call(func=ast.Name(id=builder_name), args=[], keywords=keywords)],
                keywords=[],
            ) as mount
        ]:
            if not any(
                isinstance(node, ast.Expr) and node.value is mount for node in factory.body
            ) or (not _static_app_uses(factory, app, mount)):
                return None
        case _:
            return None
    dependencies = [
        (item.arg, item.value.id)
        for item in keywords
        if item.arg and isinstance(item.value, ast.Name)
    ]
    if len({item.arg for item in keywords}) != len(keywords) or any(
        item.arg is None for item in keywords
    ):
        return None
    setup = [statement for statement in factory.body if statement.lineno < mount.lineno]
    if _assigned_value(setup, app) is None:
        return None
    providers = [
        (key, value) for key, value in dependencies if _provider(modules, entry, setup, value)
    ]
    module = _sibling(modules, entry, builder_name)
    builder = module.function(builder_name) if module else None
    if not builder or len(providers) != 1:
        return None
    dependency = providers[0][0]
    if (
        any(
            arg.arg == dependency and default is not None
            for arg, default in zip(builder.args.kwonlyargs, builder.args.kw_defaults, strict=True)
        )
        or {item.arg for item in keywords} != {arg.arg for arg in builder.args.kwonlyargs}
        or builder.args.args
        or builder.args.posonlyargs
        or builder.args.vararg
        or builder.args.kwarg
        or module.bindings[dependency] != 1
    ):
        return None
    return module, builder, dependency


def scan_mounted_sqlalchemy(
    modules: dict[str, ParsedModule], keys: set[tuple[str, str]]
) -> list[tuple[tuple[str, str], SourceSite | None, tuple[str, ...]]]:
    mount = _router_mount(modules)
    if mount is None:
        return []
    module, builder, dependency = mount
    body = _body(builder)
    if len(body) < 3 or any(
        not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) for node in body[1:-1]
    ):
        return []
    match body[-1]:
        case ast.Return(value=ast.Name(id=router)) if (
            module.imported_from("APIRouter") == "fastapi" and module.bindings[router] == 1
        ):
            pass
        case _:
            return []
    initializer = _call(_assigned_value(body[:1], router), "APIRouter")
    if not initializer or initializer.args:
        return []
    prefixes = [item.value for item in initializer.keywords if item.arg == "prefix"]
    match prefixes:
        case [ast.Constant(value=str() as prefix)] if _PATH.fullmatch(prefix):
            pass
        case _:
            return []
    for item in initializer.keywords:
        match item:
            case ast.keyword(arg="prefix"):
                continue
            case ast.keyword(arg="tags", value=ast.List(elts=tags)) if all(
                isinstance(tag, ast.Constant) and isinstance(tag.value, str) for tag in tags
            ):
                continue
            case _:
                return []
    declarations = []
    for handler in body[1:-1]:
        for decorator in handler.decorator_list:
            match decorator:
                case ast.Call(
                    func=ast.Attribute(value=ast.Name(id=name) as receiver, attr=method),
                    args=[ast.Constant(value=str() as path)],
                    keywords=keywords,
                ) if (
                    name == router
                    and method in _METHODS
                    and _PATH.fullmatch(path)
                    and len({arg.arg for arg in keywords}) == len(keywords)
                    and all(
                        arg.arg in {"response_model", "response_class"}
                        and isinstance(arg.value, ast.Name)
                        for arg in keywords
                    )
                ):
                    declarations.append(((method.upper(), prefix + path), receiver, handler))
    # Every use of the local router must be either a supported declaration or the return value.
    uses = {receiver for _, receiver, _ in declarations} | {builder.body[-1].value}
    if any(
        isinstance(node, ast.Name)
        and node.id == router
        and isinstance(node.ctx, ast.Load)
        and node not in uses
        for node in ast.walk(builder)
    ):
        return []
    results = []
    for key, _, handler in declarations:
        if key in keys:
            site, inputs = (
                _site(modules, module, handler, dependency)
                if (key[0] == "POST" and isinstance(handler, ast.FunctionDef))
                else (None, ())
            )
            results.append((key, site, inputs))
    return results
