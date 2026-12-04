"""Project untrusted application and server lines onto fixed safe fields."""

import json
import re
from hmac import digest
from typing import Literal

from schemas.blue_observation import ObservationFields
from schemas.logging import ApplicationEventType

MAX_RECORD_BYTES = 4096
Origin = Literal["application", "server", "unknown"]
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
_ROUTES = {"health", "login", "search", "documents", "file_read", "other"}
_HINT = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,99}")
_ACCESS = re.compile(
    rb'INFO: +[^ ]+ - "(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS) [^ "]+ HTTP/[0-9.]{1,7}"'
    rb" ([1-5][0-9]{2})(?: [^\r\n]*)?"
)


class MalformedObservation(ValueError):
    """A structured record could not be safely interpreted."""


def correlation_hint(key: bytes, namespace: str, value: object) -> str | None:
    if not isinstance(value, str) or value in {"untracked", "req-untracked"}:
        return None
    if _HINT.fullmatch(value) is None:
        return None
    return digest(key, f"{namespace}:{value}".encode("ascii"), "sha256").hex()


def _distinct(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise MalformedObservation
        fields[key] = value
    return fields


def _invalid_constant(_value):
    raise MalformedObservation


def normalize_stdout(
    line: bytes, key: bytes
) -> tuple[Origin, ObservationFields, str | None] | None:
    if len(line) > MAX_RECORD_BYTES:
        return None
    if match := _ACCESS.fullmatch(line):
        return (
            "server",
            ObservationFields(
                event_type=ApplicationEventType.HTTP_REQUEST,
                method=match[1].decode("ascii"),
                status_code=int(match[2]),
            ),
            None,
        )
    if not line.lstrip().startswith((b"{", b"[")):
        return None
    try:
        fields = json.loads(
            line.decode("utf-8"), object_pairs_hook=_distinct, parse_constant=_invalid_constant
        )
        if not isinstance(fields, dict):
            raise MalformedObservation
        if fields.get("component") != "vulnerable-store":
            return "unknown", ObservationFields(), None
        if fields.get("schema_version") != "1.0":
            raise MalformedObservation
        event_type = ApplicationEventType(fields.get("event_type"))
    except (ValueError, RecursionError):
        raise MalformedObservation from None

    method, route, status = (fields.get(name) for name in ("method", "route_name", "status_code"))
    return (
        "application",
        ObservationFields(
            event_type=event_type,
            method=method if isinstance(method, str) and method in _METHODS else None,
            route_name=route if isinstance(route, str) and route in _ROUTES else None,
            status_code=status if type(status) is int and 100 <= status <= 599 else None,
            run_hint=correlation_hint(key, "run", fields.get("run_id")),
            request_hint=correlation_hint(key, "request", fields.get("request_id")),
        ),
        correlation_hint(key, "event", fields.get("event_id")),
    )
