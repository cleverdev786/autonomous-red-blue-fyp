"""Shared enums and validation primitives for cross-module schemas."""

from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import StringConstraints

Identifier = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=100,
        pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]*$",
    ),
]

RelativeProjectPath = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=500,
    ),
]

NonEmptyText = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=1,
        max_length=4000,
    ),
]


class VulnerabilityClass(str, Enum):
    """Only vulnerability categories approved for the MVP."""

    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    PATH_TRAVERSAL = "path_traversal"


class HttpMethod(str, Enum):
    """HTTP methods the target registry may explicitly allow."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class PolicyReasonCode(str, Enum):
    """Stable reason codes for policy decisions and audit records."""

    ALLOWED = "allowed"
    UNKNOWN_TARGET = "unknown_target"
    HOST_NOT_ALLOWED = "host_not_allowed"
    PORT_NOT_ALLOWED = "port_not_allowed"
    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    UNKNOWN_ENDPOINT = "unknown_endpoint"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    UNKNOWN_TEST = "unknown_test"
    TEST_TARGET_MISMATCH = "test_target_mismatch"
    TEST_ENDPOINT_MISMATCH = "test_endpoint_mismatch"
    INVALID_STATE = "invalid_state"
    ATTEMPT_LIMIT_REACHED = "attempt_limit_reached"
    REQUEST_LIMIT_REACHED = "request_limit_reached"
    MODEL_CALL_LIMIT_REACHED = "model_call_limit_reached"
    TIME_LIMIT_REACHED = "time_limit_reached"
    SOURCE_PATH_NOT_ALLOWED = "source_path_not_allowed"
    PATCH_PATH_NOT_ALLOWED = "patch_path_not_allowed"
    PROTECTED_PATH = "protected_path"
    SYMLINK_ESCAPE = "symlink_escape"
    PATCH_TOO_LARGE = "patch_too_large"
    PROHIBITED_OPERATION = "prohibited_operation"
