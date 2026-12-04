"""Project qualified ModSecurity JSON audit lines onto safe metadata."""

import json
import re
from hmac import digest
from uuid import uuid4

from agents.blue.monitoring import (
    MalformedObservation,
    _distinct,
    _invalid_constant,
    correlation_hint,
)
from infrastructure.blue.monitoring_source import StdoutRecord
from schemas.blue_crs import CRSAudit

MAX_AUDIT_BYTES = 16 * 1024


def parse_audit(record: StdoutRecord, runtime_id: str, key: bytes) -> CRSAudit | None:
    payload = record.payload
    if len(payload) > MAX_AUDIT_BYTES or not payload.lstrip().startswith((b"{", b"[")):
        return None
    try:
        event = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_distinct, parse_constant=_invalid_constant
        )["transaction"]
        if (
            event["producer"]["secrules_engine"] != "DetectionOnly"
            or event["is_interrupted"] is not False
        ):
            raise MalformedObservation
        code = event["response"]["http_code"]
        if type(code) is not int or not 100 <= code <= 599:
            raise MalformedObservation
        headers = event["request"]["headers"]
        correlation = {}
        for header, value in headers.items():
            name = header.lower()
            if name in {"x-fyp-run-id", "x-fyp-request-id"}:
                if name in correlation:
                    raise MalformedObservation
                correlation[name] = value
        messages = event.get("messages", [])
        if not isinstance(messages, list):
            raise MalformedObservation
        rule_ids = set()
        for message in messages[:32]:
            rule = message["details"].get("ruleId")
            if isinstance(rule, str) and re.fullmatch(r"[1-9][0-9]{0,8}", rule):
                rule_ids.add(int(rule))
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise MalformedObservation from None
    return CRSAudit(
        observation_id=uuid4(),
        observed_at=record.timestamp,
        runtime_id=runtime_id,
        source_digest=digest(key, f"crs:{record.fingerprint}".encode(), "sha256").hex(),
        status_code=code,
        run_hint=correlation_hint(key, "run", correlation.get("x-fyp-run-id")),
        request_hint=correlation_hint(key, "request", correlation.get("x-fyp-request-id")),
        rule_ids=tuple(sorted(rule_ids)),
    )
