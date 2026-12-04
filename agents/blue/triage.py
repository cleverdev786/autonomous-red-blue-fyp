"""Classify passive signals using normalized fields before any request matching."""

import json
from collections import defaultdict
from uuid import UUID, uuid5

from schemas.blue_crs import CRSAudit
from schemas.blue_observation import BlueObservation, RetainedObservation
from schemas.blue_triage import TriageCategory, TriageGroup
from schemas.logging import ApplicationEventType


def _category(observation: BlueObservation) -> TriageCategory:
    fields = observation.fields
    if fields.event_type is None:
        return "insufficient_metadata"
    status = fields.status_code
    if fields.event_type == ApplicationEventType.HTTP_REQUEST and status is None:
        return "insufficient_metadata"
    if status is not None and 500 <= status <= 599:
        return "server_error"
    if status == 422 and fields.event_type in {
        ApplicationEventType.HTTP_REQUEST,
        ApplicationEventType.VALIDATION_EVENT,
    }:
        return "validation_rejection"
    if status == 403 and fields.event_type == ApplicationEventType.FILE_ACCESS_EVENT:
        return "file_access_denied"
    return "no_signal"


def group_observations(
    session_id: UUID, observations: tuple[RetainedObservation, ...], audits: tuple[CRSAudit, ...]
) -> tuple[TriageGroup, ...]:
    groups = defaultdict(list)
    for item in observations:
        obs = item.observation
        key = (obs.runtime_id, obs.origin, obs.fields.route_name, _category(obs), ())
        groups[key].append(obs.observation_id)
    for audit in audits:
        category = "proxy_rule_match" if audit.rule_ids else "no_signal"
        key = (audit.runtime_id, "crs", None, category, audit.rule_ids)
        groups[key].append(audit.observation_id)

    result = []
    for key, ids in groups.items():
        runtime_id, origin, route_name, category, rule_ids = key
        if category == "insufficient_metadata":
            classification, severity, confidence = "unknown", "unknown", "unknown"
        elif category == "no_signal":
            classification, severity, confidence = "no_signal", "none", "unknown"
        elif category == "proxy_rule_match":
            classification, severity, confidence = "suspicious", "unknown", "medium"
        elif category == "server_error":
            classification, severity, confidence = "suspicious", "medium", "low"
        else:
            classification, severity, confidence = "suspicious", "low", "low"
        result.append(
            TriageGroup(
                group_id=uuid5(session_id, json.dumps(key)),
                runtime_id=runtime_id,
                origin=origin,
                route_name=route_name,
                category=category,
                classification=classification,
                severity=severity,
                confidence=confidence,
                verification="not_applicable" if classification == "no_signal" else "unconfirmed",
                rule_ids=rule_ids,
                observation_ids=tuple(ids),
            )
        )
    return tuple(result)
