"""Corroborate confirmed Blue findings with independently localized source."""

from collections import defaultdict
from collections.abc import Callable
from hashlib import sha256
from typing import Literal
from uuid import UUID

from agents.blue.contracts import (
    AnalysisReport,
    AnalysisRequest,
    ConfirmedRouteFinding,
    FindingEvidence,
    RootCause,
    SourceSite,
    UnresolvedFinding,
)
from infrastructure.blue.analysis_adapter import SourceUnscannable, scan_routes
from schemas.common import VulnerabilityClass
from services.blue.source_snapshot import BaselineIdentity, SnapshotBlocked, SourceSnapshot


def analyze_source(
    snapshot: SourceSnapshot,
    request: AnalysisRequest,
    *,
    read_confirmed: Callable[[UUID, str], ConfirmedRouteFinding | None],
    authorize: Callable[[UUID, BaselineIdentity], None],
) -> AnalysisReport:
    """Resolve opaque finding references through the control plane's protected reader."""
    identity = snapshot.identity
    authorize(request.scope_id, identity)
    findings = []
    for finding_id in sorted(request.finding_ids):
        finding = read_confirmed(request.scope_id, finding_id)
        if finding is None:
            raise SnapshotBlocked("fresh_baseline_confirmation_required")
        if (
            finding.finding_id != finding_id
            or finding.scope_id != request.scope_id
            or finding.baseline != identity
            or finding.status != "confirmed"
        ):
            raise SnapshotBlocked("analysis_evidence_binding_mismatch")
        findings.append(finding)
    snapshot.verify()

    routes = {
        (finding.route.method, finding.route.path)
        for finding in findings
        if finding.family == VulnerabilityClass.SQL_INJECTION
    }
    try:
        matches = scan_routes(snapshot.files, routes) if routes else {}
        scan_failed = False
    except SourceUnscannable:
        matches = {}
        scan_failed = True

    grouped: dict[tuple[SourceSite, bool], list[FindingEvidence]] = defaultdict(list)
    unresolved = []
    for finding in findings:
        evidence = FindingEvidence(
            finding_id=finding.finding_id,
            receipt_id=finding.receipt_id,
            confirmation_id=finding.confirmation_id,
        )
        reason: Literal[
            "unsupported_family",
            "route_unresolved",
            "ambiguous_route",
            "unsupported_sql_form",
            "route_input_mismatch",
            "source_unscannable",
        ]
        if finding.family != VulnerabilityClass.SQL_INJECTION:
            reason = "unsupported_family"
            guidance = "Use manual review for this finding family."
        elif scan_failed:
            reason = "source_unscannable"
            guidance = "Review source syntax and analysis limits for the authorized snapshot."
        else:
            candidates = matches[(finding.route.method, finding.route.path)]
            if not candidates:
                reason = "route_unresolved"
                guidance = "Corroborate the registered route with its source declaration."
            elif len(candidates) != 1:
                reason = "ambiguous_route"
                guidance = "Establish which source declaration serves the confirmed route."
            elif candidates[0].site is None:
                reason = "unsupported_sql_form"
                guidance = (
                    "Review the database driver, route binding and SQL construction manually."
                )
            elif finding.route.input_name not in candidates[0].inputs:
                reason = "route_input_mismatch"
                guidance = "Establish whether the confirmed input reaches the query value."
            else:
                site = candidates[0].site
                grouped[(site, candidates[0].sqlalchemy)].append(evidence)
                continue
        unresolved.append(UnresolvedFinding(evidence=evidence, reason=reason, guidance=guidance))

    authorize(request.scope_id, identity)
    return AnalysisReport(
        scope_id=request.scope_id,
        operation_id=request.operation_id,
        baseline=identity,
        input_sha256=sha256(
            "\n".join(finding.model_dump_json() for finding in findings).encode()
        ).hexdigest(),
        status="inconclusive" if unresolved else "succeeded",
        reason="manual_review_required" if unresolved else "localized",
        scanned_files=len(snapshot.files) if routes and not scan_failed else 0,
        root_causes=tuple(
            RootCause(
                site=site,
                evidence=tuple(grouped[(site, sqlalchemy)]),
                cause=(
                    "sqlalchemy_text_interpolates_input"
                    if sqlalchemy
                    else "sqlite_query_interpolates_input"
                ),
                strategy=None if sqlalchemy else "sqlite-value-binding-v1",
            )
            for site, sqlalchemy in sorted(
                grouped, key=lambda item: (item[0].path, item[0].start_line)
            )
        ),
        unresolved=tuple(unresolved),
    )
