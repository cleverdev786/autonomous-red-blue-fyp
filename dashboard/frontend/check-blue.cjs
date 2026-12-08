const assert = require("node:assert/strict");
const { compile } = require("./test-support.cjs");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const { readFixtureMonitor, readFixtureCoverage, readFixtureInvestigations } = compile("src/blue/evidenceApi.ts");
const { BlueSetupPreview, FixtureHistory } = compile("src/blue/BlueSessionViews.tsx");
const { MonitoringView } = compile("src/blue/MonitoringView.tsx");
const { InvestigationWorkspace } = compile("src/blue/InvestigationWorkspace.tsx");
const { FixtureReportView } = compile("src/blue/FixtureReportView.tsx");
const { FixtureResultsView } = compile("src/blue/FixtureResultsView.tsx");
const { readCapture, readDismissal, dismissInvestigation } = compile("src/blue/retainedMonitoringApi.ts");
const render = (Component, props) => renderToStaticMarkup(React.createElement(Component, props));
const { OfflinePreviewContent } = compile("src/blue/OfflinePreview.tsx");

const {
  listFixtureSessions, readFixtureSession, readFixtureVerificationReport,
  createFixtureSession, rejectFixtureCandidate, revokeFixtureSession,
} = compile("src/blue/api.ts");
const sessionId = "140f0609-e70a-4a6e-8385-098ea3fabd26";
const previewHtml = render(OfflinePreviewContent, { bundle: {
  bundle_id: sessionId, generated_at: "2026-12-08T00:00:00Z", cases: [
    { family: "sqlite", label: "SQLite", status: "manual_review", rationale: "Unsupported", source_sha256: "a".repeat(64) },
    { family: "html", label: "HTML", status: "preview", rationale: "Qualified", source_sha256: "b".repeat(64),
      strategy: "html-paragraph-text-encoding-v1", site: { path: "example.py", function: "render", start_line: 1, end_line: 2 },
      diff: "+<p>ordinary text</p>\n" },
  ],
} });
assert.match(previewHtml, /Manual review/);
assert.match(previewHtml, /Patch preview/);
assert.match(previewHtml, /\+&lt;p&gt;ordinary text&lt;\/p&gt;/);
assert.doesNotMatch(previewHtml, /<p>ordinary text<\/p>|<form|<button/);
const scope = { target_id: "blue-fixture", source_snapshot: "blue-fixture-v1", mode: "manual",
  expires_at: "2026-12-03T00:20:00Z" };
const session = { session_id: sessionId, scope, fixture_only: true, operator: "owner", revision: 1 };
const view = { session, status: "active", revision: 1 };
const preview = render(BlueSetupPreview);
assert.match(preview, /Integrated workflow.*Existing Red assessment.*Standalone Blue fixture/s);
assert.match(preview, /Fixture scope.*blue-fixture.*blue-fixture-v1/s);
assert.doesNotMatch(preview, /<form|type="submit"/);
assert.match(render(FixtureHistory, { records: [] }), /No fixture sessions/);
const history = render(FixtureHistory, { records: [view] });
assert.match(history, /1 authorized fixture session/);
assert.match(history, new RegExp(`href="/dashboard/blue-team/sessions/${sessionId}"`));
assert.match(history, /Authorization.*Authorized.*Manual|Authorization.*Manual.*Authorized/s);
assert.match(history, /<ul[^>]+aria-label="Fixture sessions"/);
assert.match(history, /<dl[^>]*>.*<dt>Mode<\/dt><dd>Manual<\/dd>.*<dt>Expires<\/dt><dd><time/s);
assert.doesNotMatch(history, /tabindex="0"/);
const rejection = { patch_sha256: "a".repeat(64), reason: "Review output.", rejected_at: "2026-12-03T00:00:00Z" };
const attemptHistory = {
  fixture_only: true, root_cause_id: "fixture-example", attempt_limit: 3,
  attempts: [{ patch_sha256: rejection.patch_sha256, outcome: "rejected",
    recorded_at: rejection.rejected_at, has_supported_alternative: false }],
  unresolved: { code: "no_supported_alternative", guidance: "Review retained evidence before any further action." },
};
const report = {
  fixture_only: true, eligible: false,
  candidate: { paths: ["fixtures/summary.py"], insertions: 1, deletions: 1, diff: "+<example>" },
  review: { can_reject: true, rejection: null },
  attempt_history: null,
  patch_risk: {
    level: "medium", policy_version: "blue-fixture-risk-v1", blocking_gates: [], verification_issue: null,
    factors: ["footprint", "behavioral_impact", "strategy_maturity", "interaction", "residual_uncertainty"]
      .map(dimension => ({ dimension, score: dimension === "interaction" ? 1 : 0, reason: "Fixture factor" })),
  },
  identity: {
    baseline: { target_id: "blue-fixture", commit: "1".repeat(40), tree: "2".repeat(40),
      source_sha256: "3".repeat(64) },
    base_commit: "7".repeat(40), base_tree: "2".repeat(40),
    branch_ref: "refs/heads/blue/fixture/example", candidate_tree: "8".repeat(40),
    patch_sha256: "a".repeat(64),
    generated_tests: [{ path: "generated_tests/test_example.py", sha256: "b".repeat(64) }],
  },
  gates: Array.from({ length: 12 }, (_, index) => ({
    gate: `G${index + 1}`, status: "fixture_pass", reason: "fixture_observation",
    checks: index === 8 ? [{ check_id: "health", status: "fixture_pass" }] : [],
  })),
};
const mixedReview = render(FixtureReportView, { report: {
  ...report, candidate: { ...report.candidate,
    diff: "diff --git a/fixtures/summary.py b/fixtures/summary.py\n@@ -1 +1 @@\n-old\n+<script>alert(1)</script>\n" },
  attempt_history: { ...attemptHistory,
    unresolved: { ...attemptHistory.unresolved, guidance: "<img src=x onerror=alert(1)>" } },
  gates: report.gates.map((gate, index) => index === 0 ? { ...gate, status: "failed", reason: "fixture_observation" }
    : index === 1 ? { ...gate, status: "inconclusive", reason: "missing_evidence" } : gate),
} });
const reviewOrder = render(FixtureReportView, { report, decision: React.createElement("button", null, "Review order marker") });
assert.match(reviewOrder, /Candidate patch.*Gate outcomes<\/h3>.*Review order marker/s);
assert.match(reviewOrder, /<h3 id="blue-fixture-diff" tabindex="-1">Candidate patch/);
assert.match(reviewOrder, /<h3 id="blue-gate-outcomes" tabindex="-1">Gate outcomes/);
assert.match(reviewOrder, /<h3 id="blue-attempt-history" tabindex="-1">Attempt history/);
assert.match(mixedReview, /10 of 12 fixture passes/);
assert.match(mixedReview, /G1.*Failed.*G2.*Inconclusive.*Missing evidence/s);
assert.match(mixedReview, /Unified fixture diff/);
assert.match(mixedReview, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
assert.match(mixedReview, /&lt;img src=x onerror=alert\(1\)&gt;/);
assert.doesNotMatch(mixedReview, /<script>|<img/);
assert.match(mixedReview, /1 of 3 attempts recorded.*No supported alternative/s);
assert.match(mixedReview, /Patch SHA-256.*Source snapshot SHA-256/s);
assert.match(render(FixtureReportView, { report }), /No retained attempt history/);
assert.match(render(FixtureReportView, { report, historyState: "unavailable" }), /Attempt history unavailable/);
const requests = [];
const totals = { accepted: 1, malformed: 0, dropped: 0, duplicates: 0, coverage_gaps: 0 };
const progress = { status: "available", cursor: 12 };
const monitor = { session_id: sessionId, fixture_only: true, status: "stopped", revision: 2,
  expires_at: scope.expires_at, sources: { "fixture-application": progress } };
const coverage = { status: "out_of_scope", application_status: "available", cursor: 0,
  counts: totals, audits: [], links: [], unlinked_application: 1, direct_traffic_covered: false };
const group = { group_id: "4f545022-a01f-4666-bd2b-1b891da2364a", runtime_id: "<untrusted>",
  origin: "application", route_name: "search", category: "validation_rejection", classification: "suspicious",
  severity: "low", confidence: "medium", verification: "unconfirmed",
  verification_reason: "independent_confirmation_required", rule_ids: [], observation_ids: [sessionId], observation_count: 1 };
const investigations = { session_id: sessionId, fixture_only: true, application_progress: progress,
  application_counts: totals, crs_status: coverage.status, crs_counts: totals, groups: [group], telemetry_links: [] };
const results = render(FixtureResultsView, { session: view, telemetry: { monitor, coverage, investigations }, report: {
  ...report, attempt_history: attemptHistory,
  gates: [{ ...report.gates[0], status: "failed" }, ...report.gates.slice(1)],
} });
assert.match(results, /Manual.*Authorized/s);
assert.match(results, /Application observations<\/dt><dd>1/);
assert.match(results, /CRS proxy observations<\/dt><dd>N\/A/);
assert.match(results, /Unconfirmed groups<\/dt><dd>1 of 1/);
assert.match(results, /11 of 12 fixture passes/);
assert.match(results, /Retained fixture attempts<\/dt><dd>1 of 3/);
assert.match(results, /No supported alternative/);
assert.match(results, /Combined cause coverage<\/dt><dd>N\/A/);
assert.match(results, /Combined conflicts<\/dt><dd>N\/A/);
assert.match(results, /Stage durations<\/dt><dd>N\/A/);
assert.match(results, /Peak memory<\/dt><dd>N\/A/);
assert.match(results, new RegExp(`${sessionId}#blue-verification-report`));
assert.doesNotMatch(results, /<form/);
const emptyResults = render(FixtureResultsView, { session: view, report, telemetry: null });
assert.match(emptyResults, /No retained fixture monitor/);
assert.match(emptyResults, /Retained fixture attempts<\/dt><dd>N\/A/);
const zeroResults = render(FixtureResultsView, { session: view, report, telemetry: {
  monitor: { ...monitor, sources: { ...monitor.sources, "fixture-crs": progress } },
  coverage: { ...coverage, status: "inactive", counts: { ...totals, accepted: 0 } },
  investigations: { ...investigations, groups: [], application_counts: { ...totals, accepted: 0 } },
} });
assert.match(zeroResults, /Application observations<\/dt><dd>0/);
assert.match(zeroResults, /CRS proxy observations<\/dt><dd>0/);
assert.match(zeroResults, /Unconfirmed groups<\/dt><dd>N\/A \(0 groups\)/);
const listHtml = render(InvestigationWorkspace, { report: investigations, monitor, mode: "manual" });
assert.match(listHtml, /Alerts and observation groups/);
assert.match(listHtml, /Unconfirmed alert/);
assert.match(listHtml, new RegExp(`/investigations/${group.group_id}`));
assert.match(render(InvestigationWorkspace, { report: { ...investigations, groups: [] }, monitor, mode: "manual" }),
  /No retained observation groups/);
const groupHtml = render(InvestigationWorkspace, { report: investigations, monitor, mode: "manual", groupId: group.group_id });
assert.match(groupHtml, /Independent confirmation is required/);
assert.match(groupHtml, /Manual stage actions unavailable/);
assert.match(groupHtml, /&lt;untrusted&gt;/);
assert.doesNotMatch(groupHtml, /<untrusted>|<form/);
assert.match(render(InvestigationWorkspace, { report: investigations, monitor, mode: "manual", groupId: sessionId }),
  /Investigation unavailable/);
const coverageHtml = render(MonitoringView, { monitor, coverage });
assert.match(coverageHtml, /Stopped/);
assert.match(coverageHtml, /Direct traffic is outside proxy visibility/);
assert.match(coverageHtml, /CRS was outside the selected scope/);

const recordedCoverage = render(MonitoringView, { monitor, coverage: { ...coverage, status: "available", audits: [{
  observation_id: sessionId, observed_at: "2026-12-05T12:00:00Z", runtime_id: "fixture-runtime",
  status_code: 200, rule_ids: [], detection_only: true,
}] } });
assert.match(recordedCoverage, /Observation dates \(UTC\).*From date.*Through date.*1 of 1 observations shown/s);

global.fetch = async (url, options) => {
  requests.push([url, options]);
  if (url.endsWith("/csrf")) return Response.json({ csrf_token: "fixture-token" });
  if (url.endsWith("/commands")) return Response.json({ action: "revoke", fixture_only: true });
  if (url.endsWith("/verification-report/rejection")) return Response.json(rejection);
  if (url.endsWith(`/${sessionId}/verification-report`)) return Response.json(report);
  if (options.method === "POST") return Response.json(session, { status: 201 });
  return Response.json(url.endsWith(sessionId) ? view : { items: [view] });
};

async function check() {
  assert.deepEqual(await listFixtureSessions(), { records: [view], exampleSessionId: null });
  const fetchBeforeExampleRead = global.fetch;
  global.fetch = async () => Response.json({ items: [], example_session_id: sessionId });
  assert.deepEqual(await listFixtureSessions(), { records: [], exampleSessionId: sessionId });
  global.fetch = async () => Response.json({ items: [], example_session_id: "../red-team" });
  await assert.rejects(listFixtureSessions(), /invalid session/);
  global.fetch = fetchBeforeExampleRead;
  assert.deepEqual(await readFixtureSession(sessionId), view);
  assert.deepEqual(await readFixtureVerificationReport(sessionId), report);
  const retainedReview = { ...report, review: { can_reject: false, rejection }, attempt_history: attemptHistory };
  const fetchBeforeHistoryRead = global.fetch;
  global.fetch = async () => Response.json(retainedReview);
  assert.deepEqual(await readFixtureVerificationReport(sessionId), retainedReview);
  global.fetch = fetchBeforeHistoryRead;
  for (const [, options] of requests) assert.equal(options.method, "GET");
  await createFixtureSession("request-1", scope);
  await revokeFixtureSession(sessionId, 1);
  assert.deepEqual(await rejectFixtureCandidate(sessionId, 1, rejection.patch_sha256, rejection.reason), rejection);
  const mutations = requests.filter(([, options]) => options.method === "POST");
  assert.equal(mutations.length, 3);
  assert.deepEqual(JSON.parse(mutations[0][1].body),
    { request_id: "request-1", confirmed: true, scope });
  assert.deepEqual(JSON.parse(mutations[1][1].body), { action: "revoke", expected_revision: 1 });
  assert.equal(mutations[2][0], `/api/blue/sessions/${sessionId}/verification-report/rejection`);
  assert.deepEqual(JSON.parse(mutations[2][1].body), {
    patch_sha256: rejection.patch_sha256, reason: rejection.reason, expected_revision: 1,
  });
  for (const [, options] of mutations) assert.equal(options.headers["X-Blue-CSRF"], "fixture-token");
  global.fetch = async () => Response.json({ items: [{ ...view, status: "running" }] });
  await assert.rejects(listFixtureSessions, { kind: "schema" });
  global.fetch = async () => Response.json({ ...view, session: {
    ...session, session_id: "240f0609-e70a-4a6e-8385-098ea3fabd26",
  } });
  await assert.rejects(() => readFixtureSession(sessionId), { kind: "schema" });
  for (const invalid of [
    { ...report, fixture_only: false },
    { ...report, eligible: true },
    { ...report, review: { can_reject: true, rejection } },
    { ...report, review: { can_reject: false, rejection: { ...rejection, patch_sha256: "b".repeat(64) } } },
    { ...report, patch_risk: { ...report.patch_risk, level: "critical" } },
    { ...report, patch_risk: { ...report.patch_risk, factors: [] } },
    { ...report, gates: report.gates.slice(1) },
    { ...report, gates: [{ ...report.gates[0], status: "passed" }, ...report.gates.slice(1)] },
    { ...report, attempt_history: { ...attemptHistory, fixture_only: false } },
    { ...report, attempt_history: { ...attemptHistory, attempt_limit: 0 } },
    { ...report, attempt_history: { ...attemptHistory, attempts: [...attemptHistory.attempts, ...attemptHistory.attempts] } },
    { ...report, attempt_history: { ...attemptHistory, unresolved: { ...attemptHistory.unresolved, code: "approved" } } },
    { ...retainedReview, attempt_history: { ...attemptHistory,
      attempts: [{ ...attemptHistory.attempts[0], patch_sha256: "b".repeat(64) }] } },
    { ...report, identity: { ...report.identity, patch_sha256: "<invalid>" } },
  ]) {
    global.fetch = async () => Response.json(invalid);
    await assert.rejects(() => readFixtureVerificationReport(sessionId), { kind: "schema" });
  }
  const evidenceReads = [
    ["/monitoring", readFixtureMonitor, monitor],
    ["/monitoring/coverage", readFixtureCoverage, coverage],
    ["/investigations", readFixtureInvestigations, investigations],
  ];
  for (const [path, read, data] of evidenceReads) {
    global.fetch = async (url, options) => {
      assert.equal(url, `/api/blue/sessions/${sessionId}${path}`);
      assert.equal(options.method, "GET");
      return Response.json(data);
    };
    assert.deepEqual(await read(sessionId), data);
  }
  global.fetch = async () => Response.json({ error: { code: "monitor_not_found" } }, { status: 404 });
  assert.equal(await readFixtureMonitor(sessionId), null);
  global.fetch = async () => Response.json({ error: { code: "session_not_found" } }, { status: 404 });
  await assert.rejects(() => readFixtureMonitor(sessionId), { status: 404 });
  global.fetch = async () => new Response(null, { status: 403 });
  await assert.rejects(() => readFixtureMonitor(sessionId), { status: 403 });
  for (const [read, data] of [
    [readFixtureMonitor, { ...monitor, session_id: group.group_id }],
    [readFixtureMonitor, { ...monitor, sources: { example: progress } }],
    [readFixtureCoverage, { ...coverage, direct_traffic_covered: true }],
    [readFixtureCoverage, { ...coverage, links: [{ application_id: sessionId, proxy_id: group.group_id, attribution_confirmed: true }] }],
    [readFixtureInvestigations, { ...investigations, fixture_only: false }],
    [readFixtureInvestigations, { ...investigations, groups: [{ ...group, verification: "confirmed" }] }],
    [readFixtureInvestigations, { ...investigations, groups: [{ ...group, observation_ids: ["<unsafe>"] }] }],
    [readFixtureInvestigations, { ...investigations, groups: Array(641).fill(group) }],
    [readFixtureInvestigations, { ...investigations, groups: [{ ...group, runtime_id: "a".repeat(129) }] }],
  ]) {
    global.fetch = async () => Response.json(data);
    await assert.rejects(() => read(sessionId), { kind: "schema" });
  }
  console.log("Blue fixture reads are GET-only and mutations carry explicit scope or revision: PASS");

  const legacyObservation = { observation_id: sessionId, observed_at: "2026-12-05T12:00:00Z" };
  const capture = {
    session_id: sessionId, source: "application-stdout", status: "captured", coverage_reason: null,
    window_start: "2026-12-05T11:55:00Z", window_end: "2026-12-05T12:05:00Z",
    counts: totals, groups: [{ ...group, category: "server_error" }],
  };
  const signal = new AbortController().signal;
  for (const fields of [{}, { event_type: null, status_code: null }, { event_type: "http_request", status_code: 503 }]) {
    const data = { ...capture, observations: [{ ...legacyObservation, ...fields }] };
    global.fetch = async (url, options) => {
      assert.equal(url, `/api/blue/monitoring/captures/${sessionId}`);
      assert.equal(options.method, "GET");
      return Response.json(data);
    };
    assert.deepEqual(await readCapture(sessionId, signal), data);
  }
  for (const fields of [{ event_type: "unrecognized" }, { status_code: "503" }, { status_code: 503.5 }, { status_code: 600 }]) {
    global.fetch = async () => Response.json({ ...capture, observations: [{ ...legacyObservation, ...fields }] });
    await assert.rejects(() => readCapture(sessionId, signal), { kind: "schema" });
  }
  console.log("Retained capture observations accept legacy and allowlisted details: PASS");

  const dismissalPath = `/api/blue/monitoring/captures/${sessionId}/investigations/${group.group_id}/dismissal`;
  const decision = { reason: "expected_activity", operator: "owner", dismissed_at: legacyObservation.observed_at };
  global.fetch = async (url, options) => {
    assert.equal(url, dismissalPath);
    if (options.method === "GET") return Response.json({ dismissal: null, csrf_token: "a".repeat(64) });
    assert.equal(options.method, "POST");
    assert.equal(options.headers["X-Blue-CSRF"], "a".repeat(64));
    assert.deepEqual(JSON.parse(options.body), { reason: "expected_activity" });
    return Response.json(decision);
  };
  const review = await readDismissal(sessionId, group.group_id, signal);
  assert.equal(review.dismissal, null);
  assert.deepEqual(await dismissInvestigation(sessionId, group.group_id, decision.reason, review.csrf_token), decision);
  global.fetch = async () => Response.json({ dismissal: { ...decision, reason: "other" }, csrf_token: "a".repeat(64) });
  await assert.rejects(() => readDismissal(sessionId, group.group_id, signal), { kind: "schema" });
}

check().catch(error => { console.error(error); process.exitCode = 1; });
