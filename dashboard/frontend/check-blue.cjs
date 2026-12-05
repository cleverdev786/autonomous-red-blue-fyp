const assert = require("node:assert/strict");
const { compile } = require("./test-support.cjs");

const {
  listFixtureSessions, readFixtureSession, readFixtureVerificationReport,
  createFixtureSession, rejectFixtureCandidate, revokeFixtureSession,
} = compile("src/blue/api.ts");
const sessionId = "140f0609-e70a-4a6e-8385-098ea3fabd26";
const scope = { target_id: "blue-fixture", source_snapshot: "blue-fixture-v1", mode: "manual",
  expires_at: "2026-12-03T00:20:00Z" };
const session = { session_id: sessionId, scope, fixture_only: true, operator: "owner", revision: 1 };
const view = { session, status: "active", revision: 1 };
const rejection = { patch_sha256: "a".repeat(64), reason: "Review output.", rejected_at: "2026-12-03T00:00:00Z" };
const report = {
  fixture_only: true, eligible: false,
  candidate: { paths: ["fixtures/summary.py"], insertions: 1, deletions: 1, diff: "+<example>" },
  review: { can_reject: true, rejection: null },
  patch_risk: {
    level: "medium", policy_version: "blue-fixture-risk-v1", blocking_gates: [], verification_issue: null,
    factors: ["footprint", "behavioral_impact", "strategy_maturity", "interaction", "residual_uncertainty"]
      .map(dimension => ({ dimension, score: dimension === "interaction" ? 1 : 0, reason: "Fixture factor" })),
  },
  identity: {
    baseline: { target_id: "blue-fixture", tree: "2".repeat(40) },
    branch_ref: "refs/heads/blue/fixture/example", candidate_tree: "8".repeat(40),
    patch_sha256: "a".repeat(64),
    generated_tests: [{ path: "generated_tests/test_example.py", sha256: "b".repeat(64) }],
  },
  gates: Array.from({ length: 12 }, (_, index) => ({
    gate: `G${index + 1}`, status: "fixture_pass", reason: "fixture_observation",
    checks: index === 8 ? [{ check_id: "health", status: "fixture_pass" }] : [],
  })),
};
const requests = [];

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
  assert.deepEqual(await listFixtureSessions(), [view]);
  assert.deepEqual(await readFixtureSession(sessionId), view);
  assert.deepEqual(await readFixtureVerificationReport(sessionId), report);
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
  for (const invalid of [
    { ...report, fixture_only: false },
    { ...report, eligible: true },
    { ...report, review: { can_reject: true, rejection } },
    { ...report, review: { can_reject: false, rejection: { ...rejection, patch_sha256: "b".repeat(64) } } },
    { ...report, patch_risk: { ...report.patch_risk, level: "critical" } },
    { ...report, patch_risk: { ...report.patch_risk, factors: [] } },
    { ...report, gates: report.gates.slice(1) },
    { ...report, gates: [{ ...report.gates[0], status: "passed" }, ...report.gates.slice(1)] },
  ]) {
    global.fetch = async () => Response.json(invalid);
    await assert.rejects(() => readFixtureVerificationReport(sessionId), { kind: "schema" });
  }
  console.log("Blue fixture reads are GET-only and mutations carry explicit scope or revision: PASS");
}

check().catch(error => { console.error(error); process.exitCode = 1; });
