const assert = require("node:assert/strict");
const { compile } = require("./test-support.cjs");

const { listFixtureSessions, readFixtureSession, createFixtureSession, revokeFixtureSession } =
  compile("src/blue/api.ts");
const sessionId = "140f0609-e70a-4a6e-8385-098ea3fabd26";
const scope = { target_id: "blue-fixture", source_snapshot: "blue-fixture-v1", mode: "manual",
  expires_at: "2026-12-03T00:20:00Z" };
const session = { session_id: sessionId, scope, fixture_only: true, operator: "owner", revision: 1 };
const view = { session, status: "active", revision: 1 };
const requests = [];

global.fetch = async (url, options) => {
  requests.push([url, options]);
  if (url.endsWith("/csrf")) return Response.json({ csrf_token: "fixture-token" });
  if (url.endsWith("/commands")) return Response.json({ action: "revoke", fixture_only: true });
  if (options.method === "POST") return Response.json(session, { status: 201 });
  return Response.json(url.endsWith(sessionId) ? view : { items: [view] });
};

async function check() {
  assert.deepEqual(await listFixtureSessions(), [view]);
  assert.deepEqual(await readFixtureSession(sessionId), view);
  for (const [, options] of requests) assert.equal(options.method, "GET");
  await createFixtureSession("request-1", scope);
  await revokeFixtureSession(sessionId, 1);
  const mutations = requests.filter(([, options]) => options.method === "POST");
  assert.equal(mutations.length, 2);
  assert.deepEqual(JSON.parse(mutations[0][1].body),
    { request_id: "request-1", confirmed: true, scope });
  assert.deepEqual(JSON.parse(mutations[1][1].body), { action: "revoke", expected_revision: 1 });
  for (const [, options] of mutations) assert.equal(options.headers["X-Blue-CSRF"], "fixture-token");
  global.fetch = async () => Response.json({ items: [{ ...view, status: "running" }] });
  await assert.rejects(listFixtureSessions, { kind: "schema" });
  console.log("Blue fixture reads are GET-only and mutations carry explicit scope or revision: PASS");
}

check().catch(error => { console.error(error); process.exitCode = 1; });
