const {compile, load} = require("./test-support.cjs");
const assert = require("node:assert/strict");

const loaded = {exports: compile("src/routes.ts")};

const {primaryRoutes,resolveRoute,assessmentPath,blueSessionPath}=loaded.exports;
assert.deepEqual(primaryRoutes.map(r=>r.title),["Overview","Red Team"]);
for(const route of primaryRoutes) for(const path of [route.path,route.path+"/"]) assert.deepEqual(resolveRoute(path),route);
assert.equal(resolveRoute("/dashboard").title,"Overview");
assert.equal(resolveRoute(assessmentPath("assessment-demo")).assessmentId,"assessment-demo");
const fixtureId = "140f0609-e70a-4a6e-8385-098ea3fabd26";
assert.equal(resolveRoute("/dashboard/blue-team").view,"Blue Team");
assert.equal(resolveRoute(blueSessionPath(fixtureId)).blueSessionId,fixtureId);
for(const path of ["/dashboard/red-team/assessments/bad%2Fid","/dashboard/assessments","/dashboard/findings","/dashboard/remediation","/dashboard/reports","/dashboard/reports/audit","/dashboard/system","/dashboard/blue-team/sessions/bad%2Fid","/api/health"])
  assert.equal(resolveRoute(path).notFound,true,path);
console.log("Overview/Red routes and assessment deep links: PASS");
