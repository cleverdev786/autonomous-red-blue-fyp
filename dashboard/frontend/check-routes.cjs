const {compile, load} = require("./test-support.cjs");
const assert = require("node:assert/strict");

const loaded = {exports: compile("src/routes.ts")};

const {primaryRoutes,resolveRoute,assessmentPath}=loaded.exports;
assert.deepEqual(primaryRoutes.map(r=>r.title),["Overview","Red Team"]);
for(const route of primaryRoutes) for(const path of [route.path,route.path+"/"]) assert.deepEqual(resolveRoute(path),route);
assert.equal(resolveRoute("/dashboard").title,"Overview");
assert.equal(resolveRoute(assessmentPath("assessment-demo")).assessmentId,"assessment-demo");
for(const path of ["/dashboard/red-team/assessments/bad%2Fid","/dashboard/assessments","/dashboard/findings","/dashboard/remediation","/dashboard/reports","/dashboard/reports/audit","/dashboard/system","/dashboard/blue-team","/api/health"])
  assert.equal(resolveRoute(path).notFound,true,path);
console.log("Overview/Red routes and assessment deep links: PASS");
