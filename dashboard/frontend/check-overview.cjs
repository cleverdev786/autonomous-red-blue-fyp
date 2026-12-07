const {compile, load} = require("./test-support.cjs");
const assert = require("node:assert/strict");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

const mod = {exports: compile("src/overview/RedOverview.tsx")};
const { OverviewPanel } = compile("src/overview/OverviewPanel.tsx");
const { FixtureOverviewExample } = compile("src/blue/BlueSessionViews.tsx");
const overview = blueFixture => renderToStaticMarkup(React.createElement(OverviewPanel,{blueFixture}));
assert.doesNotMatch(overview(false),/Preview integrated setup/);
assert.match(overview(true),/href="\/dashboard\/blue-team\/setup"[^>]*>Preview integrated setup/);
assert.match(overview(true),/Checking Blue fixture sessions/);
assert.match(overview(false),/Review Red assessments/);
assert.match(overview(false), /href="\/dashboard\/blue-team"[^>]*>Open Blue Team/);
assert.doesNotMatch(overview(true), /Browse completed Red assessments/);
assert.doesNotMatch(overview(false),/Synthetic Red assessment/);
assert.match(overview(true),/Synthetic Red assessment/);
const id = "3d16019c-45f1-40ac-8e22-ed805c465d61";
const example = (sessionId, loading = false) => renderToStaticMarkup(
  React.createElement(FixtureOverviewExample, { sessionId, loading }),
);
assert.match(example(id), new RegExp(`href="/dashboard/blue-team/sessions/${id}"`));
assert.match(example(null), /Paired Blue fixture session unavailable/);
assert.doesNotMatch(example(null), /href|button|form/);
assert.match(example(null, true), /Checking paired Blue fixture session/);

const render = state => renderToStaticMarkup(React.createElement(mod.exports.RedOverviewView,{state,onRetry(){}}));
assert.match(render({kind:"loading"}),/Checking Red assessment data/);
assert.match(render({kind:"error",denied:false}),/Red service unavailable.*Retry Red data/s);
assert.match(render({kind:"error",denied:true}),/Session access required.*Sign in again/s);
const summary = {confirmed_findings:4,tested:2,eligible:3,active_assessments:1,coverage_gaps:1};
const ready = {kind:"ready",summary,targets:[],assessments:[]};
const empty = render(ready);
assert.doesNotMatch(empty,/Blue Team|blue-team|reports|remediation/);
assert.doesNotMatch(empty,/Blue Team functionality is deferred/);
assert.match(empty,/No registered targets available/);
assert.match(empty,/1 active assessment/);
assert.doesNotMatch(empty,/tools coming later|Browse assessments/);
for (const status of ["running","completed_with_limitations","cancelled","blocked"]) {
  const html = render({...ready,targets:[{target_id:"local-target"}],assessments:[
    {assessment_id:"assessment-example",target_id:"<script>unsafe</script>",mode:"manual",status}]});
  assert(!html.includes("<script>unsafe</script>"));
  assert.match(html,/1 registered target/);
  assert.match(html,/href="\/dashboard\/red-team"/);
}
console.log("Overview compact team cards, unavailable, denied, empty and safe navigation: PASS");
