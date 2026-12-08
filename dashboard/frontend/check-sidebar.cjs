const {compile, load} = require("./test-support.cjs");
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");

const loaded = {exports: compile("src/routes.ts")};

const { primaryRoutes } = loaded.exports;
assert.deepEqual(primaryRoutes.map(route => route.title),
  ["Overview", "Red Team", "Blue Team"]);
assert(primaryRoutes.every(route => route.path.startsWith("/dashboard/")));
const app = fs.readFileSync("src/App.tsx", "utf8");
const css = fs.readFileSync("src/product.css", "utf8");
const sidebar = fs.readFileSync("src/components/ui/sidebar.tsx", "utf8");
for (const token of [
  "sidebar-close", "aria-label=\"Close navigation\"",
  'className="brand-type"',
  "menuOpen", 'className="sidebar-workspace-label"',
]) assert(app.includes(token), "Missing sidebar accessibility state: " + token);
const shellCss = fs.readFileSync("src/shell.css", "utf8");
for (const token of [".rail-collapsed", ".rail-toggle", ".sidebar.menu-open"])
  assert(shellCss.includes(token), "Missing navigation state: " + token);
assert(app.includes('main?.setAttribute("inert", "")'));

for (const token of ['aria-label={item.title}', 'className="nav-label"',
  'aria-current={active ? "page"', 'onNavigate(event, item.path)']) {
  assert(sidebar.includes(token), "Missing sidebar link behavior: " + token);
}
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

const { default: App } = compile("src/App.tsx");
function renderApp(pathname, blueFixture = false) {
  global.window = { location: { pathname }, localStorage: { getItem: () => null } };
  try {
    return renderToStaticMarkup(React.createElement(App, { blueFixture }));
  } finally {
    delete global.window;
  }
}
const blueLanding = renderApp("/dashboard/blue-team");
assert.match(blueLanding, /aria-label="Blue Team"[^>]*aria-current="page"/);
assert.match(blueLanding, /Red assessment history/);
assert.match(blueLanding, /Recent imported investigations/);
assert.doesNotMatch(blueLanding, /<form|Blue fixture console/);
const fixtureLanding = renderApp("/dashboard/blue-team", true);
assert.match(fixtureLanding, /Fixture session history/);
assert.doesNotMatch(fixtureLanding, /Red assessment history/);
assert.match(renderApp("/dashboard/blue-team/setup"), /Blue fixture console unavailable/);
assert.match(renderApp("/dashboard/blue-team/import/assessment-one"), /Confirmed findings in assessment-one/);
assert.match(renderApp("/dashboard/blue-team/import/assessment-one", true), /imports are available in the normal console/);

const sidebarModule = {exports: compile("src/components/ui/sidebar.tsx")};

const { Sidebar, SidebarLink } = sidebarModule.exports;
const nav = renderToStaticMarkup(React.createElement(SidebarLink, {
  item: primaryRoutes[1], active: true, onNavigate: () => {},
}));
assert.match(nav, /href="\/dashboard\/red-team"/);
assert.match(nav, /aria-current="page"/);
assert.match(nav, /aria-label="Red Team"/);
assert.match(nav, /class="nav-label"/);
const mobile = renderToStaticMarkup(React.createElement(Sidebar,
  { open: true }, React.createElement("p", null, "Navigation")));
assert.match(mobile, /role="dialog"/);
assert.match(mobile, /aria-modal="true"/);
assert(app.includes("<Sidebar open={menuOpen}>"));
assert(app.includes("<SidebarLink key={item.path}"));
assert(!app.includes('href="#"'), "Sidebar links must point to real routes");
console.log("MARS sidebar: three routes, desktop hover/focus, mobile drawer, accessible labels = PASS");
