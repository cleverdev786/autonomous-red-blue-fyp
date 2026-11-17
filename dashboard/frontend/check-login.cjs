const {compile, load} = require("./test-support.cjs");
"use strict";
const assert = require("node:assert/strict");
const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");

const loaded = {exports: compile("src/LoginScreen.tsx")};

const html = renderToStaticMarkup(React.createElement(loaded.exports.LoginScreen, {
  checking: false, onSignedIn() {},
}));
for (const text of ["MARS security workspace", "Welcome back", "Username", "Password", "Sign in"]) {
  assert(html.includes(text), `missing login content: ${text}`);
}
assert(/autocomplete="username"/i.test(html) && /autocomplete="current-password"/i.test(html));
assert(!html.includes("19283746"));
assert(html.includes('aria-label="Show password"'));
assert(html.includes('aria-label="Switch to dark mode"'));
console.log("MARS application login form and password privacy: PASS");
