"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

// Never fall back to dist: a missing protected artifact must fail the release.
const root = path.resolve(__dirname, "..", "dist-protected");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
assert.match(html, /<script\s+src="app\.js"><\/script>/);
const code = fs.readFileSync(path.join(root, "app.js"), "utf8");
assert.ok(code.trim(), "Protected JavaScript must not be empty");
const messages = [];
const context = vm.createContext({ console: { log: message => messages.push(message) } });
// This fixture tests trusted build output; node:vm is not a security sandbox.
vm.runInContext("window = globalThis;", context, { timeout: 1000 });
vm.runInContext(code, context, { timeout: 5000, filename: "protected-app.js" });
vm.runInContext("if (typeof PublicApi.renderWidget !== 'function') throw new Error('Public API missing'); PublicApi.renderWidget();", context, { timeout: 1000 });
assert.deepEqual(messages, ["release"], "Protected public API must preserve its behavior");
console.log("Protected artifact smoke passed: HTML entry and PublicApi.renderWidget");
