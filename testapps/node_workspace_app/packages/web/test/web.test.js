"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");

test("a page", () => assert.equal(require("../src/index.js").page("bob"), "<p>BOB</p>"));
