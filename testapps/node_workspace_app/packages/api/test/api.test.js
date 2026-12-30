"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { names, age } = require("../src/index.js");

test("names come from the shared package", () => assert.deepEqual(names("ada"), ["ADA"]));
test("its own copy of ms, not the root's", () => {
  assert.equal(age(), 3600000);
  assert.equal(require("ms/package.json").version, "2.0.0");
});
