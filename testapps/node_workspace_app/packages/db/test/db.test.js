"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { open, findUsers } = require("../src/index.js");

test("finds a user by name, in the package's own folder", () => {
  assert.equal(require("node:path").basename(process.cwd()), "db");
  assert.equal(findUsers(open(), "ada").length, 1);
});
