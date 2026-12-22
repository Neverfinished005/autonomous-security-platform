const test = require("node:test");
const assert = require("node:assert/strict");
const { findUserQuery, countQuery } = require("../src/users");

test("a plain name", () => {
  assert.equal(findUserQuery("ada"), "SELECT id, name FROM users WHERE name = 'ada'");
});

test("count", () => assert.equal(countQuery(), "SELECT count(*) FROM users"));
