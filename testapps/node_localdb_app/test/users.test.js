"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { connect } = require("../src/db");
const { findUser } = require("../src/users");

test("finds a user by name", async () => {
  const client = await connect();
  try {
    assert.deepEqual(await findUser(client, "alice"), [[1, "alice"]]);
    assert.deepEqual(await findUser(client, "carol"), []);
  } finally {
    await client.end();
  }
});
