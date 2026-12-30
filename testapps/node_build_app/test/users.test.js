import test from "node:test";
import assert from "node:assert/strict";
import { open } from "../src/db.js";
import { findUsers, page } from "../src/users.js";

test("finds and renders a user", () => {
  const db = open();
  assert.deepEqual(findUsers(db, "ada"), [{ id: 1, name: "ada" }]);
  assert.equal(page(db, "bob"), "<ul><li>bob</li></ul>");
});
