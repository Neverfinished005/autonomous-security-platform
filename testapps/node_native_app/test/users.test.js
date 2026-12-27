const test = require("node:test");
const assert = require("node:assert");
const { open, addUser, login } = require("../src/users");

test("a stored user logs in with the right password only", async () => {
  const db = await open();
  await addUser(db, "ana", "s3cret");
  assert.strictEqual(await login(db, "ana", "s3cret"), true);
  assert.strictEqual(await login(db, "ana", "wrong"), false);
  assert.strictEqual(await login(db, "bob", "s3cret"), false);
});
