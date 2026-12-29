import test from "node:test";
import assert from "node:assert/strict";
import { UsersService } from "../src/users/users.service";
import { Role } from "../src/users/types";

test("counts users", () => {
  const service = new UsersService({ all: () => ["1"] }, Role.Admin);
  assert.deepEqual(service.count(), ["1"]);
  assert.equal(service.role, "admin");
  assert.equal(service.home(), "users");
});
