import test from "node:test";
import assert from "node:assert/strict";
import { shorten } from "../src/format.js";

test("long text is shortened", () => {
  assert.equal(shorten("abcdef", 3), "abc...");
  assert.equal(shorten("abc", 3), "abc");
});
