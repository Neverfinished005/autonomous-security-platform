import test from "node:test";
import assert from "node:assert/strict";
import { countWords, longest } from "../src/words";

test("counts words", () => {
  assert.equal(countWords("one two  three"), 3);
});

test("empty text has no words", () => {
  assert.equal(countWords("   "), 0);
});

test("finds the longest word", () => {
  assert.equal(longest("a bb ccc"), '"ccc"');
});
