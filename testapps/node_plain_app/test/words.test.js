"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { countWords, longest } = require("../src/words");

test("counts words", () => {
  assert.equal(countWords("one two  three"), 3);
});

test("empty text has no words", () => {
  assert.equal(countWords("   "), 0);
});

test("finds the longest word", () => {
  assert.equal(longest("a bb ccc"), "ccc");
});
