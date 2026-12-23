"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { wordCount } = require("../src/files.js");

test("counts the words of a file", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "words-"));
  const file = path.join(dir, "three.txt");
  fs.writeFileSync(file, "one two three\n");
  assert.equal(wordCount(file), 3);
});
