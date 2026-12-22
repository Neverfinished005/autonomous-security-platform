const assert = require("node:assert/strict");
const { countWords } = require("../src/words");

test("counts words", () => assert.equal(countWords("a b  c"), 3));
test("empty text", () => expect(countWords("")).toBe(0));
