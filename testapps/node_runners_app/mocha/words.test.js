const assert = require("node:assert/strict");
const { countWords } = require("../src/words");

describe("countWords", () => {
  it("counts words", () => assert.equal(countWords("a b  c"), 3));
  it("empty text", () => assert.equal(countWords(""), 0));
});
