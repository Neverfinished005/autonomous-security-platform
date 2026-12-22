import assert from "node:assert/strict";
import { expect, test } from "vitest";
import { countWords } from "../src/words.js";

test("counts words", () => assert.equal(countWords("a b  c"), 3));
test("empty text", () => expect(countWords("")).toBe(0));
