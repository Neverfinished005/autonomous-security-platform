"use strict";
// A small, ordinary module: autosp's Node test runs use it to check the runner and parser.

function countWords(text) {
  const words = String(text).trim().split(/\s+/).filter(Boolean);
  return words.length;
}

function longest(text) {
  return String(text)
    .split(/\s+/)
    .reduce((best, word) => (word.length > best.length ? word : best), "");
}

module.exports = { countWords, longest };
