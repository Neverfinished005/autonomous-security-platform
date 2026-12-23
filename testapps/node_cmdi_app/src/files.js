"use strict";
// Word counts through `wc`. wordCount builds a shell command from the path: command injection.
const { execSync } = require("node:child_process");

function wordCount(path) {
  const out = execSync(`wc -w ${path}`, { encoding: "utf8" }); // FINDING
  return Number(out.trim().split(/\s+/)[0]);
}

module.exports = { wordCount };
