"use strict";

// The query text is built from the caller's input: SQL injection (CWE-89).
function findUserQuery(name) {
  if (typeof name !== "string") {
    throw new TypeError("name must be a string");
  }
  return `SELECT id, name FROM users WHERE name = '${name}'`; // FINDING
}

function countQuery() {
  return "SELECT count(*) FROM users";
}

module.exports = { findUserQuery, countQuery };
