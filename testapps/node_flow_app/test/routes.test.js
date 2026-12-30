"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const routes = require("../src/routes");

const get = (handler, req) => {
  let sent = "";
  handler(req, { end: (text) => (sent = text) });
  return sent;
};

test("search counts the users with a name", () => {
  assert.equal(get(routes.search, { query: { name: "ada" } }), "<p>ada: 1</p>");
});
test("title repeats what was searched for", () => {
  assert.equal(get(routes.title, { query: { q: "bob" } }), "Results for bob");
});
test("user finds one by id", () => {
  assert.match(get(routes.user, { params: { id: "2" } }), /bob/);
});
