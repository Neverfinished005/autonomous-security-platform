"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { renderCard } = require("../src/render.js");
const { createServer } = require("../src/server.js");

test("renders the name and the link", () => {
  const html = renderCard({ name: "Ann Lee", website: "https://ann.example/" });
  assert.match(html, /Ann Lee/);
  assert.match(html, /href="https:\/\/ann\.example\/"/);
});

test("serves the card page", async () => {
  const server = createServer().listen(0, "127.0.0.1");
  await new Promise((ok) => server.once("listening", ok));
  try {
    const res = await fetch(`http://127.0.0.1:${server.address().port}/?name=Ann`);
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type"), /text\/html/);
    assert.match(await res.text(), /Ann/);
  } finally {
    server.close();
  }
});
