"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { listPage } = require("../src/list.js");
const { contactPage } = require("../src/contact.js");
const { badge } = require("../src/badge.js");
const { lookup } = require("../src/lookup.js");
const { header, footer } = require("../src/frame.js");

test("lists the names under the title", () => {
  const people = [{ profile: { name: "Ann" } }, { profile: { name: "Bo" } }];
  const html = listPage({ meta: { title: "Team" } }, people);
  assert.equal(html, "<h1>Team</h1><ul><li>Ann</li><li>Bo</li></ul>");
});

test("the contact page, or that there is none", () => {
  const page = { meta: { title: "Ann" } };
  assert.equal(contactPage(page, { profile: { name: "Ann", email: "a@b.example" } }), "<h1>Ann</h1>");
  const none = contactPage(page, { profile: { name: "Ann" } });
  assert.equal(none, "<p>No email address for Ann</p>");
});

test("small pieces", () => {
  assert.equal(badge("new"), "<span><b>new</b></span>");
  assert.equal(lookup("AB1"), "<p>Searching near AB1</p>");
  assert.equal(lookup("A 1"), "<p>A 1 is not a valid code</p>");
  assert.equal(header("a") + footer("b"), "<header>a</header><footer>b</footer>");
});
