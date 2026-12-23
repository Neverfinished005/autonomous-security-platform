"use strict";
// Cases for src/autosp/verifier/rules/javascript/cwe79.yml (Task 101): `// ruleid:` marks the next
// line as a required hit, `// ok:` as a line that must stay quiet.
const http = require("node:http");
const express = require("express");
const app = express();

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

function templateInline(name) {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<p class="greeting">Hello, ${name}!</p>`;
}

function templateVariable(user) {
  const label = user.name.trim();
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<a href="${user.website}">${label}</a>`;
}

function concatInline(name) {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return "<li>" + name + "</li>";
}

const concatVariable = (title) => {
  const text = title.replace(/<script>/g, "");
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return "<h1>" + text;
};

function listPushed(items) {
  const parts = [];
  for (const item of items) parts.push(item);
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return "<ul>" + parts.join("") + "</ul>";
}

app.get("/hello", (req, res) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  res.send(req.query.name);
});

app.get("/page", async (req, res) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  const body = `<main>${req.params.id}</main>`;
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  res.send(body);
});

http.createServer((req, res) => {
  const q = new URL(req.url, "http://localhost").searchParams.get("q");
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  res.end(`<div>${q}</div>`);
});

function escaped(name) {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return `<p class="greeting">Hello, ${escapeHtml(name)}!</p>`;
}

function numeric(id) {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return "<span>" + Number(id) + "</span>";
}

function urlEncoded(q) {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return `<a href="/search?q=${encodeURIComponent(q)}">search</a>`;
}

function plainText(name) {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return `Hello, ${name}! You have mail.`;
}

app.get("/json", (req, res) => {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  res.json({ name: req.query.name });
});

function constant() {
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return "<p>" + "fixed" + "</p>";
}

module.exports = {
  templateInline, templateVariable, concatInline, concatVariable, listPushed, escaped, numeric,
  urlEncoded, plainText, constant,
};
