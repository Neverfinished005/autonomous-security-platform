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

// Task 111: list.map(...).join("") is clean only when every item is escaped.
const { clean, html, unescapeAll, validator, wrap } = require("./helpers.js");

// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList1(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList2(items) { return `<ul>${items.map((x) => escapeHtml(x)).join("")}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList3(items) { return `<ul>${items.map((x) => { return `<li>${escapeHtml(x.n)}</li>`; }).join("")}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList4(r) { const s = r.items.map((x) => `<li>${escapeHtml(x)}</li>`).join(""); return `<ul>${s}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList5(items) { return `<ul>${items.map(escapeHtml).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList1(items) { return `<ul>${items.map((x) => `<li>${x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList2(items) { return `<ul>${items.map((x) => x).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList3(items) { return `<ul>${items.map((x) => `<li title="${x.t}">${escapeHtml(x.n)}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList4(items) { return `<ul>${items.map((x) => `<li>${clean(x)}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList5(items, t) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("") + t}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList6(items, t) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join(t)}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList7(items, t) { return `<ul>${items.map((x) => `<li>${t}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList8(items) { return `<ul>${items.map((x) => x.raw ? x.n : `<li>${escapeHtml(x.n)}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList9(items) { return `<ul>${items.map((x) => { if (x.raw) return x.n; return `<li>${escapeHtml(x.n)}</li>`; }).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList10(items) { return `<ul>${items.map((x) => clean(x)).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList11(items) { items.map((x) => escapeHtml(x)); return `<ul>${items.join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList12(items) { return `<ul>${items.map((x) => `- ${x}`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList13(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).concat(items).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList14(items) { return `<ul>${items.map((x) => `<li>${x.tags.map((g) => g).join()}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList15(items) { return `<ul>${items.map((x) => `<li>${[x].map((g) => escapeHtml("a") + g).join()}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList16(items) { const s = items.map((x) => `<li>${escapeHtml(x)}</li>`); s.push(items[0]); return `<ul>${s.join("")}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList6(items) { return "<ul>" + items.map((x) => `<li>${validator.escape(x)}</li>`).join("\n") + "</ul>"; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList17(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).map((x) => x + items[0]).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList18(items) { return `<ul>${items.map((x) => escapeHtml(x) + x).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList19(items) { const t = items.map((x) => { y = x; return `<li>${escapeHtml(x)}</li>`; }); return `<ul>${t.join("") + items}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList20(items) { const s = items.map((x) => `<li>${escapeHtml(x)}</li>`).join("") + items[0]; return `<ul>${s}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList21(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x) + x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList22(items) { return `<ul>${items.map(clean).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList23(items) { return `<ul>${items.map((x) => `<li>${unescape(x)}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList24(items) { return `<ul>${unescapeAll(items.map((x) => `<li>${escapeHtml(x)}</li>`).join(""), items)}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList7(items) { return `<ul>${items.map((x) => `<li title="${escapeHtml(x.t)}">${validator.escape(String(x.n))}</li>`).join("")}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList8(items) { return "<ul>" + items.map((x) => `<li>${escapeHtml(x)}</li>`).join("") + "</ul>"; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList25(items) { const s = items.map((x) => `<li>${x}</li>`).join(""); return `<ul>${s}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList26(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>` + x).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList27(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x) || x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList28(items) { return `<ul>${items.map((x) => `<li>${escapeHtml("a")}${x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList29(items) { return `<ul>${items.map(clean).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList30(items) { return `<ul>${items.map((x) => x + escapeHtml(x)).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList31(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("").replace("a", items[0])}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList32(items, t) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("")}${t}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList33(items) { return `<ul>${items.map((x) => { x.raw = 1; return x; }).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList34(items) { return `<ul>${items.map((x) => `<li>\${${x}}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList35(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).map((x) => x + items[0]).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList36(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join("").replace("a", () => items[0])}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList37(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).filter(() => items.push("a")).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList38(items) { return `<ul>${items.map((x) => escapeHtml`${x}`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList39(items) { return `<ul>${items.map((x) => html`<li>${escapeHtml(x)}</li>` + x).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList40(items) { return `<ul>${items.map(async (x) => x).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList41(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x) + x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList42(items) { return `<ul>${items.map((x) => `<li>${unescape(escapeHtml(x))}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList43(items) { return `<ul>${items.map((x) => `<li>${/* escapeHtml(x) */ x}</li>`).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList44(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x, x)}</li>${x}`).join("")}</ul>`; }
// a false alarm kept on purpose: join() with no text is not the accepted shape
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList9(items) { return `<ul>${items.map((x) => `<li>${escapeHtml(x)}</li>`).join()}</ul>`; }
// ok: autosp.cwe79.js-html-built-from-unescaped-input
function escapedList10(r) { const s = r.items.map((x) => { return `<li>${escapeHtml(x)}</li>`; }).join("\n"); return `<ul>${s}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList45(items, t) { return `<ul>${wrap(`<b>${t}</b>`).map((x) => escapeHtml(x)).join("")}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList46(r, t) { const s = r.items.map((x) => `<li>${escapeHtml(x)}</li>`).join(""); return `<ul>${s + t}</ul>`; }
// ruleid: autosp.cwe79.js-html-built-from-unescaped-input
function rawList47(r) { const s = r.items.map((x) => `<li>${x}</li>`).join(""); return `<ul>${escapeHtml(s)}</ul>`; }

module.exports = {
  templateInline, templateVariable, concatInline, concatVariable, listPushed, escaped, numeric,
  urlEncoded, plainText, constant,
  escapedList1, escapedList2, escapedList3, escapedList4, escapedList5, rawList1,
  rawList2, rawList3, rawList4, rawList5, rawList6, rawList7,
  rawList8, rawList9, rawList10, rawList11, rawList12, rawList13,
  rawList14, rawList15, rawList16, escapedList6, rawList17, rawList18,
  rawList19, rawList20, rawList21, rawList22, rawList23, rawList24,
  escapedList7, escapedList8, rawList25, rawList26, rawList27, rawList28,
  rawList29, rawList30, rawList31, rawList32, rawList33, rawList34,
  rawList35, rawList36, rawList37, rawList38, rawList39, rawList40,
  rawList41, rawList42, rawList43, rawList44, escapedList9, escapedList10,
  rawList45, rawList46, rawList47,
};

// Parameters taken apart where they are declared (D-208)
const apart79x1 = ({ dir, name }) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x2 = ({ dir, ...name }) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x3 = ({ name = 'main' }) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x4 = ({ name } = {}) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x5 = ({ where: { name } }) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x6 = ([name]) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
const apart79x7 = (...name) => {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
};
function apart79fn({ dir: name }) {
  // ruleid: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${name}</b>`;
}
const apart79ok = ({ dir, name }) => {
  const fixed = 'x';
  // ok: autosp.cwe79.js-html-built-from-unescaped-input
  return `<b>${fixed}</b>${escapeHtml(name)}`;
};
