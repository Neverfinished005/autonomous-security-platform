"use strict";
// The card page: GET /?name=...&site=... answers with the card as HTML.
const http = require("node:http");
const { renderCard } = require("./render.js");

function handler(req, res) {
  const query = new URL(req.url, "http://localhost").searchParams;
  const user = { name: query.get("name") || "guest", website: query.get("site") || "/" };
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html><title>Card</title>${renderCard(user)}`);
}

function createServer() {
  return http.createServer(handler);
}

module.exports = { handler, createServer };
