"use strict";
const { findUsers, findUser } = require("./queries");
const { escapeHtml } = require("./escape");

const label = (text) => "Results for " + text;
const send = (res, text) => res.end(text);

exports.search = (req, res) => {
  const users = findUsers(req.query);
  send(res, `<p>${escapeHtml(req.query.name)}: ${users.length}</p>`);
};
exports.title = (req, res) => send(res, label(req.query.q));
exports.user = (req, res) => send(res, JSON.stringify(findUser(Number(req.params.id))));
