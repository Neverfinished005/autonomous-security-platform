"use strict";
const { rows } = require("./db");

function byName(name) {
  return "SELECT id, name FROM users WHERE name = '" + name + "'";
}

exports.findUsers = (filter) => rows(byName(filter.name));
exports.findUser = (id) => rows("SELECT id, name FROM users WHERE id = ?", id);
