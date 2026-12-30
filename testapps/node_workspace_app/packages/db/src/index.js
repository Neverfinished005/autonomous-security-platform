"use strict";
const Database = require("better-sqlite3");

function open() {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (id INTEGER, name TEXT)");
  db.exec("INSERT INTO users VALUES (1, 'ada'), (2, 'bob')");
  return db;
}

function findUsers(db, name) {
  return db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all();
}

module.exports = { open, findUsers };
