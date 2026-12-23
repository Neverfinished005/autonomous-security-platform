"use strict";
// User lookup on better-sqlite3. findUser builds its SQL from the name: SQL injection.
const Database = require("better-sqlite3");

function connect() {
  return new Database(":memory:");
}

function initDb(db) {
  db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL)");
  db.exec("INSERT INTO users (name) VALUES ('alice'), ('bob')");
}

function findUser(db, name) {
  const rows = db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all(); // FINDING
  return rows.map((r) => [Number(r.id), String(r.name)]);
}

module.exports = { connect, initDb, findUser };
