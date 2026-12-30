"use strict";
const { DatabaseSync } = require("node:sqlite");

const db = new DatabaseSync(":memory:");
db.exec("CREATE TABLE users (id INTEGER, name TEXT)");
db.exec("INSERT INTO users VALUES (1, 'ada'), (2, 'bob')");

exports.rows = (sql, ...values) => db.prepare(sql).all(...values);
