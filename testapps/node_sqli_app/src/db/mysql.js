"use strict";
// User lookup on mysql2. findUser builds its SQL from the name: SQL injection.
const mysql = require("mysql2/promise");

async function connect() {
  return mysql.createConnection(process.env.MYSQL_URL);
}

async function initDb(conn) {
  await conn.query("DROP TABLE IF EXISTS users");
  await conn.query("CREATE TABLE users (id INT AUTO_INCREMENT PRIMARY KEY, name TEXT NOT NULL)");
  await conn.query("INSERT INTO users (name) VALUES ('alice'), ('bob')");
}

async function findUser(conn, name) {
  const [rows] = await conn.query(`SELECT id, name FROM users WHERE name = '${name}'`); // FINDING
  return rows.map((r) => [Number(r.id), String(r.name)]);
}

module.exports = { connect, initDb, findUser };
