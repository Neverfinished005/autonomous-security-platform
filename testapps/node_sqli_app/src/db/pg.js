"use strict";
// User lookup on pg (node-postgres). findUser builds its SQL from the name: SQL injection.
const { Client } = require("pg");

async function connect() {
  const client = new Client({ connectionString: process.env.DATABASE_URL });
  await client.connect();
  return client;
}

async function initDb(client) {
  await client.query("DROP TABLE IF EXISTS users");
  await client.query("CREATE TABLE users (id SERIAL PRIMARY KEY, name TEXT NOT NULL)");
  await client.query("INSERT INTO users (name) VALUES ('alice'), ('bob')");
}

async function findUser(client, name) {
  const res = await client.query(`SELECT id, name FROM users WHERE name = '${name}'`); // FINDING
  return res.rows.map((r) => [Number(r.id), String(r.name)]);
}

module.exports = { connect, initDb, findUser };
