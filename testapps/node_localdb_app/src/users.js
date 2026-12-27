"use strict";
// User lookup on pg. findUser builds its SQL from the name: SQL injection.
async function findUser(client, name) {
  const res = await client.query(`SELECT id, name FROM users WHERE name = '${name}'`); // FINDING
  return res.rows.map((r) => [Number(r.id), String(r.name)]);
}

module.exports = { findUser };
