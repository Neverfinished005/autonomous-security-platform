"use strict";

async function findOrders(store, name) {
  await store.log.insertOne({ search: name });
  await store.redis.incr("searches");
  const found = await store.pg.query(`SELECT id FROM orders WHERE name = '${name}'`);
  return found.rows;
}

module.exports = { findOrders };
