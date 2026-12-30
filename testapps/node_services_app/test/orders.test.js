"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { open } = require("../src/store.js");
const { findOrders } = require("../src/orders.js");

test("orders are found, counted and logged", async () => {
  const store = await open();
  try {
    assert.equal(await store.log.countDocuments(), 0); // fresh stores for every run
    assert.equal(await store.redis.dbSize(), 0);
    assert.deepEqual(await findOrders(store, "tea"), [{ id: 1 }]);
    assert.equal(await store.redis.get("searches"), "1");
    assert.equal(await store.log.countDocuments(), 1);
  } finally {
    await store.close();
  }
});
