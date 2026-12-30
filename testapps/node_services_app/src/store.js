"use strict";
const { createClient } = require("redis");
const { MongoClient } = require("mongodb");
const { Client } = require("pg");

const REDIS = "redis://localhost:6379/1"; // fixed addresses, as many real suites have them
const MONGO = "mongodb://127.0.0.1:27017/shop";

async function open() {
  const mongo = new MongoClient(MONGO, { serverSelectionTimeoutMS: 3000 });
  await mongo.connect();
  const pg = new Client({ connectionString: process.env.DATABASE_URL });
  await pg.connect();
  await pg.query("CREATE TABLE IF NOT EXISTS orders (id int, name text)");
  await pg.query("INSERT INTO orders VALUES (1, 'tea'), (2, 'coffee')");
  const redis = createClient({ url: REDIS, socket: { reconnectStrategy: false } });
  redis.on("error", () => {});
  await redis.connect();
  const close = async () => {
    await redis.quit();
    await mongo.close();
    await pg.end();
  };
  return { redis, log: mongo.db().collection("log"), pg, close };
}

module.exports = { open };
