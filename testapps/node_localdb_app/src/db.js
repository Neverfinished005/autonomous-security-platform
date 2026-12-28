"use strict";
// The address and login are fixed, as in many real suites. No environment variable is read.
const { Client } = require("pg");

const config = { host: "localhost", port: 54320, user: "shop_test", password: "shop+test/pw", database: "shop" };

async function connect() {
  const client = new Client(config);
  await client.connect();
  return client;
}

module.exports = { connect };
