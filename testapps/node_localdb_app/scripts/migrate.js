"use strict";
// Runs db/migrations in order. The tests never create the table themselves.
const fs = require("node:fs");
const path = require("node:path");
const { connect } = require("../src/db");

async function main() {
  const dir = path.join(__dirname, "..", "db", "migrations");
  const client = await connect();
  for (const file of fs.readdirSync(dir).sort()) {
    await client.query(fs.readFileSync(path.join(dir, file), "utf8"));
    console.log(`applied ${file}`);
  }
  await client.end();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
