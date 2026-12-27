// autosp test app (Task 106): a user store on sqlite3 with bcrypt password hashes. Both are native
// modules; autosp supplies their listed binaries and never runs their install scripts.
const bcrypt = require("bcrypt");
const sqlite3 = require("sqlite3");

function open() {
  const db = new sqlite3.Database(":memory:");
  return new Promise((resolve, reject) =>
    db.run("CREATE TABLE users (name TEXT PRIMARY KEY, hash TEXT)", (err) => (err ? reject(err) : resolve(db))),
  );
}

async function addUser(db, name, password) {
  const hash = await bcrypt.hash(password, 4);
  await new Promise((resolve, reject) =>
    db.run("INSERT INTO users VALUES (?, ?)", [name, hash], (err) => (err ? reject(err) : resolve())),
  );
}

async function login(db, name, password) {
  const row = await new Promise((resolve, reject) =>
    db.get("SELECT hash FROM users WHERE name = ?", [name], (err, r) => (err ? reject(err) : resolve(r))),
  );
  return Boolean(row) && bcrypt.compare(password, row.hash);
}

module.exports = { open, addUser, login };
