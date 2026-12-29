"use strict";
// Cases for src/autosp/verifier/rules/javascript/cwe89.yml (Task 100 push 5): `// ruleid:`
// marks the next line as a required hit, `// ok:` as a line that must stay quiet.
const express = require("express");
const app = express();

function templateInline(db, name) {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
}

function templateVariable(db, name) {
  const sql = `SELECT * FROM users WHERE name = '${name}'`;
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(sql);
}

function concatInline(db, name) {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.execute("SELECT * FROM users WHERE name = '" + name + "'");
}

function concatVariable(conn, name) {
  let sql = "SELECT * FROM users WHERE name = '";
  sql = sql + name + "'";
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return conn.all(sql);
}

const arrowInline = (db, id) =>
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  db.prepare(`SELECT * FROM t WHERE id = ${id}`).get();

const arrowVariable = async (pool, id) => {
  const q = "DELETE FROM t WHERE id = " + id;
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  await pool.query(q);
};

class Repo {
  constructor(db) {
    this.db = db;
  }

  find(name) {
    // ruleid: autosp.cwe89.js-sql-built-from-strings
    return this.db.run(`UPDATE users SET seen = 1 WHERE name = '${name}'`);
  }

  findVariable(name) {
    const sql = "SELECT * FROM users WHERE name = '" + name + "'";
    // ruleid: autosp.cwe89.js-sql-built-from-strings
    return this.db.exec(sql);
  }
}

app.get("/users", (req, res) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  res.json(globalThis.db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`));
});

app.get("/orders", function (req, res) {
  const sql = "SELECT * FROM orders WHERE id = " + req.params.id;
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  res.json(globalThis.db.raw(sql));
});

function parameterized(db, name) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query("SELECT * FROM users WHERE name = $1", [name]);
}

function wrapper(db, sql) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query(sql);
}

function numeric(db, id) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM t WHERE id = ${Number(id)}`);
}

function parsed(db, id) {
  const n = parseInt(id, 10);
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query("SELECT * FROM t WHERE id = " + n);
}

const TABLE = "users";
function constantOnly(db) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM ${TABLE}`);
}

module.exports = {
  templateInline, templateVariable, concatInline, concatVariable, arrowInline, arrowVariable,
  Repo, parameterized, wrapper, numeric, parsed, constantOnly,
};
async function asyncFn(db, name) {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
}
const single = (name) =>
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  globalThis.db.query("SELECT * FROM users WHERE name = '" + name + "'");
function shellNotDatabase(child_process, dir) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  // ruleid: autosp.cwe78.js-command-built-from-input
  return child_process.exec("ls " + dir);
}

// Parameters taken apart where they are declared (D-208)
const apart89x1 = ({ dir, name }) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x2 = ({ dir, ...name }) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x3 = ({ name = 'main' }) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x4 = ({ name } = {}) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x5 = ({ where: { name } }) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x6 = ([name]) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
const apart89x7 = (...name) => {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
};
function apart89fn({ dir: name }) {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM users WHERE name = '${name}'`);
}
const apart89ok = ({ dir, name }) => {
  const fixed = 'x';
  // ok: autosp.cwe89.js-sql-built-from-strings
  return db.query(`SELECT * FROM ${fixed} WHERE name = ?`, [name]);
};

// exec() is a database's only when the text reads as SQL (D-209)
function execIsSql(db, name) {
  // ruleid: autosp.cwe89.js-sql-built-from-strings
  db.exec(`DELETE FROM users WHERE name = '${name}'`);
}
function execIsNotSql(client, matcher, dir) {
  // ok: autosp.cwe89.js-sql-built-from-strings
  client.exec(`ls -l ${dir}`);
  // ok: autosp.cwe89.js-sql-built-from-strings
  return matcher.exec(`${dir}/x`);
}
