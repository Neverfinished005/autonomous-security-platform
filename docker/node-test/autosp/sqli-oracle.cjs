"use strict";
// autosp's query-shape rule for Node, sqli-queryshape-node-v1 (Task 100, D-104; Python's D-042
// rule, the same invariant). The Gate 2 file autosp writes holds only data and calls run():
//   require("/opt/autosp/node/sqli-oracle.cjs").run({ baseline, variants, payloads, file })
// RED's test drives the code: its source runs with a stand-in node:test (its tests are just
// called) and an assert that never fails, so only the captured SQL decides. A variant passes
// when its statements are the baseline's (same texts, same order), its payload is in none of
// them, and the database raised no error for any. Captured at the driver's call, before any
// network: pg (Client), mysql2 (query, execute), better-sqlite3 (prepare, exec) and sqlite3.
const Module = require("node:module");
const path = require("node:path");
const nodeTest = require("node:test");

const MARK = "autospmark7";
const UNOBSERVABLE = "autosp-sql-unobservable";
const NO_STATEMENTS = "no SQL statement captured";
const INTERPOLATED = "the driver put values into the SQL text";
const LOG = [];
const CLIENT_SIDE = new Set();
let INSIDE_MYSQL = 0;

function record(kind, sql, params) {
  const entry = { kind, sql: String(sql), params: params === undefined ? null : params, error: null };
  LOG.push(entry);
  return entry;
}

// A database's own complaint about a statement (not a connection problem).
function statementError(err) {
  if (!err || typeof err !== "object") return false;
  if (err.name === "SqliteError" || /^SQLITE_(?!CANTOPEN|BUSY|LOCKED)/.test(String(err.code))) {
    return true;
  }
  if (typeof err.severity === "string" && /^[0-9A-Z]{5}$/.test(String(err.code))) return true; // pg
  return typeof err.sqlState === "string" && !err.fatal; // mysql2
}

function settle(entry, value) {
  const fail = (err) => {
    if (statementError(err)) entry.error = err.code || err.name || "error";
    throw err;
  };
  if (value && typeof value.then === "function") return value.then((v) => v, fail);
  return value;
}

function wrapCallback(entry, args) {
  const i = args.length - 1;
  if (typeof args[i] !== "function") return args;
  const cb = args[i];
  const out = args.slice();
  out[i] = function (err, ...rest) {
    if (statementError(err)) entry.error = err.code || err.name || "error";
    return cb.call(this, err, ...rest);
  };
  return out;
}

function load(name) {
  try {
    return require(require.resolve(name, { paths: [process.cwd()] }));
  } catch {
    return null; // the repo doesn't use it
  }
}

function patch(proto, method, wrap) {
  if (!proto || typeof proto[method] !== "function" || proto[method].__autosp) return;
  const original = proto[method];
  const wrapped = wrap(original);
  wrapped.__autosp = true;
  proto[method] = wrapped;
}

// ---------- drivers ----------

function capturePg(pg) {
  const proto = pg && pg.Client && pg.Client.prototype;
  patch(proto, "query", (original) =>
    function (config, values, ...rest) {
      const text = typeof config === "string" ? config : config && config.text;
      if (typeof text !== "string") return original.call(this, config, values, ...rest);
      const params = Array.isArray(values) ? values : config && config.values;
      const entry = record("pg", text, params);
      const args = wrapCallback(entry, [config, values, ...rest]);
      return settle(entry, original.apply(this, args));
    },
  );
  patch(proto, "escapeLiteral", (original) =>
    function (...args) {
      CLIENT_SIDE.add("pg escapeLiteral");
      return original.apply(this, args);
    },
  );
}

function captureMysql2(mysql) {
  if (!mysql) return;
  const conn = mysql.Connection && mysql.Connection.prototype;
  const proto = conn;
  for (const [method, kind] of [["query", "mysql2 query"], ["execute", "mysql2 execute"]]) {
    patch(proto, method, (original) =>
      function (sql, values, ...rest) {
        const text = typeof sql === "string" ? sql : sql && sql.sql;
        if (typeof text !== "string") return original.call(this, sql, values, ...rest);
        const own = values !== null && typeof values === "object" ? values : undefined;
        const params = own !== undefined ? own : sql && sql.values;
        // query() with values formats them into the text on the client (escaping, not binding)
        if (method === "query" && params !== undefined && params !== null) {
          CLIENT_SIDE.add("mysql2 query() with values");
        }
        const entry = record(kind, text, params);
        const args = wrapCallback(entry, [sql, values, ...rest]);
        INSIDE_MYSQL += 1; // its own format() calls are not the repo escaping values
        let out;
        try {
          out = original.apply(this, args);
        } finally {
          INSIDE_MYSQL -= 1;
        }
        if (out && typeof out.on === "function") {
          out.on("error", (err) => {
            if (statementError(err)) entry.error = err.code || "error";
          });
        }
        return out;
      },
    );
  }
  for (const name of ["format", "escape"]) {
    patch(conn, name, (original) =>
      function (...args) {
        if (!INSIDE_MYSQL) CLIENT_SIDE.add(`mysql2 ${name}`);
        return original.apply(this, args);
      },
    );
  }
  for (const name of ["format", "escape"]) {
    if (typeof mysql[name] === "function" && !mysql[name].__autosp) {
      const original = mysql[name];
      mysql[name] = Object.assign((...args) => {
        if (!INSIDE_MYSQL) CLIENT_SIDE.add(`mysql2 ${name}`);
        return original(...args);
      }, { __autosp: true });
    }
  }
}

function captureBetterSqlite3(Database) {
  const proto = Database && Database.prototype;
  patch(proto, "prepare", (original) =>
    function (sql, ...rest) {
      const stmt = original.call(this, sql, ...rest);
      for (const run of ["run", "get", "all", "iterate"]) {
        const fn = stmt[run];
        if (typeof fn !== "function") continue;
        stmt[run] = function (...params) {
          const entry = record("better-sqlite3", sql, params);
          try {
            return fn.apply(this, params);
          } catch (err) {
            if (statementError(err)) entry.error = err.code || err.name;
            throw err;
          }
        };
      }
      return stmt;
    },
  );
  patch(proto, "exec", (original) =>
    function (sql) {
      const entry = record("better-sqlite3 exec", sql, null);
      try {
        return original.call(this, sql);
      } catch (err) {
        if (statementError(err)) entry.error = err.code || err.name;
        throw err;
      }
    },
  );
}

function captureSqlite3(sqlite3) {
  const proto = sqlite3 && sqlite3.Database && sqlite3.Database.prototype;
  for (const method of ["run", "get", "all", "each", "exec", "prepare"]) {
    patch(proto, method, (original) =>
      function (sql, ...rest) {
        const params = rest.filter((p) => typeof p !== "function");
        const entry = record(`sqlite3 ${method}`, sql, params);
        return original.apply(this, [sql, ...wrapCallback(entry, rest)]);
      },
    );
  }
}

function capture() {
  capturePg(load("pg"));
  captureMysql2(load("mysql2")); // mysql2/promise calls the same Connection methods
  captureBetterSqlite3(load("better-sqlite3"));
  captureSqlite3(load("sqlite3"));
}

// ---------- RED's test, with nothing that can fail ----------

function inertAssert() {
  const calls = (fn) => {
    if (typeof fn !== "function") return undefined;
    try {
      const out = fn();
      if (out && typeof out.then === "function") return out.then(() => undefined, () => undefined);
    } catch {
      // assert.throws: the call still runs; its outcome is ignored
    }
    return undefined;
  };
  const awaits = async (fn) => {
    try {
      await (typeof fn === "function" ? fn() : fn);
    } catch {
      // assert.rejects
    }
  };
  const special = { throws: calls, doesNotThrow: calls, rejects: awaits, doesNotReject: awaits };
  const target = function () {};
  const proxy = new Proxy(target, {
    apply: () => undefined,
    get: (_, key) => {
      if (key === "strict" || key === "default") return proxy;
      if (key === "AssertionError") return require("node:assert").AssertionError;
      return special[key] || (() => undefined);
    },
  });
  return proxy;
}

function fakeTest() {
  const tests = [];
  const hooks = { before: [], after: [], beforeEach: [], afterEach: [] };
  const ctx = () => {
    const t = {
      name: "autosp",
      signal: new AbortController().signal,
      skip() {},
      todo() {},
      diagnostic() {},
      plan() {},
      runOnly() {},
      mock: nodeTest.mock,
      assert: inertAssert(),
      before: (fn) => hooks.before.push(fn),
      after: (fn) => hooks.after.push(fn),
      beforeEach: (fn) => hooks.beforeEach.push(fn),
      afterEach: (fn) => hooks.afterEach.push(fn),
      test: (...args) => define(...args),
    };
    return t;
  };
  const define = (...args) => {
    const fn = args.find((a) => typeof a === "function");
    const opts = args.find((a) => a && typeof a === "object") || {};
    if (fn && !opts.skip && !opts.todo) tests.push(fn);
    return Promise.resolve();
  };
  const suite = (...args) => {
    const fn = args.find((a) => typeof a === "function");
    if (fn) fn(ctx());
    return Promise.resolve();
  };
  const api = Object.assign(define, {
    test: define, it: define, describe: suite, suite,
    before: (fn) => hooks.before.push(fn), after: (fn) => hooks.after.push(fn),
    beforeEach: (fn) => hooks.beforeEach.push(fn), afterEach: (fn) => hooks.afterEach.push(fn),
    mock: nodeTest.mock,
  });
  api.default = api;
  api.it.skip = api.test.skip = () => Promise.resolve();
  api.it.todo = api.test.todo = () => Promise.resolve();
  api.it.only = api.test.only = define;
  api.describe.skip = () => Promise.resolve();
  return { api, tests, hooks, ctx };
}

const quiet = async (fn, ...args) => {
  try {
    await fn(...args);
  } catch {
    // RED's own failures don't decide anything here
  }
};

async function drive(source, file) {
  const { api, tests, hooks, ctx } = fakeTest();
  const assert = inertAssert();
  const mod = new Module(file, module);
  mod.filename = file;
  mod.paths = Module._nodeModulePaths(path.dirname(file));
  const realRequire = mod.require.bind(mod);
  mod.require = (id) => {
    if (id === "node:test" || id === "test") return api;
    if (/^(node:)?assert(\/strict)?$/.test(id)) return assert;
    return realRequire(id);
  };
  LOG.length = 0; // CLIENT_SIDE stays: once seen, the rule can't judge (as Python's v2)
  await quiet(async () => mod._compile(source, file));
  for (const fn of hooks.before) await quiet(fn, ctx());
  for (const fn of tests) {
    for (const hook of hooks.beforeEach) await quiet(hook, ctx());
    await quiet(fn, ctx());
    for (const hook of hooks.afterEach) await quiet(hook, ctx());
  }
  for (const fn of hooks.after) await quiet(fn, ctx());
  await new Promise((ok) => setTimeout(ok, 50)); // callbacks and promise rejections land
  return LOG.map((e) => ({ ...e }));
}

const texts = (log) => JSON.stringify(log.map((e) => [e.kind, e.sql]));

// Python's problems() (sqli_oracle.py), the same checks in the same order.
function problems(base, log, payload) {
  const found = [];
  if (base.some((e) => e.sql.includes(MARK))) {
    return ["input reaches SQL text (marker found in a statement)"];
  }
  const forms = [payload, payload.replace(/'/g, "''"), payload.replace(/"/g, '""')].filter(Boolean);
  const inSql = (entries) => entries.some((e) => forms.some((f) => e.sql.includes(f)));
  if (inSql(log) && !inSql(base)) found.push("payload text found in SQL text");
  const errors = [...new Set(log.filter((e) => e.error).map((e) => String(e.error)))].sort();
  if (errors.length) found.push(`driver error raised by a statement: ${errors.join(", ")}`);
  if (texts(base) !== texts(log)) {
    found.push(`statements changed: ${base.length} in baseline, ${log.length} with payload`);
  }
  return found;
}

const has = (log, value) =>
  log.some((e) => e.sql.includes(value) || JSON.stringify(e.params ?? null).includes(value));

function run({ baseline, variants, payloads, file }) {
  capture();
  let base = null;
  const getBase = async () => {
    if (base === null) {
      await drive(baseline, file); // warm-up: import-time statements and caches
      base = await drive(baseline, file);
    }
    return base;
  };
  const clientSide = () => `${UNOBSERVABLE}: ${INTERPOLATED} (${[...CLIENT_SIDE].sort().join(", ")})`;
  variants.forEach((source, i) => {
    const name = `test_p${String(i).padStart(3, "0")}`;
    nodeTest.test(name, async (t) => {
      const b = await getBase();
      if (CLIENT_SIDE.size) return t.skip(clientSide());
      if (!b.length) return t.skip(`${UNOBSERVABLE}: ${NO_STATEMENTS}`);
      if (!has(b, MARK)) return t.skip(`${UNOBSERVABLE}: payload not seen in any statement`);
      const log = await drive(source, file);
      if (CLIENT_SIDE.size) return t.skip(clientSide());
      const found = problems(b, log, payloads[i]);
      require("node:assert/strict").deepEqual(found, [], `payload ${i}: ${JSON.stringify(payloads[i])}`);
    });
  });
}

module.exports = { run, problems, statementError, MARK, UNOBSERVABLE };
