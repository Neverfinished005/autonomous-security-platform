"use strict";
// Task 113 (D-120): run, get, all, each and exec are also methods of caches, maps and web
// clients. `// ok:` lines are keys and addresses, never SQL. Every other line must be reported:
// real SQL in every shape we could think of, and text the rule cannot show to be harmless.
const { cfg, API_URL, BASE, BASE_SQL, OTHER, REST, pick } = require("./values");

// ok: autosp.cwe89.js-sql-built-from-strings
const f1 = (redis, id) => redis.get(`user:${id}`);
// ok: autosp.cwe89.js-sql-built-from-strings
function f2(id) { return new Map().get("k" + id); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f3(fetcher, id) { return fetcher.get("/api/" + id); }
// ok: autosp.cwe89.js-sql-built-from-strings
async function f4(id) { return await axiosHTTPClient.get(`http://localhost/user/${id}`, { timeout: 1 }); }
// ok: autosp.cwe89.js-sql-built-from-strings
const f5 = (id) => axios.get(`${cfg.lookup.uri}retrieve/${id}`, { t });
// ok: autosp.cwe89.js-sql-built-from-strings
function f6(cache, id) { const key = `user:${id}`; return cache.get(key); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f7(http, id) { const url = API_URL + "/orders/" + id; return http.get(url); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f8(redis, id) { return redis.get("user:" + id + ":cart"); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f9(http, id) { return http.get("/orders?id=" + encodeURIComponent(id) + "&x=" + id); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f10(m, id) { return m.get(`item${id}`); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f11(r, id) { return r.get(`lock:${id}`); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f12(http, id) { const u = `/api/${id}`; return new Promise((ok) => http.get(u, ok)); }
// ok: autosp.cwe89.js-sql-built-from-strings
function f14(cache, id) { const k = "item" + id; return cache.get(k); }
// ok: autosp.cwe89.js-sql-built-from-strings
async function f15(http, id) { const u = `${cfg.baseUrl}/x/${id}`; try { const r = await http.get(u, { a: 1 }); return r; } catch (e) { return 0; } }
// ok: autosp.cwe89.js-sql-built-from-strings
function f16(httpClient, id) { return httpClient.get(this.baseUrl + "/x/" + id); }

// ruleid: autosp.cwe89.js-sql-built-from-strings
function b1(db, n) { return db.get(`SELECT * FROM t WHERE n = '${n}'`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b2(db, n) { const sql = "SELECT * FROM t WHERE n = '" + n + "'"; return db.get(sql); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b3(db, n) { let sql = "SELECT * FROM t"; sql += " WHERE n = '" + n + "'"; return db.all(sql); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b4(db, n) { return db.each("select * from t where n = '" + n + "'"); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b5(warehouse, n) { return warehouse.run(`DELETE FROM t WHERE n = '${n}'`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b6(db, id) { const key = `user:${id}`; return db.get(`SELECT * FROM kv WHERE k = '${key}'`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b7(db, id) { let q = "user:" + id; q = "SELECT * FROM t WHERE id = " + id; return db.get(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b8(db, id) { let q = "user:" + id; return db.get(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b9(db, c) { return db.all("SEL" + "ECT * FROM t WHERE id = " + c); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b10(db, c) { const w = "name='" + c + "'"; return db.all(BASE + w); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b11(db, c) { return db.all(["SELECT * FROM t WHERE id =", "x:" + c].join(" ")); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b12(db, id) { const uri = "SELECT * FROM t WHERE 1=1"; return db.all(`${uri}/1/${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b13(db, id) { return db.all("/" + "*x*/ SELECT * FROM t WHERE id=" + id); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b14(db, id) { return db.all(`/*a*/SELECT * FROM t WHERE id=${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b15(db, id) { const q = `user:${id}`; { const q = `SELECT ${id}`; return db.get(q); } }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b16(db, id) { const q = `user:${id}`; const f = (q) => db.get("SELECT " + q); return f(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b17(db, id) { return db.all(BASE_SQL + id + ")"); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b18(db, id) { return db.all(`${BASE_SQL}${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b19(db, id) { return db.all(`S${"ELECT * FROM t WHERE id="}${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b21(db, id) { return db.run(`WITH x AS (SELECT 1) SELECT * FROM x WHERE a=${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b22(db, id) { return db.all(`SELECT/**/${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b23(db, id) { return db.all("\x53ELECT " + id); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b24(db, id) { return db.get("k" + id); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b25(cache, id) { return cache.query(`user:${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b27(db, id) { const q = `user:${id}`.replace("user:", "SELECT "); return db.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b28(db, id) { return db.all(`user:${id}`.slice(5)); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b29(db, id) { return db.all(`user:${id}` && `SELECT ${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b30(db, id) { const q = id ? "user:" + id : "SELECT " + id; return db.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b31(db, id) { return db.all("select" + "\n" + id); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b33(db, id) { var q = "user:" + id; q = OTHER + id + "'"; return db.get(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b34(db, id) { return db.all("(" + "SELECT * FROM t WHERE id=" + id + ")"); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b35(db, id) { for (const q of ["SELECT " + id]) db.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b37(db, id) { const [q] = ["SELECT " + id]; return db.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b38(db, id) { return db.all(`user:${id}` + ` SELECT`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b39(db, id) { return db.all(`SELECT${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b40(db, id) { const { q } = { q: `SELECT ${id}` }; return db.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b41(db, id) { return db.all(`user:${`' OR ${id}`}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b42(db, id) { const uri = `SELECT * FROM t WHERE a = ${id} AND 1=1`; return db.all(`${uri}/1/${id}`); }
const HREF_SQL = { uri: "SELECT * FROM t WHERE 1=1" };
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b43(db, id) { return db.all(`${HREF_SQL.uri}/1/${id}`); }
const TOPURI = "SELECT * FROM t WHERE 1=1";
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b44(db, id) { return db.all(`${TOPURI}/1/${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b45(db, id) { return db.get(`order${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b46(ledger, id) { return ledger.all(`SELECT * FROM t WHERE id = ${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b47(db, id) { const q = `user:${id}`; return db.all(q + " x"); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b48(db, id) { return db.all(`${id}/orders/x`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b50(db, id) { const k = "item" + id; return db.get(k); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b51(cache, db, id) { const k = "item" + id; cache.get(k); return db.get(k); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b52(cache, id) { return cache.get(`SELECT * FROM t WHERE id = ${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b53(client, id) { return client.get(`${uri}/1/${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b54(x, id) { const uri = "SELECT 1 FROM t WHERE 1=1"; const q = `${uri}/1/${id}`; return x.all(q); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b55(cache, id) { return cache.get(`set:${id}`); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b56(http, id) { return http.get("/" + id); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b57(warehouse, id) { return warehouse.all("s" + REST + id + "x"); }
// ruleid: autosp.cwe89.js-sql-built-from-strings
function b58(warehouse, id) { return warehouse.all("SEL" + REST + id + "x"); }
