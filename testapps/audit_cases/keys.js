// The Gate 3 audit's sql-built rule (Task 117, D-128). `sql`: still SQL. `key`: shown to be a key.
const { Pool } = require("pg");
const db = new Pool();
exports.a1 = (redis, id) => redis.get(`user:${id}`); // key
exports.a2 = (redis, id) => redis.get(`user:${id}:cart/${id}`, "EX", 10); // key
exports.a3 = (redis, id) => redis.exec(`app/users/${id}`); // key
exports.a4 = (redis, id) => redis.get(`select:${id}`); // sql
exports.a5 = (redis, id) => {
  const key = `user:${id}`;
  return redis.get(key); // key
};
exports.a6 = (redis, id) => {
  let key = `user:${id}`;
  key = key.slice(5);
  return redis.get(key); // sql
};
exports.a7 = (store, id) => store.get(`/users/${id}`); // key
// real SQL, however it is written and whatever the object is called
exports.b1 = (redis, id) => redis.get(`SELECT * FROM users WHERE id = ${id}`); // sql
exports.b2 = (redis, id) => redis.get(`select*from users where id=${id}`); // sql
exports.b3 = (redis, id) => redis.query(`user:${id}`); // sql
exports.b4 = (redis, id) => redis.prepare(`user:${id}`); // sql
exports.b5 = (id) => db.get(`user:${id}`); // sql
exports.b6 = (client, id) => client.get(`user:${id}`); // sql
exports.b7 = (redis, id) => redis.get("SELECT 1 WHERE a = " + id); // sql
exports.b8 = (redis, id) => {
  const q = `SELECT * FROM users WHERE id = ${id}`;
  return redis.all(q); // sql
};
exports.b9 = (redis, id) => redis.get(`user:${id} OR 1=1`); // sql
exports.c1 = (redis, id) => redis.get(`user:${id}'--`); // sql
exports.c2 = (redis, id) => redis.get(`user:/**/${id}`); // sql
exports.c3 = (redis, id) => redis.get(`${id}`); // sql
exports.c4 = (redis, id) => redis.get(`${id}:user`); // sql
exports.c5 = (redis, id) => redis.get(`user${id}`); // sql
exports.c6 = (redis, id, t) => redis.get(`user:${id}`, redis.get(`SELECT ${t}`)); // sql
exports.c7 = (redis, id, t) => redis.get(`user:${redis.get(`SELECT ${t}`)}`); // sql
exports.c8 = (redis, id) => redis.get("user:" + id); // sql
exports.c9 = (redis, id) => redis.get(`do/${id}`); // sql
exports.d0 = (redis, id) => redis.get(`explain-${id}`); // sql
// an object made here: its own method may build the SQL
const cache = { get: (key) => db.query(["SELECT ", key.slice(5)].join("")) };
exports.d1 = (id) => cache.get(`user:${id}`); // sql
class Store {
  get(key) {
    return db.query(["SELECT ", key.slice(5)].join(""));
  }
  find(id) {
    return this.get(`user:${id}`); // sql
  }
}
const store = new Store();
exports.d2 = (id) => store.get(`user:${id}`); // sql
const late = new Map();
late.get = (key) => db.query(["SELECT ", key.slice(5)].join(""));
exports.d3 = (id) => late.get(`user:${id}`); // sql
exports.d4 = (id) => {
  const mine = {};
  mine.get = (key) => db.query(key.slice(5));
  return mine.get(`user:${id}`); // sql
};
