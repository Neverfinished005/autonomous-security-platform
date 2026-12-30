import Database from "better-sqlite3";

export function open() {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE users (id INTEGER, name TEXT)");
  db.exec("INSERT INTO users VALUES (1, 'ada'), (2, 'bob')");
  return db;
}
