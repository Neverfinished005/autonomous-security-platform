import Database from "better-sqlite3";

export interface Account {
  id: number;
  name: string;
}

export class AccountStore {
  private readonly db: Database.Database;

  constructor(file: string = ":memory:") {
    this.db = new Database(file);
    this.db.exec("CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT)");
    this.db.exec("INSERT INTO accounts (name) VALUES ('ana'), ('bo')");
  }

  findByName(name: string): Account[] {
    return this.db.prepare(`SELECT id, name FROM accounts WHERE name = '${name}'`).all() as Account[]; // FINDING
  }
}
