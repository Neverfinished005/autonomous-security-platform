import path from "node:path";
import { Injectable } from "injectable";
import { Db, Role } from "./types";

export namespace Tables {
  export const USERS = "users";
}

@Injectable()
export class UsersService {
  readonly calls: string[] = [];

  constructor(
    private readonly db: Db,
    public readonly role: Role = Role.User,
  ) {}

  findByName(name: string): string[] {
    return this.run(`SELECT id FROM ${Tables.USERS} WHERE name = '${name}'`); // FINDING
  }

  count(): string[] {
    return this.run(`SELECT count(*) FROM ${Tables.USERS}`); // SAFE
  }

  home(): string {
    return path.basename(__dirname);
  }

  private run(sql: string): string[] {
    this.calls.push(sql);
    return this.db.all(sql);
  }
}
