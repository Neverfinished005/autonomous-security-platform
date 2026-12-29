export interface Db {
  all(sql: string): string[];
}

export enum Role {
  User = "user",
  Admin = "admin",
}
