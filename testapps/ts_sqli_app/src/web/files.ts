import { execSync } from "node:child_process";

export function wordCount(path: string): number {
  const out: string = execSync(`wc -w ${path}`, { encoding: "utf8" }); // FINDING
  return Number(out.trim().split(/\s+/)[0]);
}
