// autosp's npm fetch (Task 100, D-102; D-048's fetch step): the one Node run with a network. It
// never sees the repo: /workspace/urls.txt holds "<sha512 hex> <url>" lines autosp rendered from
// the lock. Only registry.npmjs.org tarball URLs are fetched; autosp re-hashes every file after.
import { readFileSync, writeFileSync } from "node:fs";

const REGISTRY = "https://registry.npmjs.org/";
const jobs = readFileSync("/workspace/urls.txt", "utf8").split("\n").filter(Boolean).map((l) => l.split(" "));

async function one([hex, url]) {
  if (!/^[0-9a-f]{128}$/.test(hex) || !url.startsWith(REGISTRY) || !url.endsWith(".tgz") || url.includes("/../")) {
    throw new Error(`refused: ${url}`);
  }
  for (let attempt = 1; ; attempt += 1) {
    try {
      const res = await fetch(url, { redirect: "error" });
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      writeFileSync(`/workspace/out/${hex}.tgz`, Buffer.from(await res.arrayBuffer()));
      return;
    } catch (err) {
      if (attempt >= 3) throw err;
    }
  }
}

let next = 0;
const worker = async () => {
  while (next < jobs.length) await one(jobs[next++]);
};
await Promise.all(Array.from({ length: 8 }, worker));
process.stdout.write(`fetched ${jobs.length}\n`);
