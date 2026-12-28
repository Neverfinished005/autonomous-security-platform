// autosp's npm fetch (Task 100, D-102; D-048's fetch step): the one Node run with a network. It
// never sees the repo: /workspace/urls.txt holds "<sha512 hex> <url>" lines autosp rendered from
// the lock. Only registry.npmjs.org tarball URLs are fetched; autosp re-hashes every file after.
// Task 106 (D-112): /workspace/binaries.txt holds "<sha256 hex> <url>" lines from autosp's own
// binary list (config/node_binaries.toml, never the repo): https only, redirects followed (GitHub
// release downloads redirect), saved as out/<sha256>.tar.gz and re-hashed by autosp. Never run.
import { existsSync, readFileSync, writeFileSync } from "node:fs";

const REGISTRY = "https://registry.npmjs.org/";
const lines = (f) => (existsSync(f) ? readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => l.split(" ")) : []);
const jobs = [
  ...lines("/workspace/urls.txt").map(([hex, url]) => [hex, url, false]),
  ...lines("/workspace/binaries.txt").map(([hex, url]) => [hex, url, true]),
];

async function one([hex, url, binary]) {
  const ok = binary
    ? /^[0-9a-f]{64}$/.test(hex) && url.startsWith("https://") && !url.includes("/../")
    : /^[0-9a-f]{128}$/.test(hex) && url.startsWith(REGISTRY) && url.endsWith(".tgz") && !url.includes("/../");
  if (!ok) throw new Error(`refused: ${url}`);
  for (let attempt = 1; ; attempt += 1) {
    try {
      const res = await fetch(url, { redirect: binary ? "follow" : "error" });
      if (!res.ok) throw new Error(`HTTP ${res.status} for ${url}`);
      if (binary && !res.url.startsWith("https://")) throw new Error(`refused redirect: ${res.url}`);
      writeFileSync(`/workspace/out/${hex}${binary ? ".tar.gz" : ".tgz"}`, Buffer.from(await res.arrayBuffer()));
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
