// Task 104 (D-110), run once at image build: download each pinned manager from registry.npmjs.org,
// refuse any tarball whose sha512 differs from managers.json, unpack it to <dest>/<key>.
// No manager's own install script runs (pnpm and yarn 1 ship plain JavaScript).
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const [list, dest] = process.argv.slice(2);
for (const [key, m] of Object.entries(JSON.parse(readFileSync(list, 'utf8')))) {
  if (key.startsWith('_')) continue;
  const name = m.name ?? key.split('-')[0]; // tools.json (Task 116) gives the package's name
  const file = name.split('/').pop();
  const res = await fetch(`https://registry.npmjs.org/${name}/-/${file}-${m.version}.tgz`);
  if (!res.ok) throw new Error(`${key}: HTTP ${res.status}`);
  const body = Buffer.from(await res.arrayBuffer());
  const got = 'sha512-' + createHash('sha512').update(body).digest('base64');
  if (got !== m.integrity) throw new Error(`${key}: integrity ${got}, expected ${m.integrity}`);
  const dir = `${dest}/${key}`;
  mkdirSync(dir, { recursive: true });
  writeFileSync(`${dir}.tgz`, body);
  execFileSync('tar', ['-xzf', `${dir}.tgz`, '-C', dir, '--strip-components=1', '--no-same-owner']);
  execFileSync('rm', [`${dir}.tgz`]);
  console.log(`${key} ${m.version} ok`);
}
