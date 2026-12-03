// Build a static, server-free preview: fetch every assessment from a running dashboard API and
// bake it into dist-snapshot/. Usage: node scripts/snapshot.mjs [http://127.0.0.1:8787]
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';

const base = process.argv[2] ?? 'http://127.0.0.1:8787';
const get = async (path) => {
  const res = await fetch(base + path);
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
};
const { assessments } = await get('/api/assessments');
const views = {};
for (const a of assessments) views[a.id] = await get(`/api/assessments/${encodeURIComponent(a.id)}`);
execFileSync('npx', ['vite', 'build', '--base', './', '--outDir', 'dist-snapshot'], { stdio: 'inherit' });
const data = { taken_at: new Date().toISOString(), assessments, views };
writeFileSync('dist-snapshot/snapshot.js', `globalThis.AUTOSP_SNAPSHOT = ${JSON.stringify(data).replace(/</g, '\\u003c')};\n`);
const html = readFileSync('dist-snapshot/index.html', 'utf8');
writeFileSync('dist-snapshot/index.html', html.replace('<head>', '<head>\n    <script src="./snapshot.js"></script>'));
console.log(`snapshot of ${assessments.length} assessment(s) in dist-snapshot/`);
