// Publish dry-run guard: the npm tarball must contain exactly the allow-listed files, no install scripts,
// and nothing that looks like a secret, a test or a development file. Run: node bench/pack_check.mjs
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';

const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const out = JSON.parse(execFileSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], { cwd: new URL('..', import.meta.url), encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }))[0];
const files = out.files.map((f) => f.path).sort();
const allowed = new Set([...pkg.files, 'package.json']);
const problems = [];
for (const f of files) if (!allowed.has(f)) problems.push(`unexpected file in tarball: ${f}`);
for (const f of pkg.files) if (!files.includes(f)) problems.push(`allow-listed file missing from tarball: ${f}`);
for (const s of ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly', 'prepack', 'postpack']) {
  if (pkg.scripts?.[s]) problems.push(`lifecycle script not allowed: ${s}`);
}
if (pkg.dependencies && Object.keys(pkg.dependencies).length) problems.push('runtime dependencies must stay at zero');
for (const f of files) {
  if (/(^|\/)(tests?|bench|\.github|\.env|node_modules)(\/|$)|\.(pem|key|p12)$|_test\.go$/.test(f)) problems.push(`development or secret-like path: ${f}`);
  if (!/\.(mjs|py|go|ts|md|json)$|^LICENSE$/.test(f)) continue;
  const txt = fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
  if (/shs_[A-Za-z0-9]{24,}|sk_[a-z0-9-]{2,40}_[0-9a-f]{12}\b(?!["'`]?\s*[,)])|-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40}|AKIA[0-9A-Z]{16}/.test(txt.replace(/sk_(my-app|demo-app|test|bench)_[0-9a-f]{12}/g, ''))) problems.push(`secret-like string in ${f}`);
}
console.log(`${out.name}@${out.version}: ${files.length} files, ${(out.size / 1024).toFixed(1)} kB packed, ${(out.unpackedSize / 1024).toFixed(1)} kB unpacked`);
for (const f of out.files) console.log(`  ${String(f.size).padStart(8)}  ${f.path}`);
if (problems.length) { console.error(`\nFAILED:\n- ${problems.join('\n- ')}`); process.exit(1); }
console.log('\nOK: tarball matches the allow-list; no lifecycle scripts; zero dependencies.');
