#!/usr/bin/env node
// Redme Shield CLI — Seamless Auto-Installer & 1-Click Browser OAuth Pairing for Redme Shield Pro & Ultra.
// Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
//
// Usage:
//   npm i redme-shield && npx redme-shield init  # Node.js: installs middleware + pairs Shield Pro / Ultra
//   npx redme-shield init                        # Auto-detects Node/Python/Go, installs SDK, pairs Shield Pro / Ultra
//   npx redme-shield init --offline              # Installs 100% offline MIT Open-Source Edge Engine (0 network calls)
//   npx redme-shield status                      # Verifies local Edge SDK + .env Shield Pro / Ultra connection
//   npx redme-shield crawlers [list|check <ip>]  # Known-crawler ranges built into the engine (offline)
//   npx redme-shield crawlers update [--out f]   # Opt-in: download the ranges the operators publish, write a file
//
// Security Guarantees:
//   - Zero third-party npm dependencies (pure Node 18+ stdlib).
//   - Engine files are copied from this npm package only; nothing is downloaded.
//   - Strict URL scheme allowlist + execFile (zero shell interpolation) when opening browser.
//   - Secret keys are written to .env (temporary file + rename; a new .env is 0600, an existing one keeps its mode;
//     a symbolic link is left untouched) and masked in terminal output. .gitignore is never edited.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFile } from 'node:child_process';

const VERSION = '6.2.0';
const DEFAULT_BASE = 'https://redme.ai';
const CLI_DIR = path.dirname(fileURLToPath(import.meta.url));

const BUNDLED_SDKS = Object.freeze({
  'redme-shield.mjs': path.resolve(CLI_DIR, '../node/redme-shield.mjs'),
  'redmeshield.py': path.resolve(CLI_DIR, '../python/redmeshield.py'),
  'redme_shield.go': path.resolve(CLI_DIR, '../go/redme_shield.go'),
});

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[38;5;203m',
  green: '\x1b[38;5;48m',
  cyan: '\x1b[38;5;81m',
  yellow: '\x1b[38;5;221m',
};

function parseArgs(argv) {
  const out = {
    cmd: 'init',
    stack: '',
    app: '',
    url: process.env.REDME_SHIELD_URL || DEFAULT_BASE,
    standalone: false,
    openBrowser: true,
    copySdk: false,
    json: false,
    rest: [],
    out: '',
    dns: false,
  };
  const args = argv.slice(2);
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('-') && i === 0) out.cmd = a;
    else if (a === '--standalone' || a === '--offline') out.standalone = true;
    else if (a === '--no-browser') out.openBrowser = false;
    else if (a === '--copy-sdk') out.copySdk = true;
    else if (a === '--json') out.json = true;
    else if (a === '--stack' && args[i + 1]) out.stack = args[++i].toLowerCase();
    else if (a === '--app' && args[i + 1]) out.app = args[++i].toLowerCase();
    else if (a === '--url' && args[i + 1]) { out.url = args[++i]; out.urlExplicit = true; }
    else if (a === '--out' && args[i + 1]) out.out = args[++i];
    else if (a === '--dns') out.dns = true;
    else if (a === '-h' || a === '--help') out.cmd = 'help';
    else if (!a.startsWith('-')) out.rest.push(a);
  }
  out.url = String(out.url || DEFAULT_BASE).replace(/\/+$/, '');
  return out;
}

function readEnvCredentials(cwd = process.cwd()) {
  const out = {
    url: process.env.REDME_SHIELD_URL || '',
    keyId: process.env.REDME_SHIELD_KEY_ID || '',
    secret: process.env.REDME_SHIELD_SECRET || '',
  };
  const envPath = path.join(cwd, '.env');
  if ((!out.keyId || !out.secret) && fs.existsSync(envPath)) {
    try {
      const txt = fs.readFileSync(envPath, 'utf8');
      for (const ln of txt.split(/\r?\n/)) {
        const m = /^\s*(REDME_SHIELD_URL|REDME_SHIELD_KEY_ID|REDME_SHIELD_SECRET)\s*=\s*(.+?)\s*$/.exec(ln);
        if (!m) continue;
        const val = m[2].replace(/^['"]|['"]$/g, '').trim();
        if (m[1] === 'REDME_SHIELD_URL' && !out.url) out.url = val;
        if (m[1] === 'REDME_SHIELD_KEY_ID' && !out.keyId) out.keyId = val;
        if (m[1] === 'REDME_SHIELD_SECRET' && !out.secret) out.secret = val;
      }
    } catch { /* ignore */ }
  }
  out.url = String(out.url || DEFAULT_BASE).replace(/\/+$/, '');
  return out;
}

const FORBIDDEN_PKG_NAMES = new Set(['__proto__', 'constructor', 'prototype']);

function readProjectFileSafe(cwd, rel, maxBytes = 4 * 1024 * 1024) {
  try {
    const realRoot = fs.realpathSync(cwd);
    const p = path.resolve(realRoot, rel);
    if (p !== realRoot && !p.startsWith(realRoot + path.sep)) return null;
    const lst = fs.lstatSync(p);
    if (!lst.isFile() || lst.isSymbolicLink() || lst.size > maxBytes) return null;
    const realFile = fs.realpathSync(p);
    if (realFile !== realRoot && !realFile.startsWith(realRoot + path.sep)) return null;
    return fs.readFileSync(realFile, 'utf8');
  } catch {
    return null;
  }
}

// `[[package]]` blocks of uv.lock / poetry.lock / Cargo.lock, read line by line (each line cut to 512 characters,
// patterns without multi-line whitespace) so that the cost is linear in the file size whatever the file contains.
function lockPackages(text) {
  const out = [];
  let name = '';
  let version = '';
  let inPkg = false;
  const flush = () => { if (inPkg && name && version) out.push([name, version]); name = ''; version = ''; };
  for (const rawLn of text.split('\n')) {
    const ln = (rawLn.length > 512 ? rawLn.slice(0, 512) : rawLn).trim();
    if (!ln) continue;
    if (ln === '[[package]]') { flush(); inPkg = true; continue; }
    if (ln.charCodeAt(0) === 91) { flush(); inPkg = false; continue; } // any other table header
    if (!inPkg) continue;
    if (!name) { const m = /^name[ \t]*=[ \t]*"([^"]{1,200})"/.exec(ln); if (m) { name = m[1]; continue; } }
    if (!version) { const m = /^version[ \t]*=[ \t]*"([^"]{1,100})"/.exec(ln); if (m) version = m[1]; }
  }
  flush();
  return out;
}

export function scanProjectSbom(cwd = process.cwd()) {
  const pkgs = new Map();
  const manifests = [];
  const dockerfilesRoot = [];
  const dockerfilesNonRoot = [];
  const dockerfileCopyEnv = [];
  const add = (eco, rawName, rawVer) => {
    if (pkgs.size >= 600) return;
    let name = String(rawName || '').trim();
    if (!name || name.length > 140 || name.includes('..') || !/^[A-Za-z0-9_@./-]+$/.test(name)) return;
    if (eco === 'PyPI') name = name.toLowerCase().replace(/[-_.]+/g, '-');
    else if (eco === 'npm' || eco === 'crates.io') name = name.toLowerCase();
    const baseName = name.includes('/') ? name.split('/').pop() : name;
    if (FORBIDDEN_PKG_NAMES.has(name.toLowerCase()) || FORBIDDEN_PKG_NAMES.has(String(baseName || '').toLowerCase())) return;
    const ver = String(rawVer || '').trim().replace(/^[v=]+/, '');
    if (!ver || ver.length > 64 || !/\d/.test(ver) || !/^[A-Za-z0-9_.!+-]+$/.test(ver)) return;
    const key = `${eco}:${name}`;
    if (!pkgs.has(key)) pkgs.set(key, { ecosystem: eco, name, version: ver });
  };
  const readTextSafe = (rel, maxBytes = 4 * 1024 * 1024) => readProjectFileSafe(cwd, rel, maxBytes);

  // 1) Node.js lockfile & package.json
  const pkgTxt = readTextSafe('package.json', 512 * 1024);
  if (pkgTxt) {
    manifests.push('package.json');
    try {
      const doc = JSON.parse(pkgTxt);
      for (const sec of ['dependencies', 'optionalDependencies']) {
        for (const [k, v] of Object.entries(doc?.[sec] || {})) {
          const m = /^[~^>=<\s]*v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/.exec(String(v || '').trim());
          if (m) add('npm', k, m[1]);
        }
      }
    } catch { /* ignore */ }
  }
  const lockTxt = readTextSafe('package-lock.json');
  if (lockTxt) {
    manifests.push('package-lock.json');
    try {
      const ldoc = JSON.parse(lockTxt);
      if (ldoc && typeof ldoc.packages === 'object') {
        for (const k of Object.keys(ldoc.packages)) {
          const meta = ldoc.packages[k];
          if (!k || !meta || meta.dev === true) continue;
          const idx = k.lastIndexOf('node_modules/');
          if (idx >= 0 && meta.version) add('npm', k.slice(idx + 13), meta.version);
        }
      }
    } catch { /* ignore */ }
  }

  // 2) Python uv.lock / poetry.lock / requirements.txt / pyproject.toml
  for (const lf of ['uv.lock', 'poetry.lock']) {
    const t = readTextSafe(lf);
    if (t) {
      manifests.push(lf);
      for (const [nm, vr] of lockPackages(t)) add('PyPI', nm, vr);
    }
  }
  const reqTxt = readTextSafe('requirements.txt', 512 * 1024);
  if (reqTxt) {
    manifests.push('requirements.txt');
    for (const rawLn of reqTxt.split(/\r?\n/)) {
      const ln = rawLn.slice(0, 512).split('#')[0].trim();
      const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:===|==|~=)\s*([0-9][0-9A-Za-z._+-]*)/.exec(ln);
      if (m) add('PyPI', m[1], m[2]);
    }
  }
  const pyprojTxt = readTextSafe('pyproject.toml', 512 * 1024);
  if (pyprojTxt) {
    manifests.push('pyproject.toml');
    // Line by line with bounded patterns: a hostile manifest cannot make this super-linear.
    for (const rawLn of pyprojTxt.split(/\r?\n/)) {
      if (rawLn.indexOf('"') < 0) continue;
      for (const m of rawLn.slice(0, 2048).matchAll(/"([A-Za-z0-9._-]{1,140})(?:\[[^\]"]{0,200}\])?[ \t]{0,8}(?:==|>=|~=)[ \t]{0,8}([0-9][0-9A-Za-z._+-]{0,63})"/g)) {
        add('PyPI', m[1], m[2]);
      }
    }
  }

  // 3) Go & Rust
  const goTxt = readTextSafe('go.mod', 512 * 1024);
  if (goTxt) {
    manifests.push('go.mod');
    for (const rawLn of goTxt.split(/\r?\n/)) {
      const ln = rawLn.slice(0, 512).split('//')[0].trim().replace(/^require\s+/, '');
      const m = /^([A-Za-z0-9._/-]+\.[A-Za-z0-9._/-]+)\s+(v\d+\.\d+\.\d+[0-9A-Za-z.+-]*)/.exec(ln);
      if (m) add('Go', m[1], m[2]);
    }
  }
  const cargoTxt = readTextSafe('Cargo.lock');
  if (cargoTxt) {
    manifests.push('Cargo.lock');
    for (const [nm, vr] of lockPackages(cargoTxt)) add('crates.io', nm, vr);
  }

  // 4) Dockerfile privilege & pip install scan (bounded linear-time line scan — zero ReDoS)
  const dfTxt = readTextSafe('Dockerfile', 512 * 1024);
  if (dfTxt) {
    const joined = dfTxt.replace(/\\\s*\r?\n/g, ' ');
    let sawFrom = false;
    let lastUser = 'root';
    let dropsPriv = false;
    let copiesEnv = false;
    const privDropRx = /(?:setpriv\b[^\n]{0,400}?--reuid=(?!0\b)\S+|(?:gosu|su-exec)\s+(?!root\b|0\b)[A-Za-z0-9_-]+)/;
    const pipPinRx = /^["']?([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[A-Za-z0-9,._-]+\])?(?:==|~=|>=)([0-9][0-9A-Za-z._+-]*)["']?$/;

    for (const rawLn of joined.split(/\r?\n/)) {
      const ln = rawLn.slice(0, 8192).trim();
      if (!ln || ln.startsWith('#')) continue;
      const up = ln.toUpperCase();
      if (up.startsWith('FROM ')) {
        sawFrom = true;
        lastUser = 'root';
        dropsPriv = false;
      } else if (up.startsWith('USER ')) {
        const u = ln.slice(5).trim().split(/\s+/)[0] || '';
        if (u) lastUser = u;
      } else if (up.startsWith('CMD ') || up.startsWith('ENTRYPOINT ')) {
        if (privDropRx.test(ln)) dropsPriv = true;
      } else if (up.startsWith('COPY ') || up.startsWith('ADD ')) {
        const toks = ln.split(/\s+/).slice(1, -1);
        for (const t of toks) {
          const b = t.split('/').pop() || '';
          if (b === '.env' || (b.startsWith('.env.') && !b.endsWith('.example') && !b.endsWith('.sample') && !b.endsWith('.template'))) {
            copiesEnv = true;
          }
        }
      } else if (up.startsWith('RUN ') && /\bpip3?\s+install\b/i.test(ln)) {
        for (const tok of ln.split(/\s+/)) {
          const pm = pipPinRx.exec(tok);
          if (pm) add('PyPI', pm[1], pm[2]);
        }
      }
    }
    if (sawFrom) {
      manifests.push('Dockerfile');
      const isRoot = (lastUser === 'root' || lastUser === '0' || lastUser.startsWith('0:')) && !dropsPriv;
      if (isRoot) dockerfilesRoot.push('Dockerfile');
      else dockerfilesNonRoot.push('Dockerfile');
      if (copiesEnv) dockerfileCopyEnv.push('Dockerfile');
    }
  }

  const runningAsRoot = dockerfilesRoot.length > 0 && dockerfilesNonRoot.length === 0;
  return {
    source: 'cli',
    running_as_root: runningAsRoot,
    runtime_info: {
      sdk: `cli/${VERSION}`,
      manifests,
      dockerfiles_root: dockerfilesRoot,
      dockerfiles_nonroot: dockerfilesNonRoot,
      dockerfile_copy_env: dockerfileCopyEnv,
    },
    packages: [...pkgs.values()],
  };
}

export function detectProjectStack(cwd = process.cwd()) {
  const has = (f) => fs.existsSync(path.join(cwd, f));
  const readSafe = (f) => readProjectFileSafe(cwd, f, 512 * 1024) || '';
  if (has('go.mod')) {
    const mod = readSafe('go.mod');
    const m = /^module\s+([^\s]+)/m.exec(mod);
    const slug = m ? path.basename(m[1]) : path.basename(cwd);
    return { stack: 'go', framework: 'Go (net/http)', slug, sdkFile: 'redme_shield.go', targetRel: 'internal/redmeshield/redme_shield.go', hasNpmPkg: false };
  }
  if (has('pyproject.toml') || has('requirements.txt') || has('manage.py') || has('app.py') || has('main.py')) {
    let fw = 'Python (ASGI / FastAPI)';
    const txt = ['pyproject.toml', 'requirements.txt'].filter(has).map(readSafe).join('\n').toLowerCase();
    if (txt.includes('fastapi')) fw = 'Python (FastAPI)';
    else if (txt.includes('django')) fw = 'Python (Django ASGI/WSGI)';
    else if (txt.includes('flask')) fw = 'Python (Flask WSGI)';
    else if (txt.includes('starlette')) fw = 'Python (Starlette)';
    return { stack: 'python', framework: fw, slug: path.basename(cwd), sdkFile: 'redmeshield.py', targetRel: 'redmeshield.py', hasNpmPkg: false };
  }
  if (has('package.json')) {
    let pkg = {};
    try { pkg = JSON.parse(readSafe('package.json') || '{}'); } catch { pkg = {}; }
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    let fw = 'Node.js (HTTP / Express)';
    if (deps.next) fw = 'Node.js (Next.js)';
    else if (deps.fastify) fw = 'Node.js (Fastify)';
    else if (deps.express) fw = 'Node.js (Express)';
    else if (deps['@nestjs/core']) fw = 'Node.js (NestJS)';
    const hasNpmPkg = Boolean(deps['redme-shield'] || has('node_modules/redme-shield/node/redme-shield.mjs'));
    return { stack: 'node', framework: fw, slug: pkg.name || path.basename(cwd), sdkFile: 'redme-shield.mjs', targetRel: 'redme-shield.mjs', hasNpmPkg };
  }
  return { stack: 'node', framework: 'Node.js', slug: path.basename(cwd), sdkFile: 'redme-shield.mjs', targetRel: 'redme-shield.mjs', hasNpmPkg: false };
}

export function sanitizeSlug(raw) {
  const s = String(raw || 'web-app')
    .toLowerCase()
    .replace(/^@[^/]+\//, '')
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 38);
  return /^[a-z0-9][a-z0-9-]{1,38}$/.test(s) && !s.startsWith('e2e') ? s : 'web-app';
}

function safeOpenBrowser(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { return false; }
  const isLocal = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLocal)) return false;
  const href = u.toString();
  try {
    if (process.platform === 'darwin') {
      execFile('open', [href], () => {});
      return true;
    }
    if (process.platform === 'win32') {
      execFile('rundll32.exe', ['url.dll,FileProtocolHandler', href], () => {});
      return true;
    }
    execFile('xdg-open', [href], () => {});
    return true;
  } catch {
    return false;
  }
}

function cleanEnvVal(v) {
  return String(v ?? '').replace(/[\r\n\0"$\\`]/g, '').trim();
}

// True when a .gitignore next to .env lists it.
export function envIgnored(envPath) {
  try {
    const rows = fs.readFileSync(path.join(path.dirname(path.resolve(envPath)), '.gitignore'), 'utf8').split(/\r?\n/).map((r) => r.trim());
    return rows.some((r) => ['.env', '/.env', '.env*', '/.env*', '*.env', '.env.*'].includes(r));
  } catch {
    return false;
  }
}

// Writes keys into .env. Returns { state, notes }:
//   state 'written' — a new file is created with mode 0600; an existing file keeps the mode it had;
//   state 'symlink' — .env is a symbolic link and was left untouched (the caller tells the operator).
// The content goes to a temporary file next to .env and is renamed over it, so a failure half-way cannot lose what
// .env already held. .gitignore is never edited: `notes` says when .env is not listed there, and when an existing
// .env can be read by group or others.
export function upsertEnvFile(envPath, kvMap) {
  const notes = [];
  let st = null;
  try { st = fs.lstatSync(envPath); } catch { st = null; }
  if (st && st.isSymbolicLink()) return { state: 'symlink', notes };
  const lines = st ? fs.readFileSync(envPath, 'utf8').split(/\r?\n/) : [];
  const remaining = new Map(Object.entries(kvMap));
  const updated = lines.map((ln) => {
    const m = /^\s*([A-Z0-9_]+)\s*=/.exec(ln);
    if (m && remaining.has(m[1])) {
      const val = cleanEnvVal(remaining.get(m[1]));
      remaining.delete(m[1]);
      return `${m[1]}="${val}"`;
    }
    return ln;
  });
  if (remaining.size > 0) {
    if (updated.length && updated[updated.length - 1].trim() !== '') updated.push('');
    updated.push('# Redme Shield');
    for (const [k, v] of remaining.entries()) {
      if (/^[A-Z0-9_]+$/.test(k)) {
        updated.push(`${k}="${cleanEnvVal(v)}"`);
      }
    }
  }
  const mode = st ? st.mode & 0o777 : 0o600;
  const tmp = `${envPath}.tmp.${process.pid}`;
  try {
    fs.writeFileSync(tmp, updated.join('\n').replace(/\n*$/, '\n'), { mode: 0o600, flag: 'wx' });
    try { fs.chmodSync(tmp, mode); } catch { /* Windows */ }
    fs.renameSync(tmp, envPath);
  } finally {
    try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch { /* nothing to clean */ }
  }
  if (st && (mode & 0o044) && process.platform !== 'win32') notes.push(`.env can be read by other users on this machine (mode ${mode.toString(8)}); its mode was left as it was. Consider chmod 600 .env.`);
  if (!envIgnored(envPath)) notes.push('.env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).');
  return { state: 'written', notes };
}

const SYMLINK_NOTE = '.env is a symbolic link and was left untouched. Set the values in the file it points to.';

// A per-installation seed keeps canary tokens valid across restarts, workers and instances. Written once; an
// existing value is never replaced or printed.
export function ensureSeed(envPath, notes = []) {
  try {
    if (process.env.REDME_SHIELD_SEED) return 'environment';
    if (fs.existsSync(envPath) && /^\s*REDME_SHIELD_SEED\s*=\s*\S/m.test(fs.readFileSync(envPath, 'utf8'))) return 'present';
    const r = upsertEnvFile(envPath, { REDME_SHIELD_SEED: crypto.randomBytes(32).toString('hex') });
    if (r.state === 'symlink') return 'symlink';
    notes.push(...r.notes);
    return 'created';
  } catch {
    return 'failed';
  }
}

// The engine files come from this npm package only (their integrity is npm's tarball hash). Nothing is downloaded.
export function installBundledSdk(sdkFile, destPath) {
  const bundled = BUNDLED_SDKS[sdkFile];
  if (!bundled || !fs.existsSync(bundled)) {
    throw new Error(`Engine file ${sdkFile} is missing from this redme-shield package. Reinstall it: npm i redme-shield@latest`);
  }
  const text = fs.readFileSync(bundled, 'utf8');
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  fs.writeFileSync(destPath, text, 'utf8');
  return { bytes: Buffer.byteLength(text), source: 'bundled' };
}

function formatCloudTier(rawTier) {
  const t = String(rawTier || '').toLowerCase();
  if (t.includes('ultra') || t.includes('plus') || t === 'shield_plus') return 'Redme Shield Ultra (Active Counter-Strike & Takedown)';
  if (t.includes('enterprise')) return 'Redme Shield Ultra / Enterprise';
  if (t.includes('pro') || t.includes('cloud')) return 'Redme Shield Pro (Cloud Threat Brain & Leak Guard)';
  return 'Redme Shield Pro (free Starter included)';
}

function printMountGuide(stack, relPath, useNpmImport = false) {
  console.log(`\n${C.bold}Add 1 line to your application entry point:${C.reset}`);
  if (stack === 'python') {
    console.log(`${C.cyan}  from redmeshield import ShieldMiddleware`);
    console.log(`  app.add_middleware(ShieldMiddleware)  # Or ShieldWSGIMiddleware for Flask/Django WSGI${C.reset}\n`);
  } else if (stack === 'go') {
    console.log(`${C.cyan}  http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))${C.reset}\n`);
  } else if (useNpmImport) {
    console.log(`${C.cyan}  import { redmeShield } from 'redme-shield';`);
    console.log(`  app.use(redmeShield());${C.reset}\n`);
  } else {
    console.log(`${C.cyan}  import { redmeShield } from './${relPath}';`);
    console.log(`  app.use(redmeShield());${C.reset}\n`);
  }
}

export async function runCli(argv = process.argv, cwd = process.cwd()) {
  const opts = parseArgs(argv);
  if (opts.cmd === 'help') {
    console.log(`Redme Shield CLI v${VERSION} — Open-Source AI Attack Defense Harness\n`);
    console.log('3-Tier Product Lineup:');
    console.log('  1. Redme Shield        Local Edge Decoy (MIT · $0 · 100% offline ready)');
    console.log('  2. Redme Shield Pro    Cloud Threat Brain, Edge DLP & Runtime SBOM ($49/mo · free Starter included)');
    console.log('  3. Redme Shield Ultra  Active Counter-Strike & Attacker Takedown ($199/mo · 15 domains)\n');
    console.log('Commands:');
    console.log('  npm i redme-shield && npx redme-shield init  Install Node middleware + pair Shield Pro / Ultra');
    console.log('  npx redme-shield init                        Auto-detect Node/Python/Go & pair Shield Pro / Ultra');
    console.log('  npx redme-shield init --offline              Install MIT Open-Source Edge only (100% offline, 0 keys)');
    console.log('  npx redme-shield scan [--app <slug>]         Scan lockfiles + Dockerfile root chains & sync to Shield');
    console.log('  npx redme-shield status                      Check local Edge SDK & .env Shield Pro / Ultra status');
    console.log('  npx redme-shield doctor [--json] [--offline] Check install, client-IP trust, secrets, clock, rule server & overhead');
    console.log('  npx redme-shield crawlers                    List the known-crawler operators built into the engine (offline)');
    console.log('  npx redme-shield crawlers check <ip> [--dns] Which known crawler an address belongs to (--dns: also reverse DNS)');
    console.log('  npx redme-shield crawlers update [--out f]   Download the published ranges now and write a ranges file (opt-in)');
    return 0;
  }

  if (opts.cmd === 'crawlers') return runCrawlers(opts, cwd);

  if (opts.cmd === 'doctor' || opts.cmd === 'selfcheck') {
    let mod;
    try {
      mod = await import(new URL('./doctor.mjs', import.meta.url).href);
    } catch {
      throw new Error('`doctor` ships with the npm package. Run: npx redme-shield@latest doctor');
    }
    return mod.runDoctor({ cwd, url: opts.urlExplicit ? opts.url : '', json: opts.json, offline: opts.standalone, cliVersion: VERSION, detected: detectProjectStack(cwd) });
  }

  const detected = detectProjectStack(cwd);
  if (['python', 'node', 'go'].includes(opts.stack)) {
    detected.stack = opts.stack;
    detected.sdkFile = opts.stack === 'python' ? 'redmeshield.py' : opts.stack === 'go' ? 'redme_shield.go' : 'redme-shield.mjs';
    detected.targetRel = opts.stack === 'go' ? 'internal/redmeshield/redme_shield.go' : detected.sdkFile;
    if (opts.stack !== 'node') detected.hasNpmPkg = false;
  }
  const appSlug = sanitizeSlug(opts.app || detected.slug);
  const sdkDest = path.join(cwd, detected.targetRel);
  const envPath = path.join(cwd, '.env');
  const useNpmImport = detected.stack === 'node' && detected.hasNpmPkg && !opts.copySdk;

  if (!opts.json) {
    console.log(`\n${C.red}${C.bold}[Redme] Redme Shield${C.reset} ${C.dim}v${VERSION} — Open-Source AI Attack Defense Harness${C.reset}`);
    console.log(`${C.dim}   Forged across 748,000+ weekly live AI hacking attempts · MIT Edge → Shield Pro → Shield Ultra${C.reset}\n`);
  }

  if (opts.cmd === 'status') {
    const sdkExists = useNpmImport || fs.existsSync(sdkDest);
    const envTxt = fs.existsSync(envPath) ? fs.readFileSync(envPath, 'utf8') : '';
    const hasKey = /^REDME_SHIELD_KEY_ID=/m.test(envTxt) && /^REDME_SHIELD_SECRET=/m.test(envTxt);
    console.log(`  Stack       : ${C.bold}${detected.framework}${C.reset}`);
    console.log(`  Edge Engine : ${sdkExists ? `${C.green}✓ Installed (${useNpmImport ? 'npm: redme-shield' : detected.targetRel})${C.reset}` : `${C.yellow}Not installed yet${C.reset}`}`);
    console.log(`  Pro / Ultra : ${hasKey ? `${C.green}✓ Paired in .env${C.reset}` : `${C.yellow}Offline MIT mode (run 'npx redme-shield init' to pair Shield Pro / Ultra)${C.reset}`}\n`);
    return 0;
  }

  if (opts.cmd === 'scan' || opts.cmd === 'sbom' || opts.cmd === 'check') {
    const sbom = scanProjectSbom(cwd);
    sbom.product = appSlug;
    if (opts.json && opts.standalone) {
      console.log(JSON.stringify(sbom, null, 2));
      return 0;
    }
    const creds = readEnvCredentials(cwd);
    const targetUrl = String(opts.url || creds.url || DEFAULT_BASE).replace(/\/+$/, '');
    if (!opts.json) {
      console.log(`  Stack & App  : ${C.bold}${detected.framework}${C.reset} (${C.cyan}${appSlug}${C.reset})`);
      console.log(`  Manifests    : ${sbom.runtime_info.manifests.length ? sbom.runtime_info.manifests.join(', ') : 'none detected'}`);
      console.log(`  Dependencies : ${C.bold}${sbom.packages.length}${C.reset} packages indexed`);
      console.log(`  Root Chain   : ${sbom.running_as_root ? `${C.yellow}⚠ Dockerfile runs as root (UID 0)${C.reset}` : `${C.green}✓ Non-root or no root Dockerfile${C.reset}`}`);
    }
    if (!opts.standalone && creds.keyId && creds.secret) {
      const bodyStr = JSON.stringify(sbom);
      const ts = `${Math.trunc(Date.now() / 1000)}`;
      const nonce = crypto.randomBytes(16).toString('hex');
      const bh = crypto.createHash('sha256').update(bodyStr, 'utf8').digest('hex');
      const sig = crypto.createHmac('sha256', creds.secret).update(`${ts}\n${nonce}\nPOST\n/v1/sbom\n${bh}`, 'utf8').digest('hex');
      const upRes = await fetch(`${targetUrl}/v1/sbom`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'user-agent': `redme-shield-cli/${VERSION}`,
          'x-shield-key': creds.keyId,
          'x-shield-ts': ts,
          'x-shield-nonce': nonce,
          'x-shield-sig': sig,
        },
        body: bodyStr,
        redirect: 'error',
        signal: AbortSignal.timeout(15000),
      });
      const upDoc = await upRes.json().catch(() => ({}));
      if (!upRes.ok) throw new Error(`SBOM sync failed (HTTP ${upRes.status}: ${upDoc.error || 'unknown'})`);
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, synced: true, app: appSlug, ...upDoc }, null, 2));
      } else {
        console.log(`\n  ${C.green}${C.bold}✓ Synced to Redme Shield DepWatch!${C.reset} (hygiene=${upDoc.hygiene_findings || 0}, local_cve=${upDoc.local_cve_hits || 0})`);
        console.log(`  • View live CVE matches & fixed versions: ${C.cyan}${targetUrl}/app?tab=shield${C.reset}\n`);
      }
      return 0;
    }
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, synced: false, sbom }, null, 2));
    } else {
      console.log(`\n  ${C.yellow}ℹ Local scan complete (not paired yet).${C.reset} Run ${C.bold}npx redme-shield init${C.reset} or set REDME_SHIELD_KEY_ID/SECRET in CI to sync with KEV/NVD/OSV.\n`);
    }
    return 0;
  }

  console.log(`  ${C.green}✓${C.reset} Detected stack : ${C.bold}${detected.framework}${C.reset} (${C.dim}app: ${appSlug}${C.reset})`);
  if (useNpmImport) {
    console.log(`  ${C.green}✓${C.reset} Installed Edge : ${C.bold}redme-shield${C.reset} (${C.dim}npm package ready, 0 dependencies${C.reset})`);
  } else {
    const dl = installBundledSdk(detected.sdkFile, sdkDest);
    console.log(`  ${C.green}✓${C.reset} Installed Edge : ${C.bold}${detected.targetRel}${C.reset} (${C.dim}bundled npm SDK, ${(dl.bytes / 1024).toFixed(1)} KB, 0 dependencies${C.reset})`);
  }

  const envNotes = [];
  const seedState = ensureSeed(envPath, envNotes);
  if (seedState === 'created') console.log(`  ${C.green}✓${C.reset} Installation seed : ${C.dim}REDME_SHIELD_SEED written to .env — keep it secret, use the same value on every instance${C.reset}`);
  else if (seedState === 'symlink') console.log(`  ${C.yellow}!${C.reset} ${SYMLINK_NOTE} REDME_SHIELD_SEED: 32+ random characters, the same on every instance.`);
  else if (seedState === 'failed') console.log(`  ${C.yellow}!${C.reset} Could not write REDME_SHIELD_SEED to .env — set it yourself (32+ random characters, same on every instance).`);
  for (const n of envNotes) console.log(`  ${C.yellow}!${C.reset} ${n}`);

  if (opts.standalone) {
    console.log(`\n${C.green}${C.bold}✓ Redme Shield (MIT Open-Source Edge) is ready — 100% Offline Mode.${C.reset}`);
    console.log(`${C.dim}  Upgrade to Shield Pro (free Starter included) or Shield Ultra anytime: npx redme-shield init${C.reset}`);
    printMountGuide(detected.stack, detected.targetRel, useNpmImport);
    return 0;
  }

  // Start Zero-Copy Browser OAuth Device Pairing with Redme Shield Pro / Ultra
  const startRes = await fetch(`${opts.url}/api/shield/cli/start`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `redme-shield-cli/${VERSION}` },
    body: JSON.stringify({ product: appSlug, stack: detected.stack }),
    redirect: 'error',
    signal: AbortSignal.timeout(10000),
  });
  if (!startRes.ok) {
    throw new Error(`Could not start CLI pairing (HTTP ${startRes.status})`);
  }
  const sess = await startRes.json();

  console.log(`\n  ${C.yellow}-> Pair with Redme Shield Pro / Ultra (Zero Copy-Paste Browser OAuth)${C.reset}`);
  console.log(`     Verification Code : ${C.bold}${C.cyan}${sess.user_code}${C.reset}`);
  console.log(`     Authorization URL : ${C.dim}${sess.authorize_url}${C.reset}`);

  if (opts.openBrowser) {
    const opened = safeOpenBrowser(sess.authorize_url);
    if (opened) console.log(`     ${C.dim}Opened your browser automatically — click "Authorize" once to finish.${C.reset}`);
  }

  const deadline = Date.now() + (Number(sess.expires_in || 600) * 1000);
  const intervalMs = Math.max(1500, Number(sess.interval || 2) * 1000);
  process.stdout.write(`     Waiting for browser approval `);

  let paired = null;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, intervalMs));
    const pollRes = await fetch(`${opts.url}/api/shield/cli/poll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'user-agent': `redme-shield-cli/${VERSION}` },
      body: JSON.stringify({ device_code: sess.device_code, poll_secret: sess.poll_secret }),
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
    });
    if (pollRes.status === 404 || pollRes.status === 410) {
      throw new Error('CLI pairing session expired.');
    }
    const body = await pollRes.json();
    if (body.status === 'approved' && body.key_id && body.secret) {
      paired = body;
      break;
    }
    process.stdout.write('.');
  }
  process.stdout.write('\n');
  if (!paired) throw new Error('Timed out waiting for browser authorization.');

  // Lock paired URL to the requested base origin to prevent cross-origin redirect hijacking
  let safePairedUrl = opts.url;
  if (paired.url) {
    try {
      const u1 = new URL(opts.url);
      const u2 = new URL(paired.url);
      if (u1.origin === u2.origin) safePairedUrl = u2.origin;
    } catch { /* keep opts.url */ }
  }

  const finalUseNpmImport = useNpmImport;
  const written = upsertEnvFile(envPath, {
    REDME_SHIELD_URL: safePairedUrl,
    REDME_SHIELD_KEY_ID: paired.key_id,
    REDME_SHIELD_SECRET: paired.secret,
  });
  if (written.state === 'symlink') {
    console.log(`\n  ${C.yellow}!${C.reset} ${SYMLINK_NOTE}`);
    console.log(`    REDME_SHIELD_URL=${safePairedUrl}  REDME_SHIELD_KEY_ID=${paired.key_id}  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>`);
    return 1;
  }
  for (const n of written.notes.filter((x) => !envNotes.includes(x))) console.log(`  ${C.yellow}!${C.reset} ${n}`);

  const maskedSecret = `${paired.secret.slice(0, 8)}••••••••••••••••`;
  console.log(`\n${C.green}${C.bold}[Redme] Paired with Redme Shield Pro / Ultra — Zero Copy-Paste${C.reset}`);
  console.log(`  • Active Plan : ${C.bold}${formatCloudTier(paired.brain_tier)}${C.reset}`);
  console.log(`  • Key ID     : ${C.cyan}${paired.key_id}${C.reset}`);
  console.log(`  • Secret     : ${C.dim}${maskedSecret} (written to .env)${C.reset}`);
  console.log(`  • Live SOC   : ${C.cyan}${safePairedUrl}/app?tab=shield${C.reset}`);
  printMountGuide(detected.stack, detected.targetRel, finalUseNpmImport);
  return 0;
}

// `crawlers`: what the engine knows about search-engine, link-preview and AI crawlers. `list` and `check` are
// offline. `update` is the only command that contacts the operators' hosts, and only when it is run.
async function runCrawlers(opts, cwd) {
  const eng = await import(pathToFileURL(BUNDLED_SDKS['redme-shield.mjs']).href);
  const sub = opts.rest[0] || 'list';
  const say = (x) => console.log(opts.json ? JSON.stringify(x, null, 2) : x);
  if (sub === 'list') {
    const ops = eng.crawlerOperators();
    if (opts.json) { say({ snapshot: eng.CRAWLER_SNAPSHOT, operators: ops }); return 0; }
    console.log(`Known crawlers — built-in snapshot of ${eng.CRAWLER_SNAPSHOT} (recognised by source address, never by User-Agent)\n`);
    for (const o of ops) console.log(`  ${o.id.padEnd(16)} ${String(o.entries).padStart(5)} published entries   ${o.url || '(snapshot only: no list file is published)'}`);
    console.log('\nSwitch off: REDME_SHIELD_CRAWLERS=off · leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,…> · newer ranges: `npx redme-shield crawlers update`.');
    return 0;
  }
  if (sub === 'check') {
    const ip = opts.rest[1] || '';
    const file = opts.out || process.env.REDME_SHIELD_CRAWLERS_FILE || '';
    const shield = new eng.Shield({ logger: () => {}, crawlerDns: opts.dns, crawlersFile: file, knownCrawlers: 'allow' });
    try {
      const id = opts.dns ? await shield.verifyCrawler(ip) : shield.crawlerOf(ip);
      if (opts.json) say({ ip, crawler: id || null, dns: opts.dns, snapshot: eng.CRAWLER_SNAPSHOT, source: shield.stats().crawlers.source });
      else console.log(id ? `${ip}: known crawler "${id}"` : `${ip}: not a known crawler${opts.dns ? ' (published ranges and reverse DNS)' : ' (published ranges; add --dns to also try reverse DNS)'}`);
      return id ? 0 : 1;
    } finally { shield.close(); }
  }
  if (sub === 'update') {
    const target = path.resolve(cwd, opts.out || 'redme-shield-crawlers.json');
    if (!opts.json) console.log('Downloading the ranges each operator publishes (https, no redirects, 1 MB and 5 s per list)…');
    const fetched = await eng.fetchCrawlerRanges();
    // The same checks the engine applies when it starts (shape, size against the list in use, address space covered):
    // a list that would not be taken is not written.
    const probe = new eng.Shield({ logger: () => {}, knownCrawlers: 'allow' });
    const rep = probe.loadCrawlerRanges(fetched, 'update');
    probe.close();
    const doc = { ...fetched, ops: Object.fromEntries(rep.updated.map((id) => [id, fetched.ops[id]])), failed: { ...fetched.failed, ...rep.kept } };
    const got = Object.keys(doc.ops);
    const failed = Object.keys(doc.failed);
    if (got.length === 0) {
      if (opts.json) say({ ok: false, written: null, failed: doc.failed });
      else console.error(`No list could be used (${failed.map((id) => `${id}: ${doc.failed[id]}`).join('; ')}). Nothing was written.`);
      return 1;
    }
    let isLink = false;
    try { isLink = fs.lstatSync(target).isSymbolicLink(); } catch { isLink = false; }
    if (isLink) throw new Error(`${target} is a symbolic link; it was left untouched. Choose another --out path.`);
    const tmp = `${target}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, `${JSON.stringify({ format: 1, updated: doc.updated, ops: doc.ops })}\n`, { mode: 0o644, flag: 'wx' });
    fs.renameSync(tmp, target);
    if (opts.json) { say({ ok: true, written: target, updated: got, failed: doc.failed }); return 0; }
    for (const id of got) console.log(`  ${C.green}updated${C.reset}  ${id.padEnd(16)} ${doc.ops[id].length} entries`);
    for (const id of failed) console.log(`  ${C.yellow}kept${C.reset}     ${id.padEnd(16)} built-in list stays in use (${doc.failed[id]})`);
    console.log(`\nWrote ${target}\nPoint the engine at it and restart: REDME_SHIELD_CRAWLERS_FILE=${target}`);
    console.log('The engine validates the file again when it starts and keeps its built-in list for any operator whose list is missing, invalid, less than half or more than three times as long, or covers far more address space.');
    return 0;
  }
  console.error('Usage: redme-shield crawlers [list | check <ip> [--dns] | update [--out <file>]]');
  return 2;
}

function isDirectEntry() {
  if (!process.argv[1]) return false;
  try {
    return pathToFileURL(fs.realpathSync(process.argv[1])).href === import.meta.url;
  } catch {
    return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
  }
}

if (isDirectEntry()) {
  runCli().then((code) => process.exit(code)).catch((err) => {
    console.error(`\n${C.red}✗ ${err.message || err}${C.reset}`);
    process.exit(1);
  });
}
