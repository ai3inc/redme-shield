#!/usr/bin/env node
// Redme Shield CLI — Seamless Auto-Installer & 1-Click Browser OAuth Pairing for Redme Shield Pro & Ultra.
// Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
//
// Usage:
//   npx redme-shield init                        # One line: adds redme-shield to package.json (asks once), pairs Shield Pro / Ultra
//   npx redme-shield init --yes | --no-install   # Add without asking | never run the package manager
//   npx redme-shield init --offline              # Installs the engine only, 100% offline (0 network calls)
//   npx redme-shield status                      # Verifies local Edge SDK + .env Shield Pro / Ultra connection
//   npx redme-shield doctor | selftest           # Checks the installation | shows decoy, quarantine and crawler pass-through in-process
//   npx redme-shield crawlers [list|check <ip>]  # Known-crawler ranges built into the engine (offline)
//   npx redme-shield crawlers update [--out f]   # Opt-in: download the ranges the operators publish, write a file
//   npx redme-shield canary <label> [--kind k]   # A canary to plant in your own data (offline; nothing is written)
//   npx redme-shield --version | --help         # The version | the help: no file is written, no connection is made
//   With no arguments the help is printed. An unknown command or option ends with exit code 2 and does nothing.
//
// Security Guarantees:
//   - Zero third-party npm dependencies (pure Node 18+ stdlib).
//   - Engine files are copied from this npm package only. One thing is downloaded, and only for a workspace on a paid plan,
//     after the browser approval: the Redme Shield Pro engine, from the address the approval came from, checked against
//     its size and SHA-256 before it is written to redme-shield-pro/.
//   - Strict URL scheme allowlist + execFile (zero shell interpolation) when opening browser.
//   - The package manager is started with an argument array (no shell), for this exact version of redme-shield only.
//   - Secret keys are written to .env (temporary file + rename) and are never printed. A new file gets mode 0600; an
//     existing one keeps its mode and owner (a warning says when others can read it). A symbolic link is never followed.
//     The file is checked before the browser approval, so a key that was issued is never lost to a write error.
//     .gitignore is never edited.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { execFile, spawn } from 'node:child_process';
import readline from 'node:readline';

const VERSION = '7.0.1';
const DEFAULT_BASE = 'https://redme.ai';
export const TAGLINE = 'open-source AI hacking shield';
const OFFLINE_NAME = 'Redme Shield (MIT Open-Source Edge)';
const PRO_DIR = 'redme-shield-pro';
const PRO_MAX_BYTES = 8 * 1024 * 1024;
const INSTALLS_ALL = 'this installs all of the project\'s dependencies and runs their install scripts (there is no node_modules here yet)';
const GO_V7_NOTE = 'go.mod names an older version of the engine. Change the import in your code to github.com/ai3inc/redme-shield/go/v7 first: the Pro engine takes the place of that path only.';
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

// The commands this CLI knows. Anything else is refused before a file is written or a connection is made.
const COMMANDS = Object.freeze(['init', 'status', 'scan', 'sbom', 'check', 'doctor', 'selfcheck', 'selftest', 'crawlers', 'canary']);
const SELF = 'npx redme-shield';

function parseArgs(argv) {
  const out = {
    cmd: '',
    argc: 0,
    help: false,
    version: false,
    bad: '',
    stack: '',
    app: '',
    url: process.env.REDME_SHIELD_URL || DEFAULT_BASE,
    standalone: false,
    openBrowser: true,
    copySdk: false,
    json: false,
    rest: [],
    out: '',
    kind: '',
    dns: false,
    yes: false,
    noInstall: false,
  };
  const args = argv.slice(2);
  out.argc = args.length;
  const bad = (m) => { if (!out.bad) out.bad = m; };
  const value = (name, i) => {
    if (!args[i + 1]) { bad(`Option ${name} needs a value.`); return ''; }
    return args[i + 1];
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!a.startsWith('-') && i === 0) out.cmd = a;
    else if (a === '--standalone' || a === '--offline') out.standalone = true;
    else if (a === '--no-browser') out.openBrowser = false;
    else if (a === '--copy-sdk') out.copySdk = true;
    else if (a === '--json') out.json = true;
    else if (a === '--stack') { const v = value(a, i); i++; out.stack = v.toLowerCase(); }
    else if (a === '--app') { const v = value(a, i); i++; out.app = v.toLowerCase(); }
    else if (a === '--url') { const v = value(a, i); i++; out.url = v; out.urlExplicit = true; }
    else if (a === '--out') { const v = value(a, i); i++; out.out = v; }
    else if (a === '--kind') { const v = value(a, i); i++; out.kind = v; }
    else if (a === '--dns') out.dns = true;
    else if (a === '--yes' || a === '-y') out.yes = true;
    else if (a === '--no-install') out.noInstall = true;
    else if (a === '-h' || a === '--help') out.help = true;
    else if (a === '-v' || a === '-V' || a === '--version') out.version = true;
    else if (a.startsWith('-')) bad(`Unknown option: ${printable(a, 40)}.`);
    else out.rest.push(a);
  }
  if (out.cmd === 'help') out.help = true;
  if (out.cmd === 'version') out.version = true;
  out.url = String(out.url || DEFAULT_BASE).replace(/\/+$/, '');
  return out;
}

// The key and the address it is sent to. A key goes only to an address that is set in the same place as the key:
// a key from the environment to the environment's REDME_SHIELD_URL, a key from .env to the one in .env, and to the
// default address when that place names none (or the key is split between the two). `urlElsewhere` names the place
// of an address that was left unused for that reason.
function readEnvCredentials(cwd = process.cwd()) {
  const env = {
    url: process.env.REDME_SHIELD_URL || '',
    keyId: process.env.REDME_SHIELD_KEY_ID || '',
    secret: process.env.REDME_SHIELD_SECRET || '',
  };
  const file = { url: '', keyId: '', secret: '' };
  const envPath = path.join(cwd, '.env');
  if ((!env.keyId || !env.secret) && fs.existsSync(envPath)) {
    try {
      const txt = fs.readFileSync(envPath, 'utf8');
      for (const ln of txt.split(/\r?\n/)) {
        const m = /^\s*(REDME_SHIELD_URL|REDME_SHIELD_KEY_ID|REDME_SHIELD_SECRET)\s*=\s*(.+?)\s*$/.exec(ln);
        if (!m) continue;
        const val = m[2].replace(/^['"]|['"]$/g, '').trim();
        if (m[1] === 'REDME_SHIELD_URL' && !file.url) file.url = val;
        if (m[1] === 'REDME_SHIELD_KEY_ID' && !file.keyId) file.keyId = val;
        if (m[1] === 'REDME_SHIELD_SECRET' && !file.secret) file.secret = val;
      }
    } catch { /* ignore */ }
  }
  const out = { keyId: env.keyId || file.keyId, secret: env.secret || file.secret, url: '', urlElsewhere: '' };
  const from = (name) => (env[name] ? 'environment' : file[name] ? '.env' : '');
  const keyFrom = from('keyId') === from('secret') ? from('keyId') : '';
  const url = keyFrom === 'environment' ? env.url : keyFrom === '.env' ? file.url : '';
  if (!url && out.keyId && out.secret) out.urlElsewhere = env.url ? 'the environment' : file.url ? '.env' : '';
  out.url = String(url || DEFAULT_BASE).replace(/\/+$/, '');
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
    const module = m && /^[A-Za-z0-9._~/-]{1,200}$/.test(m[1]) ? m[1] : '';
    let fw = 'Go (net/http)';
    let kind = 'nethttp';
    if (mod.includes('github.com/gin-gonic/gin')) { fw = 'Go (Gin)'; kind = 'gin'; }
    else if (mod.includes('github.com/labstack/echo')) { fw = 'Go (Echo)'; kind = 'echo'; }
    else if (mod.includes('github.com/gofiber/fiber')) { fw = 'Go (Fiber)'; kind = 'fiber'; }
    else if (mod.includes('github.com/go-chi/chi')) { fw = 'Go (Chi)'; kind = 'nethttp'; }
    return { stack: 'go', framework: fw, kind, slug, module, sdkFile: 'redme_shield.go', targetRel: 'internal/redmeshield/redme_shield.go', hasNpmPkg: false };
  }
  if (has('pyproject.toml') || has('requirements.txt') || has('manage.py') || has('app.py') || has('main.py')) {
    let fw = 'Python (ASGI / FastAPI)';
    const txt = ['pyproject.toml', 'requirements.txt'].filter(has).map(readSafe).join('\n').toLowerCase();
    let kind = 'asgi';
    if (txt.includes('fastapi')) { fw = 'Python (FastAPI)'; kind = 'fastapi'; }
    else if (txt.includes('django') || has('manage.py')) { fw = 'Python (Django ASGI/WSGI)'; kind = 'django'; }
    else if (txt.includes('flask')) { fw = 'Python (Flask WSGI)'; kind = 'flask'; }
    else if (txt.includes('starlette')) { fw = 'Python (Starlette)'; kind = 'starlette'; }
    return { stack: 'python', framework: fw, kind, slug: path.basename(cwd), sdkFile: 'redmeshield.py', targetRel: 'redmeshield.py', hasNpmPkg: false };
  }
  if (has('package.json')) {
    let pkg = {};
    try { pkg = JSON.parse(readSafe('package.json') || '{}'); } catch { pkg = {}; }
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    let fw = 'Node.js (HTTP / Express)';
    let kind = 'http';
    if (deps.next) { fw = 'Node.js (Next.js)'; kind = 'next'; }
    else if (deps['@nestjs/core']) { fw = 'Node.js (NestJS)'; kind = 'nest'; }
    else if (deps.fastify) { fw = 'Node.js (Fastify)'; kind = 'fastify'; }
    else if (deps.koa) { fw = 'Node.js (Koa)'; kind = 'koa'; }
    else if (deps.hono) { fw = 'Node.js (Hono)'; kind = 'hono'; }
    else if (deps.express) { fw = 'Node.js (Express)'; kind = 'express'; }
    const hasNpmPkg = Boolean(deps['redme-shield'] || has('node_modules/redme-shield/node/redme-shield.mjs'));
    return { stack: 'node', framework: fw, kind, slug: pkg.name || path.basename(cwd), sdkFile: 'redme-shield.mjs', targetRel: 'redme-shield.mjs', hasNpmPkg, hasPackageJson: true, entry: guessEntry(cwd, kind, pkg) };
  }
  return { stack: 'node', framework: 'Node.js', slug: path.basename(cwd), sdkFile: 'redme-shield.mjs', targetRel: 'redme-shield.mjs', hasNpmPkg: false };
}

// The file the mount line most likely belongs in: the first that exists of the usual entry points of the framework.
function guessEntry(cwd, kind, pkg) {
  const has = (f) => { try { return fs.statSync(path.join(cwd, f)).isFile(); } catch { return false; } };
  const exts = ['ts', 'mts', 'js', 'mjs', 'cjs'];
  const names = [];
  if (kind === 'next') for (const d of ['', 'src/']) for (const e of ['ts', 'js', 'mjs']) names.push(`${d}proxy.${e}`);
  else {
    if (kind === 'nest') for (const e of exts) names.push(`src/main.${e}`);
    if (typeof pkg?.main === 'string' && /^[\w./-]{1,120}$/.test(pkg.main) && !pkg.main.includes('..')) names.push(pkg.main.replace(/^\.\//, ''));
    for (const d of ['', 'src/']) for (const n of ['server', 'app', 'index', 'main']) for (const e of exts) names.push(`${d}${n}.${e}`);
  }
  return names.find(has) || '';
}

// Which package manager this project uses: its lockfile, then the `packageManager` field, then a lockfile further up
// (a workspace), then the tool that started this command. npm when nothing says otherwise.
export function detectPackageManager(cwd = process.cwd(), env = process.env) {
  const LOCKS = [['pnpm-lock.yaml', 'pnpm'], ['yarn.lock', 'yarn'], ['bun.lock', 'bun'], ['bun.lockb', 'bun'], ['package-lock.json', 'npm'], ['npm-shrinkwrap.json', 'npm']];
  const inDir = (dir) => { for (const [f, pm] of LOCKS) { try { if (fs.statSync(path.join(dir, f)).isFile()) return pm; } catch { /* next */ } } return ''; };
  const here = inDir(cwd);
  if (here) return here;
  try {
    const m = /^(npm|pnpm|yarn|bun)@/.exec(String(JSON.parse(readProjectFileSafe(cwd, 'package.json', 512 * 1024) || '{}').packageManager || ''));
    if (m) return m[1];
  } catch { /* no usable field */ }
  let dir = path.resolve(cwd);
  for (let i = 0; i < 6; i++) {
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
    const found = inDir(dir);
    if (found) return found;
  }
  const ua = /^(npm|pnpm|yarn|bun)\//.exec(String(env.npm_config_user_agent || ''));
  return ua ? ua[1] : 'npm';
}

// The command that adds exactly this release to the project. Always an argument array: nothing here goes through a shell.
export function installCommand(pm, version = VERSION) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error('not a release version');
  const spec = `redme-shield@${version}`;
  if (pm === 'pnpm') return { cmd: 'pnpm', args: ['add', '--save-exact', spec] };
  if (pm === 'yarn') return { cmd: 'yarn', args: ['add', '--exact', spec] };
  if (pm === 'bun') return { cmd: 'bun', args: ['add', '--exact', spec] };
  return { cmd: 'npm', args: ['install', '--save-exact', spec] };
}

// `name.exe` found on PATH, skipping the current folder and any relative entry: Windows looks in the current folder
// before PATH, so a repository could otherwise supply its own `bun.exe`.
export function findOnWindowsPath(name, pathVar, cwd, exists = fs.existsSync) {
  const here = path.win32.resolve(cwd).toLowerCase();
  for (const raw of String(pathVar || '').split(';')) {
    const dir = raw.trim().replace(/^"(.*)"$/, '$1');
    if (!dir || !path.win32.isAbsolute(dir) || path.win32.resolve(dir).toLowerCase() === here) continue;
    const file = path.win32.join(dir, `${name}.exe`);
    if (exists(file)) return file;
  }
  return '';
}

function runInstall({ cmd, args }, cwd) {
  return new Promise((resolve) => {
    let bin = cmd;
    let argv = args;
    if (process.platform === 'win32') {
      // npm, pnpm and yarn are .cmd launchers on Windows, which cannot be started without a shell. When this command was
      // itself started by the same package manager, its JavaScript entry point is known and is run with node instead.
      const ep = String(process.env.npm_execpath || '');
      if (/\.c?js$/i.test(ep) && path.basename(ep).toLowerCase().startsWith(cmd)) { bin = process.execPath; argv = [ep, ...args]; }
      else if (cmd === 'bun') {
        bin = findOnWindowsPath('bun', process.env.PATH || process.env.Path, cwd);
        if (!bin) { resolve({ ok: false, why: 'bun.exe was not found on PATH' }); return; }
      } else { resolve({ ok: false, why: 'cannot start the package manager without a shell on Windows' }); return; }
    }
    let child;
    try {
      child = spawn(bin, argv, { cwd, shell: false, stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true });
    } catch (e) { resolve({ ok: false, why: String(e?.code || e?.message || e).slice(0, 80) }); return; }
    const timer = setTimeout(() => { try { child.kill(); } catch { /* gone */ } }, 300000);
    child.on('error', (e) => { clearTimeout(timer); resolve({ ok: false, why: e?.code === 'ENOENT' ? `${cmd} was not found on PATH` : String(e?.code || e?.message || e).slice(0, 80) }); });
    child.on('exit', (code, signal) => { clearTimeout(timer); resolve(code === 0 ? { ok: true } : { ok: false, why: signal ? `stopped (${signal})` : `exit code ${code}` }); });
  });
}

function askYesNo(question, defaultYes = true) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    let done = false;
    const finish = (v) => { if (!done) { done = true; rl.close(); resolve(v); } };
    rl.on('close', () => finish(false));
    rl.question(question, (ans) => finish(defaultYes ? !/^\s*n/i.test(ans) : /^\s*y/i.test(ans)));
  });
}

function isDirectory(p) {
  try { return fs.statSync(p).isDirectory(); } catch { return false; }
}

function isInteractive() {
  return Boolean(process.stdin.isTTY && process.stdout.isTTY) && !process.env.CI;
}

// Text that came from the network is printed without control characters.
export function printable(v, max = 300) {
  return String(v ?? '').replace(/[^\x20-\x7e]/g, '').slice(0, max);
}

// The pairing server: https, or http on this machine only (used by tests).
export function checkBaseUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('The server URL is not a URL.'); }
  // `local` is judged on the host as it was typed: URL parsing turns `127.1` or `2130706433` into 127.0.0.1, and the
  // other two command lines do not accept those spellings.
  const typed = (/^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:]*)/i.exec(String(raw)) || [])[1]?.toLowerCase() || '';
  const local = (typed === '127.0.0.1' || typed === 'localhost' || typed === '[::1]') && (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) throw new Error('The server URL must start with https:// (http:// is accepted for localhost only).');
  if (u.username || u.password) throw new Error('The server URL must not contain credentials.');
  return u.origin;
}

// The URL written to .env stays on the origin the pairing was started with.
export function lockPairedUrl(base, pairedUrl) {
  if (pairedUrl) {
    try { if (checkBaseUrl(String(pairedUrl)) === checkBaseUrl(base)) return checkBaseUrl(base); } catch { /* keep base */ }
  }
  return base;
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

// The command that opens an address in the browser, by absolute path where the platform looks in the current folder
// first (Windows) or has one fixed place for it (macOS).
export function browserCommand(platform, href, env = process.env) {
  if (platform === 'darwin') return { cmd: '/usr/bin/open', args: [href] };
  if (platform === 'win32') {
    const root = String(env.SystemRoot || env.windir || 'C:\\Windows');
    return { cmd: path.win32.join(root, 'System32', 'rundll32.exe'), args: ['url.dll,FileProtocolHandler', href] };
  }
  return { cmd: 'xdg-open', args: [href] };
}

function safeOpenBrowser(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { return false; }
  const isLocal = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLocal)) return false;
  try {
    const { cmd, args } = browserCommand(process.platform, u.toString());
    execFile(cmd, args, () => {});
    return true;
  } catch {
    return false;
  }
}

// The approval address the server sent is opened only when it is on the same origin as the pairing server; anything
// else is shown and left to the person.
export function sameOriginAddress(raw, base) {
  if (typeof raw !== 'string' || raw.length > 2048 || !/^[\x21-\x7e]+$/.test(raw)) return '';
  try { return checkBaseUrl(raw) === checkBaseUrl(base) ? raw : ''; } catch { return ''; }
}

// The Pro engine file a paired server offers for `stack`, or null when it offers none or describes it in a form this
// release does not accept: a plain file name, an address on `base` itself, a size and a SHA-256.
export function proEngineFile(offer, stack, base) {
  const f = offer && typeof offer === 'object' && offer.files && typeof offer.files === 'object' ? offer.files[stack] : null;
  if (!f || typeof f !== 'object' || !/^\d+\.\d+\.\d+$/.test(String(offer.version))) return null;
  const url = sameOriginAddress(f.url, base);
  const ext = { node: '.tgz', python: '.whl', go: '.tar.gz' }[stack];
  if (!url || !ext || typeof f.name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,119}$/.test(f.name) || !f.name.endsWith(ext)) return null;
  if (typeof f.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(f.sha256) || !Number.isInteger(f.size) || f.size < 1 || f.size > PRO_MAX_BYTES) return null;
  return { version: String(offer.version), name: f.name, url, sha256: f.sha256, size: f.size };
}

// Downloads that file, checks it, and writes it to redme-shield-pro/ of the project. Throws, and writes nothing, when it
// is not the file that was described.
export async function fetchProEngine(file, cwd) {
  const r = await fetch(file.url, { headers: { 'user-agent': `redme-shield-cli/${VERSION}` }, redirect: 'error', signal: AbortSignal.timeout(60000) });
  if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
  const parts = [];
  let n = 0;
  for await (const part of r.body) {
    n += part.length;
    if (n > file.size) throw new Error('the file is larger than announced');
    parts.push(part);
  }
  const data = Buffer.concat(parts);
  if (data.length !== file.size || crypto.createHash('sha256').update(data).digest('hex') !== file.sha256) throw new Error('the file does not match its SHA-256');
  const dir = path.join(cwd, PRO_DIR);
  let st = null;
  try { st = fs.lstatSync(dir); } catch { fs.mkdirSync(dir); }
  if (st && !st.isDirectory()) throw new Error(`${PRO_DIR} is not a folder`);
  replaceFile(path.join(dir, file.name), data, 0o644);
  return `${PRO_DIR}/${file.name}`;
}

// How a project takes the Pro engine from that file. For Node.js an argument array (run after asking), else what to type.
export function proInstallCommand(stack, rel, version, pm = 'npm') {
  if (stack === 'python') return { lines: [`pip install --force-reinstall ./${rel}`, `# requirements.txt, in place of redme-shield:  ./${rel}`] };
  if (stack === 'go') return { lines: [`tar -xzf ${rel} -C ${PRO_DIR}`, `go mod edit -replace=github.com/ai3inc/redme-shield/go/v7=./${PRO_DIR}/go-${version} && go mod tidy`] };
  const spec = `./${rel}`;
  if (pm === 'yarn') return { cmd: 'yarn', args: ['add', '--exact', `file:${spec}`] };
  if (pm === 'pnpm' || pm === 'bun') return { cmd: pm, args: ['add', spec] };
  return { cmd: 'npm', args: ['install', spec] };
}

// What the server may hand out as a key: letters, digits, `_` and `-`, within a sensible length. Anything else is not
// written to .env.
export function validPairedKey(keyId, secret) {
  return typeof keyId === 'string' && typeof secret === 'string' && /^[A-Za-z0-9_-]{4,128}$/.test(keyId) && /^[A-Za-z0-9_-]{16,256}$/.test(secret);
}

// Seconds from a server answer: a number in (0, max], else the default.
export function serverSeconds(v, dflt, max = 1800) {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? Math.min(n, max) : dflt;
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

// A file is replaced, never written through a link: the content goes to a temporary file in the same folder and is
// renamed over the old one, so a failure half-way cannot lose what the file held. A new file gets `newMode`; an
// existing regular file keeps its mode and its owner and group (copied from the old file; a user who may not hand the
// file to its owner rewrites it in place instead). Where a rename is not possible (a single file mounted into a
// container) or the folder cannot be written by this user, the file is rewritten in place: it is not cut first, the new
// content is written over the old one and a failure puts the old bytes back. When the temporary file cannot be written
// for any other reason (no space left, a quota, an I/O error) the existing file is left exactly as it was and the
// error is thrown. A symbolic link is refused.
export function replaceFile(dest, data, newMode = 0o600) {
  let st = null;
  try { st = fs.lstatSync(dest); } catch { st = null; }
  if (st && !st.isFile()) throw new Error(`${path.basename(dest)} is not a regular file`);
  const tmp = `${dest}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  const writeAll = (fd, buf, from = 0) => { let off = from; while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off, off); };
  let fd = null;
  try {
    fd = fs.openSync(tmp, 'wx', newMode);
  } catch (e) {
    // Only a folder this user may not write to (or a read-only one) is a reason to rewrite the file in place.
    if (!st || !['EACCES', 'EPERM', 'EROFS'].includes(e && e.code)) throw e;
  }
  let renamed = false;
  if (fd !== null) {
    try {
      try { writeAll(fd, data); try { fs.fsyncSync(fd); } catch { /* not supported here */ } } finally { fs.closeSync(fd); }
      let keptOwner = true;
      if (st && process.platform !== 'win32') {
        try { fs.chownSync(tmp, st.uid, st.gid); } catch { try { fs.chownSync(tmp, -1, st.gid); } catch { /* not ours to give */ } }
        try { fs.chmodSync(tmp, st.mode & 0o777); } catch { /* keep what the temporary file has */ }
        const now = fs.lstatSync(tmp);
        keptOwner = now.uid === st.uid && now.gid === st.gid && st.nlink <= 1;
      } else if (st) {
        try { fs.chmodSync(tmp, st.mode & 0o777); } catch { /* Windows */ }
      }
      if (!keptOwner) {
        try { fs.accessSync(dest, fs.constants.W_OK); } catch { keptOwner = true; } // not writable in place: replace it
      }
      if (keptOwner) {
        try { fs.renameSync(tmp, dest); renamed = true; } catch (e) { if (!st) throw e; }
      }
    } finally {
      try { if (fs.existsSync(tmp)) fs.unlinkSync(tmp); } catch { /* nothing to clean */ }
    }
  }
  if (!renamed) rewriteInPlace(dest, data);
}

// Writes `data` over an existing file without cutting it first: the bytes from the first one that differs are written,
// the length is then set, and a failure puts the old bytes back.
export function rewriteInPlace(dest, data) {
  const writeAll = (fd, buf, from = 0) => { let off = from; while (off < buf.length) off += fs.writeSync(fd, buf, off, buf.length - off, off); };
  const orig = fs.readFileSync(dest);
  let same = 0;
  for (const lim = Math.min(orig.length, data.length); same < lim && orig[same] === data[same];) same++;
  const fd = fs.openSync(dest, fs.constants.O_WRONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    try {
      writeAll(fd, data, same);
      if (data.length < orig.length) fs.ftruncateSync(fd, data.length);
      try { fs.fsyncSync(fd); } catch (e) { if (e && e.code !== 'EINVAL' && e.code !== 'ENOTSUP') throw e; }
    } catch (e) {
      try { writeAll(fd, orig, same); } catch { /* the old bytes could not be put back either */ }
      try { fs.ftruncateSync(fd, orig.length); } catch { /* as above */ }
      throw e;
    }
  } finally { fs.closeSync(fd); }
}

// Whether .env can be updated here, asked before anything is issued: 'ok', 'symlink' or a short reason.
export function checkEnvWritable(envPath) {
  let st = null;
  try { st = fs.lstatSync(envPath); } catch (e) { if (e && e.code !== 'ENOENT') return { ok: false, why: 'cannot be read' }; }
  if (st && st.isSymbolicLink()) return { ok: false, link: true };
  if (st && !st.isFile()) return { ok: false, why: 'not a regular file' };
  if (st) { try { fs.accessSync(envPath, fs.constants.R_OK); } catch { return { ok: false, why: 'cannot be read' }; } }
  const probe = `${envPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
  let canMake = false;
  try { fs.closeSync(fs.openSync(probe, 'wx', 0o600)); canMake = true; } catch { canMake = false; } finally { try { fs.unlinkSync(probe); } catch { /* none made */ } }
  if (canMake) return { ok: true };
  if (st) { try { fs.accessSync(envPath, fs.constants.W_OK); return { ok: true }; } catch { /* below */ } }
  return { ok: false, why: 'cannot be written' };
}

// The new content of .env, as bytes. The file is handled byte by byte: a line this tool does not set is kept exactly
// as it was, in whatever encoding it has. Lines that set one of the keys are replaced, the other keys are appended
// under a `# Redme Shield` comment, line ends become \n and the file ends with one.
export function upsertEnvBytes(existing, kvMap) {
  const bin = (s) => Buffer.from(s, 'utf8').toString('latin1');
  const lines = existing ? existing.toString('latin1').split(/\r?\n/) : [];
  const remaining = new Map(Object.entries(kvMap));
  const updated = lines.map((ln) => {
    const m = /^[ \t]*([A-Z0-9_]+)[ \t]*=/.exec(ln);
    if (m && remaining.has(m[1])) {
      const val = cleanEnvVal(remaining.get(m[1]));
      remaining.delete(m[1]);
      return `${m[1]}="${bin(val)}"`;
    }
    return ln;
  });
  if (remaining.size > 0) {
    if (updated.length && !/^[ \t\r\f\v]*$/.test(updated[updated.length - 1])) updated.push('');
    updated.push('# Redme Shield');
    for (const [k, v] of remaining.entries()) {
      if (/^[A-Z0-9_]+$/.test(k)) updated.push(`${k}="${bin(cleanEnvVal(v))}"`);
    }
  }
  return Buffer.from(updated.join('\n').replace(/\n*$/, '\n'), 'latin1');
}

// Writes keys into .env. Returns { state, notes }:
//   state 'written' — a new file is created with mode 0600; an existing file keeps its mode, owner and group (the notes
//                     say when others can read it: that is a warning, not a change);
//   state 'symlink' — .env is a symbolic link and was left untouched (the caller tells the operator).
// A write error is thrown. .gitignore is never edited: `notes` says when .env is not listed there.
export function upsertEnvFile(envPath, kvMap) {
  const notes = [];
  let st = null;
  try { st = fs.lstatSync(envPath); } catch { st = null; }
  if (st && st.isSymbolicLink()) return { state: 'symlink', notes };
  const existing = st ? fs.readFileSync(envPath) : null;
  replaceFile(envPath, upsertEnvBytes(existing, kvMap), 0o600);
  const mode = st ? st.mode & 0o777 : 0o600;
  if (st && (mode & 0o044) && process.platform !== 'win32') notes.push(`.env can be read by other users on this machine (mode ${mode.toString(8)}); its mode was left as it was. Consider chmod 600 .env.`);
  if (!envIgnored(envPath)) notes.push('.env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).');
  return { state: 'written', notes };
}

const SYMLINK_NOTE = '.env is a symbolic link and was left untouched. Set the values in the file it points to.';
const WRITE_FAILED = 'Could not write .env; the new key was not stored. Create a key in the console and set it yourself.';

// A per-installation seed keeps canary tokens valid across restarts, workers and instances. Written once; an
// existing value is never replaced or printed.
export function ensureSeed(envPath, notes = []) {
  try {
    if (process.env.REDME_SHIELD_SEED) return 'environment';
    if (fs.existsSync(envPath) && /^[ \t]*(?:export[ \t]+)?REDME_SHIELD_SEED[ \t]*=[ \t]*[^ \t\r\n]/m.test(fs.readFileSync(envPath).toString('latin1'))) return 'present';
    const r = upsertEnvFile(envPath, { REDME_SHIELD_SEED: crypto.randomBytes(32).toString('hex') });
    if (r.state === 'symlink') return 'symlink';
    notes.push(...r.notes);
    return 'created';
  } catch {
    return 'failed';
  }
}

// The engine files come from this npm package only (their integrity is npm's tarball hash). Nothing is downloaded.
// A symbolic link at the destination, or in any folder of the way to it below `root`, is refused: the copy would
// otherwise overwrite whatever the link points to, which may be outside the project.
export function installBundledSdk(sdkFile, destPath, root = path.dirname(destPath)) {
  const bundled = BUNDLED_SDKS[sdkFile];
  if (!bundled || !fs.existsSync(bundled)) {
    throw new Error(`Engine file ${sdkFile} is missing from this redme-shield package. Reinstall it: npm i redme-shield@latest`);
  }
  const rel = path.relative(path.resolve(root), path.resolve(destPath));
  let cur = path.resolve(root);
  for (const part of rel.split(path.sep)) {
    cur = path.join(cur, part);
    let st = null;
    try { st = fs.lstatSync(cur); } catch { break; } // not there yet: what is created below is a real folder
    if (st.isSymbolicLink()) throw new Error(`${rel} is a symbolic link or lies behind one (${part}); nothing was copied. Remove the link, or copy the file by hand.`);
  }
  const data = fs.readFileSync(bundled);
  fs.mkdirSync(path.dirname(destPath), { recursive: true });
  replaceFile(destPath, data, 0o644);
  return { bytes: data.length, source: 'bundled' };
}

function formatCloudTier(rawTier) {
  const t = String(rawTier || '').toLowerCase();
  if (t.includes('ultra') || t.includes('plus') || t === 'shield_plus') return 'Redme Shield Ultra (traces attackers and sends takedown reports)';
  if (t.includes('enterprise')) return 'Redme Shield Ultra / Enterprise';
  if (t.includes('pro') || t.includes('cloud')) return 'Redme Shield Pro (live rule updates and leak protection)';
  // Any other plan is shown as the rule server names it: a workspace that has not paid is not called Pro.
  if (t === 'free') return 'Free (connected; Shield Pro and Shield Ultra add the paid features)';
  return t ? String(rawTier) : 'not reported by the rule server';
}

// The line to add, and where. Nothing in the project is edited: the snippet and the place are printed.
export function mountGuide(detected, useNpmImport = false) {
  const kind = detected.kind || '';
  const from = useNpmImport ? "'redme-shield'" : `'./${detected.targetRel}'`;
  const at = detected.entry ? `in ${detected.entry}` : '';
  if (detected.stack === 'python') {
    if (kind === 'django') return { where: 'Django: in wsgi.py (or asgi.py), around the application object', lines: ['from redmeshield import ShieldWSGIMiddleware   # asgi.py: ShieldMiddleware', 'application = ShieldWSGIMiddleware(get_wsgi_application())'] };
    if (kind === 'flask') return { where: 'Flask: where the app object is created', lines: ['from redmeshield import ShieldWSGIMiddleware', 'app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)'] };
    return { where: `${kind === 'fastapi' ? 'FastAPI' : kind === 'starlette' ? 'Starlette' : 'ASGI (FastAPI, Starlette)'}: where the app object is created`, lines: ['from redmeshield import ShieldMiddleware', 'app.add_middleware(ShieldMiddleware)'] };
  }
  if (detected.stack === 'go') {
    const imp = detected.viaModule ? 'redmeshield "github.com/ai3inc/redme-shield/go/v7"' : `"${detected.module || '<your module>'}/internal/redmeshield"`;
    if (kind === 'gin' || kind === 'echo') return { where: `${kind === 'gin' ? 'Gin' : 'Echo'}: where the server is started (the router is an http.Handler)`, lines: [`import ${imp}`, `http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(${kind === 'gin' ? 'router' : 'e'}))`] };
    if (kind === 'fiber') return { where: 'Fiber: before your routes (through the net/http adaptor that ships with Fiber)', lines: [`import ${imp}`, 'app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))   // "github.com/gofiber/fiber/v2/middleware/adaptor"'] };
    return { where: 'net/http, Chi: around the handler you pass to the server', lines: [`import ${imp}`, 'http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))'] };
  }
  const imp = `import { redmeShield } from ${from};`;
  if (kind === 'next') return { where: `Next.js (Node.js runtime only): ${detected.entry ? `in ${detected.entry}` : 'create proxy.js next to app/'} — the engine does not run on the Edge runtime`, lines: [`import { Shield } from ${from};`, 'const shield = Shield.fromEnv();', 'export function proxy(request) {', "  const headers = Object.fromEntries(request.headers);", "  const who = shield.resolveClient('', headers);", "  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1), host: headers.host || '', clientIp: who.ip, clientScope: who.scope, headers });", "  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });", '}'] };
  if (kind === 'fastify') return { where: `Fastify: ${at || 'where the server is created'}, before your routes (Connect adapter: @fastify/middie)`, lines: [imp, "await app.register(import('@fastify/middie'));", 'app.use(redmeShield());'] };
  if (kind === 'koa') return { where: `Koa: ${at || 'where the app is created'}, before your routes (Connect adapter: koa-connect)`, lines: [imp, "import c2k from 'koa-connect';", 'app.use(c2k(redmeShield()));'] };
  if (kind === 'hono') return { where: `Hono on Node.js (@hono/node-server): ${at || 'where the app is created'}, before your routes — the engine does not run on Workers or other edge runtimes`, lines: [imp, 'const shield = redmeShield().shield;', "app.use(async (c, next) => {", "  const headers = Object.fromEntries(c.req.raw.headers);", "  const who = shield.resolveClient(c.env?.incoming?.socket?.remoteAddress || '', headers);", "  const url = new URL(c.req.url);", "  const dec = shield.decideRequest({ method: c.req.method, path: url.pathname, query: url.search.slice(1), host: headers.host || '', clientIp: who.ip, clientScope: who.scope, headers });", "  if (dec) return c.body(dec.body, dec.status, { 'content-type': dec.contentType, 'cache-control': 'private, no-store' });", '  await next();', '});'] };
  if (kind === 'nest') return { where: `NestJS: ${at || 'in src/main.ts'}, right after NestFactory.create(...)`, lines: [imp, 'app.use(redmeShield());'] };
  return { where: `${kind === 'express' ? 'Express' : 'Express, Connect or node:http'}: ${at || 'where the app is created'}, before your routes`, lines: [imp, 'app.use(redmeShield());'] };
}

export const ENV_LOAD_NOTE = {
  node: "The engine reads REDME_SHIELD_* from the process environment, not from .env: start with `node --env-file=.env app.js` (Node.js 20.6+), or load it first (`import 'dotenv/config'`, your framework's .env support), or set the same names on your platform.",
  python: "The engine reads REDME_SHIELD_* from the process environment, not from .env: load the file before the app starts (`uvicorn --env-file .env \u2026` or `load_dotenv()`, both from python-dotenv, `set -a; . ./.env; set +a`), or set the same names on your platform.",
  go: "The engine reads REDME_SHIELD_* from the process environment, not from .env: load the file before starting (`set -a; . ./.env; set +a`, systemd EnvironmentFile=, github.com/joho/godotenv), or set the same names on your platform.",
};

function printMountGuide(detected, useNpmImport = false) {
  const g = mountGuide(detected, useNpmImport);
  console.log(`\n${C.bold}Add this to your application — ${g.where}:${C.reset}`);
  for (const ln of g.lines) console.log(`${C.cyan}  ${ln}${C.reset}`);
  console.log(`${C.dim}  ${ENV_LOAD_NOTE[detected.stack] || ENV_LOAD_NOTE.node}${C.reset}\n`);
}

// `io` lets tests replace the prompt, the package-manager run, the browser and the terminal check; it is not a public interface.
export async function runCli(argv = process.argv, cwd = process.cwd(), io = {}) {
  const opts = parseArgs(argv);
  const write = io.write || ((t) => process.stdout.write(t));
  // Help and version answer first, whatever else was typed. Everything that is not a command of this tool is refused
  // here, before a file is written, a package manager is started or a connection is made.
  if (opts.version && !opts.help) {
    console.log(VERSION);
    return 0;
  }
  const refuse = (msg) => { console.error(`${msg} Run \`${SELF} --help\`.`); return 2; };
  if (!opts.help) {
    if (opts.bad) return refuse(opts.bad);
    if (!opts.cmd && opts.argc > 0) return refuse('No command given: the command comes first.');
    if (opts.cmd && !COMMANDS.includes(opts.cmd)) return refuse(`Unknown command: ${printable(opts.cmd, 40)}.`);
  }
  if (opts.help || !opts.cmd) {
    console.log(`Redme Shield CLI v${VERSION} — ${TAGLINE}\n`);
    console.log('Plans:');
    console.log('  Open source   $0, free forever                       Stopping common scans');
    console.log('  Shield Pro    $49/mo · $490/yr (2 months free)       Live services that handle customer data');
    console.log('  Shield Ultra  $199/mo · $1,990/yr (2 months free)    Attacks that keep coming back');
    console.log('  Latest prices: https://redme.ai');
    console.log('\nCommands:');
    console.log('  npx redme-shield init                        One line: add redme-shield to this project (asks once) + pair Shield Pro / Ultra');
    console.log('  npx redme-shield init --yes | --no-install   Add without asking | never run the package manager (a copy of the engine file is written)');
    console.log('  npx redme-shield init --offline              Install the engine only (100% offline, 0 keys)');
    console.log('  npx redme-shield scan [--app <slug>]         Scan lockfiles + Dockerfile root chains & sync to Shield');
    console.log('  npx redme-shield status                      Check local Edge SDK & .env Shield Pro / Ultra status');
    console.log('  npx redme-shield doctor [--json] [--offline] Check install, client-IP trust, secrets, clock, rule server & overhead');
    console.log('  npx redme-shield selftest                    Show decoy, quarantine and crawler pass-through on the engine, in-process');
    console.log('  npx redme-shield crawlers                    List the known-crawler operators built into the engine (offline)');
    console.log('  npx redme-shield crawlers check <ip> [--dns] Which known crawler an address belongs to (--dns: also reverse DNS)');
    console.log('  npx redme-shield crawlers update [--out f]   Download the published ranges now and write a ranges file (opt-in)');
    console.log('  npx redme-shield canary <label> [--kind k]   A canary to plant in your own data: key (default), bearer, session or reset');
    console.log('\nCloud connection: see https://redme.ai');
    return 0;
  }

  if (opts.cmd === 'crawlers') return runCrawlers(opts, cwd);
  if (opts.cmd === 'canary') return runCanary(opts, cwd);

  if (opts.cmd === 'doctor' || opts.cmd === 'selfcheck') {
    let mod;
    try {
      mod = await import(new URL('./doctor.mjs', import.meta.url).href);
    } catch {
      throw new Error('`doctor` ships with the npm package. Run: npx redme-shield@latest doctor');
    }
    return mod.runDoctor({ cwd, url: opts.urlExplicit ? opts.url : '', json: opts.json, offline: opts.standalone, cliVersion: VERSION, detected: detectProjectStack(cwd), envLoadNote: ENV_LOAD_NOTE, checkUrl: checkBaseUrl });
  }

  if (opts.cmd === 'selftest') {
    const mod = await import(new URL('./doctor.mjs', import.meta.url).href);
    return mod.runSelftest();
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
  let useNpmImport = detected.stack === 'node' && detected.hasNpmPkg && !opts.copySdk;

  if (!opts.json) {
    console.log(`\n${C.red}${C.bold}[Redme] Redme Shield${C.reset} ${C.dim}v${VERSION} — ${TAGLINE}${C.reset}`);
    console.log(`${C.dim}   Forged across 748,000+ weekly live AI hacking attempts · Open source → Shield Pro → Shield Ultra${C.reset}\n`);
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
    // --url is the person's own choice; otherwise the address comes from where the key was read.
    const targetUrl = String((opts.urlExplicit ? opts.url : creds.url) || DEFAULT_BASE).replace(/\/+$/, '');
    if (!opts.urlExplicit && !opts.standalone && creds.urlElsewhere) {
      console.error(`  ${C.yellow}ℹ REDME_SHIELD_URL is set in ${creds.urlElsewhere}, but the key is not set in the same place: this scan goes to ${printable(targetUrl, 120)}. Set the address and the key in the same place, or pass --url.${C.reset}`);
    }
    if (!opts.json) {
      console.log(`  Stack & App  : ${C.bold}${detected.framework}${C.reset} (${C.cyan}${appSlug}${C.reset})`);
      console.log(`  Manifests    : ${sbom.runtime_info.manifests.length ? sbom.runtime_info.manifests.join(', ') : 'none detected'}`);
      console.log(`  Dependencies : ${C.bold}${sbom.packages.length}${C.reset} packages indexed`);
      console.log(`  Root Chain   : ${sbom.running_as_root ? `${C.yellow}⚠ Dockerfile runs as root (UID 0)${C.reset}` : `${C.green}✓ Non-root or no root Dockerfile${C.reset}`}`);
    }
    if (!opts.standalone && creds.keyId && creds.secret) {
      checkBaseUrl(targetUrl);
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
      if (!upRes.ok) throw new Error(`SBOM sync failed (HTTP ${upRes.status}: ${printable(upDoc.error, 80) || 'unknown'})`);
      if (opts.json) {
        console.log(JSON.stringify({ ok: true, synced: true, app: appSlug, ...upDoc }, null, 2));
      } else {
        console.log(`\n  ${C.green}${C.bold}✓ Synced to Redme Shield DepWatch!${C.reset} (hygiene=${printable(upDoc.hygiene_findings, 20) || 0}, local_cve=${printable(upDoc.local_cve_hits, 20) || 0})`);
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

  if (!opts.standalone) opts.url = checkBaseUrl(opts.url);
  console.log(`  ${C.green}✓${C.reset} Detected stack : ${C.bold}${detected.framework}${C.reset} (${C.dim}app: ${appSlug}${C.reset})`);
  // Pairing issues a key that has to be stored in .env: that is checked now, before anything is started, so that a key
  // which was issued is never lost to a write error afterwards.
  if (!opts.standalone) {
    const can = checkEnvWritable(envPath);
    if (!can.ok) {
      if (can.link) {
        console.log(`  ${C.yellow}!${C.reset} ${SYMLINK_NOTE}`);
        console.log(`  ${C.yellow}!${C.reset} Pairing was not started: a key would have nowhere to go. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET in the file the link points to, or run this command where the real file is.`);
      } else {
        console.log(`  ${C.red}✗${C.reset} .env cannot be updated here (${can.why}). Pairing was not started, so no key was issued. Fix the permissions of .env or of this folder, then run init again.`);
      }
      return 1;
    }
  }
  // A Node.js project that does not have the engine yet: add it as a dependency, with the project's own package
  // manager, after asking once. Not a terminal (CI, a pipe): nothing is run, and the command is printed instead.
  if (detected.stack === 'node' && detected.hasPackageJson && !detected.hasNpmPkg && !opts.copySdk) {
    const inst = installCommand(detectPackageManager(cwd));
    const line = `${inst.cmd} ${inst.args.join(' ')}`;
    if (opts.noInstall || (opts.standalone && !opts.yes)) {
      console.log(`  ${C.dim}- Not adding redme-shield to package.json (${opts.noInstall ? '--no-install' : '--offline: the package manager is not run'}). To add it later: ${line}${C.reset}`);
    } else {
      const interactive = io.isInteractive ? io.isInteractive() : isInteractive();
      let go = opts.yes;
      // Without node_modules the package manager installs every dependency of the project and runs install scripts:
      // the answer then defaults to No, and the question says so.
      const installed = isDirectory(path.join(cwd, 'node_modules'));
      if (!go && interactive) {
        go = await (io.ask || askYesNo)(`  ? Add redme-shield to this project? Runs: ${line}${installed ? '' : ` — ${INSTALLS_ALL}`}  (${installed ? 'Y/n' : 'y/N'}) `, installed);
      } else if (!go) console.log(`  ${C.yellow}!${C.reset} Not a terminal: redme-shield was not added to package.json. Run: ${C.bold}${line}${C.reset}  (or pass --yes)`);
      if (go) {
        console.log(`  ${C.dim}$ ${line}${C.reset}`);
        const r = await (io.install || runInstall)(inst, cwd);
        if (r.ok) {
          useNpmImport = true;
          detected.hasNpmPkg = true;
        } else console.log(`  ${C.yellow}!${C.reset} Could not add redme-shield (${r.why}). Run it yourself: ${C.bold}${line}${C.reset}`);
      }
    }
  }
  if (useNpmImport) {
    console.log(`  ${C.green}✓${C.reset} Installed Edge : ${C.bold}redme-shield${C.reset} (${C.dim}npm package ready, 0 dependencies${C.reset})`);
  } else {
    const dl = installBundledSdk(detected.sdkFile, sdkDest, cwd);
    console.log(`  ${C.green}✓${C.reset} Installed Edge : ${C.bold}${detected.targetRel}${C.reset} (${C.dim}bundled npm SDK, ${(dl.bytes / 1024).toFixed(1)} KB, 0 dependencies${C.reset})`);
  }

  const envNotes = [];
  const seedState = ensureSeed(envPath, envNotes);
  if (seedState === 'created') console.log(`  ${C.green}✓${C.reset} Installation seed : ${C.dim}REDME_SHIELD_SEED written to .env — keep it secret, use the same value on every instance${C.reset}`);
  else if (seedState === 'symlink') console.log(`  ${C.yellow}!${C.reset} ${SYMLINK_NOTE} REDME_SHIELD_SEED: 32+ random characters, the same on every instance.`);
  else if (seedState === 'failed') console.log(`  ${C.yellow}!${C.reset} Could not write REDME_SHIELD_SEED to .env — set it yourself (32+ random characters, same on every instance).`);
  for (const n of envNotes) console.log(`  ${C.yellow}!${C.reset} ${n}`);

  if (opts.standalone) {
    console.log(`\n${C.green}${C.bold}✓ ${OFFLINE_NAME} is ready — 100% Offline Mode.${C.reset}`);
    console.log(`${C.dim}  Connect to Redme Cloud anytime: npx redme-shield init (plans and prices: https://redme.ai)${C.reset}`);
    printMountGuide(detected, useNpmImport);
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
  if (!sess || typeof sess.device_code !== 'string' || typeof sess.poll_secret !== 'string' || typeof sess.authorize_url !== 'string') {
    throw new Error('Could not start CLI pairing (unexpected answer from the server).');
  }
  console.log(`     Verification Code : ${C.bold}${C.cyan}${printable(sess.user_code, 40)}${C.reset}`);
  console.log(`     Authorization URL : ${C.dim}${printable(sess.authorize_url, 600)}${C.reset}`);

  if (opts.openBrowser) {
    const approvalUrl = sameOriginAddress(sess.authorize_url, opts.url);
    if (!approvalUrl) console.log(`     ${C.yellow}!${C.reset} ${C.dim}The approval address is not on ${opts.url}, so your browser was not opened. Open it only if you trust it.${C.reset}`);
    else if ((io.openBrowser || safeOpenBrowser)(approvalUrl)) console.log(`     ${C.dim}Opened your browser automatically — click "Authorize" once to finish.${C.reset}`);
  }

  const deadline = Date.now() + serverSeconds(sess.expires_in, 600) * 1000;
  const intervalMs = Math.max(1500, serverSeconds(sess.interval, 2, 60) * 1000);
  write(`     Waiting for browser approval `);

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
    const body = await pollRes.json().catch(() => ({}));
    if (body && body.status === 'approved' && typeof body.key_id === 'string' && typeof body.secret === 'string' && body.key_id && body.secret) {
      if (!validPairedKey(body.key_id, body.secret)) {
        write('\n');
        throw new Error('The server sent a key in a format this release does not accept, so nothing was written. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET yourself.');
      }
      paired = body;
      break;
    }
    write('.');
  }
  write('\n');
  if (!paired) throw new Error('Timed out waiting for browser authorization.');

  const safePairedUrl = lockPairedUrl(opts.url, paired.url);

  let written;
  try {
    written = upsertEnvFile(envPath, {
      REDME_SHIELD_URL: safePairedUrl,
      REDME_SHIELD_KEY_ID: paired.key_id,
      REDME_SHIELD_SECRET: paired.secret,
    });
  } catch { throw new Error(WRITE_FAILED); }
  if (written.state === 'symlink') {
    console.log(`\n  ${C.yellow}!${C.reset} ${SYMLINK_NOTE}`);
    console.log(`    REDME_SHIELD_URL=${safePairedUrl}  REDME_SHIELD_KEY_ID=${printable(paired.key_id, 80)}  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>`);
    return 1;
  }
  for (const n of written.notes.filter((x) => !envNotes.includes(x))) console.log(`  ${C.yellow}!${C.reset} ${n}`);

  console.log(`\n${C.green}${C.bold}[Redme] Paired with Redme Cloud — Zero Copy-Paste${C.reset}`);
  console.log(`  • Active Plan : ${C.bold}${formatCloudTier(printable(paired.brain_tier, 40))}${C.reset}`);
  console.log(`  • Key ID     : ${C.cyan}${printable(paired.key_id, 80)}${C.reset}`);
  console.log(`  • Secret     : ${C.dim}written to .env (not shown)${C.reset}`);
  console.log(`  • Live SOC   : ${C.cyan}${safePairedUrl}/app?tab=shield${C.reset}`);
  // The Pro engine is a package: an app that takes it imports the package, not the engine file copied into the project.
  const pro = await offerProEngine(paired.pro_engine, detected, opts, cwd, io);
  if (pro && detected.stack === 'node' && !useNpmImport) console.log(`  ${C.yellow}!${C.reset} Import the engine from the package as shown below, not from ./${detected.targetRel}: that file is a copy without the Pro package, and it can be removed.`);
  printMountGuide(detected, useNpmImport || pro);
  return 0;
}

// A workspace on a paid plan gets the engine that has the features of the plan. Nothing here undoes the pairing: when it
// does not work out, the open-source engine goes on protecting the app and the reason is printed. Returns whether the
// file is in the project.
async function offerProEngine(offer, detected, opts, cwd, io) {
  if (!offer) return false;
  const again = `Get it in the console (${opts.url}/app?tab=shield), or run ${SELF} init again.`;
  const file = proEngineFile(offer, detected.stack, opts.url);
  if (!file) { console.log(`\n  ${C.yellow}!${C.reset} Your plan includes the Redme Shield Pro engine, but its download was not described in a form this release accepts. ${again}`); return false; }
  let rel;
  try { rel = await fetchProEngine(file, cwd); } catch (e) {
    console.log(`\n  ${C.yellow}!${C.reset} The Redme Shield Pro engine was not downloaded (${printable(e?.message || e, 120)}). The features of your plan are not active yet. ${again}`);
    return false;
  }
  console.log(`\n  ${C.green}✓${C.reset} Redme Shield Pro engine ${file.version} : ${C.bold}${rel}${C.reset} (${C.dim}${(file.size / 1024).toFixed(0)} KB, SHA-256 checked${C.reset})`);
  console.log(`    ${C.dim}Commit this file, and copy the folder ${PRO_DIR}/ in your Dockerfile before the dependencies are installed. It replaces the open-source package; your code stays the same.${C.reset}`);
  const inst = proInstallCommand(detected.stack, rel, file.version, detected.stack === 'node' ? detectPackageManager(cwd) : '');
  if (inst.lines) {
    if (detected.stack === 'go' && /redme-shield\/go\/v[2-6]\b/.test(readProjectFileSafe(cwd, 'go.mod', 256 * 1024) || '')) console.log(`    ${C.yellow}!${C.reset} ${GO_V7_NOTE}`);
    console.log('    Install it:');
    for (const l of inst.lines) console.log(`      ${C.bold}${l}${C.reset}`);
    return true;
  }
  const line = `${inst.cmd} ${inst.args.join(' ')}`;
  // Without a package.json here the package manager would change the project of a parent folder: it is not run.
  const can = detected.hasPackageJson && !opts.noInstall;
  let go = Boolean(opts.yes) && can;
  if (!go && can && (io.isInteractive ? io.isInteractive() : isInteractive())) {
    const installed = isDirectory(path.join(cwd, 'node_modules'));   // as for the first question: without it, everything is installed
    go = await (io.ask || askYesNo)(`  ? Install it now? Runs: ${line}${installed ? '' : ` — ${INSTALLS_ALL}`}  (${installed ? 'Y/n' : 'y/N'}) `, installed);
  }
  const r = go ? await (io.install || runInstall)(inst, cwd) : null;
  if (r && r.ok) console.log(`  ${C.green}✓${C.reset} The Pro engine is installed. Restart the app to use it.`);
  else console.log(`    ${r ? `It was not installed (${r.why}). ` : ''}Install it${detected.hasPackageJson ? '' : ' in the folder of your package.json'}: ${C.bold}${line}${C.reset}`);
  return true;
}

// One REDME_SHIELD_* value: from the environment, or else from .env in the project folder. Returns [value, place].
function settingFrom(cwd, name) {
  if (process.env[name]) return [String(process.env[name]).trim(), 'the environment'];
  const txt = readProjectFileSafe(cwd, '.env', 256 * 1024);
  if (txt !== null) {
    for (const ln of txt.split(/\r?\n/)) {
      const m = /^\s*(?:export\s+)?([A-Z_]+)\s*=\s*(.+?)\s*$/.exec(ln);
      if (m && m[1] === name) return [m[2].replace(/^['"]|['"]$/g, '').trim(), '.env'];
    }
  }
  return ['', ''];
}

// `canary`: a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is
// derived from the installation seed and the label, so nothing is stored, written or sent: the engines of this
// installation recognise it because they hold the same seed. The value goes to standard output, the notes to
// standard error.
export const CANARY_KINDS = Object.freeze({ key: 'an API key', bearer: 'a bearer token', session: 'a session token', reset: 'a reset token' });
async function runCanary(opts, cwd) {
  const usage = 'Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]\n  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, "_", "." and "-".';
  const label = opts.rest[0] || '';
  const kind = opts.kind || 'key';
  if (opts.rest.length !== 1 || !/^[a-z0-9][a-z0-9_.-]{0,23}$/.test(label) || !Object.prototype.hasOwnProperty.call(CANARY_KINDS, kind)) { console.error(usage); return 2; }
  let [seed, from] = settingFrom(cwd, 'REDME_SHIELD_SEED');
  let secret = '';
  let derived = 'REDME_SHIELD_SEED';
  if (seed.length < 16) {
    // Without a seed the engines derive their canary key from the pairing secret.
    [secret, from] = settingFrom(cwd, 'REDME_SHIELD_SECRET');
    seed = '';
    derived = 'REDME_SHIELD_SECRET';
  }
  if (!seed && !secret) {
    console.error(`No REDME_SHIELD_SEED in the environment or in .env: without it an engine would not recognise the value after a restart.\nRun \`${SELF} init --offline\` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).`);
    return 1;
  }
  const eng = await import(pathToFileURL(BUNDLED_SDKS['redme-shield.mjs']).href);
  const shield = new eng.Shield({ seed, secret, logger: () => {}, knownCrawlers: 'off' });
  let value = '';
  try { value = shield.plantCanary(label, kind); } finally { shield.close(); }
  if (opts.json) { console.log(JSON.stringify({ label, kind, value, derived_from: derived, read_from: from })); return 0; }
  console.log(value);
  console.error(`\nA canary to plant: "${label}" (${CANARY_KINDS[kind]}), derived from ${derived} (${from}). Nothing was stored or sent.`);
  console.error('  • Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.');
  console.error('  • Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.');
  console.error(`  • When it comes back you are told \`planted:${label}\` (onEvent, stats().recent, the log). The value itself is never logged or reported.`);
  console.error('  • The engines must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.');
  console.error('  • To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.');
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
    replaceFile(target, Buffer.from(`${JSON.stringify({ format: 1, updated: doc.updated, ops: doc.ops })}\n`, 'utf8'), 0o644);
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
