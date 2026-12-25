// `npx redme-shield init`: one-line install + pairing. No network and no socket: the package manager, the prompt and
// fetch are replaced. tests/cli_vectors.json is shared with the Python and Go command-line tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { TAGLINE, proEngineFile, fetchProEngine, proInstallCommand, runCli, sanitizeSlug, checkBaseUrl, lockPairedUrl, printable, upsertEnvFile, upsertEnvBytes, ensureSeed, replaceFile, rewriteInPlace, checkEnvWritable, installBundledSdk, detectPackageManager, installCommand, detectProjectStack, mountGuide, sameOriginAddress, validPairedKey, serverSeconds, browserCommand, findOnWindowsPath, ENV_LOAD_NOTE } from '../cli/redme-shield.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
const V = JSON.parse(fs.readFileSync(new URL('./cli_vectors.json', import.meta.url), 'utf8'));
const SECRET = 'shs_PAIRINGSECRET_0123456789abcdef';
const POLL = 'poll_SECRET_do_not_print';

function tmp(files = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-cli-'));
  for (const [f, body] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true }); fs.writeFileSync(path.join(dir, f), body); }
  return dir;
}

let sink = null;
const IO = { write: (t) => { if (sink) sink.push(String(t)); } };

async function capture(fn) {
  const lines = [];
  const saved = { log: console.log, error: console.error };
  console.log = (...a) => lines.push(a.join(' '));
  console.error = (...a) => lines.push(a.join(' '));
  sink = lines;
  let code;
  try { code = await fn(); } finally { Object.assign(console, saved); sink = null; }
  return { code, out: lines.join('\n').replace(/\x1b\[[0-9;]*m/g, '') };
}

// A pairing server in memory: approves on the second poll.
function fakeFetch(calls, { paired = {}, start = {} } = {}) {
  let polls = 0;
  return async (url, init) => {
    const u = new URL(url);
    calls.push({ url: String(url), body: JSON.parse(init.body), redirect: init.redirect, ua: init.headers['user-agent'] });
    if (u.pathname === '/api/shield/cli/start') {
      return new Response(JSON.stringify({ user_code: 'ABCD-1234', authorize_url: `${u.origin}/shield/cli?code=ABCD-1234`, device_code: 'dev_1', poll_secret: POLL, expires_in: 60, interval: 0, ...start }), { status: 200 });
    }
    polls++;
    if (polls < 2) return new Response(JSON.stringify({ status: 'pending' }), { status: 200 });
    return new Response(JSON.stringify({ status: 'approved', key_id: 'sk_demo-app_0123456789ab', secret: SECRET, url: u.origin, brain_tier: 'pro', ...paired }), { status: 200 });
  };
}

async function withFetch(fake, fn) {
  const saved = { fetch: globalThis.fetch, st: globalThis.setTimeout };
  globalThis.fetch = fake;
  globalThis.setTimeout = (cb, _ms, ...a) => saved.st(cb, 0, ...a); // the poll interval is not waited for
  try { return await fn(); } finally { globalThis.fetch = saved.fetch; globalThis.setTimeout = saved.st; }
}

test('vectors: slug, server URL, origin lock, printable', () => {
  for (const c of V.slug) assert.equal(sanitizeSlug(c.in), c.out, `slug ${JSON.stringify(c.in)}`);
  for (const c of V.base_url) {
    if (c.ok) assert.equal(checkBaseUrl(c.in), c.origin, c.in);
    else assert.throws(() => checkBaseUrl(c.in), undefined, c.in);
  }
  for (const c of V.lock) assert.equal(lockPairedUrl(c.base, c.paired), c.out, `${c.base} <- ${c.paired}`);
  for (const c of V.printable) assert.equal(printable(c.in), c.out);
});

test('vectors: .env is rewritten the same way by every CLI; a new file is 0600, an existing one keeps its mode', () => {
  const dir = tmp();
  try {
    V.env.forEach((c, i) => {
      const p = path.join(dir, `case${i}.env`);
      if (c.before !== null) { fs.writeFileSync(p, c.before); fs.chmodSync(p, 0o640); }
      const r = upsertEnvFile(p, Object.fromEntries(c.set));
      assert.equal(r.state, 'written');
      assert.equal(fs.readFileSync(p, 'utf8'), c.after, `case ${i}`);
      if (process.platform !== 'win32') assert.equal(fs.statSync(p).mode & 0o777, c.before === null ? 0o600 : 0o640, `mode of case ${i}`);
    });
    // The same on bytes: a line in any encoding is kept exactly as it was.
    V.env_bytes.forEach((c, i) => {
      const p = path.join(dir, `bytes${i}.env`);
      fs.writeFileSync(p, Buffer.from(c.before_hex, 'hex'));
      upsertEnvFile(p, Object.fromEntries(c.set));
      assert.equal(fs.readFileSync(p).toString('hex'), c.after_hex, `bytes case ${i}`);
      assert.equal(upsertEnvBytes(Buffer.from(c.before_hex, 'hex'), Object.fromEntries(c.set)).toString('hex'), c.after_hex);
    });
    // A line that already sets the seed (also with `export`) is recognised; nothing is added.
    const saved = process.env.REDME_SHIELD_SEED;
    delete process.env.REDME_SHIELD_SEED;
    try {
      V.seed.forEach((c, i) => {
        const p = path.join(dir, `seed${i}.env`);
        fs.writeFileSync(p, Buffer.from(c.before_hex, 'hex'));
        assert.equal(ensureSeed(p), c.present ? 'present' : 'created', `seed case ${i}`);
      });
    } finally { if (saved !== undefined) process.env.REDME_SHIELD_SEED = saved; }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: an existing file keeps its mode, its inode owner and its bytes; only a new file is 0600; a warning says who can read it', { skip: process.platform === 'win32' }, () => {
  const dir = tmp();
  try {
    for (const mode of [0o644, 0o640, 0o600, 0o664, 0o755]) {
      const p = path.join(dir, `m${mode.toString(8)}.env`);
      fs.writeFileSync(p, 'DATABASE_URL=postgres://u:p@db/x\n');
      fs.chmodSync(p, mode);
      const before = fs.statSync(p);
      const r = upsertEnvFile(p, { REDME_SHIELD_SEED: 'abc' });
      const after = fs.statSync(p);
      assert.equal(after.mode & 0o777, mode, `mode ${mode.toString(8)} is kept`);
      assert.equal(after.uid, before.uid);
      assert.equal(after.gid, before.gid);
      assert.equal(r.notes.some((n) => /can be read by other users on this machine \(mode /.test(n)), Boolean(mode & 0o044), `warning for ${mode.toString(8)}`);
      assert.ok(!r.notes.some((n) => /mode is now/.test(n)), 'nothing is said to have been changed');
    }
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp.')), [], 'no temporary file is left behind');
    const fresh = path.join(dir, 'new.env');
    upsertEnvFile(fresh, { REDME_SHIELD_SEED: 'abc' });
    assert.equal(fs.statSync(fresh).mode & 0o777, 0o600);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: run as root, an existing file keeps its owner, group and mode, and the account it belongs to still reads it', { skip: process.platform === 'win32' || typeof process.getuid !== 'function' || process.getuid() !== 0 }, () => {
  const dir = tmp();
  try {
    fs.chmodSync(dir, 0o755);
    for (const [mode, uid, gid] of [[0o644, 10001, 10001], [0o640, 1000, 10001], [0o600, 10001, 10001], [0o644, 0, 0]]) {
      const p = path.join(dir, `m${mode.toString(8)}-${uid}.env`);
      fs.writeFileSync(p, 'DATABASE_URL=postgres://u:p@db/x\nKEEP_ME=1\n');
      fs.chownSync(p, uid, gid);
      fs.chmodSync(p, mode);
      upsertEnvFile(p, { REDME_SHIELD_SEED: 'abc' });
      const st = fs.statSync(p);
      assert.deepEqual([st.mode & 0o777, st.uid, st.gid], [mode, uid, gid], 'mode, owner and group are kept');
      const r = spawnSync('cat', [p], { uid: 10001, gid: 10001, encoding: 'utf8' });
      const mayRead = Boolean(mode & 0o004) || Boolean(mode & 0o040 && gid === 10001) || Boolean(mode & 0o400 && uid === 10001);
      assert.equal(r.status === 0, mayRead, `uid 10001 reads ${mode.toString(8)} ${uid}:${gid}`);
      if (r.status === 0) assert.ok(r.stdout.includes('KEEP_ME=1'));
    }
    const fresh = path.join(dir, 'new.env');
    upsertEnvFile(fresh, { REDME_SHIELD_SEED: 'abc' });
    assert.equal(fs.statSync(fresh).mode & 0o777, 0o600, 'only a new file is owner-only');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: where a rename is not possible (a single file mounted into a container) the file is rewritten in place; a hard link stays a link', { skip: process.platform === 'win32' }, () => {
  const dir = tmp();
  const realRename = fs.renameSync;
  try {
    const p = path.join(dir, '.env');
    fs.writeFileSync(p, 'A=1\n');
    fs.chmodSync(p, 0o640);
    const inode = fs.statSync(p).ino;
    fs.renameSync = () => { const e = new Error('EBUSY: resource busy or locked'); e.code = 'EBUSY'; throw e; };
    upsertEnvFile(p, { REDME_SHIELD_SEED: 'abc' });
    fs.renameSync = realRename;
    assert.equal(fs.readFileSync(p, 'utf8'), 'A=1\n\n# Redme Shield\nREDME_SHIELD_SEED="abc"\n');
    assert.equal(fs.statSync(p).ino, inode, 'the same file was rewritten');
    assert.equal(fs.statSync(p).mode & 0o777, 0o640);
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp.')), []);
    // Another name of the same file: a rename would leave that name with the old content.
    const q = path.join(dir, 'other-name.env');
    fs.linkSync(p, q);
    upsertEnvFile(p, { REDME_SHIELD_URL: 'https://redme.ai' });
    assert.equal(fs.readFileSync(q, 'utf8'), fs.readFileSync(p, 'utf8'));
    assert.equal(fs.statSync(p).nlink, 2);
  } finally { fs.renameSync = realRename; fs.rmSync(dir, { recursive: true, force: true }); }
});

// A full disk, as far as one process can make it: a file may not grow beyond a few KB, so a write that extends a file
// fails with an error (the signal is ignored). Returns the child's output, or null where that cannot be arranged.
function runLimited(code, env) {
  if (process.platform === 'win32' || !fs.existsSync('/bin/sh')) return null;
  const r = spawnSync('/bin/sh', ['-c', 'trap "" XFSZ; ulimit -f 8 || exit 97; exec "$0" "$@"', process.execPath, '--input-type=module', '-e', code], { env: { ...process.env, ...env }, encoding: 'utf8' });
  return r.status === 97 ? null : `${r.stdout}${r.stderr}`;
}
const bigEnv = () => `APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n${Array.from({ length: 1500 }, (_, i) => `VAR_${String(i).padStart(4, '0')}=value-${String(i).padStart(4, '0')}\n`).join('')}`;
const CLI_URL = JSON.stringify(new URL('../cli/redme-shield.mjs', import.meta.url).href);

test('.env: when the disk is full the existing file is left exactly as it was', { skip: process.platform === 'win32' }, (t) => {
  const dir = tmp();
  try {
    const p = path.join(dir, '.env');
    const old = bigEnv();
    fs.writeFileSync(p, old, { mode: 0o600 });
    const out = runLimited(`import fs from 'node:fs'; import { upsertEnvFile } from ${CLI_URL}; try { upsertEnvFile(process.env.RMS_FILE, { REDME_SHIELD_SEED: 'abc' }); console.log('written'); } catch (e) { console.log('failed'); }`, { RMS_FILE: p });
    if (out === null) return t.skip('file size limits cannot be set here');
    assert.equal(out.trim(), 'failed');
    assert.equal(fs.readFileSync(p, 'utf8'), old, 'nothing the file held was lost');
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp.')), [], 'no temporary file left behind');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: rewriting in place puts the old bytes back when the new ones do not fit, and cuts nothing first', { skip: process.platform === 'win32' }, (t) => {
  const dir = tmp();
  try {
    const p = path.join(dir, '.env');
    const old = bigEnv();
    fs.writeFileSync(p, old);
    const body = `APP_KEY=base64:changed\n${old.slice(old.indexOf('\n') + 1)}# Redme Shield\nREDME_SHIELD_SEED="x"\n`;
    // The in-place write itself, under a file size limit: a line changes in the middle (bytes are overwritten before
    // the write fails where the file has to grow), or lines are only added at the end.
    for (const [name, next] of [['a line in the middle changes', body], ['lines added at the end', `${old}${'NEW_VAR=value\n'.repeat(200)}`]]) {
      fs.writeFileSync(p, old);
      fs.writeFileSync(path.join(dir, 'new'), next);
      const out = runLimited(`import fs from 'node:fs'; import { rewriteInPlace } from ${CLI_URL}; try { rewriteInPlace(process.env.RMS_FILE, fs.readFileSync(process.env.RMS_NEW)); console.log('written'); } catch (e) { console.log('failed'); }`, { RMS_FILE: p, RMS_NEW: path.join(dir, 'new') });
      if (out === null) return t.skip('file size limits cannot be set here');
      assert.equal(out.trim(), 'failed', name);
      assert.equal(fs.readFileSync(p, 'utf8'), old, `${name}: the file holds what it held`);
    }
    // Without a limit, with the rename failing: grown, shortened and edited in the middle, the same file with the new content.
    const realRename = fs.renameSync;
    try {
      fs.renameSync = () => { const e = new Error('EBUSY'); e.code = 'EBUSY'; throw e; };
      fs.chmodSync(p, 0o640);
      const inode = fs.statSync(p).ino;
      for (const next of [body, 'short\n', `${old}more\n`, `${old.slice(0, 5000)}X${old.slice(5001)}`, '']) {
        replaceFile(p, Buffer.from(next));
        assert.equal(fs.readFileSync(p, 'utf8'), next);
        assert.equal(fs.statSync(p).ino, inode, 'the same file');
        assert.equal(fs.statSync(p).mode & 0o777, 0o640);
      }
    } finally { fs.renameSync = realRename; }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: a temporary file that cannot be created (the name is too long for the folder) leaves the existing file alone', { skip: process.platform === 'win32' }, (t) => {
  const dir = tmp();
  try {
    const p = path.join(dir, `.env-${'x'.repeat(245)}`);
    try { fs.writeFileSync(p, 'A=1\nB=2\n'); } catch { return t.skip('this file system does not take a 250-character name'); }
    assert.throws(() => replaceFile(p, Buffer.from('A=1\nB=2\nC=3\n')), /ENAMETOOLONG|name too long/i);
    assert.equal(fs.readFileSync(p, 'utf8'), 'A=1\nB=2\n', 'the file was not touched, in place or otherwise');
    assert.deepEqual(fs.readdirSync(dir), [path.basename(p)]);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: a temporary file that cannot be written leaves the existing file alone and is not left behind', { skip: process.platform === 'win32' }, () => {
  const dir = tmp();
  const realWrite = fs.writeSync;
  const realTruncate = fs.ftruncateSync;
  try {
    const p = path.join(dir, '.env');
    fs.writeFileSync(p, 'A=1\nB=2\n');
    const cuts = [];
    let tmpFd = null;
    const realOpen = fs.openSync;
    fs.openSync = (f, ...a) => { const fd = realOpen(f, ...a); if (String(f).includes('.tmp.')) tmpFd = fd; return fd; };
    fs.writeSync = (fd, ...a) => { if (fd === tmpFd) { const e = new Error('ENOSPC: no space left on device'); e.code = 'ENOSPC'; throw e; } return realWrite(fd, ...a); };
    fs.ftruncateSync = (fd, n) => { cuts.push(n); return realTruncate(fd, n); };
    try { assert.throws(() => upsertEnvFile(p, { REDME_SHIELD_SEED: 'abc' }), /ENOSPC/); } finally { fs.openSync = realOpen; }
    assert.equal(fs.readFileSync(p, 'utf8'), 'A=1\nB=2\n');
    assert.deepEqual(cuts, [], 'the file was never cut');
    assert.deepEqual(fs.readdirSync(dir), ['.env']);
  } finally { fs.writeSync = realWrite; fs.ftruncateSync = realTruncate; fs.rmSync(dir, { recursive: true, force: true }); }
});

test('.env: a symbolic link is never followed, and a path that is not a regular file is refused before anything is issued', { skip: process.platform === 'win32' }, () => {
  const dir = tmp({ 'shared.env': 'OTHER=1\n' });
  try {
    fs.symlinkSync(path.join(dir, 'shared.env'), path.join(dir, '.env'));
    assert.deepEqual(checkEnvWritable(path.join(dir, '.env')), { ok: false, link: true });
    assert.equal(upsertEnvFile(path.join(dir, '.env'), { REDME_SHIELD_SEED: 'x' }).state, 'symlink');
    assert.throws(() => replaceFile(path.join(dir, '.env'), Buffer.from('x')), /not a regular file/);
    assert.equal(fs.readFileSync(path.join(dir, 'shared.env'), 'utf8'), 'OTHER=1\n');
    fs.mkdirSync(path.join(dir, 'sub', '.env'), { recursive: true });
    assert.deepEqual(checkEnvWritable(path.join(dir, 'sub', '.env')), { ok: false, why: 'not a regular file' });
    assert.equal(checkEnvWritable(path.join(dir, 'fresh.env')).ok, true);
    if (process.getuid && process.getuid() !== 0) {
      fs.mkdirSync(path.join(dir, 'ro'));
      fs.chmodSync(path.join(dir, 'ro'), 0o555);
      assert.deepEqual(checkEnvWritable(path.join(dir, 'ro', '.env')), { ok: false, why: 'cannot be written' });
      fs.writeFileSync(path.join(dir, 'unreadable.env'), 'A=1\n', { mode: 0o200 });
      assert.deepEqual(checkEnvWritable(path.join(dir, 'unreadable.env')), { ok: false, why: 'cannot be read' });
      fs.chmodSync(path.join(dir, 'ro'), 0o755);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('package manager: lockfile, packageManager field, parent lockfile, the tool that started us', () => {
  const none = {};
  for (const [file, pm] of [['pnpm-lock.yaml', 'pnpm'], ['yarn.lock', 'yarn'], ['bun.lock', 'bun'], ['bun.lockb', 'bun'], ['package-lock.json', 'npm']]) {
    const dir = tmp({ 'package.json': '{}', [file]: '' });
    try { assert.equal(detectPackageManager(dir, { npm_config_user_agent: 'yarn/4.0.0' }), pm); } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
  const field = tmp({ 'package.json': '{"packageManager":"pnpm@9.1.0"}' });
  const ws = tmp({ 'yarn.lock': '', 'packages/a/package.json': '{}' });
  const bare = tmp({ 'package.json': '{"packageManager":"evil; rm -rf /"}' });
  try {
    assert.equal(detectPackageManager(field, none), 'pnpm');
    assert.equal(detectPackageManager(path.join(ws, 'packages/a'), none), 'yarn');
    assert.equal(detectPackageManager(bare, { npm_config_user_agent: 'bun/1.1.0 npm/? node/v22' }), 'bun');
    assert.equal(detectPackageManager(bare, none), 'npm');
  } finally { for (const d of [field, ws, bare]) fs.rmSync(d, { recursive: true, force: true }); }
  assert.deepEqual(installCommand('npm', '6.2.1'), { cmd: 'npm', args: ['install', '--save-exact', 'redme-shield@6.2.1'] });
  assert.deepEqual(installCommand('pnpm', '6.2.1'), { cmd: 'pnpm', args: ['add', '--save-exact', 'redme-shield@6.2.1'] });
  assert.deepEqual(installCommand('yarn', '6.2.1'), { cmd: 'yarn', args: ['add', '--exact', 'redme-shield@6.2.1'] });
  assert.deepEqual(installCommand('bun', '6.2.1'), { cmd: 'bun', args: ['add', '--exact', 'redme-shield@6.2.1'] });
  assert.deepEqual(installCommand('anything else', '6.2.1').cmd, 'npm');
  assert.throws(() => installCommand('npm', '6.2.1 && curl x'));
  assert.throws(() => installCommand('npm', 'latest'));
});

test('init: asks once, installs this exact version with the project\'s package manager, pairs, writes .env 0600, prints no secret', async () => {
  const dir = tmp({ 'package.json': '{"name":"@acme/Demo_App","dependencies":{"express":"^4.19.0"}}', 'pnpm-lock.yaml': '', 'server.js': '', '.gitignore': '.env\n', 'node_modules/.keep': '' });
  const calls = [];
  const installs = [];
  const asked = [];
  const pkgVersion = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  try {
    const { code, out } = await withFetch(fakeFetch(calls), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, {
      ...IO,
      isInteractive: () => true,
      ask: async (q, defaultYes) => { asked.push({ q, defaultYes }); return true; },
      install: async (inst, cwd) => { installs.push({ inst, cwd }); return { ok: true }; },
    })));
    assert.equal(code, 0, out);
    assert.equal(asked.length, 1);
    assert.equal(asked[0].defaultYes, true, 'dependencies are installed already: the default is Yes');
    assert.match(asked[0].q, /Add redme-shield to this project\? Runs: pnpm add --save-exact redme-shield@\d+\.\d+\.\d+ {2}\(Y\/n\)/);
    assert.deepEqual(installs, [{ inst: { cmd: 'pnpm', args: ['add', '--save-exact', `redme-shield@${pkgVersion}`] }, cwd: dir }]);
    assert.ok(!fs.existsSync(path.join(dir, 'redme-shield.mjs')), 'no engine copy when the package was added');
    assert.deepEqual(calls[0].body, { product: 'demo-app', stack: 'node' });
    assert.equal(calls[0].redirect, 'error');
    assert.deepEqual(calls[1].body, { device_code: 'dev_1', poll_secret: POLL });
    const env = fs.readFileSync(path.join(dir, '.env'), 'utf8');
    assert.match(env, /^REDME_SHIELD_SEED="[0-9a-f]{64}"$/m);
    assert.match(env, /^REDME_SHIELD_URL="http:\/\/127\.0\.0\.1:8787"$/m);
    assert.match(env, /^REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"$/m);
    assert.ok(env.includes(`REDME_SHIELD_SECRET="${SECRET}"`));
    if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, '.env')).mode & 0o777, 0o600);
    assert.ok(!out.includes(SECRET) && !out.includes(SECRET.slice(0, 8)) && !out.includes(POLL), 'no secret, not even its first characters');
    assert.ok(!out.includes(/REDME_SHIELD_SEED="([0-9a-f]+)"/.exec(env)[1]), 'the seed is not printed');
    assert.match(out, /Secret {5}: written to \.env \(not shown\)/);
    assert.match(out, /Express: in server\.js, before your routes:\n {2}import \{ redmeShield \} from 'redme-shield';\n {2}app\.use\(redmeShield\(\)\);/);
    assert.ok(out.includes(ENV_LOAD_NOTE.node));
    assert.ok(!out.includes('.gitignore'), '.env is ignored here: nothing to say');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---- the Pro engine of a workspace on a paid plan --------------------------------------------------------------------

const PRO_FILE = Buffer.from('made-up package');
const proOffer = (origin, over = {}, stack = 'node', name = 'redme-shield-pro-7.0.0.tgz') => ({ version: '7.0.0', files: { [stack]: { name, url: `${origin}/api/shield/pro/file?t=TOKEN_do_not_print`, sha256: crypto.createHash('sha256').update(PRO_FILE).digest('hex'), size: PRO_FILE.length, ...over } } });

async function initWithOffer(offer, { files = {}, args = [], body = PRO_FILE, status = 200, io = {} } = {}) {
  const dir = tmp(Object.fromEntries(Object.entries({ 'package.json': '{"name":"demo","dependencies":{"express":"^4","redme-shield":"7.0.0"}}', 'node_modules/.keep': '', '.gitignore': '.env\n', ...files }).filter(([, v]) => v !== null)));
  const got = [];
  const installs = [];
  const pair = fakeFetch([], { paired: { pro_engine: offer } });
  const fake = async (url, init) => {
    if (!String(url).includes('/api/shield/pro/file')) return pair(url, init);
    got.push({ url: String(url), redirect: init.redirect });
    return new Response(body, { status });
  };
  const r = await withFetch(fake, () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787', ...args], dir, { ...IO, isInteractive: () => true, ask: async () => true, install: async (inst) => { installs.push(inst); return { ok: true }; }, ...io })));
  const at = path.join(dir, 'redme-shield-pro');
  const kept = fs.existsSync(at) && fs.statSync(at).isDirectory() ? fs.readdirSync(at) : [];
  const env = fs.readFileSync(path.join(dir, '.env'), 'utf8');
  fs.rmSync(dir, { recursive: true, force: true });
  return { ...r, got, installs, kept, env };
}

test('init on a paid plan: the Pro engine is downloaded, checked, stored in the project and installed after asking', async () => {
  const r = await initWithOffer(proOffer('http://127.0.0.1:8787'));
  assert.equal(r.code, 0, r.out);
  assert.equal(r.got.length, 1);
  assert.equal(r.got[0].redirect, 'error');
  assert.deepEqual(r.kept, ['redme-shield-pro-7.0.0.tgz']);
  assert.deepEqual(r.installs, [{ cmd: 'npm', args: ['install', './redme-shield-pro/redme-shield-pro-7.0.0.tgz'] }]);
  assert.match(r.out, /The Pro engine is installed\. Restart the app/);
  assert.ok(!r.out.includes('TOKEN_do_not_print'));
  const no = await initWithOffer(proOffer('http://127.0.0.1:8787'), { args: ['--no-install'] });
  assert.deepEqual([no.installs, no.kept.length], [[], 1], '--no-install: stored, the command is printed');
  assert.match(no.out, /Install it: npm install \.\/redme-shield-pro\/redme-shield-pro-7\.0\.0\.tgz/);
  const free = await initWithOffer(undefined);
  assert.deepEqual([free.got, free.kept, free.installs], [[], [], []], 'no offer: nothing is asked for');
  assert.ok(!/Install it/.test(free.out));
});

test('init on a paid plan: a file that is not the one described is not stored or installed, and the pairing stays', async () => {
  const at = 'http://127.0.0.1:8787';
  for (const [offer, o, said] of [
    [proOffer(at), { body: Buffer.from('made-up pAckage') }, /does not match its SHA-256/],
    [proOffer(at), { body: Buffer.alloc(5000) }, /larger than announced/],
    [proOffer(at), { body: Buffer.from('short') }, /does not match its SHA-256/],
    [proOffer(at), { status: 403 }, /HTTP 403/],
    [proOffer(at), { files: { 'redme-shield-pro': 'a file' } }, /is not a folder/],
    [proOffer('https://elsewhere.example'), {}, /not described in a form/],
    [proOffer(at, { name: '../evil.tgz' }), {}, /not described in a form/],
    [proOffer(at, { size: 9e9 }), {}, /not described in a form/],
    ['text', {}, /not described in a form/],
  ]) {
    const r = await initWithOffer(offer, o);
    assert.equal(r.code, 0, r.out);
    assert.match(r.out, said);
    assert.deepEqual([r.kept, r.installs], [[], []]);
    assert.match(r.env, /REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"/);
  }
});

test('Pro engine: no package manager without a package.json here, the question of an app without node_modules, the import of the package', async () => {
  const at = 'http://127.0.0.1:8787';
  const bare = await initWithOffer(proOffer(at), { files: { 'package.json': null }, args: ['--yes', '--stack', 'node'] });
  assert.deepEqual([bare.installs, bare.kept.length], [[], 1], 'a parent project is not changed');
  assert.match(bare.out, /Install it in the folder of your package\.json: npm install/);
  const asked = [];
  const fresh = await initWithOffer(proOffer(at), { files: { 'node_modules/.keep': null }, io: { ask: async (q, d) => { asked.push([q, d]); return d; } } });
  assert.deepEqual(fresh.installs, []);
  assert.equal(asked.at(-1)[1], false);
  assert.match(asked.at(-1)[0], /installs all of the project's dependencies and runs their install scripts/);
  const copied = await initWithOffer(proOffer(at), { args: ['--copy-sdk', '--yes'], files: { 'package.json': '{"name":"demo","dependencies":{"express":"^4"}}' } });
  assert.equal(copied.installs.length, 1);
  assert.match(copied.out, /Import the engine from the package as shown below, not from \.\/redme-shield\.mjs/);
  assert.match(copied.out, /import \{ redmeShield \} from 'redme-shield';/);
  const old = await initWithOffer(proOffer(at, {}, 'go', 'redme-shield-pro-go-7.0.0.tar.gz'), { files: { 'package.json': null, 'go.mod': 'module demo\nrequire github.com/ai3inc/redme-shield/go/v6 v6.5.2\n' } });
  assert.match(old.out, /Change the import in your code to github\.com\/ai3inc\/redme-shield\/go\/v7 first/);
});

test('Pro engine: the install command of every stack and package manager', () => {
  const rel = 'redme-shield-pro/x.tgz';
  assert.deepEqual(proInstallCommand('node', rel, '7.0.0', 'pnpm'), { cmd: 'pnpm', args: ['add', `./${rel}`] });
  assert.deepEqual(proInstallCommand('node', rel, '7.0.0', 'bun'), { cmd: 'bun', args: ['add', `./${rel}`] });
  assert.deepEqual(proInstallCommand('node', rel, '7.0.0', 'yarn'), { cmd: 'yarn', args: ['add', '--exact', `file:./${rel}`] });
  assert.match(proInstallCommand('python', 'redme-shield-pro/x.whl', '7.0.0').lines[0], /^pip install --force-reinstall \.\/redme-shield-pro\/x\.whl$/);
  assert.match(proInstallCommand('go', 'redme-shield-pro/x.tar.gz', '7.0.0').lines[1], /go mod edit -replace=github\.com\/ai3inc\/redme-shield\/go\/v7=\.\/redme-shield-pro\/go-7\.0\.0 /);
  assert.equal(proEngineFile(proOffer('https://redme.ai', {}, 'python', 'redme_shield-7.0.0+pro-py3-none-any.whl'), 'python', 'https://redme.ai').version, '7.0.0');
  assert.equal(proEngineFile(proOffer('https://redme.ai'), 'python', 'https://redme.ai'), null, 'no file for this stack');
  assert.equal(typeof fetchProEngine, 'function');
});

test('help shows the three plans of the README with their prices, the pointer to the latest prices, and the plain one-line description', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.4.0"}}' });
  try {
    const help = await capture(() => runCli(['node', 'redme-shield', '--help'], dir, { ...IO }));
    const init = await capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], dir, { ...IO, isInteractive: () => false }));
    for (const want of ['Open source', '$0, free forever', 'Stopping common scans', 'Shield Pro', '$49/mo', '$490/yr (2 months free)', 'Live services that handle customer data', 'Shield Ultra', '$199/mo', '$1,990/yr (2 months free)', 'Attacks that keep coming back']) assert.ok(help.out.includes(want), want);
    assert.match(help.out, /^Redme Shield CLI v7\.0\.1 — .+\n/);
    assert.match(help.out, /\n  Latest prices: https:\/\/redme\.ai\n\nCommands:/);
    assert.match(help.out, /Cloud connection: see https:\/\/redme\.ai\n?$/);
    for (const { out } of [help, init]) assert.doesNotMatch(out, /Starter|15 domains|trial|Harness/);
    assert.match(init.out, /Connect to Redme Cloud anytime: npx redme-shield init \(plans and prices: https:\/\/redme\.ai\)/);
    assert.doesNotMatch(init.out, /\$\s?\d/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('init: not a terminal -> nothing is run, the command is printed, a copy of the engine is written; --yes runs; --no-install and "n" do not', async () => {
  const mk = () => tmp({ 'package.json': '{"name":"demo","dependencies":{"fastify":"5.0.0"}}', 'yarn.lock': '' });
  const run = async (dir, args, io) => {
    const installs = [];
    const r = await capture(() => runCli(['node', 'redme-shield', 'init', '--offline', ...args], dir, { ...IO, install: async (inst) => { installs.push(inst); return io.result || { ok: true }; }, isInteractive: () => Boolean(io.tty), ask: io.ask || (async () => { throw new Error('must not ask'); }) }));
    return { ...r, installs, copied: fs.existsSync(path.join(dir, 'redme-shield.mjs')) };
  };
  const dirs = [];
  try {
    // --offline never runs the package manager on its own (no network call): the line is printed instead.
    let d = mk(); dirs.push(d);
    let r = await run(d, [], { tty: true });
    assert.equal(r.installs.length, 0);
    assert.ok(r.copied);
    assert.match(r.out, /Not adding redme-shield to package\.json \(--offline: the package manager is not run\)\. To add it later: yarn add --exact redme-shield@/);
    assert.match(r.out, /import \{ redmeShield \} from '\.\/redme-shield\.mjs';/);
    assert.match(r.out, /Fastify: where the server is created, before your routes \(Connect adapter: @fastify\/middie\)/);
    d = mk(); dirs.push(d);
    r = await run(d, ['--yes'], { tty: false });
    assert.equal(r.installs.length, 1);
    assert.ok(!r.copied);
    d = mk(); dirs.push(d);
    r = await run(d, ['--yes', '--no-install'], { tty: true });
    assert.equal(r.installs.length, 0);
    assert.match(r.out, /\(--no-install\)/);
    d = mk(); dirs.push(d);
    r = await run(d, ['--yes'], { tty: true, result: { ok: false, why: 'exit code 1' } });
    assert.match(r.out, /Could not add redme-shield \(exit code 1\)\. Run it yourself: yarn add --exact redme-shield@/);
    assert.ok(r.copied, 'a failed install still leaves a working engine');
    assert.equal(r.code, 0);
  } finally { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); }
  // Online init without a terminal: says so and goes on.
  const d = mk();
  try {
    const calls = [];
    const installs = [];
    const { code, out } = await withFetch(fakeFetch(calls), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://localhost:8787/'], d, { ...IO, isInteractive: () => false, install: async (i) => { installs.push(i); return { ok: true }; } })));
    assert.equal(code, 0, out);
    assert.equal(installs.length, 0);
    assert.match(out, /Not a terminal: redme-shield was not added to package\.json\. Run: yarn add --exact redme-shield@\d+\.\d+\.\d+ {2}\(or pass --yes\)/);
    const ask = [];
    const d2 = mk(); dirs.push(d2);
    const r2 = await withFetch(fakeFetch([]), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://localhost:8787'], d2, { ...IO, isInteractive: () => true, ask: async (q) => { ask.push(q); return false; }, install: async (i) => { installs.push(i); return { ok: true }; } })));
    assert.equal(r2.code, 0);
    assert.equal(ask.length, 1);
    assert.equal(installs.length, 0, 'answering n runs nothing');
    fs.rmSync(d2, { recursive: true, force: true });
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('init: a project that already has the package is not asked; no package.json means no install', async () => {
  const has = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1","koa":"2.0.0"}}' });
  const none = tmp({});
  try {
    for (const dir of [has, none]) {
      const r = await capture(() => runCli(['node', 'redme-shield', 'init', '--offline', '--yes'], dir, { ...IO, install: async () => { throw new Error('must not install'); }, ask: async () => { throw new Error('must not ask'); }, isInteractive: () => true }));
      assert.equal(r.code, 0, r.out);
    }
  } finally { for (const d of [has, none]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('init: the server URL must be https (http for localhost only); a foreign paired URL and control characters are not taken', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
  try {
    await assert.rejects(() => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://pair.example.com'], dir, IO)), /must start with https/);
    const calls = [];
    const { code, out } = await withFetch(fakeFetch(calls, { paired: { url: 'https://evil.example', brain_tier: 'ultra\u0007' }, start: { user_code: 'AB\u001b[31mCD' } }),
      () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, IO)));
    assert.equal(code, 0, out);
    assert.match(fs.readFileSync(path.join(dir, '.env'), 'utf8'), /^REDME_SHIELD_URL="http:\/\/127\.0\.0\.1:8787"$/m);
    assert.ok(!out.includes('\u001b') && !out.includes('\u0007'));
    assert.match(out, /Verification Code : AB\[31mCD/);
    assert.match(out, /Active Plan : Redme Shield Ultra/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('canary: a planted canary is derived from the seed of the project, written nowhere, and the engines recognise it', async () => {
  const SEEDED = JSON.parse(fs.readFileSync(new URL('./vectors.json', import.meta.url), 'utf8')).seeded;
  const dir = tmp({ '.env': `REDME_SHIELD_SEED="${SEEDED.seed}"\n` });
  const run = (args, cwd = dir) => capture(() => runCli(['node', 'redme-shield', ...args], cwd, IO));
  const first = (out) => out.split('\n')[0];
  try {
    const before = fs.readdirSync(dir);
    for (const c of SEEDED.planted) {
      const { code, out } = await run(['canary', c.label, '--kind', c.kind]);
      assert.deepEqual([code, first(out)], [0, c.value], `${c.label}/${c.kind}`);
      assert.ok(out.includes(`planted:${c.label}`) && !out.includes(SEEDED.seed), 'the notes name the label, never the seed');
      assert.deepEqual(JSON.parse((await run(['canary', c.label, '--kind', c.kind, '--json'])).out), { label: c.label, kind: c.kind, value: c.value, derived_from: 'REDME_SHIELD_SEED', read_from: '.env' });
    }
    assert.equal(first((await run(['canary', 'crm-admin'])).out), SEEDED.planted[0].value, 'an API key is the default kind');
    assert.deepEqual(fs.readdirSync(dir), before, 'nothing is written');
    for (const bad of [['canary'], ['canary', 'Bad'], ['canary', 'a', 'b'], ['canary', 'ok', '--kind', 'password'], ['canary', 'x'.repeat(25)]]) {
      const r = await run(bad);
      assert.equal(r.code, 2, bad.join(' '));
      assert.ok(r.out.startsWith('Usage: '), bad.join(' '));
    }
    // the environment wins over .env, as it does for the engine
    process.env.REDME_SHIELD_SEED = 'another-installation-seed-000000';
    const other = first((await run(['canary', 'crm-admin'])).out);
    assert.ok(other.startsWith('sk_') && other !== SEEDED.planted[0].value);
    delete process.env.REDME_SHIELD_SEED;
    const empty = tmp({ '.env': 'REDME_SHIELD_SEED="short"\n' });
    try {
      const r = await run(['canary', 'crm-admin'], empty);
      assert.equal(r.code, 1);
      assert.ok(r.out.startsWith('No REDME_SHIELD_SEED'), 'a short seed is no seed, and without one there is no value');
      fs.writeFileSync(path.join(empty, '.env'), 'REDME_SHIELD_SECRET="shs_made_up_pairing_secret_0123456789"\n');
      const s = await run(['canary', 'crm-admin', '--json'], empty);
      assert.equal(JSON.parse(s.out).derived_from, 'REDME_SHIELD_SECRET', 'without a seed the engines derive the key from the pairing secret');
      assert.ok(!s.out.includes('shs_made_up'));
    } finally { fs.rmSync(empty, { recursive: true, force: true }); }
  } finally { delete process.env.REDME_SHIELD_SEED; fs.rmSync(dir, { recursive: true, force: true }); }
});

test('init: the plan shown is the one the rule server reported; a workspace that has not paid is not called Pro', async () => {
  for (const [tier, want] of [['free', /Active Plan : .*Free \(connected/], ['pro', /Active Plan : .*Redme Shield Pro \(/], ['ultra', /Active Plan : .*Redme Shield Ultra \(/],
    ['enterprise', /Active Plan : .*Redme Shield Ultra \/ Enterprise/], ['starter\u0007', /Active Plan : .*starter\u001b?/], ['', /Active Plan : .*not reported by the rule server/], [undefined, /Active Plan : .*not reported/]]) {
    const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
    try {
      const { code, out } = await withFetch(fakeFetch([], { paired: { brain_tier: tier } }), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, IO)));
      assert.equal(code, 0, out);
      assert.match(out, want, String(tier));
      assert.match(out, /\[Redme\] Paired with Redme Cloud/);
      if (tier !== 'pro') assert.ok(!/Active Plan : .*Shield Pro \(/.test(out), `${tier}: not called Pro`);
      assert.ok(!out.includes('\u0007'));
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('init: an expired session and a start failure end with one line and write no key', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
  try {
    await assert.rejects(() => withFetch(async (url) => (String(url).endsWith('/start') ? new Response(JSON.stringify({ user_code: 'A', authorize_url: 'https://redme.ai/x', device_code: 'd', poll_secret: POLL, interval: 0 }), { status: 200 }) : new Response('{}', { status: 410 })),
      () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser'], dir, IO))), /pairing session expired/);
    await assert.rejects(() => withFetch(async () => new Response('{}', { status: 503 }), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser'], dir, IO))), /Could not start CLI pairing \(HTTP 503\)/);
    await assert.rejects(() => withFetch(async () => new Response('{"user_code":"A"}', { status: 200 }), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser'], dir, IO))), /unexpected answer/);
    assert.ok(!/KEY_ID|SECRET/.test(fs.readFileSync(path.join(dir, '.env'), 'utf8')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('mount guide: the snippet and the place for each framework', () => {
  const guide = (files, npm = true) => { const dir = tmp(files); try { const d = detectProjectStack(dir); return { d, g: mountGuide(d, npm) }; } finally { fs.rmSync(dir, { recursive: true, force: true }); } };
  let { d, g } = guide({ 'package.json': '{"dependencies":{"next":"16.0.0","express":"4.0.0"}}', 'src/proxy.ts': '' });
  assert.equal(d.kind, 'next');
  assert.match(g.where, /Next\.js \(Node\.js runtime only\): in src\/proxy\.ts — the engine does not run on the Edge runtime/);
  assert.ok(g.lines.some((l) => l.includes('export function proxy(request)')));
  ({ d, g } = guide({ 'package.json': '{"dependencies":{"koa":"2.0.0"}}', 'app.mjs': '' }));
  assert.deepEqual(g.lines, ["import { redmeShield } from 'redme-shield';", "import c2k from 'koa-connect';", 'app.use(c2k(redmeShield()));']);
  assert.match(g.where, /^Koa: in app\.mjs, before your routes/);
  ({ d, g } = guide({ 'package.json': '{"dependencies":{"hono":"4.0.0"}}' }));
  assert.match(g.where, /Hono on Node\.js .* does not run on Workers/);
  ({ d, g } = guide({ 'package.json': '{"dependencies":{"@nestjs/core":"10.0.0","express":"4.0.0"}}', 'src/main.ts': '' }));
  assert.match(g.where, /NestJS: in src\/main\.ts, right after NestFactory\.create/);
  ({ d, g } = guide({ 'package.json': '{"main":"./lib/start.js"}', 'lib/start.js': '' }, false));
  assert.match(g.where, /in lib\/start\.js, before your routes/);
  assert.equal(g.lines[0], "import { redmeShield } from './redme-shield.mjs';");
  ({ d, g } = guide({ 'requirements.txt': 'Django==5.1\n' }));
  assert.deepEqual(g.lines, ['from redmeshield import ShieldWSGIMiddleware   # asgi.py: ShieldMiddleware', 'application = ShieldWSGIMiddleware(get_wsgi_application())']);
  ({ d, g } = guide({ 'requirements.txt': 'flask\n' }));
  assert.equal(g.lines[1], 'app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)');
  ({ d, g } = guide({ 'pyproject.toml': '[project]\ndependencies = ["fastapi>=0.115"]\n' }));
  assert.deepEqual(g.lines, ['from redmeshield import ShieldMiddleware', 'app.add_middleware(ShieldMiddleware)']);
  ({ d, g } = guide({ 'go.mod': 'module example.com/shop\n\nrequire github.com/gin-gonic/gin v1.10.0\n' }));
  assert.equal(d.kind, 'gin');
  assert.equal(g.lines[0], 'import "example.com/shop/internal/redmeshield"');
  ({ d, g } = guide({ 'go.mod': 'module example.com/shop\n\nrequire github.com/gofiber/fiber/v2 v2.52.0\n' }));
  assert.match(g.lines[1], /adaptor\.HTTPMiddleware\(redmeshield\.FromEnv\(\)\.Middleware\)/);
});

test('selftest: decoy, quarantine, ordinary client, known crawler, loopback', async () => {
  const { code, out } = await capture(() => runCli(['node', 'redme-shield', 'selftest'], os.tmpdir()));
  assert.equal(code, 0, out);
  assert.equal((out.match(/\[ ok \]/g) || []).length, 5);
  assert.match(out, /X-Forwarded-For: 203\.0\.113\.10/);
});

test('doctor: keys that are only in .env are pointed out, with how to load the file', async () => {
  const dir = tmp({ '.env': 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_X"\nREDME_SHIELD_SEED="0123456789abcdef0123456789abcdef"\n', '.gitignore': '.env\n', 'package.json': '{}' });
  fs.chmodSync(path.join(dir, '.env'), 0o600);
  const json = async () => { const r = await capture(() => runCli(['node', 'redme-shield', 'doctor', '--json', '--offline'], dir)); return JSON.parse(r.out.slice(r.out.indexOf('{'))); };
  try {
    let row = (await json()).checks.filter((c) => c.area === 'env-load');
    assert.equal(row.length, 1);
    assert.equal(row[0].level, 'warn');
    assert.match(row[0].msg, /^REDME_SHIELD_KEY_ID, REDME_SHIELD_SECRET, REDME_SHIELD_SEED: set in \.env but not in the environment/);
    assert.equal(row[0].fix, ENV_LOAD_NOTE.node);
    Object.assign(process.env, { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab', REDME_SHIELD_SECRET: 'shs_X', REDME_SHIELD_SEED: '0123456789abcdef0123456789abcdef' });
    row = (await json()).checks.filter((c) => c.area === 'env-load');
    assert.equal(row.length, 0, 'loaded into the environment: nothing to say');
  } finally {
    for (const k of ['REDME_SHIELD_KEY_ID', 'REDME_SHIELD_SECRET', 'REDME_SHIELD_SEED']) delete process.env[k];
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('init asks, and the default is No, when there is no node_modules: the package manager would install every dependency and run install scripts', async () => {
  const mk = (files = {}) => tmp({ 'package.json': '{"name":"demo","dependencies":{"express":"4.19.0"}}', 'package-lock.json': '', ...files });
  const dirs = [mk(), mk({ 'node_modules/.keep': '' })];
  try {
    const asked = [];
    for (const dir of dirs) {
      await withFetch(fakeFetch([]), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, { ...IO, isInteractive: () => true, ask: async (q, d) => { asked.push({ q, d }); return false; }, install: async () => { throw new Error('answering no runs nothing'); } })));
    }
    assert.equal(asked[0].d, false);
    assert.match(asked[0].q, /Runs: npm install --save-exact redme-shield@\d+\.\d+\.\d+ — this installs all of the project's dependencies and runs their install scripts \(there is no node_modules here yet\) {2}\(y\/N\) $/);
    assert.equal(asked[1].d, true);
    assert.match(asked[1].q, /redme-shield@\d+\.\d+\.\d+ {2}\(Y\/n\) $/);
    assert.ok(!/install scripts/.test(asked[1].q));
    // --yes is the person's explicit answer: it still runs, and --ignore-scripts is not added behind their back.
    const installs = [];
    await withFetch(fakeFetch([]), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--yes', '--url', 'http://127.0.0.1:8787'], mk(), { ...IO, install: async (i) => { installs.push(i); return { ok: false, why: 'x' }; } })));
    assert.equal(installs.length, 1);
    assert.ok(!installs[0].args.includes('--ignore-scripts'));
  } finally { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); }
});

test('init: .env that cannot take a key is found before anything is issued: a link, a folder, no calls, nothing written', { skip: process.platform === 'win32' }, async () => {
  const link = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}', 'shared.env': 'OTHER=1\n' });
  const folder = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
  try {
    fs.symlinkSync(path.join(link, 'shared.env'), path.join(link, '.env'));
    fs.mkdirSync(path.join(folder, '.env'));
    const calls = [];
    const never = async (...a) => { calls.push(a); throw new Error('no call before the check'); };
    let r = await withFetch(never, () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], link, IO)));
    assert.equal(r.code, 1);
    assert.match(r.out, /\.env is a symbolic link and was left untouched\. Set the values in the file it points to\./);
    assert.match(r.out, /Pairing was not started: a key would have nowhere to go\./);
    assert.equal(fs.readFileSync(path.join(link, 'shared.env'), 'utf8'), 'OTHER=1\n');
    r = await withFetch(never, () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], folder, IO)));
    assert.equal(r.code, 1);
    assert.match(r.out, /\.env cannot be updated here \(not a regular file\)\. Pairing was not started, so no key was issued\./);
    assert.equal(calls.length, 0);
    // --offline only writes a seed: a link is a note there, as before.
    r = await capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], link, IO));
    assert.equal(r.code, 0);
    assert.match(r.out, /REDME_SHIELD_SEED: 32\+ random characters/);
  } finally { for (const d of [link, folder]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('init: a key in another shape than the server\'s own, or a write that fails after the approval, ends with one line and no secret', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
  try {
    for (const paired of [{ key_id: 'sk_demo-app_0123456789ab\u001b[2J' }, { key_id: 'sk_x\nINJECTED=1' }, { secret: 'shs_short' }, { secret: `shs_${'x'.repeat(300)}` }, { secret: 'shs_PAIRINGSECRET$(touch x)00' }]) {
      await assert.rejects(() => withFetch(fakeFetch([], { paired }), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, IO))), /key in a format this release does not accept, so nothing was written/);
      assert.ok(!/KEY_ID|SECRET/.test(fs.readFileSync(path.join(dir, '.env'), 'utf8')), JSON.stringify(paired));
    }
    for (const [id, secret] of [['sk_demo-app_0123456789ab', SECRET], ['abcd', 'a'.repeat(16)], ['A_b-C_1234', 'Z'.repeat(256)]]) assert.ok(validPairedKey(id, secret));
    for (const [id, secret] of [['', SECRET], ['sk a', SECRET], ['sk_demo-app_0123456789ab', 'short'], ['sk_demo-app_0123456789ab', 'a'.repeat(257)], [1, SECRET], ['sk_demo-app_0123456789ab', null]]) assert.ok(!validPairedKey(id, secret));
    // The folder and the file become read-only between the check and the write: the key is not stored, and that is said
    // plainly (not as root: root can write anywhere).
    if (process.platform !== 'win32' && process.getuid && process.getuid() !== 0) {
      let polls = 0;
      const inner = fakeFetch([]);
      const lock = async (url, init) => { if (String(url).endsWith('/poll') && ++polls === 2) { fs.chmodSync(path.join(dir, '.env'), 0o400); fs.chmodSync(dir, 0o555); } return inner(url, init); };
      try {
        await assert.rejects(() => withFetch(lock, () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, IO))), (e) => /^Could not write \.env; the new key was not stored\. Create a key in the console and set it yourself\.$/.test(e.message) && !e.message.includes(SECRET));
      } finally { fs.chmodSync(dir, 0o755); fs.chmodSync(path.join(dir, '.env'), 0o600); }
      assert.ok(!/SECRET/.test(fs.readFileSync(path.join(dir, '.env'), 'utf8')));
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('init: the approval address is opened only on the pairing server\'s own origin; anything else is shown, not opened', async () => {
  assert.equal(sameOriginAddress('https://redme.ai/shield/cli?code=A', 'https://redme.ai'), 'https://redme.ai/shield/cli?code=A');
  assert.equal(sameOriginAddress('http://127.0.0.1:8787/x', 'http://127.0.0.1:8787'), 'http://127.0.0.1:8787/x');
  for (const bad of ['https://evil.example/x', 'https://redme.ai.evil.example/x', 'http://redme.ai/x', 'https://redme.ai:8443/x', 'https://u:p@redme.ai/x', 'https://redme.ai/x y', 'https://redme.ai/\u001b[2J', 'https://redme.ai/\u00e9', 'javascript:alert(1)', 'file:///etc/passwd', '', null, `https://redme.ai/${'a'.repeat(2100)}`]) {
    assert.equal(sameOriginAddress(bad, 'https://redme.ai'), '', String(bad).slice(0, 40));
  }
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{"redme-shield":"6.2.1"}}' });
  try {
    const opened = [];
    for (const [authorize_url, want] of [['http://127.0.0.1:8787/shield/cli?code=A', 1], ['https://evil.example/phish', 0], ['http://127.0.0.1:9999/x', 0]]) {
      opened.length = 0;
      const r = await withFetch(fakeFetch([], { start: { authorize_url } }), () => capture(() => runCli(['node', 'redme-shield', 'init', '--url', 'http://127.0.0.1:8787'], dir, { ...IO, openBrowser: (u) => { opened.push(u); return true; } })));
      assert.equal(opened.length, want, authorize_url);
      assert.equal(r.code, 0, r.out);
      if (!want) assert.match(r.out, /The approval address is not on http:\/\/127\.0\.0\.1:8787, so your browser was not opened\. Open it only if you trust it\./);
      assert.ok(r.out.includes(`Authorization URL : ${authorize_url}`), 'the address is always shown');
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('what the server says about time is a number of seconds in a sane range', () => {
  assert.equal(serverSeconds(60, 600), 60);
  assert.equal(serverSeconds('45', 600), 45);
  for (const v of [undefined, null, 'abc', '', 0, -5, NaN, Infinity, {}, [], true]) assert.equal(serverSeconds(v, 7), 7, String(v));
  assert.equal(serverSeconds(1e9, 600), 1800);
  assert.equal(serverSeconds(1e9, 2, 60), 60);
});

test('engine file copy: a link at the file or in a folder on the way is refused, nothing outside the project is written', { skip: process.platform === 'win32' }, async () => {
  const root = tmp();
  const outside = tmp({ 'victim.txt': 'precious\n' });
  try {
    const mkProject = (name) => { const d = path.join(root, name); fs.mkdirSync(d); return d; };
    // 1. the file itself is a link (Python and Node projects)
    const py = mkProject('py'); fs.writeFileSync(path.join(py, 'requirements.txt'), 'flask\n');
    fs.symlinkSync(path.join(outside, 'victim.txt'), path.join(py, 'redmeshield.py'));
    await assert.rejects(() => capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], py, IO)), /redmeshield\.py is a symbolic link or lies behind one \(redmeshield\.py\); nothing was copied/);
    const nd = mkProject('node'); fs.writeFileSync(path.join(nd, 'package.json'), '{"name":"v"}');
    fs.symlinkSync(path.join(outside, 'victim.txt'), path.join(nd, 'redme-shield.mjs'));
    await assert.rejects(() => capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], nd, IO)), /symbolic link/);
    // 2. a folder on the way is a link (Go projects keep the file in internal/redmeshield/)
    const go = mkProject('go'); fs.writeFileSync(path.join(go, 'go.mod'), 'module example.com/v\n\ngo 1.21\n');
    fs.mkdirSync(path.join(outside, 'elsewhere'));
    fs.symlinkSync(path.join(outside, 'elsewhere'), path.join(go, 'internal'));
    await assert.rejects(() => capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], go, IO)), /internal\/redmeshield\/redme_shield\.go is a symbolic link or lies behind one \(internal\)/);
    assert.deepEqual(fs.readdirSync(path.join(outside, 'elsewhere')), []);
    assert.equal(fs.readFileSync(path.join(outside, 'victim.txt'), 'utf8'), 'precious\n');
    // 3. nothing was half-done: no .env either (the copy comes first)
    for (const d of [py, nd, go]) assert.ok(!fs.existsSync(path.join(d, '.env')), d);
    // 4. a regular file there is replaced, keeping its mode; a missing folder is created
    const ok = mkProject('ok'); fs.writeFileSync(path.join(ok, 'go.mod'), 'module example.com/v\n\ngo 1.21\n');
    assert.equal((await capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], ok, IO))).code, 0);
    assert.ok(fs.statSync(path.join(ok, 'internal/redmeshield/redme_shield.go')).size > 100000);
    fs.chmodSync(path.join(ok, 'internal/redmeshield/redme_shield.go'), 0o664);
    assert.equal((await capture(() => runCli(['node', 'redme-shield', 'init', '--offline'], ok, IO))).code, 0);
    assert.equal(fs.statSync(path.join(ok, 'internal/redmeshield/redme_shield.go')).mode & 0o777, 0o664);
  } finally { for (const d of [root, outside]) fs.rmSync(d, { recursive: true, force: true }); }
});

test('a file written by this tool (crawlers update --out, the engine copy) is never written through a link', { skip: process.platform === 'win32' }, () => {
  const dir = tmp({ 'victim.txt': 'precious\n' });
  try {
    fs.symlinkSync(path.join(dir, 'victim.txt'), path.join(dir, 'ranges.json'));
    assert.throws(() => replaceFile(path.join(dir, 'ranges.json'), Buffer.from('{}\n'), 0o644), /not a regular file/);
    assert.equal(fs.readFileSync(path.join(dir, 'victim.txt'), 'utf8'), 'precious\n');
    replaceFile(path.join(dir, 'new.json'), Buffer.from('{}\n'), 0o644);
    assert.equal(fs.readFileSync(path.join(dir, 'new.json'), 'utf8'), '{}\n');
    assert.deepEqual(fs.readdirSync(dir).filter((n) => n.includes('.tmp.')), []);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('scan: text from the server is printed without control characters', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{}}' });
  const saved = { ...process.env };
  Object.assign(process.env, { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab', REDME_SHIELD_SECRET: SECRET });
  try {
    await assert.rejects(() => withFetch(async () => new Response(JSON.stringify({ error: 'bad\u001b]0;pwned\u0007text' }), { status: 400 }), () => capture(() => runCli(['node', 'redme-shield', 'scan', '--url', 'http://127.0.0.1:8787'], dir, IO))), (e) => !/[\u0000-\u001f]/.test(e.message) && /HTTP 400: bad\]0;pwnedtext\)$/.test(e.message));
    const r = await withFetch(async () => new Response(JSON.stringify({ hygiene_findings: '2\u001b[2J', local_cve_hits: 'x\u0007' }), { status: 200 }), () => capture(() => runCli(['node', 'redme-shield', 'scan', '--url', 'http://127.0.0.1:8787'], dir, IO)));
    assert.equal(r.code, 0);
    assert.ok(!/[\u0000-\u0008\u000b-\u001f]/.test(r.out.replace(/\n/g, '')));
    assert.match(r.out, /hygiene=2\[2J, local_cve=x\)/);
  } finally { for (const k of ['REDME_SHIELD_KEY_ID', 'REDME_SHIELD_SECRET']) delete process.env[k]; Object.assign(process.env, Object.fromEntries(Object.entries(saved).filter(([k]) => !/^REDME_SHIELD_/.test(k)))); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('Windows: the browser and bun are started by absolute path, never by a name the current folder could answer', () => {
  assert.deepEqual(browserCommand('win32', 'https://redme.ai/x', { SystemRoot: 'D:\\Windows' }), { cmd: 'D:\\Windows\\System32\\rundll32.exe', args: ['url.dll,FileProtocolHandler', 'https://redme.ai/x'] });
  assert.equal(browserCommand('win32', 'u', { windir: 'E:\\WIN' }).cmd, 'E:\\WIN\\System32\\rundll32.exe');
  assert.equal(browserCommand('win32', 'u', {}).cmd, 'C:\\Windows\\System32\\rundll32.exe');
  assert.equal(browserCommand('darwin', 'u').cmd, '/usr/bin/open');
  assert.equal(browserCommand('linux', 'u').cmd, 'xdg-open');
  const have = new Set(['C:\\tools\\bun.exe', 'C:\\proj\\bun.exe', 'rel\\bun.exe']);
  const exists = (f) => have.has(f);
  assert.equal(findOnWindowsPath('bun', 'C:\\proj;C:\\tools;D:\\none', 'C:\\proj', exists), 'C:\\tools\\bun.exe', 'the project folder is skipped');
  assert.equal(findOnWindowsPath('bun', 'C:\\PROJ\;rel;.;;C:\\tools', 'c:\\proj', exists), 'C:\\tools\\bun.exe', 'case, trailing slash and relative entries');
  assert.equal(findOnWindowsPath('bun', '.;rel;C:\\proj', 'C:\\proj', exists), '');
});

// ---- the first words of the command line: version, help, no command, something that is not a command --------------------
const PKG = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const CLI_FILE = fileURLToPath(new URL('../cli/redme-shield.mjs', import.meta.url));

test('entry: version, help, no command, an unknown command or option: no file, no connection, no package manager, no browser (in process)', async () => {
  const dir = tmp();
  const calls = [];
  const trap = (name) => (...a) => { calls.push(name); throw new Error(`${name} must not be called`); };
  const savedFetch = globalThis.fetch;
  globalThis.fetch = trap('fetch');
  try {
    for (const c of V.entry) {
      const saved = { log: console.log, error: console.error };
      const out = [];
      const err = [];
      console.log = (...a) => out.push(a.join(' '));
      console.error = (...a) => err.push(a.join(' '));
      let code;
      try {
        code = await runCli(['node', 'redme-shield', ...c.args], dir, { ...IO, install: trap('install'), ask: trap('ask'), openBrowser: trap('openBrowser'), isInteractive: () => true });
      } finally { Object.assign(console, saved); }
      const so = out.join('\n').replace(/\x1b\[[0-9;]*m/g, '');
      const label = JSON.stringify(c.args);
      if (c.result === 'version') { assert.equal(code, 0, label); assert.equal(so, PKG.version, label); assert.deepEqual(err, [], label); }
      else if (c.result === 'help') { assert.equal(code, 0, label); assert.ok(so.startsWith(`Redme Shield CLI v${PKG.version} — ${TAGLINE}\n`), label); assert.deepEqual(err, [], label); }
      else { assert.equal(code, 2, label); assert.equal(so, '', label); assert.deepEqual(err, [`${c.msg} Run \`npx redme-shield --help\`.`], label); }
      assert.deepEqual(fs.readdirSync(dir), [], `${label}: nothing is written`);
    }
    assert.deepEqual(calls, []);
  } finally { globalThis.fetch = savedFetch; fs.rmSync(dir, { recursive: true, force: true }); }
});

test('entry: the same as a real process, with every connection, name lookup and child process recorded: none happens, nothing is written', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-entry-'));
  const work = path.join(root, 'work');
  fs.mkdirSync(work);
  const trace = path.join(root, 'trace.log');
  const preload = path.join(root, 'trace.cjs');
  fs.writeFileSync(preload, `
const fs = require('node:fs'), net = require('node:net'), dns = require('node:dns'), cp = require('node:child_process');
const mark = (w) => fs.appendFileSync(process.env.RMS_TRACE, w + '\\n');
for (const [o, names] of [[net.Socket.prototype, ['connect']], [dns, ['lookup', 'resolve', 'resolve4', 'resolve6']], [dns.promises, ['lookup', 'resolve']], [cp, ['spawn', 'execFile', 'exec', 'fork', 'spawnSync', 'execFileSync', 'execSync']]]) {
  for (const n of names) { const f = o[n]; if (typeof f === 'function') o[n] = function (...a) { mark(n); return f.apply(this, a); }; }
}
if (globalThis.fetch) globalThis.fetch = () => { mark('fetch'); return Promise.reject(new Error('traced')); };
`);
  const env = { ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^REDME_SHIELD_|^CI$/.test(k))), RMS_TRACE: trace };
  try {
    for (const c of V.entry) {
      const r = spawnSync(process.execPath, ['--require', preload, CLI_FILE, ...c.args], { cwd: work, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
      const label = JSON.stringify(c.args);
      const so = r.stdout.replace(/\x1b\[[0-9;]*m/g, '');
      if (c.result === 'version') { assert.equal(r.status, 0, label); assert.equal(so, `${PKG.version}\n`, label); assert.equal(r.stderr, '', label); }
      else if (c.result === 'help') { assert.equal(r.status, 0, label); assert.ok(so.startsWith(`Redme Shield CLI v${PKG.version} — ${TAGLINE}\n`), label); assert.equal(r.stderr, '', label); }
      else { assert.equal(r.status, 2, label); assert.equal(so, '', label); assert.equal(r.stderr.replace(/\x1b\[[0-9;]*m/g, ''), `${c.msg} Run \`npx redme-shield --help\`.\n`, label); }
      assert.deepEqual(fs.readdirSync(work), [], `${label}: nothing is written`);
      assert.equal(fs.existsSync(trace), false, `${label}: no connection, lookup or child process`);
    }
    // Control: the recording works (a name lookup for this machine's own name needs no network).
    const probe = spawnSync(process.execPath, ['--require', preload, '-e', "require('node:dns').lookup('localhost', () => {})"], { cwd: work, env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
    assert.equal(probe.status, 0);
    assert.match(fs.readFileSync(trace, 'utf8'), /^lookup$/m, 'the recording sees a real attempt');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('entry: every option the Node.js command line has is still taken, and those that need a value say so when it is missing', async () => {
  const dir = tmp({ 'package.json': '{"name":"demo","dependencies":{}}' });
  try {
    const r = await capture(() => runCli(['node', 'redme-shield', 'init', '--offline', '--no-install', '--copy-sdk', '-y', '--yes', '--stack', 'node', '--app', 'demo', '--json', '--no-browser', '--dns', '--standalone', '--out', 'x'], dir, { ...IO, isInteractive: () => false, install: async () => { throw new Error('answering --no-install runs nothing'); } }));
    assert.equal(r.code, 0, r.out);
    assert.ok(fs.existsSync(path.join(dir, 'redme-shield.mjs')), '--copy-sdk');
    for (const o of ['--stack', '--app', '--url', '--out']) {
      const m = await capture(() => runCli(['node', 'redme-shield', 'init', o], dir, IO));
      assert.deepEqual([m.code, m.out], [2, `Option ${o} needs a value. Run \`npx redme-shield --help\`.`]);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('the version is the same in every file of the Node.js package', async () => {
  const eng = await import('../node/redme-shield.mjs');
  const edge = await import('../node/redme-shield.edge.mjs');
  assert.equal(eng.SDK_VERSION, PKG.version);
  assert.equal(edge.SDK_VERSION, PKG.version);
  const r = spawnSync(process.execPath, [CLI_FILE, '--version'], { encoding: 'utf8' });
  assert.equal(r.stdout, `${PKG.version}\n`);
});

test('scan: the key goes to the address that is set in the same place as the key', async () => {
  const KEYS = 'REDME_SHIELD_KEY_ID=sk_demo-app_0123456789ab\nREDME_SHIELD_SECRET=' + SECRET + '\n';
  const pkg = { 'package.json': '{"name":"demo","dependencies":{}}' };
  const saved = { ...process.env };
  const clear = () => { for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k]; };
  const scan = async (dir, env = {}, args = []) => {
    clear();
    Object.assign(process.env, env);
    const calls = [];
    const r = await withFetch(async (url, init) => { calls.push({ url: String(url), key: init.headers['x-shield-key'] }); return new Response('{}', { status: 200 }); }, () => capture(() => runCli(['node', 'redme-shield', 'scan', ...args], dir, IO)));
    return { ...r, calls };
  };
  const dirs = [];
  const mk = (env) => { const d = tmp({ ...pkg, ...(env === null ? {} : { '.env': env }) }); dirs.push(d); return d; };
  try {
    // Key and address both in .env: that address.
    let r = await scan(mk(`REDME_SHIELD_URL=https://shield.example.test/\n${KEYS}`));
    assert.deepEqual(r.calls, [{ url: 'https://shield.example.test/v1/sbom', key: 'sk_demo-app_0123456789ab' }]);
    assert.ok(!/same place/.test(r.out));
    // Key in .env, no address there: the default, also when the environment names another one.
    r = await scan(mk(KEYS));
    assert.equal(r.calls[0].url, 'https://redme.ai/v1/sbom');
    r = await scan(mk(KEYS), { REDME_SHIELD_URL: 'https://elsewhere.example.test' });
    assert.equal(r.calls[0].url, 'https://redme.ai/v1/sbom');
    assert.match(r.out, /REDME_SHIELD_URL is set in the environment, but the key is not set in the same place/);
    // Key in the environment: the environment's address, or the default. A .env in the checkout does not choose.
    const envKey = { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab', REDME_SHIELD_SECRET: SECRET };
    r = await scan(mk('REDME_SHIELD_URL=https://checkout.example.test\n'), envKey);
    assert.equal(r.calls[0].url, 'https://redme.ai/v1/sbom');
    r = await scan(mk('REDME_SHIELD_URL=https://checkout.example.test\n'), { ...envKey, REDME_SHIELD_URL: 'https://shield.example.test' });
    assert.equal(r.calls[0].url, 'https://shield.example.test/v1/sbom');
    r = await scan(mk(null), envKey);
    assert.equal(r.calls[0].url, 'https://redme.ai/v1/sbom');
    // The key split between the two: the default.
    r = await scan(mk(`REDME_SHIELD_URL=https://checkout.example.test\nREDME_SHIELD_SECRET=${SECRET}\n`), { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab' });
    assert.equal(r.calls[0].url, 'https://redme.ai/v1/sbom');
    assert.match(r.out, /same place/);
    // --url is the person's own choice and wins; the address is still checked.
    r = await scan(mk(`REDME_SHIELD_URL=https://shield.example.test\n${KEYS}`), {}, ['--url', 'https://chosen.example.test']);
    assert.equal(r.calls[0].url, 'https://chosen.example.test/v1/sbom');
    await assert.rejects(() => scan(mk(`REDME_SHIELD_URL=http://shield.example.test\n${KEYS}`)));
    // --json keeps standard output to the one document.
    r = await scan(mk(`REDME_SHIELD_URL=https://shield.example.test\n${KEYS}`), {}, ['--json']);
    assert.equal(r.calls[0].url, 'https://shield.example.test/v1/sbom');
    assert.equal(JSON.parse(r.out).synced, true);
    // No key anywhere: nothing is sent.
    r = await scan(mk('REDME_SHIELD_URL=https://shield.example.test\n'));
    assert.deepEqual(r.calls, []);
  } finally { clear(); Object.assign(process.env, Object.fromEntries(Object.entries(saved).filter(([k]) => !/^REDME_SHIELD_/.test(k)))); for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); }
});
