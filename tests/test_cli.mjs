// `npx redme-shield init`: one-line install + pairing. No network and no socket: the package manager, the prompt and
// fetch are replaced. tests/cli_vectors.json is shared with the Python and Go command-line tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runCli, sanitizeSlug, checkBaseUrl, lockPairedUrl, printable, upsertEnvFile, detectPackageManager, installCommand, detectProjectStack, mountGuide, ENV_LOAD_NOTE } from '../cli/redme-shield.mjs';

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

test('vectors: .env is rewritten the same way by every CLI; the file ends up 0600', () => {
  const dir = tmp();
  try {
    V.env.forEach((c, i) => {
      const p = path.join(dir, `case${i}.env`);
      if (c.before !== null) fs.writeFileSync(p, c.before, { mode: 0o640 });
      const r = upsertEnvFile(p, Object.fromEntries(c.set));
      assert.equal(r.state, 'written');
      assert.equal(fs.readFileSync(p, 'utf8'), c.after, `case ${i}`);
      if (process.platform !== 'win32') assert.equal(fs.statSync(p).mode & 0o777, 0o600, `mode of case ${i}`);
    });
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
  const dir = tmp({ 'package.json': '{"name":"@acme/Demo_App","dependencies":{"express":"^4.19.0"}}', 'pnpm-lock.yaml': '', 'server.js': '', '.gitignore': '.env\n' });
  const calls = [];
  const installs = [];
  const asked = [];
  const pkgVersion = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  try {
    const { code, out } = await withFetch(fakeFetch(calls), () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, {
      ...IO,
      isInteractive: () => true,
      ask: async (q) => { asked.push(q); return true; },
      install: async (inst, cwd) => { installs.push({ inst, cwd }); return { ok: true }; },
    })));
    assert.equal(code, 0, out);
    assert.equal(asked.length, 1);
    assert.match(asked[0], /Add redme-shield to this project\? Runs: pnpm add --save-exact redme-shield@\d+\.\d+\.\d+ {2}\(Y\/n\)/);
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
    const { code, out } = await withFetch(fakeFetch(calls, { paired: { url: 'https://evil.example', key_id: 'sk_demo-app_0123456789ab\u001b[2J', brain_tier: 'ultra\u0007' }, start: { user_code: 'AB\u001b[31mCD' } }),
      () => capture(() => runCli(['node', 'redme-shield', 'init', '--no-browser', '--url', 'http://127.0.0.1:8787'], dir, IO)));
    assert.equal(code, 0, out);
    assert.match(fs.readFileSync(path.join(dir, '.env'), 'utf8'), /^REDME_SHIELD_URL="http:\/\/127\.0\.0\.1:8787"$/m);
    assert.ok(!out.includes('\u001b') && !out.includes('\u0007'));
    assert.match(out, /Verification Code : AB\[31mCD/);
    assert.match(out, /Active Plan : Redme Shield Ultra/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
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
