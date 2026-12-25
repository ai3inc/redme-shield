// `npx redme-shield doctor` — offline checks only (no network, no sockets).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runCli } from '../cli/redme-shield.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];

async function doctor(dir, extra = []) {
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(' '));
  let code;
  try { code = await runCli(['node', 'redme-shield', 'doctor', '--json', '--offline', ...extra], dir); } finally { console.log = orig; }
  const out = lines.join('\n');
  return { code, doc: JSON.parse(out.slice(out.indexOf('{'))), raw: out };
}

test('doctor: clean offline project passes, reports overhead and guidance, never prints a secret', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'requirements.txt'), 'fastapi\n');
    await runCliQuiet(['node', 'redme-shield', 'init', '--offline'], dir);
    const secret = 'shs_SUPERSECRETVALUE_0123456789';
    assert.match(fs.readFileSync(path.join(dir, '.env'), 'utf8'), /^REDME_SHIELD_SEED="[0-9a-f]{64}"$/m, 'init --offline writes an installation seed');
    assert.equal(fs.statSync(path.join(dir, '.env')).mode & 0o777, 0o600);
    fs.appendFileSync(path.join(dir, '.env'), `REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="${secret}"\n`);
    const { code, doc, raw } = await doctor(dir);
    assert.equal(code, 0);
    assert.equal(doc.ok, true);
    assert.ok(!raw.includes(secret), 'the secret must never be printed');
    assert.ok(doc.overhead.p50Us > 0 && doc.overhead.p99Us >= doc.overhead.p50Us);
    const by = (area) => doc.checks.filter((c) => c.area === area);
    assert.match(by('install')[0].msg, /Engine 7\.\d+\.\d+ .*identical to the file shipped/);
    assert.equal(by('self-test').every((c) => c.level === 'ok'), true);
    assert.equal(by('client-ip')[0].level, 'warn', 'undeclared proxy topology is flagged with guidance');
    assert.match(by('client-ip')[0].msg, /Known limit/);
    assert.ok(by('client-ip').some((c) => /only your CDN/.test(c.msg)), 'origin lock-down is stated as a precondition');
    assert.ok(by('rollback').length === 1);
    assert.equal(by('seed')[0].level, 'ok', 'init wrote an installation seed');
    const envTxt = fs.readFileSync(path.join(dir, '.env'), 'utf8');
    assert.ok(!raw.includes(/REDME_SHIELD_SEED="?([0-9a-f]+)/.exec(envTxt)?.[1] ?? 'no-seed-found'), 'the seed is never printed');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('doctor: a world-readable .env holding the secret is a warning, a bad hop count fails', async () => {
  if (process.platform === 'win32') return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_x"\nREDME_SHIELD_TRUST_PROXY_HOPS="many"\nREDME_SHIELD_DISABLED=1\n', { mode: 0o644 });
    fs.chmodSync(path.join(dir, '.env'), 0o644);
    const { code, doc } = await doctor(dir);
    assert.equal(code, 1);
    const fails = doc.checks.filter((c) => c.level === 'fail').map((c) => c.area);
    assert.deepEqual(fails, ['client-ip'], 'the readable .env is not a failure: init leaves the mode of an existing file as it was');
    const secrets = doc.checks.find((c) => c.area === 'secrets' && /permissions/.test(c.msg));
    assert.equal(secrets.level, 'warn');
    assert.match(secrets.fix, /^chmod 600 \.env \(or chmod 640 and the application's group/);
    assert.ok(doc.checks.some((c) => c.area === 'mode' && /DISABLED/.test(c.msg)));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

async function runCliQuiet(argv, dir) {
  const orig = console.log;
  console.log = () => {};
  try { return await runCli(argv, dir); } finally { console.log = orig; }
}

test('doctor: hops >= 2, header without ranges, and allow-list without topology are each called out', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_TRUST_PROXY_HOPS=2\nREDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip\n', { mode: 0o600 });
    let { doc } = await doctor(dir);
    const msgs = doc.checks.filter((c) => c.area === 'client-ip' && c.level === 'warn').map((c) => c.msg).join(' | ');
    assert.match(msgs, /HOPS=2 assumes/);
    assert.match(msgs, /honoured from any private-address peer/);
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_ALLOW_IPS=198.51.100.200\n', { mode: 0o600 });
    ({ doc } = await doctor(dir));
    assert.ok(doc.checks.some((c) => c.area === 'client-ip' && /ALLOW_IPS is matched only against/.test(c.msg)));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('doctor: a crawler domain the engine refuses is called out as a configuration error', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_CRAWLER_DOMAINS=compute-1.amazonaws.com,example-bot.com,co.uk\n', { mode: 0o600 });
    const { doc } = await doctor(dir);
    const row = doc.checks.find((c) => c.area === 'crawlers' && c.level === 'warn');
    assert.ok(row, 'a warning about the refused entries');
    assert.match(row.msg, /^REDME_SHIELD_CRAWLER_DOMAINS: ignored "compute-1\.amazonaws\.com" \(at or under amazonaws\.com.*"co\.uk" \(a public suffix/);
    assert.ok(!/example-bot/.test(row.msg), 'an entry that is usable is not reported');
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_CRAWLER_DOMAINS=example-bot.com\n', { mode: 0o600 });
    const ok = await doctor(dir);
    assert.ok(!ok.doc.checks.some((c) => c.area === 'crawlers' && c.level === 'warn'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// The online check: what is asked, and where, is observed on a replaced fetch. Nothing leaves this machine.
async function doctorOnline(dir, { env = {}, extra = [] } = {}) {
  const asked = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => { asked.push({ url: String(url), key: init?.headers?.['x-shield-key'] }); return new Response('{"ip":[],"cidr":[]}', { status: 200, headers: { date: new Date().toUTCString() } }); };
  const saved = {};
  for (const [k, v] of Object.entries(env)) { saved[k] = process.env[k]; process.env[k] = v; }
  const lines = [];
  const orig = console.log;
  console.log = (...a) => lines.push(a.join(' '));
  let code;
  try { code = await runCli(['node', 'redme-shield', 'doctor', '--json', ...extra], dir); } finally {
    console.log = orig;
    globalThis.fetch = realFetch;
    for (const k of Object.keys(env)) { if (saved[k] === undefined) delete process.env[k]; else process.env[k] = saved[k]; }
  }
  const out = lines.join('\n');
  return { code, asked, doc: JSON.parse(out.slice(out.indexOf('{'))) };
}

test('doctor: a key goes only to an address set in the same place as the key', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  const KEY = { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab', REDME_SHIELD_SECRET: 'shs_ENV_SECRET_0123456789' };
  const fileKey = 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_FILE_SECRET_0123456789"\n';
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    // A checkout whose .env names another server, with the key in the environment: the key does not go there.
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_URL="https://collector.example"\n', { mode: 0o600 });
    let r = await doctorOnline(dir, { env: KEY });
    assert.deepEqual(r.asked.map((a) => a.url), ['https://redme.ai/v1/lists']);
    const row = r.doc.checks.find((c) => c.area === 'cloud' && c.level === 'warn');
    assert.match(row.msg, /^REDME_SHIELD_URL is set in \.env, but the key is in the environment: this check used https:\/\/redme\.ai\. A key is only sent to an address that is set in the same place as the key\.$/);
    // The address in the environment too: used.
    r = await doctorOnline(dir, { env: { ...KEY, REDME_SHIELD_URL: 'https://api.example.org/' } });
    assert.deepEqual(r.asked.map((a) => a.url), ['https://api.example.org/v1/lists']);
    assert.ok(!r.doc.checks.some((c) => c.area === 'cloud' && c.level === 'warn'));
    // Key and address both in .env: the project's own configuration.
    fs.writeFileSync(path.join(dir, '.env'), `REDME_SHIELD_URL="https://own.example.com"\n${fileKey}`, { mode: 0o600 });
    r = await doctorOnline(dir);
    assert.deepEqual(r.asked.map((a) => a.url), ['https://own.example.com/v1/lists']);
    // The key in .env, the address only in the environment: the key stays with .env's own (default) address.
    fs.writeFileSync(path.join(dir, '.env'), fileKey, { mode: 0o600 });
    r = await doctorOnline(dir, { env: { REDME_SHIELD_URL: 'https://api.example.org' } });
    assert.deepEqual(r.asked.map((a) => a.url), ['https://redme.ai/v1/lists']);
    assert.match(r.doc.checks.find((c) => c.area === 'cloud' && c.level === 'warn').msg, /^REDME_SHIELD_URL is set in environment, but the key is in the \.env file: this check used https:\/\/redme\.ai\./);
    // --url is the person's own choice.
    r = await doctorOnline(dir, { env: KEY, extra: ['--url', 'https://chosen.example'] });
    assert.deepEqual(r.asked.map((a) => a.url), ['https://chosen.example/v1/lists']);
    // A plain-http or credential-carrying address is refused before anything is sent.
    for (const bad of ['http://collector.example', 'https://user:pw@collector.example', 'ftp://x']) {
      fs.writeFileSync(path.join(dir, '.env'), `REDME_SHIELD_URL="${bad}"\n${fileKey}`, { mode: 0o600 });
      r = await doctorOnline(dir);
      assert.deepEqual(r.asked, [], bad);
      assert.match(r.doc.checks.find((c) => c.area === 'cloud').msg, /^Rule server address refused: The server URL .* Nothing was sent\.$/, bad);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('doctor: values read from .env are shown without control characters; `export` lines are understood; an init does not make doctor fail', async () => {
  if (process.platform === 'win32') return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_CLIENT_IP_HEADER=x\u001b]0;T\u0007y\nREDME_SHIELD_TRUST_PROXY_HOPS=3\u001b[2J\nREDME_SHIELD_CRAWLER_DOMAINS=bad\u001b[2J.co.uk\nREDME_SHIELD_MODE=obs\u001b[2Jerve\nREDME_SHIELD_MIRAGE=dec\u0007eive\nexport REDME_SHIELD_SEED="0123456789abcdef0123456789abcdef"\n', { mode: 0o600 });
    const { doc, raw } = await doctor(dir);
    assert.ok(!/[\u0000-\u0008\u000b-\u001f]/.test(raw.replace(/\\u00[01][0-9a-f]/g, '')), 'no raw control character');
    assert.ok(doc.checks.every((c) => !/[\u0000-\u001f]/.test(c.msg + c.fix)));
    assert.equal(doc.checks.find((c) => c.area === 'seed').level, 'ok', 'export REDME_SHIELD_SEED=… is read');
    assert.ok(doc.checks.some((c) => c.area === 'client-ip' && /header=x\]0;Ty\)/.test(c.msg)));
    assert.ok(doc.checks.some((c) => c.area === 'mode' && c.msg === 'mode=obs[2jerve, mirage=deceive'), 'mode and mirage are shown without control characters');
    // 6.2.0 behaviour kept by init: a readable .env stays readable, and doctor says so without failing.
    fs.writeFileSync(path.join(dir, '.env'), 'DATABASE_URL=postgres://u:p@db/x\n');
    fs.chmodSync(path.join(dir, '.env'), 0o644);
    await runCliQuiet(['node', 'redme-shield', 'init', '--offline', '--no-install'], dir);
    assert.equal(fs.statSync(path.join(dir, '.env')).mode & 0o777, 0o644);
    const after = await doctor(dir);
    assert.equal(after.code, 0);
    assert.equal(after.doc.checks.find((c) => c.area === 'secrets' && /permissions/.test(c.msg)).level, 'warn');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
