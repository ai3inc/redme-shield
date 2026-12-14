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
    assert.match(by('install')[0].msg, /Engine 6\.\d+\.\d+ .*identical to the file shipped/);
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

test('doctor: world-readable .env holding the secret and a bad hop count fail', async () => {
  if (process.platform === 'win32') return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-doc-'));
  try {
    fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
    fs.writeFileSync(path.join(dir, '.env'), 'REDME_SHIELD_KEY_ID="sk_demo-app_0123456789ab"\nREDME_SHIELD_SECRET="shs_x"\nREDME_SHIELD_TRUST_PROXY_HOPS="many"\nREDME_SHIELD_DISABLED=1\n', { mode: 0o644 });
    fs.chmodSync(path.join(dir, '.env'), 0o644);
    const { code, doc } = await doctor(dir);
    assert.equal(code, 1);
    const fails = doc.checks.filter((c) => c.level === 'fail').map((c) => c.area);
    assert.ok(fails.includes('secrets') && fails.includes('client-ip'));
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
