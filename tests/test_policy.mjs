// Plan and usage totals (Node.js). Pure in-process: no sockets are opened; the rule
// server is a stubbed fetch that signs its answers with a made-up pairing secret.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { test } from 'node:test';
import { Shield, inspectPolicy } from '../node/redme-shield.mjs';

process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./policy_vectors.json', import.meta.url), 'utf8'));
const SECRET = 'shs_test';
const NOW = () => Math.trunc(Date.now() / 1000);

// The large inputs of the shared vectors, built the same way in every language.
function generate(doc, gen) {
  const d = JSON.parse(JSON.stringify(doc));
  if (!gen) return d;
  if (gen.pad_bytes !== undefined) {
    d.policy.zz_pad = [];
    for (let n = 0; n < gen.pad_bytes; n += 1000) d.policy.zz_pad.push('a'.repeat(1000));
  }
  return d;
}

for (const c of V.policy) {
  test(`policy vector: ${c.name}`, () => {
    const r = inspectPolicy(generate(c.doc, c.gen), { signed: c.signed, now: V.now, rev: c.held_rev ?? null, enabled: c.enabled ? new Set(c.enabled) : null });
    const e = c.expect;
    assert.equal(r.state, e.state);
    if (e.rev !== undefined) assert.equal(r.rev, e.rev);
    if (e.plan !== undefined) assert.equal(r.ent ? r.ent.plan : null, e.plan);
    if (e.features) assert.deepEqual(r.ent.features, e.features);
    if (e.limits) assert.deepEqual(r.ent.limits, e.limits);
    if (e.over) assert.deepEqual(r.ent.over, e.over);
    if (e.refresh_s !== undefined) assert.equal(r.ent.refreshS, e.refresh_s);
    assert.deepEqual(Object.keys(r.sections).sort(), (e.sections || []).slice().sort());
    assert.deepEqual(r.rejected, e.rejected || {});
  });
}

// ---- a rule server in the test process ------------------------------------------------------------------------------

function ruleServer(opts = {}) {
  const srv = { doc: { version: 'v1' }, sign: true, lists: 0, usage: [], usageStatus: 200, events: 0, listHeaders: [], otherHeaders: [], notModified: false, down: false };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (srv.down) throw new TypeError('fetch failed');
    if (path === '/v1/lists') {
      srv.lists++;
      srv.listHeaders.push({ ...init.headers });
      if (srv.notModified) {
        const h304 = {};
        if (srv.sign && srv.sign304 !== false) h304['x-shield-resp-sig'] = crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n304\n${crypto.createHash('sha256').update('').digest('hex')}`).digest('hex');
        return new Response(null, { status: 304, headers: h304 });
      }
      const body = JSON.stringify(srv.doc);
      const headers = {};
      if (srv.etagHeader) headers.etag = srv.etagHeader;
      if (srv.sign) headers['x-shield-resp-sig'] = crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
      return new Response(body, { status: 200, headers });
    }
    srv.otherHeaders.push({ path, ...init.headers });
    if (path === '/v1/usage') {
      srv.usage.push(JSON.parse(init.body));
      if (srv.usageStatus === 0) throw new TypeError('fetch failed');
      return new Response(JSON.stringify({ ok: true }), { status: srv.usageStatus });
    }
    if (path === '/v1/events') srv.events++;
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const events = [];
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, onEvent: (e) => events.push(e), ...opts });
  s.close();
  srv.s = s;
  srv.events_ = events;
  srv.restore = () => { globalThis.fetch = realFetch; };
  return srv;
}
const settle = () => new Promise((r) => setTimeout(r, 15));
const policyDoc = (rev, addresses, extra = {}) => ({ version: `v${rev}-${addresses.length}-${Math.random()}`, seq: 1000 + rev, ent: { plan: 'pro', refresh_s: 30 }, policy: { rev }, ip: addresses, ...extra });
const get = (s, ip, more = {}) => s.decideRequest({ path: '/account', clientIp: ip, host: 'app.example.com', ...more });



test('not modified: confirms the policy in force', async () => {
  const h = ruleServer({ listsMaxStaleMs: 60_000 });
  try {
    h.doc = policyDoc(4, ['45.1.2.3']);
    await h.s.refreshNow();
    h.s._pol.okAt -= 50_000;
    h.notModified = true;
    await h.s.refreshNow();
    h.s._pol.okAt -= 50_000;
    h.s._cloud.nextRefresh = Infinity;
    h.s._tick();
    assert.equal(get(h.s, '45.1.2.3').status, 403);
  } finally { h.restore(); }
});

test('a rules document with a field in a form this engine does not use is still applied; that field alone is left out', async () => {
  const h = ruleServer();
  try {
    h.doc = { version: 'forms-1', seq: 700, ip: ['45.7.7.9'], cidr: 'none', dynamic_prefixes: { '/zz-made-up/': 'env' }, dynamic_decoys: { '/zz-made-up.txt': 'env', '/zz-other.txt': 7 }, dynamic_uas: ['zzmadeupscanner', 7], server_notice: 5, zz_later_addition: { a: [1, 2] }, ent: { plan: 'pro' }, policy: { rev: 3 } };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.s.stats().cloud.state, 'ok');
    assert.equal(get(h.s, '45.7.7.9').status, 403, 'the address list of that document is in force');
    assert.equal(h.s.stats().cloud.policy.plan, 'pro');
    assert.equal(get(h.s, '45.7.7.10', { path: '/zz-made-up/x' }), null, 'a prefix list sent as an object is not read');
    assert.equal(get(h.s, '45.7.7.11', { path: '/zz-made-up.txt' }).status, 200, 'the decoy with a text value is in force');
    assert.equal(get(h.s, '45.7.7.12', { path: '/zz-other.txt' }).status, 200, 'a value that is not text: the usual kind of decoy');
    // The same prefixes sent as a list are in force.
    h.doc = { version: 'forms-2', seq: 701, dynamic_prefixes: ['/zz-made-up/'] };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(get(h.s, '45.7.7.13', { path: '/zz-made-up/x' }).status, 200, 'a prefix list sent as a list is read');
  } finally { h.restore(); }
});

test('rollback: a rules document older than the one in use is refused as a whole', async () => {
  const h = ruleServer();
  try {
    h.doc = { version: 'a', seq: 500, ip: ['45.7.7.7'] };
    assert.equal(await h.s.refreshNow(), true);
    h.doc = { version: 'b', seq: 499, ip: ['45.8.8.8'] };
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.lastError, 'STALE_LISTS_REJECTED');
    assert.equal(get(h.s, '45.7.7.7').status, 403);
    assert.equal(get(h.s, '45.8.8.8'), null);
    assert.equal(h.s.stats().cloud.state, 'ok', 'not a connection failure');
    assert.equal(h.s.stats().cloud.consecutiveFailures, 0);
    h.doc = { version: 'c', seq: 500, ip: ['45.8.8.8'] };
    assert.equal(await h.s.refreshNow(), true, 'the same mark is not older');
    h.doc = { version: 'd', ip: ['45.6.6.6'] };
    assert.equal(await h.s.refreshNow(), true, 'a document without a mark is handled as before');
    // An unsigned document cannot raise the mark.
    h.sign = false;
    h.doc = { version: 'e', seq: 9_000_000, ip: [] };
    assert.equal(await h.s.refreshNow(), false);
    h.sign = true;
    h.doc = { version: 'f', seq: 501, ip: ['45.5.5.5'] };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(get(h.s, '45.5.5.5').status, 403);
  } finally { h.restore(); }
  // A new process has no mark.
  const h2 = ruleServer();
  try {
    h2.doc = { version: 'b', seq: 1, ip: ['45.8.8.8'] };
    assert.equal(await h2.s.refreshNow(), true);
  } finally { h2.restore(); }
});


test('refresh interval: the signed suggestion is used between 15 s and 5 min, failures back off as before', async () => {
  const h = ruleServer();
  try {
    const next = async () => { const t = performance.now(); await h.s.refreshNow(); return Math.round((h.s._cloud.nextRefresh - t) / 1000); };
    h.doc = { version: 'a' };
    assert.equal(await next(), 30);
    h.doc = { version: 'b', ent: { plan: 'pro', refresh_s: 60 } };
    assert.equal(await next(), 60);
    h.doc = { version: 'c', ent: { plan: 'pro', refresh_s: 2 } };
    assert.equal(await next(), 15);
    h.doc = { version: 'd', ent: { plan: 'pro', refresh_s: 100000 } };
    assert.equal(await next(), 300);
    h.sign = false;
    h.doc = { version: 'e', ent: { plan: 'pro', refresh_s: 15 } };
    assert.equal(await next(), 300, 'an unsigned suggestion changes nothing');
    h.sign = true;
    h.doc = { version: 'f' };
    assert.equal(await next(), 30, 'no suggestion: the configured interval');
    h.doc = { version: 'g', ent: { plan: 'pro', refresh_s: 15 } };
    await next();
    h.down = true;
    await h.s.refreshNow();
    const wait = (h.s._cloud.nextRefresh - performance.now()) / 1000;
    assert.ok(wait > 40 && wait < 80, `backoff is counted from the configured interval (${wait})`);
  } finally { h.restore(); }
});

test('usage: totals only, every five minutes, and a failed report changes nothing', async () => {
  const h = ruleServer({ allowPaths: ['/healthz'] });
  try {
    h.doc = policyDoc(1, ['45.1.2.3']);
    await h.s.refreshNow();
    for (let i = 0; i < 5; i++) get(h.s, '45.1.2.9', { host: `shop${i % 2}.example.com:8443` });
    get(h.s, '45.1.2.9', { host: 'www.example.co.kr' });
    get(h.s, '45.1.2.9', { host: '203.0.113.7' });
    get(h.s, '45.1.2.3');
    for (let i = 0; i < 3; i++) h.s.decideRequest({ path: '/healthz', clientIp: '45.1.2.9', host: 'internal.example.net' });
    assert.equal(h.usage.length, 0);
    h.s._cloud.nextRefresh = Infinity;
    h.s._tick();
    assert.equal(h.usage.length, 0, 'not before the interval');
    h.s._use.nextAt = 0;
    h.s._tick();
    await settle();
    assert.equal(h.usage.length, 1);
    const u = h.usage[0];
    assert.deepEqual(Object.keys(u).sort(), ['from', 'hosts', 'inst', 'policy_rejected', 'req', 'to']);
    assert.match(u.inst, /^[0-9a-f]{32}$/);
    assert.equal(u.req, 8, 'requests on allowPaths are not counted');
    assert.equal(u.hosts, 2);
    assert.deepEqual(u.policy_rejected, []);
    assert.ok(u.to >= u.from && u.to - u.from < 60);
    assert.ok(!/example/.test(JSON.stringify(u)), 'no host name leaves the process');
    assert.equal(h.s.stats().cloud.usage.reports, 1);
    // Nothing happened since: nothing is sent.
    h.s._use.nextAt = 0;
    h.s._tick();
    await settle();
    assert.equal(h.usage.length, 1);
    // Failures: dropped, not added to the next report, and the connection state is untouched.
    for (const status of [500, 401, 429, 0]) {
      h.usageStatus = status;
      get(h.s, '45.1.2.9');
      get(h.s, '45.1.2.9');
      h.s._use.nextAt = 0;
      h.s._tick();
      await settle();
      const st = h.s.stats().cloud;
      assert.deepEqual([st.state, st.consecutiveFailures, st.pausedForMs], ['ok', 0, 0], `usage answered ${status}`);
      assert.equal(h.usage[h.usage.length - 1].req, 2, 'the failed window is not carried over');
    }
    assert.equal(h.s.stats().cloud.usage.reports, 1);
    assert.equal(get(h.s, '45.1.2.9'), null);
    assert.equal(await h.s.refreshNow(), true);
    // A rule server that does not know the call is not asked again for six hours.
    h.usageStatus = 404;
    get(h.s, '45.1.2.9');
    h.s._use.nextAt = 0;
    h.s._tick();
    await settle();
    assert.ok(h.s._use.nextAt - performance.now() > 21_000_000);
    assert.equal(h.s.stats().cloud.state, 'ok');
  } finally { h.restore(); }
});

test('usage: REDME_SHIELD_USAGE=0 sends nothing', async () => {
  const h = ruleServer({ usage: false });
  try {
    await settle();
    get(h.s, '45.1.2.9');
    h.s._use.nextAt = 0;
    h.s._cloud.nextRefresh = Infinity;
    h.s._tick();
    await settle();
    assert.equal(h.usage.length, 0);
    assert.equal(h.s._use.hosts.size, 0);
  } finally { h.restore(); }
});

test('usage: site names are counted by registered domain, at most 64', () => {
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET });
  s.close();
  s.cloudEnabled = false;
  for (const [host, want] of V.hosts) {
    s._use.hosts = new Set(); s._use.seen = new Set();
    s.decideRequest({ path: '/', clientIp: '45.1.2.9', host });
    assert.deepEqual([...s._use.hosts], want ? [want] : [], JSON.stringify(host));
  }
  s._use.hosts = new Set(); s._use.seen = new Set();
  for (let i = 0; i < 300; i++) s.decideRequest({ path: '/', clientIp: '45.1.2.9', host: `site${i}.example` });
  assert.equal(s._use.hosts.size, 64);
  assert.ok(s._use.seen.size <= 256);
  // A refused request does not add a name.
  s._use.hosts = new Set(); s._use.seen = new Set();
  s.decideRequest({ path: '/.env', clientIp: '45.1.2.10', host: 'probe.example' });
  s.decideRequest({ path: '/', clientIp: '45.1.2.10', host: 'probe.example' });
  assert.equal(s._use.hosts.size, 0);
});

test('a rule server without plan or policy: decisions, reports and counters are what they were', async () => {
  const run = async (opts) => {
    const h = ruleServer({ seed: 'seed-0123456789abcdef0123456789', ...opts });
    const out = [];
    try {
      h.doc = { version: 'v-old', ip: ['45.7.7.7'], cidr: ['45.8.0.0/24'], dynamic_decoys: { '/old-admin.zip': 'env' }, dynamic_uas: ['evilscanner/9'] };
      await h.s.refreshNow();
      const steps = [['/', '45.1.1.1'], ['/.env', '45.1.1.2'], ['/', '45.1.1.2'], ['/', '45.7.7.7'], ['/x', '45.8.0.9'], ['/old-admin.zip', '45.1.1.3'], ['/', '66.249.66.1'], ['/.git/config', '66.249.66.1']];
      for (const [path, ip] of steps) {
        const d = h.s.decideRequest({ path, clientIp: ip, host: 'app.example.com', headers: { 'user-agent': 'curl/8' } });
        out.push(d ? [d.status, d.contentType, d.body, JSON.stringify(d.headers)] : null);
      }
      await settle();
      const st = h.s.stats();
      const others = h.otherHeaders.map((x) => x.path).sort();
      const listHeaderNames = Object.keys(h.listHeaders[0]).sort();
      return { out, byRule: st.byRule, would: st.observe.byRule, blocked: st.blocked, deceived: st.deceived, passed: st.passed, others, listHeaderNames, usage: h.usage.length };
    } finally { h.restore(); }
  };
  const plain = await run({ policy: 'off', usage: false });
  const dflt = await run({});
  assert.deepEqual(dflt.out, plain.out);
  assert.deepEqual([dflt.byRule, dflt.would, dflt.blocked, dflt.deceived, dflt.passed], [plain.byRule, plain.would, plain.blocked, plain.deceived, plain.passed]);
  assert.deepEqual(Object.keys(dflt.byRule), ['canary', 'quarantine', 'blocklist', 'ua', 'decoy'], 'no new rule key without a policy');
  // The reports of these requests are the same. (The dependency inventory leaves on its own schedule, so whether it
  // has left yet says nothing here; no other kind of call may appear.)
  const reports = (r) => r.others.filter((p) => p === '/v1/events');
  assert.deepEqual(reports(dflt), reports(plain), 'the same reports to the rule server');
  assert.deepEqual([...new Set([...dflt.others, ...plain.others])].filter((p) => !['/v1/events', '/v1/sbom', '/v1/probes'].includes(p)), [], 'no new kind of call');
  assert.equal(dflt.usage, 0);
  assert.deepEqual(plain.listHeaderNames, ['content-type', 'user-agent', 'x-shield-key', 'x-shield-nonce', 'x-shield-sig', 'x-shield-ts'], 'switched off: the request is the 6.2 one');
  assert.deepEqual(dflt.listHeaderNames.filter((k) => !plain.listHeaderNames.includes(k)), ['x-shield-caps'], 'the capability header is the only addition');
});

test('an engine that is not paired makes no call and counts nothing for a report', () => {
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => { calls++; throw new Error('no network'); };
  try {
    const s = new Shield({});
    for (let i = 0; i < 10; i++) s.decideRequest({ path: '/', clientIp: '45.1.2.9', host: 'app.example.com' });
    s._use.nextAt = 0;
    s._tick();
    const st = s.stats();
    assert.equal(calls, 0);
    assert.equal(st.cloud.policy.enabled, false);
    assert.equal(st.cloud.policy.caps, '');
    assert.equal(st.cloud.usage.enabled, false);
    assert.equal(s._use.hosts.size, 0);
    s.close();
  } finally { globalThis.fetch = realFetch; }
});

// ---- doctor ---------------------------------------------------------------------------------------------------------

test('doctor: shows the plan and the policy sections of a signed answer, says what failed a check, and ignores unsigned data', async () => {
  const os = await import('node:os');
  const path = await import('node:path');
  const { runCli } = await import('../cli/redme-shield.mjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-plan-'));
  const key = { REDME_SHIELD_KEY_ID: 'sk_demo-app_0123456789ab', REDME_SHIELD_SECRET: 'shs_ENV_SECRET_0123456789' };
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'demo', dependencies: { express: '^4' } }));
  const ask = async (doc, sign) => {
    const realFetch = globalThis.fetch;
    const realLog = console.log;
    const lines = [];
    let caps;
    globalThis.fetch = async (url, init) => {
      caps = init.headers['x-shield-caps'];
      const body = JSON.stringify(doc);
      const headers = { date: new Date().toUTCString() };
      if (sign) headers['x-shield-resp-sig'] = crypto.createHmac('sha256', key.REDME_SHIELD_SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
      return new Response(body, { status: 200, headers });
    };
    Object.assign(process.env, key);
    console.log = (...a) => lines.push(a.join(' '));
    try { await runCli(['node', 'redme-shield', 'doctor', '--json'], dir); } finally {
      console.log = realLog;
      globalThis.fetch = realFetch;
      for (const k of Object.keys(key)) delete process.env[k];
    }
    const out = lines.join('\n');
    assert.ok(!out.includes(key.REDME_SHIELD_SECRET));
    return { caps, rows: JSON.parse(out.slice(out.indexOf('{'))).checks.filter((c) => c.area === 'plan') };
  };
  try {
    let r = await ask({ ip: [], ent: { plan: 'pro' }, policy: { rev: 3 } }, true);
    assert.equal(r.caps, 'p2');
    assert.deepEqual(r.rows, [{ level: 'info', area: 'plan', msg: 'Plan: pro. Policy sections received: none.', fix: '' }]);
    r = await ask({ ip: [], ent: { plan: 'free' } }, true);
    assert.deepEqual(r.rows, [{ level: 'info', area: 'plan', msg: 'Plan: free. Policy sections received: none.', fix: '' }]);
    r = await ask({ ip: [], ent: { plan: 'pro' }, policy: { rev: 3 } }, false);
    assert.deepEqual(r.rows.map((x) => [x.level, x.msg]), [['warn', 'The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.']]);
    r = await ask({ ip: [], cidr: [] }, true);
    assert.deepEqual(r.rows, [], 'a rule server without plan or policy: the output is what it was');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('signed rule updates: once an answer was signed, an unsigned one is refused; requireSignedLists: false keeps the old behaviour', async () => {
  let h = ruleServer();
  try {
    h.doc = { version: 'a', ip: ['45.7.7.7'] };
    assert.equal(await h.s.refreshNow(), true);
    h.sign = false;
    h.doc = { version: 'b', ip: ['45.8.8.8'], dynamic_uas: ['chrome/'] };
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.lastError, 'UNSIGNED_LISTS_REJECTED');
    assert.equal(get(h.s, '45.7.7.7').status, 403, 'the signed rules stay in force');
    assert.equal(get(h.s, '45.8.8.8'), null);
    h.sign = true;
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(get(h.s, '45.8.8.8').status, 403);
  } finally { h.restore(); }
  h = ruleServer({ requireSignedLists: false });
  try {
    h.doc = { version: 'a', ip: ['45.7.7.7'] };
    assert.equal(await h.s.refreshNow(), true);
    h.sign = false;
    h.doc = { version: 'b', ip: ['45.8.8.8'] };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(get(h.s, '45.8.8.8').status, 403);
  } finally { h.restore(); }
});

test('not modified: an unsigned answer does not confirm signed rules, and the whole document is asked for again after a while', async () => {
  const h = ruleServer({ listsMaxStaleMs: 60_000 });
  try {
    h.doc = policyDoc(4, ['45.1.2.3']);
    assert.equal(await h.s.refreshNow(), true);
    const okAt = (h.s._pol.okAt -= 50_000);
    const listsOk = (h.s._cloud.listsOk -= 50_000);
    h.notModified = true;
    h.sign304 = false;
    await h.s.refreshNow();
    assert.equal(h.s._pol.okAt, okAt, 'the policy keeps its age');
    assert.equal(h.s._cloud.listsOk, listsOk, 'the rules keep their age');
    assert.equal(h.s.stats().cloud.consecutiveFailures, 0, 'the server answered: not a connection failure');
    assert.ok(h.listHeaders.at(-1)['if-none-match'], 'the version is still sent');
    // After the re-check time without a signed answer the engine asks for the document itself.
    h.s._cloud.signedAt -= 2 * 3600_000;
    await h.s.refreshNow();
    h.notModified = false;
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.listHeaders.at(-1)['if-none-match'], undefined, 'asked without a version');
    assert.ok(h.s._cloud.listsOk > listsOk);
    // A signed "not modified" confirms.
    h.notModified = true;
    h.sign304 = true;
    const before = (h.s._cloud.listsOk -= 10_000);
    await h.s.refreshNow();
    assert.ok(h.s._cloud.listsOk > before);
  } finally { h.restore(); }
});

test('the version of a rules document goes back to the server only as a short printable token', async () => {
  const h = ruleServer();
  try {
    for (const bad of ['v1\r\nx-injected: 1', 'vé', 'a b', 'x'.repeat(129), 7, null, '']) {
      h.doc = { version: bad, ip: ['45.7.7.7'] };
      assert.equal(await h.s.refreshNow(), true, String(bad));
      h.doc = { version: 'next', ip: ['45.8.8.8'] };
      assert.equal(await h.s.refreshNow(), true, `the update after ${JSON.stringify(bad)}`);
      assert.equal(h.listHeaders.at(-1)['if-none-match'], undefined);
      assert.equal(get(h.s, '45.8.8.8').status, 403);
    }
    await h.s.refreshNow();
    assert.equal(h.listHeaders.at(-1)['if-none-match'], 'next');
  } finally { h.restore(); }
});

test('a decoy report: the path as written only for a decoy path itself; a request a browser sent is marked and quarantines nobody', async () => {
  const sent = [];
  const h = ruleServer();
  const inner = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    if (new URL(String(url)).pathname === '/v1/events') sent.push(JSON.parse(init.body));
    return inner(url, init);
  };
  try {
    h.doc = { version: 'p', dynamic_prefixes: ['/backup/'] };
    assert.equal(await h.s.refreshNow(), true);
    const ask = (path, ip, headers = {}) => h.s.decideRequest({ path, clientIp: ip, host: 'app.example.com', headers });
    assert.equal(ask('/backup/jane.doe@example.com/reset/tok3nvalue99887766', '45.4.0.1').status, 200);
    assert.equal(ask('/.env', '45.4.0.2').status, 200);
    assert.equal(ask('/.env', '45.4.0.3', { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' }).status, 200);
    assert.equal(ask('/account', '45.4.0.3'), null, 'the visitor is not quarantined');
    assert.equal(ask('/account', '45.4.0.2').status, 403);
    await settle();
    const hits = sent.filter((e) => e.kind === 'decoy_hit');
    const by = Object.fromEntries(hits.map((e) => [e.ip, e.detail]));
    assert.ok(by['45.4.0.1'] && by['45.4.0.2'] && by['45.4.0.3'], JSON.stringify(sent).slice(0, 400));
    assert.ok(!JSON.stringify(by['45.4.0.1']).includes('jane') && !JSON.stringify(by['45.4.0.1']).includes('tok3n'), by['45.4.0.1'].path);
    assert.equal(by['45.4.0.2'].path, '/.env');
    assert.equal(by['45.4.0.2'].browser, undefined);
    assert.deepEqual([by['45.4.0.3'].browser, by['45.4.0.3'].narrow], [true, true]);
    assert.equal(h.s.stats().decoyBrowser, 1);
    // A report says in a few fixed words how the request was put together, never a value of a header.
    assert.equal(by['45.4.0.3'].hdr_sig, 'sf:xsite');
    assert.equal(by['45.4.0.2'].hdr_sig, undefined);
    // A canary in a credential header of a request a browser assembled: refused, nobody quarantined, and reported
    // with the mark and without what ties addresses together.
    const canary = h.s.mintCanary('45.4.0.9', 'env');
    const viaBrowser = { authorization: `Bearer ${canary}`, origin: 'https://app.example.com', accept: 'application/json', 'accept-language': 'ko', 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty', cookie: 'sid=zz-not-reported' };
    assert.equal(ask('/api/me', '45.4.0.4', viaBrowser).status, 403);
    assert.equal(ask('/account', '45.4.0.4'), null, 'the visitor is not quarantined');
    assert.equal(ask('/api/me', '45.4.0.5', { authorization: `Bearer ${canary}` }).status, 403);
    assert.equal(ask('/account', '45.4.0.5').status, 403);
    await settle();
    const seen = sent.filter((e) => e.kind === 'canary_seen');
    assert.equal(seen.length, 1, JSON.stringify(sent).slice(0, 600));
    assert.equal(seen[0].ip, '45.4.0.4');
    assert.deepEqual(seen[0].detail, { path: '/api/me', where: 'browser', ua: '', narrow: true, browser: true, hdr_sig: 'ac:json|al|sf|au|ck' });
    assert.ok(!JSON.stringify(seen[0]).includes(canary) && !JSON.stringify(seen[0]).includes('zz-not-reported'));
    const trip = sent.filter((e) => e.kind === 'canary_trip');
    assert.deepEqual(trip.map((e) => [e.ip, e.detail.browser]), [['45.4.0.5', undefined]]);
  } finally { globalThis.fetch = inner; h.restore(); }
});

test('a rule update is asked for by the version the document names, never by a validator from the response headers', async () => {
  const h = ruleServer();
  try {
    // The answer carries an ETag header that is not the version of the document (a proxy or a cache may add one).
    h.etagHeader = 'W/"zz-added-on-the-way"';
    h.doc = { version: 'v7-of-the-document', seq: 7, ip: ['45.3.3.3'] };
    assert.equal(await h.s.refreshNow(), true);
    h.notModified = true;
    assert.equal(await h.s.refreshNow(), true);
    const asked = h.listHeaders[h.listHeaders.length - 1]['if-none-match'];
    assert.equal(asked, 'v7-of-the-document');
    assert.equal(h.s.stats().cloud.signedLists, true);
    assert.equal(h.s.blocked({ ip: '45.3.3.3' }), true, 'the signed "not modified" confirmed the rules in use');
    assert.ok(h.s.stats().cloud.listsAgeS <= 1);
    // A version that could not stand in a request header is not sent back at all: the whole document is asked for.
    h.notModified = false;
    h.doc = { version: 'not a token\r\nx: y', seq: 8, ip: ['45.3.3.3'] };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.listHeaders[h.listHeaders.length - 1]['if-none-match'], undefined);
  } finally { h.restore(); }
});

test('signed rule updates are the default: an unsigned rules document is refused from the first answer on', async () => {
  const h = ruleServer();
  try {
    await settle();
    h.s._cloud.sawSigned = false;
    h.sign = false;
    h.doc = { version: 'u', ip: ['45.7.7.7'], dynamic_uas: ['zz-made-up-agent'], dynamic_decoys: { '/zz-made-up.txt': 'env' } };
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.lastError, 'UNSIGNED_LISTS_REJECTED');
    assert.equal(get(h.s, '45.7.7.7'), null);
    h.sign = true;
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(get(h.s, '45.7.7.7').status, 403);
  } finally { h.restore(); }
});

// ---- 6.4.2 ---------------------------------------------------------------------------------------------------------

test('a rules answer that is not a JSON object confirms nothing, signed "not modified" before it or not', async () => {
  const h = ruleServer({ listsMaxStaleMs: 60_000 });
  try {
    h.doc = policyDoc(4, ['45.1.2.3']);
    assert.equal(await h.s.refreshNow(), true);
    // A signed "not modified" confirms the rules in use.
    h.notModified = true;
    let listsOk = (h.s._cloud.listsOk -= 10_000);
    assert.equal(await h.s.refreshNow(), true);
    assert.ok(h.s._cloud.listsOk > listsOk);
    // An answer of 200 with a body that is no object: an error, whether it is signed or not.
    h.notModified = false;
    for (const sign of [false, true]) {
      for (const bad of [null, 0, false, '', 'text', [], [1, 2], 7.5]) {
        h.sign = sign;
        h.doc = bad;
        listsOk = (h.s._cloud.listsOk -= 10_000);
        const okAt = (h.s._pol.okAt -= 10_000);
        const signedAt = h.s._cloud.signedAt;
        assert.equal(await h.s.refreshNow(), false, `${sign ? 'signed' : 'unsigned'} 200 ${JSON.stringify(bad)}`);
        assert.equal(h.s.lastError, 'INVALID_RESPONSE');
        assert.equal(h.s._cloud.listsOk, listsOk, 'the rules keep their age');
        assert.equal(h.s._pol.okAt, okAt, 'the policy keeps its age');
        assert.equal(h.s._cloud.signedAt, signedAt);
        assert.ok(h.listHeaders.at(-1)['if-none-match'], 'the version in use is kept');
        assert.equal(get(h.s, '45.1.2.3').status, 403, 'the rules in use stay in force');
      }
    }
    assert.ok(h.s.stats().cloud.consecutiveFailures >= 3, 'counted like any malformed answer');
    // Control: an unsigned "not modified" right after a signed one confirms nothing ...
    h.sign = true;
    h.notModified = true;
    h.sign304 = true;
    assert.equal(await h.s.refreshNow(), true);
    h.sign304 = false;
    listsOk = (h.s._cloud.listsOk -= 10_000);
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.s._cloud.listsOk, listsOk, 'whether "not modified" was signed is taken from that answer alone');
    // ... and a signed one does.
    h.sign304 = true;
    assert.equal(await h.s.refreshNow(), true);
    assert.ok(h.s._cloud.listsOk > listsOk);
    assert.equal(h.s.stats().cloud.consecutiveFailures, 0);
  } finally { h.restore(); }
});

