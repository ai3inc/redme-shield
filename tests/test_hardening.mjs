// 6.1.0 hardening tests (Node.js). Pure in-process: no sockets are opened; cloud calls use a stubbed fetch.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { Shield, canonicalEmail, emailHash, ruleIsTooBroad, SDK_VERSION, VERSION, collectRuntimeSbom, collectRuntimeSbomAsync } from '../node/redme-shield.mjs';
import { scanProjectSbom } from '../cli/redme-shield.mjs';
import os from 'node:os';
import path from 'node:path';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));

function mkShield(cfg = {}, extra = {}) {
  const o = { ...extra };
  if (cfg.mode) o.mode = cfg.mode;
  if (cfg.mirage_mode) o.mirageMode = cfg.mirage_mode;
  if (cfg.trust_proxy === false) o.trustProxy = false;
  if (cfg.trust_proxy_hops) o.trustProxyHops = cfg.trust_proxy_hops;
  if (cfg.trusted_proxies) o.trustedProxies = cfg.trusted_proxies;
  if (cfg.client_ip_header) o.clientIpHeader = cfg.client_ip_header;
  if (cfg.allow_paths) o.allowPaths = cfg.allow_paths;
  if (cfg.allow_ips) o.allowIps = cfg.allow_ips;
  if (cfg.test_token) o.testToken = cfg.test_token;
  if (cfg.disabled) o.disabled = true;
  if (cfg.seed) o.seed = cfg.seed;
  if (cfg.decoy_notice) o.decoyNotice = cfg.decoy_notice;
  if (cfg.scanner_ua) o.scannerUa = cfg.scanner_ua;
  if (cfg.quarantine_scope) o.quarantineScope = cfg.quarantine_scope;
  if (cfg.block_status) o.blockResponse = { status: cfg.block_status, body: cfg.block_body };
  if (cfg.protected_header) o.isProtected = (req) => Boolean(req.headers[cfg.protected_header]);
  return new Shield(o);
}

async function withLists(s, lists) {
  // Feed a lists document through the real refresh path with a stubbed transport.
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.stringify({ version: 'v-test', ...lists });
    return new Response(body, { status: 200, headers: { 'x-shield-resp-sig': crypto.createHmac('sha256', 'shs_test').update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex') } });
  };
  s.cloudEnabled = true; s.keyId = 'sk_test_000000000000'; s._sec = 'shs_test';
  try { assert.equal(await s.refreshNow(), true); } finally { globalThis.fetch = realFetch; s.cloudEnabled = false; }
}

const TOKEN_RX = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/;
function call(mw, step, bodies) {
  const headers = { host: 'app.example.com', ...(step.headers || {}) };
  const pad = 'x'.repeat(step.canary_pad || 0);
  let query = step.query;
  if (step.canary_from !== undefined) {
    const tok = TOKEN_RX.exec(bodies[step.canary_from])[0];
    if (step.canary_in === 'basic') headers.authorization = `Basic ${Buffer.from(`ci:${tok}`).toString('base64')}`;
    else if (step.canary_in === 'cookie') headers.cookie = `theme=dark; session=${tok}; x=1`;
    else if (step.canary_in === 'header') headers['x-internal-token'] = tok;
    else if (step.canary_in === 'query_encoded') query = `next=%2Fhome&key=${tok.replace('_', '%5F')}`;
    else if (step.canary_in === 'referer') headers.referer = `https://forum.example/t?x=${tok}`;
    else if (step.canary_in === 'plain_header') headers['x-request-note'] = tok;
    else if (step.canary_in === 'path') step = { ...step, path: `${step.path}/${tok}.png` };
    else headers.authorization = `Bearer ${pad} ${tok}`;
    if (step.canary_stuff) {
      const fakes = Array.from({ length: step.canary_stuff }, (_, i) => `${tok.slice(0, 5)}${i.toString(16).repeat(32)}`).join(' ');
      if (step.canary_stuff_in === 'same') headers.authorization = `Bearer ${fakes} ${tok}`;
      else { const h = { 'x-pad': fakes }; for (const k in headers) h[k] = headers[k]; for (const k in headers) delete headers[k]; Object.assign(headers, h); }
    }
    if (step.canary_junk) { const h = {}; for (let i = 0; i < step.canary_junk; i++) h[`x-junk-${i}`] = '1'; for (const k in headers) h[k] = headers[k]; for (const k in headers) delete headers[k]; Object.assign(headers, h); }
    if (step.canary_also === 'plain_header') headers['x-request-note'] = tok;
    if (step.canary_also === 'query') query = `next=${tok}`;
  }
  if (step.canary_query_from !== undefined) query = `q=${pad}&k=${TOKEN_RX.exec(bodies[step.canary_query_from])[0]}`;
  const url = query ? `${step.path}?${query}` : step.path;
  let passed = false;
  const res = { statusCode: 0, body: '', hdr: {}, setHeader(k, v) { this.hdr[k.toLowerCase()] = v; }, end(b) { this.body = String(b || ''); }, on() {} };
  mw({ method: 'GET', url, headers, socket: { remoteAddress: step.peer } }, res, () => { passed = true; });
  return { got: passed ? 'pass' : res.statusCode, body: res.body, hdr: res.hdr };
}

test('shared vectors: canonical e-mail', () => {
  for (const c of V.canonical_email) {
    assert.equal(canonicalEmail(c.in), c.out, c.in);
    assert.equal(emailHash(c.in), c.sha256, `hash of ${c.in}`);
  }
});

test('shared vectors: over-broad server rules are recognised', () => {
  for (const c of V.rules_too_broad) assert.equal(ruleIsTooBroad(c.kind, c.value), c.broad, `${c.kind}:${c.value}`);
});

test('shared vectors: client address trust boundary', () => {
  for (const c of V.client_ip) {
    const who = mkShield(c.config).resolveClient(c.peer, c.headers);
    assert.deepEqual({ ip: who.ip, scope: who.scope }, { ip: c.ip, scope: c.scope }, c.name);
  }
});

for (const sc of V.scenarios) {
  test(`shared scenario: ${sc.name}`, async () => {
    const s = mkShield(sc.config);
    if (sc.lists) await withLists(s, sc.lists);
    const mw = s.expressMiddleware();
    const bodies = [];
    sc.steps.forEach((step, i) => {
      const t0 = performance.now();
      const r = call(mw, step, bodies);
      const ms = performance.now() - t0;
      bodies.push(r.body);
      assert.equal(r.got, step.want, `step ${i} ${step.peer} ${String(step.path).slice(0, 40)}`);
      if (step.want === 200) {
        if (!step.no_token) assert.match(r.body, TOKEN_RX);
        assert.ok(r.hdr.etag && r.hdr['last-modified'], 'a decoy is served like a static file');
        assert.equal(r.hdr['cache-control'], 'private, no-cache');
        assert.equal(r.hdr['x-robots-tag'], 'noindex, nofollow');
        assert.ok(!r.body.includes('rms1_') && !r.body.includes('83b4d270'), 'no installation-independent marker');
      }
      if (step.want === 403) { if (!step.custom_403) assert.equal(r.body, 'Forbidden', 'a refusal never explains itself'); assert.equal(r.hdr['cache-control'], 'private, no-store'); }
      if (step.body_not_contains) assert.ok(!r.body.includes(step.body_not_contains));
      if (step.body_contains) assert.ok(r.body.includes(step.body_contains));
      if (sc.max_ms_per_step) assert.ok(ms < sc.max_ms_per_step, `step ${i} took ${ms.toFixed(1)}ms`);
    });
    const st = s.stats();
    if (sc.stats?.would_block_min) assert.ok(st.observe.wouldBlock >= sc.stats.would_block_min);
    if (sc.stats?.blocked !== undefined) assert.equal(st.blocked, sc.stats.blocked);
    if (sc.stats?.protected_hits_min) assert.ok(st.protectedHits >= sc.stats.protected_hits_min);
    if (sc.stats?.test_requests !== undefined) assert.equal(st.testRequests, sc.stats.test_requests);
    if (sc.stats?.scanner_ua_min) assert.ok(st.scannerUa >= sc.stats.scanner_ua_min);
    if (sc.stats?.canary_seen !== undefined) assert.equal(st.canarySeen, sc.stats.canary_seen);
  });
}

// ---- cloud resilience -------------------------------------------------------------------------------------------

function cloudShield(handler, opts = {}) {
  const calls = [];
  const realFetch = globalThis.fetch;
  // The rule server of these tests signs its rules documents, as the real one does, unless the handler signs (or
  // leaves out the signature) itself: `opts.sign === false`.
  const sign = opts.sign !== false;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    const r = await handler(String(url), init, calls.length);
    if (!sign || !(r instanceof Response) || r.status !== 200 || !String(url).includes('/v1/lists') || r.headers.has('x-shield-resp-sig')) return r;
    const body = await r.text();
    const headers = Object.fromEntries(r.headers);
    headers['x-shield-resp-sig'] = crypto.createHmac('sha256', 'shs_test').update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
    return new Response(body, { status: 200, headers });
  };
  const events = [];
  const s = new Shield({ url: 'https://cloud.invalid', keyId: 'sk_test_000000000000', secret: 'shs_test', onEvent: (e) => events.push(e), ...opts });
  s.close();
  return { s, calls, events, restore: () => { globalThis.fetch = realFetch; } };
}
const tickAsync = () => new Promise((r) => setTimeout(r, 15));
// A Shield started with a cloud key sends two requests on its own: /v1/lists, and then the dependency inventory, /v1/sbom. The
// inventory is read from disk first, so it goes out 1-20 ms later depending on the machine, and it says nothing about any client.
// A test that counts requests waits for it first, so that a late one is not mistaken for something the test provoked.
const startupSent = async (h) => { for (let i = 0; i < 200 && !h.calls.some((c) => c.url.endsWith('/v1/sbom')); i++) await tickAsync(); assert.ok(h.calls.some((c) => c.url.endsWith('/v1/sbom')), 'the start-up inventory was sent'); };

test('rate limiting (429) is not an outage: no failure is counted, rules stay, calls pause for Retry-After', async () => {
  let mode = 'ok';
  const h = cloudShield((url) => {
    if (mode === '429') return new Response('{"error":"rate_limited"}', { status: 429, headers: { 'retry-after': '7' } });
    return new Response(url.endsWith('/v1/lists') ? JSON.stringify({ version: 'v1', ip: ['198.51.100.9'] }) : '{}', { status: 200 });
  });
  try {
    await tickAsync();
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true);
    mode = '429';
    for (let i = 0; i < 10; i++) { h.s._cloud.pausedUntil = 0; await h.s.refreshNow(); }
    const st = h.s.stats();
    assert.equal(st.cloud.consecutiveFailures, 0, '429 must never count towards "cloud is down"');
    assert.notEqual(st.cloud.state, 'degraded');
    assert.ok(st.cloud.pausedForMs > 5000 && st.cloud.pausedForMs <= 7000);
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true, 'received rules stay enforced while rate limited');
    assert.equal(h.s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' })?.status, 200, 'local decoys stay active');
    const n = h.calls.length;
    h.s.event('signup', { ip: '203.0.113.10' });
    await h.s.flushProbes();
    assert.equal(h.calls.length, n, 'no telemetry is sent while the server asked us to wait');
  } finally { h.restore(); }
});

test('real outage: degraded after 3 failures, announced locally, local rules stay enforced, recovery is announced', async () => {
  let up = true;
  const h = cloudShield((url) => {
    if (!up) throw new TypeError('fetch failed');
    return new Response(url.endsWith('/v1/lists') ? JSON.stringify({ version: 'v1', ip: ['198.51.100.9'], dynamic_uas: ['sqlmap'] }) : '{}', { status: 200 });
  });
  try {
    await tickAsync();
    up = false;
    for (let i = 0; i < 3; i++) await h.s.refreshNow();
    assert.equal(h.s.stats().cloud.state, 'degraded');
    assert.ok(h.events.some((e) => e.type === 'cloud_degraded'), 'the app is told through its own callback, not only through the cloud');
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true);
    assert.equal(h.s.decideRequest({ path: '/api', clientIp: '203.0.113.1', headers: { 'user-agent': 'sqlmap/1.8' } })?.status, 403);
    assert.equal(h.s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' })?.status, 200);
    const n = h.calls.length;
    for (let i = 0; i < 50; i++) h.s.decideRequest({ path: '/.env', clientIp: `203.0.114.${i}` });
    await h.s.flushProbes();
    assert.equal(h.calls.length, n, 'no telemetry attempts pile up while the cloud is down');
    up = true;
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.s.stats().cloud.state, 'ok');
    assert.ok(h.events.some((e) => e.type === 'cloud_recovered'));
  } finally { h.restore(); }
});

test('probe flood cannot turn the SDK into a request cannon (events are coalesced and budgeted)', async () => {
  const h = cloudShield(() => new Response('{}', { status: 200 }));
  try {
    await tickAsync();
    await startupSent(h);
    const n0 = h.calls.length;
    for (let i = 0; i < 5000; i++) h.s.decideRequest({ path: '/.env', clientIp: `11.${(i >> 8) & 255}.${i & 255}.7` });
    for (let i = 0; i < 5000; i++) h.s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
    await tickAsync();
    const sent = h.calls.length - n0;
    assert.ok(sent <= 21, `expected at most the burst budget, got ${sent} outbound calls for 10,000 decoy hits`);
    assert.ok(h.s.stats().cloud.droppedEvents > 4000);
  } finally { h.restore(); }
});

test('stale lists expire instead of blocking forever; fresh update restores them', async () => {
  const h = cloudShield((url) => new Response(url.endsWith('/v1/lists') ? JSON.stringify({ version: 'v1', ip: ['198.51.100.9'] }) : '{}', { status: 200 }), { listsMaxStaleMs: 60_000 });
  try {
    await tickAsync();
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true);
    h.s._cloud.listsOk -= 120_000;
    h.s._cloud.nextRefresh = Infinity;
    h.s._tick();
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), false);
    assert.equal(h.s.stats().cloud.listsExpired, true);
    assert.ok(h.events.some((e) => e.type === 'lists_expired'));
    assert.equal(h.s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' })?.status, 200, 'built-in rules are unaffected');
    await h.s.refreshNow();
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true);
  } finally { h.restore(); }
});

test('response signature: verified when present, tampering rejected, requireSignedLists refuses unsigned updates', async () => {
  let tamper = false; let sign = true;
  const h = cloudShield((url, init) => {
    const body = JSON.stringify({ version: `v${Math.random()}`, ip: ['198.51.100.9'] });
    const headers = {};
    if (sign) {
      const mac = crypto.createHmac('sha256', 'shs_test').update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
      headers['x-shield-resp-sig'] = mac;
    }
    return new Response(tamper ? body.replace('198.51.100.9', '198.51.100.8') : body, { status: 200, headers });
  }, { sign: false });
  try {
    await tickAsync();
    assert.equal(h.s.stats().cloud.signedLists, true);
    assert.equal(h.s.blocked({ ip: '198.51.100.9' }), true);
    tamper = true;
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.blocked({ ip: '198.51.100.8' }), false, 'a tampered update is never applied');
    tamper = false; sign = false;
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.lastError, 'UNSIGNED_LISTS_REJECTED');
  } finally { h.restore(); }
});

test('auth failure (bad key or skewed clock) is surfaced once and keeps local rules', async () => {
  const h = cloudShield(() => new Response('{"error":"bad_signature"}', { status: 401, headers: { date: new Date(Date.now() - 900_000).toUTCString() } }));
  try {
    await tickAsync();
    const st = h.s.stats();
    assert.equal(st.cloud.state, 'auth_failed');
    assert.ok(Math.abs(st.cloud.clockSkewS - 900) < 5);
    assert.equal(h.s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' })?.status, 200);
  } finally { h.restore(); }
});

test('fingerprint: exact SDK version travels in the User-Agent, legacy family tag is unchanged', async () => {
  const h = cloudShield(() => new Response('{}', { status: 200 }));
  try {
    await tickAsync();
    assert.equal(VERSION, '6-oss');
    assert.match(SDK_VERSION, /^6\.\d+\.\d+$/);
    assert.equal(h.calls[0].init.headers['user-agent'], `redmeshield-node/6-oss sdk/${SDK_VERSION}`);
  } finally { h.restore(); }
});

test('stats(): self-measured overhead and observe summary', () => {
  const s = new Shield({ mode: 'observe', mirageMode: 'observe' });
  const mw = s.expressMiddleware();
  for (let i = 0; i < 4000; i++) mw({ method: 'GET', url: i % 100 === 0 ? '/.env' : '/api/x', headers: i % 200 === 0 ? { cookie: 'sid=1' } : {}, socket: { remoteAddress: `203.0.113.${i % 250}` } }, {}, () => {});
  const st = s.stats();
  assert.equal(st.requests, 4000);
  assert.ok(st.overhead.samples >= 100 && st.overhead.p50Us > 0 && st.overhead.p99Us >= st.overhead.p50Us);
  assert.ok(st.observe.wouldBlock >= 40);
  assert.ok(st.observe.topPaths.length >= 1 && st.observe.topPaths[0].n >= 1);
  assert.ok(st.observe.likelyLegitPct >= 0 && st.observe.likelyLegitPct <= 100);
  assert.equal(st.blocked, 0);
});

test('quarantine store: bounded, never wiped wholesale, per-/24 cap, monotonic expiry', () => {
  const s = new Shield({ quarantineTtlMs: 10_000 });
  for (let i = 0; i < 6000; i++) s._quarantineIp(`${20 + (i % 150)}.${(i >> 8) & 255}.${i & 255}.9`);
  assert.ok(s._quarantine.size <= 4097 && s._quarantine.size > 2000, `size ${s._quarantine.size}`);
  const t = new Shield();
  for (let i = 0; i < 200; i++) t._quarantineIp(`203.0.113.${i}`);
  assert.equal(t._quarantine.size, 64, 'one /24 can never be quarantined wholesale');
  const u = new Shield({ quarantineTtlMs: 10_000 });
  u._quarantineIp('203.0.113.10');
  u._quarantine.set('203.0.113.10', performance.now() - 1);
  assert.equal(u.blocked({ ip: '203.0.113.10' }), false);
  assert.equal(u._qSub.size, 0);
});

test('adversarial input stays linear (1 KB -> 1 MB)', () => {
  const s = new Shield();
  const mw = s.expressMiddleware();
  const shapes = {
    dots: (n) => `a@${'.'.repeat(n)}x`, spaces: (n) => `a@b.co${' '.repeat(n)}x`, ats: (n) => '@'.repeat(n), plus: (n) => `${'+'.repeat(n)}@gmail.com`,
    unicode: (n) => `a@${'．'.repeat(n)}`,
  };
  for (const [name, mk] of Object.entries(shapes)) {
    const t0 = performance.now();
    s.blocked({ email: mk(1_000_000) });
    canonicalEmail(mk(1_000_000));
    assert.ok(performance.now() - t0 < 100, `email shape ${name} took ${(performance.now() - t0).toFixed(1)}ms`);
  }
  const big = 1_000_000;
  const reqs = [
    { url: `/${'%2e'.repeat(big / 3)}` }, { url: `/x?${'a=1&'.repeat(big / 4)}` }, { url: '/x', headers: { 'user-agent': 'rms1_'.repeat(big / 5) } },
    { url: '/x', headers: { authorization: `Bearer ${'rms1_aaaaaaaa_'.repeat(big / 14)}` } }, { url: '/x', headers: { 'x-forwarded-for': '1.1.1.1,'.repeat(big / 8) } },
    { url: '/x', headers: { cookie: 'a=b; '.repeat(big / 5) } }, { url: `/${'A'.repeat(big)}/.env` },
  ];
  for (const [i, r] of reqs.entries()) {
    let passed = false;
    const t0 = performance.now();
    mw({ method: 'GET', headers: {}, socket: { remoteAddress: '203.0.113.9' }, ...r }, {}, () => { passed = true; });
    const ms = performance.now() - t0;
    assert.equal(passed, true, `request shape ${i}`);
    assert.ok(ms < 50, `request shape ${i} took ${ms.toFixed(1)}ms`);
  }
});

test('10,000 CIDRs + 50,000 addresses: lookup cost does not grow with list size', async () => {
  const s = new Shield();
  await withLists(s, {
    ip: Array.from({ length: 50000 }, (_, i) => `203.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`),
    cidr: Array.from({ length: 10000 }, (_, i) => `45.${(i >> 8) & 255}.${i & 255}.0/24`),
  });
  assert.equal(s.blocked({ ip: '45.3.7.200' }), true);
  assert.equal(s.blocked({ ip: '46.3.7.200' }), false);
  const t0 = performance.now();
  for (let i = 0; i < 20000; i++) s.blocked({ ip: `198.51.${i & 255}.${(i >> 8) & 255}` });
  const us = ((performance.now() - t0) * 1000) / 20000;
  assert.ok(us < 20, `lookup took ${us.toFixed(2)}us/op`);
});

test('telemetry never carries long path segments (reset tokens, ids) or secret-looking query keys', () => {
  const s = new Shield({});
  s.cloudEnabled = true;
  s._recordProbe('recon_404', 'GET', 'app.example.com', '/reset-password/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc/confirm', 'token=abc&page=2&api_key=x', 404, '203.0.113.9', 'UA');
  const item = [...s._pendingProbes.values()][0];
  assert.equal(item.path, '/reset-password/~52/confirm');
  assert.deepEqual(item.query_keys, ['page']);
  assert.ok(!JSON.stringify(item).includes('eyJ'));
});

test('only the shape of non-dictionary path segments and no bare query values leave the process', async () => {
  const sent = [];
  const h = cloudShield((url, init) => { if (/\/v1\/(probes|events)$/.test(url)) sent.push(JSON.parse(init.body)); return new Response(url.endsWith('/v1/lists') ? '{"version":"1","ip":["198.51.100.9"]}' : '{}', { status: 200 }); }, { isProtected: () => true });
  try {
    await tickAsync();
    const s = h.s;
    for (const [p, q] of [['/reset/AbCdEf0123456789xyzAbCdEf01234', ''], ['/verify', 'jane.doe@example.com'], ['/v', 'AbCdEf0123456789xyz'], ['/invite/ABCD-EFGH-JKLM', 'page=1'],
      ['/files/홍길동_주민등록등본.pdf', ''], ['/users/jane.doe@example.com/profile', ''], ['/wp-login.php', 'a=1'], ['/v/123456', '']]) {
      s._recordProbe('recon_404', 'GET', 'h.example', p, q, 404, '8.8.4.4', 'UA');
    }
    s.decideRequest({ path: '/account/reset/TOK64_abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv', clientIp: '198.51.100.9', req: {} });
    await s.flushProbes();
    await tickAsync();
    const all = JSON.stringify(sent);
    for (const leak of ['AbCdEf', 'jane', 'example.com', 'ABCD', '홍길동', '123456', 'TOK64', 'abcdefghij']) assert.ok(!all.includes(leak), `leaked: ${leak}`);
    const paths = sent.flatMap((b) => (b.items || [b]).map((it) => it.path ?? it.detail?.path));
    assert.ok(paths.includes('/wp-login.php'), 'attack-dictionary paths stay readable');
    assert.ok(paths.includes('/reset/~30') && paths.includes('/invite/~14') && paths.includes('/~7/~5/~64'));
    assert.deepEqual(sent.flatMap((b) => (b.items || []).map((it) => it.query_keys)).filter((k) => k.length), [['page'], ['a']]);
  } finally { h.restore(); }
});

test('percent-encoded and absolute-form decoy paths are seen as the path they are', () => {
  for (const url of ['/%2eenv', '/.git%2fconfig', '/.en%76', 'http://app.example.com/.env', '/%2Eenv?x=1']) {
    const mw = new Shield({}).expressMiddleware();
    const res = { statusCode: 0, setHeader() {}, end() {}, on() {} };
    let passed = false;
    mw({ method: 'GET', url, headers: {}, socket: { remoteAddress: '203.0.113.10' } }, res, () => { passed = true; });
    assert.equal(res.statusCode, 200, url);
    assert.equal(passed, false);
  }
  const mw = new Shield({}).expressMiddleware();
  let passed = false;
  mw({ method: 'GET', url: '/%E0%A4%A/%zz', headers: {}, socket: { remoteAddress: '203.0.113.10' } }, {}, () => { passed = true; });
  assert.equal(passed, true, 'a malformed escape never throws');
});

test('the single-proxy advice cannot be induced on a CDN-fronted site and names its precondition', () => {
  const run = (prep, opts = {}) => {
    const logs = [];
    const s = new Shield({ onEvent: (e) => { if (e.type === 'log') logs.push(e); }, ...opts });
    prep(s);
    return { s, codes: logs.map((e) => e.code), logs };
  };
  const single = (s, n, mk = (i) => `198.51.${i >> 8}.${i & 255}`, extra = {}) => { for (let i = 0; i < n; i++) s.resolveClient('10.0.0.7', { 'x-forwarded-for': mk(i), ...extra }); };
  const age = (s) => { s._obs.first -= 601_000; };
  // genuine single proxy: many clients, over ten minutes, never a chain, never a CDN header
  let r = run((s) => { single(s, 300); age(s); single(s, 800); });
  assert.ok(r.codes.includes('proxy_hint'));
  assert.match(r.logs.find((e) => e.code === 'proxy_hint').message, /ONLY IF no CDN or other proxy/);
  assert.equal(r.s.stats().clientIp.explicit, false, 'advice only, never applied');
  // CDN -> LB site, 20 requests through the CDN, then 500+ straight to the origin from one address
  r = run((s) => { for (let i = 0; i < 20; i++) s.resolveClient('10.0.0.5', { 'x-forwarded-for': `192.0.2.${i}, 198.51.100.7` }); single(s, 300, () => '203.0.113.66'); age(s); single(s, 2000, () => '203.0.113.66'); });
  assert.equal(r.codes.includes('proxy_hint'), false, 'one chained request ever is enough to withhold the advice');
  // one address only (no diversity), or too early
  r = run((s) => { single(s, 300, () => '203.0.113.66'); age(s); single(s, 2000, () => '203.0.113.66'); });
  assert.equal(r.codes.includes('proxy_hint'), false);
  r = run((s) => { single(s, 3000); });
  assert.equal(r.codes.includes('proxy_hint'), false, 'not before ten minutes of observation');
  // a CDN marker header seen even once: no HOPS=1 advice, CDN guidance instead
  r = run((s) => { single(s, 1, undefined, { 'cf-ray': '8a1b2c3d4e5f-ICN' }); single(s, 300); age(s); single(s, 800); });
  assert.equal(r.codes.includes('proxy_hint'), false);
  assert.ok(r.codes.includes('cdn_hint'));
  // declared topology: silent
  r = run((s) => { single(s, 300); single(s, 800); }, { trustProxyHops: 1 });
  assert.equal(r.codes.includes('proxy_hint'), false);
});

test('risky settings given in code are called out once at start', () => {
  const codes = (opts) => { const l = []; new Shield({ seed: 'unit-test-seed-0123456789', onEvent: (e) => { if (e.type === 'log') l.push(e.code); }, ...opts }); return l; };
  assert.ok(codes({ clientIpHeader: 'cf-connecting-ip' }).includes('header_no_ranges'));
  assert.ok(codes({ clientIpHeader: 'x-real-ip', trustedProxies: ['private'] }).includes('header_no_ranges'));
  assert.equal(codes({ clientIpHeader: 'cf-connecting-ip', trustedProxies: ['private', '104.16.0.0/13'] }).includes('header_no_ranges'), false);
  assert.ok(codes({ trustProxyHops: 2 }).includes('hops_multi'));
  assert.equal(codes({ trustProxyHops: 1 }).length, 0);
  assert.equal(codes({}).length, 0);
});

test('telemetryPaths: "shape" sends no path words at all', () => {
  const s = new Shield({ telemetryPaths: 'shape' });
  s.cloudEnabled = true;
  s._recordProbe('recon_404', 'GET', 'h', '/u/johnsmith/orders', 'a=1', 404, '8.8.4.4', 'UA');
  assert.equal([...s._pendingProbes.values()][0].path, '/~1/~9/~6');
});

test('a 200 response with a broken body is a failure that gets announced', async () => {
  let broken = false;
  const h = cloudShield(() => new Response(broken ? '{"version":' : '{"version":"1"}', { status: 200 }));
  try {
    await tickAsync();
    broken = true; h.s._etag = '';
    for (let i = 0; i < 3; i++) await h.s.refreshNow();
    assert.equal(h.s.stats().cloud.state, 'degraded');
  } finally { h.restore(); }
});

test('a throwing isProtected hook protects the caller and is reported (enforcement never goes dark silently)', () => {
  const logs = [];
  const s = new Shield({ isProtected: () => { throw new Error('boom'); }, onEvent: (e) => logs.push(e) });
  const mw = s.expressMiddleware();
  let passed = false;
  mw({ method: 'GET', url: '/.env', headers: {}, socket: { remoteAddress: '203.0.113.10' } }, {}, () => { passed = true; });
  assert.equal(passed, true);
  assert.ok(logs.some((e) => e.type === 'log' && e.code === 'hook_error'));
  assert.ok(s.stats().warnings.includes('hook_error'));
});

test('edge-runtime stand-in: same export names as the engine, one clear line, every request passes', async () => {
  const real = await import('../node/redme-shield.mjs');
  const errs = [];
  const orig = console.error;
  console.error = (m) => errs.push(String(m));
  let stub;
  try {
    stub = await import('../node/redme-shield.edge.mjs');
    for (const name of Object.keys(real)) assert.ok(name in stub, `stand-in lacks export ${name}`);
    assert.equal(real.UNSUPPORTED_RUNTIME, false);
    assert.equal(stub.UNSUPPORTED_RUNTIME, true);
    assert.equal(stub.SDK_VERSION, real.SDK_VERSION);
    const mw = stub.redmeShield();
    stub.redmeShield();
    let passed = 0;
    mw({ url: '/.env', headers: {} }, {}, () => { passed++; });
    assert.equal(passed, 1);
    assert.equal(mw.shield.decideRequest({ path: '/.env' }), null);
    assert.equal(mw.shield.stats().unsupportedRuntime, true);
  } finally { console.error = orig; }
  assert.equal(errs.length, 1, 'said exactly once');
  assert.match(errs[0], /NOT ACTIVE/);
  assert.match(errs[0], /!{50}/, 'outside production the notice is made hard to miss');
  assert.match(fs.readFileSync(new URL('../node/redme-shield.d.ts', import.meta.url), 'utf8'), /export const UNSUPPORTED_RUNTIME: boolean/);
  const src = fs.readFileSync(new URL('../node/redme-shield.edge.mjs', import.meta.url), 'utf8');
  assert.ok(!/from 'node:|require\(/.test(src), 'the stand-in must not import Node.js built-ins');
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.exports['.']['edge-light'], './node/redme-shield.edge.mjs');
});

// ---- SBOM review (integrated collection code) ---------------------------------------------------------------------

const tmpProject = (files) => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'rms-sbom-'));
  for (const [f, c] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true }); fs.writeFileSync(path.join(d, f), c); }
  return d;
};

test('SBOM: versions that are URLs, git specs with credentials or contain control characters are never reported', async () => {
  const d = tmpProject({
    'package.json': JSON.stringify({ name: 'c', dependencies: { 'ok-pkg': '1.2.3', '@acme/internal': '2.0.0', 'tok-direct': 'https://u:SECRETTOKEN@host/p.tgz' } }),
    'package-lock.json': JSON.stringify({ lockfileVersion: 1, dependencies: {
      'url-dep': { version: 'https://u:SECRETTOKEN@host/p.tgz' }, 'git-dep': { version: 'git+ssh://git@github.com/a/b.git#abc' }, ctl: { version: '1.0.0\u0000\n<x>' },
      fine: { version: '3.1.4-beta.1+build.5' }, spaced: { version: '1.0.0 || 2.0.0' } } }),
    'node_modules/tok-direct/package.json': JSON.stringify({ name: 'tok-direct', version: 'file:../SECRETTOKEN' }),
  });
  try {
    for (const out of [collectRuntimeSbom(d), await collectRuntimeSbomAsync(d)]) {
      assert.deepEqual(out.packages.map((p) => `${p.name}@${p.version}`), ['@acme/internal@2.0.0', 'fine@3.1.4-beta.1+build.5', 'ok-pkg@1.2.3']);
      assert.ok(!JSON.stringify(out).includes('SECRETTOKEN'));
      assert.ok(!JSON.stringify(out).includes(d), 'no local path leaves the process');
    }
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('SBOM: the non-blocking collector never stalls the event loop on a 4 MB lockfile, symlink loop, or unreadable tree', async () => {
  const pk = {};
  for (let j = 0; j < 26000; j++) pk[`node_modules/pkg-${j}`] = { version: `1.${j % 50}.${j % 7}`, resolved: `https://registry.npmjs.org/pkg-${j}/-/pkg-${j}-1.0.0.tgz`, integrity: `sha512-${'A'.repeat(60)}` };
  const d = tmpProject({ 'package.json': JSON.stringify({ name: 'a', dependencies: { 'pkg-1': '^1.0.0' } }), 'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: pk }) });
  for (let i = 0; i < 400; i++) { fs.mkdirSync(path.join(d, 'node_modules', `pkg-${i}`), { recursive: true }); fs.writeFileSync(path.join(d, 'node_modules', `pkg-${i}`, 'package.json'), `{"name":"pkg-${i}","version":"1.0.${i}"}`); }
  fs.symlinkSync(path.join(d, 'node_modules'), path.join(d, 'node_modules', 'loop'));
  fs.symlinkSync('/etc/hosts', path.join(d, 'node_modules', 'pkg-0', 'package.json.lnk'));
  try {
    assert.ok(fs.statSync(path.join(d, 'package-lock.json')).size > 3_000_000);
    // What would stall the event loop is work done in one go: reading a large file as JSON, or many files between
    // two turns of the loop. Both are counted here, turn by turn, without asking a clock, so the result is the same
    // on a busy machine. A turn is counted by a setImmediate callback that keeps itself going while the inventory
    // is read; JSON.parse is watched for the size of what it is given and for how often it runs within one turn.
    let turns = 0; let inTurn = 0; let mostInTurn = 0; let largest = 0; let reading = true;
    const spin = () => { turns++; inTurn = 0; if (reading) setImmediate(spin); };
    const parse = JSON.parse;
    JSON.parse = function counted(text, ...rest) { largest = Math.max(largest, String(text).length); mostInTurn = Math.max(mostInTurn, ++inTurn); return parse.call(this, text, ...rest); };
    let out;
    try {
      setImmediate(spin);
      out = await collectRuntimeSbomAsync(d);
    } finally { JSON.parse = parse; reading = false; }
    assert.ok(out.packages.length >= 300 && out.packages.length <= 600);
    assert.ok(largest > 0 && largest <= 1024 * 1024, `a file of ${largest} characters was read as JSON in one go`);
    assert.ok(turns >= 400, `the event loop turned only ${turns} time(s) while 400 package folders were read`);
    assert.ok(mostInTurn <= 4, `${mostInTurn} files were read as JSON within one turn of the event loop`);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
  for (const bad of ['/nonexistent/dir/x', os.tmpdir()]) {
    const o = await collectRuntimeSbomAsync(bad);
    assert.ok(Array.isArray(o.packages), 'missing or foreign directories fail open');
  }
  const broken = tmpProject({ 'package.json': '{"name":', 'package-lock.json': '['.repeat(200000) });
  try { assert.deepEqual((await collectRuntimeSbomAsync(broken)).packages, []); assert.deepEqual(collectRuntimeSbom(broken).packages, []); } finally { fs.rmSync(broken, { recursive: true, force: true }); }
});

test('CLI scan: hostile lockfiles and manifests are parsed in linear time; real ones still parse', () => {
  const k = 512 * 1024;
  const hostile = {
    'uv.lock': `[[package]]\n${'\n'.repeat(k)}`, 'poetry.lock': `[[package]]\n${' \n'.repeat(k / 2)}`, 'Cargo.lock': `[[package]]\n${'\n'.repeat(k)}`,
    'pyproject.toml': '"a['.repeat(k / 6), 'requirements.txt': 'a['.repeat(k / 4), 'go.mod': `module x\n${'a.b/'.repeat(k / 8)}`,
    Dockerfile: `FROM x\nRUN a ${'\\ '.repeat(k / 8)}\n${`CMD ${'setpriv '.repeat(1000)}\n`.repeat(20)}`,
  };
  for (const [f, c] of Object.entries(hostile)) {
    const d = tmpProject({ [f]: c });
    try {
      const t0 = performance.now();
      scanProjectSbom(d);
      const ms = performance.now() - t0;
      assert.ok(ms < 400, `${f}: ${ms.toFixed(0)} ms`);
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  }
  const d = tmpProject({
    'uv.lock': 'version = 1\n\n[[package]]\nname = "fastapi"\nversion = "0.115.0"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "Pydantic_Core"\nversion = "2.23.4"\n\n[metadata]\nname = "not-a-package"\nversion = "9.9.9"\n',
    'Cargo.lock': '[[package]]\nname = "serde"\nversion = "1.0.210"\ndependencies = [\n "serde_derive",\n]\n',
    'pyproject.toml': '[project]\ndependencies = ["uvicorn[standard]>=0.30.0", "httpx==0.27.2"]\n',
    'go.mod': 'module example.com/x\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.1.0 // indirect\n)\n',
  });
  try {
    const got = scanProjectSbom(d).packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`).sort();
    assert.deepEqual(got, ['Go:github.com/go-chi/chi/v5@5.1.0', 'PyPI:fastapi@0.115.0', 'PyPI:httpx@0.27.2', 'PyPI:pydantic-core@2.23.4', 'PyPI:uvicorn@0.30.0', 'crates.io:serde@1.0.210']);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

// ---- effectiveness review (R1-R13) -------------------------------------------------------------------------------

test('shared vectors: seeded canaries and decoy bodies are byte-identical in every engine', () => {
  const sv = V.seeded;
  const s = new Shield({ seed: sv.seed });
  assert.equal(s._pfx, sv.prefix);
  for (const c of sv.cases) {
    // One instance per case: the IPv6 cases lie in one /64, which is quarantined as a whole after the first of them.
    const d = new Shield({ seed: sv.seed }).decideRequest({ path: c.path, clientIp: c.ip });
    assert.equal(crypto.createHash('sha256').update(d.body).digest('hex'), c.body_sha256, c.path);
    assert.equal(d.contentType, c.content_type);
    assert.equal(d.headers.ETag, c.etag);
    assert.equal(d.headers['Last-Modified'], c.last_modified);
  }
  assert.equal(s.mintCanary('203.0.113.10', 'env'), sv.mint_env_203_0_113_10);
});

test('R5: with a seed a canary survives restarts and is recognised by every worker; without one it is not', () => {
  const a = new Shield({ seed: 'the-same-seed-on-every-instance-01' });
  const tok = TOKEN_RX.exec(a.decideRequest({ path: '/.env', clientIp: '203.0.113.10' }).body)[0];
  const workers = Array.from({ length: 4 }, () => new Shield({ seed: 'the-same-seed-on-every-instance-01' }));
  for (const w of workers) assert.equal(w.decideRequest({ path: '/api', clientIp: '198.51.100.9', headers: { authorization: `Bearer ${tok}` } })?.status, 403);
  assert.equal(new Shield({ seed: 'another-installation-seed-000000' }).verifyCanary(tok), false, 'another installation does not share prefix or key');
  assert.notEqual(new Shield({ seed: 'another-installation-seed-000000' })._pfx + new Shield({ seed: 'a-third-installation-seed-1111111' })._pfx, a._pfx + a._pfx);
  const u1 = new Shield({});
  const u2 = new Shield({});
  assert.equal(u2.verifyCanary(u1.mintCanary('203.0.113.10')), false, 'unseeded processes do not share a key');
  const warn = [];
  new Shield({ onEvent: (e) => warn.push(e.code) });
  assert.ok(warn.includes('no_seed'));
  const st = JSON.stringify(a.stats());
  assert.ok(!st.includes('the-same-seed'), 'the seed never appears in stats()');
  assert.equal(a.stats().canary.seeded, true);
  // requester-specific, stable, and without a timestamp
  const t1 = a.mintCanary('203.0.113.10', '/.env');
  assert.equal(a.mintCanary('203.0.113.10', '/.env'), t1);
  assert.notEqual(a.mintCanary('203.0.113.11', '/.env'), t1);
});

test('R2: a decoy is served like a static file (validators, conditional request, HEAD) and a refusal like a stock 403', () => {
  const s = new Shield({ seed: 'unit-test-seed-0123456789' });
  const mw = s.expressMiddleware();
  const run = (req) => { const res = { statusCode: 0, hdr: {}, body: undefined, setHeader(k, v) { this.hdr[k.toLowerCase()] = v; }, end(b) { this.body = b; }, on() {} }; mw({ method: 'GET', headers: {}, socket: { remoteAddress: '203.0.113.10' }, ...req }, res, () => {}); return res; };
  const first = run({ url: '/.env' });
  assert.deepEqual(Object.keys(first.hdr).sort(), ['cache-control', 'content-type', 'etag', 'last-modified', 'x-robots-tag']);
  const t = new Shield({ seed: 'unit-test-seed-0123456789' }).expressMiddleware();
  const res2 = { statusCode: 0, hdr: {}, setHeader(k, v) { this.hdr[k.toLowerCase()] = v; }, end(b) { this.body = b; }, on() {} };
  t({ method: 'GET', url: '/.env', headers: { 'if-none-match': first.hdr.etag }, socket: { remoteAddress: '203.0.113.10' } }, res2, () => {});
  assert.equal(res2.statusCode, 304);
  assert.equal(res2.hdr.etag, first.hdr.etag, 'same validator on another instance with the same seed');
  const refused = run({ url: '/api' });
  assert.equal(refused.statusCode, 403);
  assert.deepEqual(Object.keys(refused.hdr).sort(), ['cache-control', 'content-type']);
});

test('R3: the operator sees what happened — bounded events, recent detections, one summary line', () => {
  const events = []; const lines = [];
  delete process.env.REDME_SHIELD_QUIET;
  let s;
  try { s = new Shield({ seed: 'unit-test-seed-0123456789', onEvent: (e) => events.push(e), logger: (lvl, msg, meta) => lines.push([meta.code, msg]) }); } finally { process.env.REDME_SHIELD_QUIET = '1'; }
  s.decideRequest({ path: '/.env', clientIp: '203.0.113.10', headers: { 'user-agent': 'curl/8' } });
  for (let i = 0; i < 500; i++) s.decideRequest({ path: `/probe-${i}`, clientIp: '203.0.113.10' });
  for (let i = 0; i < 200; i++) s.decideRequest({ path: '/.env', clientIp: `198.51.${i}.7` });
  // After that flood, a canary replayed in a credential header still reaches the operator (budget of its own).
  s.decideRequest({ path: '/api', clientIp: '192.0.2.77', headers: { authorization: `Bearer ${s.mintCanary('203.0.113.10', 'env')}` } });
  const types = events.map((e) => e.type);
  assert.ok(types.includes('decoy_hit') && types.includes('quarantine'));
  assert.ok(types.includes('canary_trip'), 'a flood of cheaper events does not hide a canary replay');
  assert.ok(events.filter((e) => e.type !== 'log').length <= 52, 'callbacks are budgeted');
  assert.ok(s.stats().suppressedEvents > 300);
  const st = s.stats();
  assert.equal(st.recent.length, 20);
  assert.ok(st.recent.every((r) => r.at && r.type && r.ip && r.path));
  s._flushSummary();
  const sum = lines.find(([c]) => c === 'summary');
  assert.match(sum[1], /last minute: 202 address\(es\) quarantined \(203\.0\.113\.10, .*…\), 201 decoy hit\(s\), 1 canary replay\(s\), 500 request\(s\) refused/);
  s.close();
  const m = new Shield({ seed: 'unit-test-seed-0123456789', maskIps: true });
  m.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
  assert.equal(m.stats().recent[0].ip, '203.0.113.x');
  m.close();
  // observe summary is not buried by follow-up requests of an already detected client
  const o = new Shield({ mode: 'observe', mirageMode: 'observe' });
  o.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
  for (let i = 0; i < 300; i++) o.decideRequest({ path: `/noise-${i}.tar.bz2`, clientIp: '203.0.113.10' });
  assert.deepEqual(o.stats().observe.topPaths.map((p) => p.path), ['/.env']);
  o.close();
});

test('R7: a 404/401 burst from one address is reported, and quarantined only when the operator opts in', () => {
  const mk = (opts) => { const ev = []; const s = new Shield({ seed: 'unit-test-seed-0123456789', onEvent: (e) => ev.push(e.type), ...opts }); return { s, ev, mw: s.expressMiddleware() }; };
  const hit = (mw, ip, status) => { let fin; let passed = false; const res = { statusCode: 0, setHeader() {}, end() {}, on(e, f) { fin = f; } }; mw({ method: 'GET', url: '/nope', headers: {}, socket: { remoteAddress: ip } }, res, () => { passed = true; }); if (passed) { res.statusCode = status; fin?.(); } return passed; };
  let { s, ev, mw } = mk({});
  for (let i = 0; i < 300; i++) assert.equal(hit(mw, '203.0.113.10', 404), true, 'observe: never refused');
  for (let i = 0; i < 300; i++) hit(mw, '203.0.113.11', 200);
  assert.equal(ev.filter((e) => e === 'burst').length, 1);
  assert.equal(s.stats().bursts, 1);
  s.close();
  ({ s, ev, mw } = mk({ burst: 'quarantine', burstThreshold: 50 }));
  let passedN = 0;
  for (let i = 0; i < 200; i++) if (hit(mw, '203.0.113.10', i % 2 ? 401 : 404)) passedN++;
  assert.equal(passedN, 50);
  assert.equal(hit(mw, '203.0.113.12', 404), true);
  s.close();
  ({ s, ev, mw } = mk({ burst: 'off' }));
  for (let i = 0; i < 300; i++) hit(mw, '203.0.113.10', 404);
  assert.equal(s.stats().bursts, 0);
  s.close();
});

test('R13 (opt-in): escalating quarantine starts short', () => {
  const s = new Shield({ seed: 'unit-test-seed-0123456789', quarantineEscalate: true });
  s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
  const left = s._quarantine.get('203.0.113.10') - performance.now();
  assert.ok(left > 100_000 && left <= 120_000, `first offence about two minutes, got ${left}`);
  s._quarantine.delete('203.0.113.10'); s._qSub.clear();
  s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
  const left2 = s._quarantine.get('203.0.113.10') - performance.now();
  assert.ok(left2 > 500_000 && left2 <= 600_000);
  s.close();
});

test('R3: a scan with a scanner User-Agent cannot starve the events that matter', () => {
  const ev = [];
  const s = new Shield({ seed: 'unit-test-seed-0123456789', onEvent: (e) => ev.push(e.type) });
  const h = { 'user-agent': 'feroxbuster/2.10.4' };
  for (let i = 0; i < 400; i++) s.decideRequest({ path: `/dir-${i}`, clientIp: '203.0.113.10', headers: h });
  s.decideRequest({ path: '/wp-config.php', clientIp: '203.0.113.10', headers: h });
  assert.equal(ev.filter((t) => t === 'scanner_ua').length, 1);
  assert.ok(ev.includes('decoy_hit') && ev.includes('quarantine'));
  assert.equal(s.stats().scannerUa, 401);
  s.close();
});

test('C2: the summary line counts what it names, and observe mode says "would have been"', () => {
  const lines = [];
  delete process.env.REDME_SHIELD_QUIET;
  let s;
  try { s = new Shield({ seed: 'unit-test-seed-0123456789', mode: 'observe', mirageMode: 'observe', logger: (lvl, msg, meta) => { if (meta.code === 'summary') lines.push(msg); } }); } finally { process.env.REDME_SHIELD_QUIET = '1'; }
  for (let i = 0; i < 40; i++) s.decideRequest({ path: `/dir-${i}`, clientIp: i < 30 ? '203.0.113.10' : '203.0.113.11', headers: { 'user-agent': 'feroxbuster/2.10.4' } });
  s.decideRequest({ path: '/.env', clientIp: '203.0.113.12' });
  s._flushSummary();
  s.close();
  assert.match(lines[0], /40 request\(s\) with a scanner User-Agent \(2 address\(es\) first seen this minute\)/);
  assert.match(lines[0], /1 address\(es\) would have been quarantined/);
  assert.match(lines[0], /observe mode: nothing was refused/);
});

test('loopback and private clients are not reported to the cloud; rules the engine does not apply are an info line, not a warning', async () => {
  const h = cloudShield((url) => new Response(url.endsWith('/v1/lists') ? JSON.stringify({ version: 'v1', cidr: ['198.51.0.0/16', '10.0.0.0/8', '203.0.113.0/24'], dynamic_uas: ['mozilla/5.0'] }) : '{}', { status: 200 }));
  try {
    await tickAsync();
    const note = h.events.filter((e) => e.type === 'log' && e.code === 'rules_rejected');
    assert.equal(note.length, 1);
    assert.equal(note[0].level, 'info');
    assert.match(note[0].message, /^3 rule\(s\) from the cloud were not applied locally: 2 address range\(s\) broader than \/20 \(IPv4\) or \/48 \(IPv6\) or covering private addresses, 1 path or User-Agent rule\(s\) broad enough to match ordinary traffic\./);
    assert.ok(!h.s.stats().warnings.includes('rules_rejected'), 'not listed as a warning');
    assert.equal(h.s.stats().cloud.rejectedRules, 3);
    await startupSent(h);
    const before = h.calls.length;
    for (const ip of ['127.0.0.1', '10.1.2.3', '192.168.0.5', '172.16.9.9', '169.254.1.1', '::1', 'fd00::7']) {
      assert.equal(h.s.decideRequest({ path: '/.env', clientIp: ip })?.status, 200, 'a local client still gets the decoy');
    }
    await h.s.flushProbes();
    await tickAsync();
    assert.equal(h.calls.length, before, 'nothing about local clients leaves the process');
    h.s.decideRequest({ path: '/.env', clientIp: '8.8.4.4' });
    await h.s.flushProbes();
    await tickAsync();
    const sent = h.calls.slice(before).map((c) => `${c.url} ${c.init.body}`).join('\n');
    assert.match(sent, /\/v1\/probes .*"ip":"8\.8\.4\.4"/);
    assert.match(sent, /\/v1\/events .*"ip":"8\.8\.4\.4"/);
    assert.ok(!/127\.0\.0\.1|10\.1\.2\.3|192\.168|172\.16|169\.254|fd00/.test(sent));
  } finally { h.restore(); }
});

// ---- 6.4.2 ---------------------------------------------------------------------------------------------------------

const SEED_642 = 'unit-test-seed-0123456789';
const expireAll = (s) => { for (const k of [...s._quarantine.keys()]) s._quarantine.set(k, performance.now() - 1); };

test('IPv6: a quarantine names the /64 of a global unicast address, and the client address is what gets reported', () => {
  const ev = [];
  const s = new Shield({ seed: SEED_642, onEvent: (e) => ev.push(e) });
  const ask = (ip, path = '/account') => s.decideRequest({ path, clientIp: ip });
  assert.equal(ask('2001:db8:1:2::1', '/.env').status, 200);
  let refused = 0;
  for (let i = 2; i <= 200; i++) if (ask(`2001:db8:1:2:${i.toString(16)}:0:${(i * 7).toString(16)}:1`, i % 2 ? '/.env' : '/account')?.status === 403) refused++;
  assert.equal(refused, 199, 'every later request from any address of that /64 is refused');
  assert.deepEqual([...s._quarantine.keys()], ['2001:db8:1:2::/64']);
  assert.equal(ask('2001:0DB8:1:2:0:0:0:9').status, 403, 'however the address is spelled');
  assert.equal(s.blocked({ ip: '2001:db8:1:2:ffff::7' }), true);
  assert.equal(ask('2001:db8:1:3::1'), null, 'another /64 is not touched');
  assert.equal(s.blocked({ ip: '2001:db8:1:3::1' }), false);
  // Events and the ring of recent detections name the client address, not the network.
  assert.equal(ev.find((e) => e.type === 'quarantine').ip, '2001:db8:1:2::1');
  assert.ok(s.stats().recent.every((r) => !String(r.ip).includes('/')));
  // IPv4 is named by the address, as before.
  assert.equal(ask('203.0.113.10', '/.env').status, 200);
  assert.equal(ask('203.0.113.10').status, 403);
  assert.equal(ask('203.0.113.11'), null);
  assert.ok(s._quarantine.has('203.0.113.10'));
});

test('IPv6: at most 64 quarantined /64s in one /48', () => {
  const s = new Shield({ seed: SEED_642 });
  const ask = (ip, path = '/account') => s.decideRequest({ path, clientIp: ip });
  for (let i = 0; i < 64; i++) {
    assert.equal(ask(`2001:db8:7:${i.toString(16)}::1`, '/.env').status, 200);
    assert.equal(ask(`2001:db8:7:${i.toString(16)}::2`).status, 403, `/64 number ${i + 1}`);
  }
  assert.equal(ask('2001:db8:7:40::1', '/.env').status, 200, 'the decoy is still served');
  assert.equal(ask('2001:db8:7:40::1'), null, 'the 65th /64 of the /48 is not quarantined');
  assert.equal(s._quarantine.size, 64);
  assert.equal(ask('2001:db8:8::1', '/.env').status, 200);
  assert.equal(ask('2001:db8:8::2').status, 403, 'a /64 of another /48 is');
});

test('IPv6: NAT64 and Teredo addresses are quarantined one by one; private and link-local ones never', () => {
  const s = new Shield({ seed: SEED_642 });
  const ask = (ip, path = '/account') => s.decideRequest({ path, clientIp: ip });
  for (const [hit, other] of [['64:ff9b::c633:6407', '64:ff9b::c633:6408'], ['2001:0:4136:e378:8000:63bf:3fff:fdd2', '2001:0:4136:e378:8000:63bf:3fff:fdd3'], ['2001::1', '2001::2']]) {
    assert.equal(ask(hit, '/.env').status, 200);
    assert.equal(ask(hit).status, 403, hit);
    assert.equal(ask(other), null, `${other} is another client`);
  }
  assert.ok([...s._quarantine.keys()].every((k) => !k.includes('/')));
  const before = s._quarantine.size;
  for (const ip of ['fd00::1', 'fd12:3456:789a:1::5', 'fe80::1', '::1', '10.1.2.3']) {
    assert.equal(ask(ip, '/.env').status, 200);
    assert.equal(ask(ip), null, `${ip} is never quarantined`);
  }
  assert.equal(s._quarantine.size, before);
  // 2001:db8::/32 is not Teredo.
  assert.equal(ask('2001:db8::1', '/.env').status, 200);
  assert.equal(ask('2001:db8::ffff').status, 403);
});

test('IPv6: lifting the quarantine of one address lifts that of its /64; quarantine by address + forwarded client names both by /64', async () => {
  const A = '2001:db8:5:6::10';
  const s = new Shield({
    seed: SEED_642, crawlerDns: true,
    crawlerDnsResolver: { reverse: async (ip) => { if (ip !== A) throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); return ['crawl-a.web.naver.com.']; }, resolve: async () => [A] },
  });
  const ask = (ip, path = '/account') => s.decideRequest({ path, clientIp: ip });
  assert.equal(ask('2001:db8:5:6::99', '/.env').status, 200);
  assert.equal(ask(A).status, 403);
  assert.equal(await s.verifyCrawler(A), 'naver');
  assert.equal(s._quarantine.size, 0);
  // Scoped: an undeclared proxy at one address, the forwarded client rotating inside one /64.
  const t = new Shield({ seed: SEED_642 });
  const via = (claim, path = '/account') => t.decideRequest({ path, clientIp: '198.51.100.7', clientScope: claim });
  assert.equal(via('2001:db8:9:9::1', '/.env').status, 200);
  assert.equal(via('2001:db8:9:9:1:2:3:4').status, 403);
  assert.equal(via('2001:db8:9:a::1'), null);
  assert.equal(t.decideRequest({ path: '/account', clientIp: '198.51.100.7' }), null, 'the shared address itself is not quarantined');
});

test('the count of quarantines in a /24 (or /48) holds live quarantines only', () => {
  for (const [name, addr, sub] of [['IPv4 /24', (i) => `203.0.113.${i + 1}`, '203.0.113.'], ['IPv6 /48', (i) => `2001:db8:77:${(i + 1).toString(16)}::1`, '20010db80077/48']]) {
    const s = new Shield({ seed: SEED_642 });
    const ask = (ip, path = '/account') => s.decideRequest({ path, clientIp: ip });
    for (let i = 0; i < 64; i++) assert.equal(s._quarantineIp(addr(i)), true);
    assert.equal(s._qSub.get(sub), 64, name);
    // Control: while the 64 are live, the 65th is not quarantined.
    assert.equal(ask(addr(100), '/.env').status, 200);
    assert.equal(ask(addr(100)), null, `${name}: 65th while 64 are live`);
    // The quarantines run out. None of those addresses comes back.
    expireAll(s);
    // Expired entries are dropped at most once a second; between two sweeps the cap refuses as before.
    assert.equal(s._quarantineIp(addr(101)), false, `${name}: no second sweep within a second`);
    s._qSwept -= 1001;
    assert.equal(ask(addr(102), '/.env').status, 200);
    assert.equal(ask(addr(102)).status, 403, `${name}: a new address is quarantined once the old quarantines have run out`);
    assert.equal(s._qSub.get(sub), 1, `${name}: the count is that of live quarantines`);
    assert.equal(s._quarantine.size, 1);
    // A canary in a credential header is subject to the same count.
    const tok = s.mintCanary(addr(0));
    for (let i = 0; i < 63; i++) s._quarantineIp(addr(i));
    expireAll(s);
    s._qSwept -= 1001;
    assert.equal(s.decideRequest({ path: '/api', clientIp: addr(120), headers: { authorization: `Bearer ${tok}` } }).status, 403);
    assert.equal(ask(addr(120)).status, 403, `${name}: quarantined for the replayed canary`);
  }
});

test('allowPaths never exempts a path that is too long, holds a control character, or a dot segment before a semicolon', () => {
  const s = new Shield({ seed: SEED_642, allowPaths: ['/health'] });
  const IP = '203.0.113.10';
  assert.equal(s.decideRequest({ path: '/.env', clientIp: IP }).status, 200);
  const ask = (path) => s.decideRequest({ path, clientIp: IP });
  for (const p of ['/health', '/health/ok', '/health/a;b', '/health/a;b/c;d=1', '/health/x.y/..z', '/health/%41%20b']) assert.equal(ask(p), null, `${JSON.stringify(p)} stays exempt`);
  const bad = [
    `/health/${'a'.repeat(2100)}/../../admin`, `/health/${'a'.repeat(2100)}`, `/health/${'%61'.repeat(700)}`,
    '/health/..;/admin', '/health/.;x/admin', '/health/..;a=b/admin', '/health/x/.;', '/health/..;',
    '/health/..\u0000/admin', '/health/a\tb', '/health/a\r\nb', '/health/a\u007fb', '/health/\u001f',
    '/health/..%00/admin', '/health/%09', '/health/%0a', '/health/%0D', '/health/%1f', '/health/%1F', '/health/%7f', '/health/%7F',
    '/health/%2e%2e;/admin', '/health/%2E;/admin',
  ];
  for (const p of bad) assert.equal(ask(p)?.status, 403, `${JSON.stringify(p.slice(0, 40))} is not exempt`);
  // Through the middleware (it decodes the path, and cuts a long one before it does).
  const mw = s.expressMiddleware();
  const run = (url) => { let passed = false; const res = { statusCode: 0, setHeader() {}, end() {}, on() {} }; mw({ method: 'GET', url, headers: {}, socket: { remoteAddress: IP } }, res, () => { passed = true; }); return passed ? 'pass' : res.statusCode; };
  assert.equal(run('/health/ok'), 'pass');
  assert.equal(run('/health/a;b?x=1'), 'pass');
  for (const u of [`/health/${'%61'.repeat(700)}`, `/health/${'%61'.repeat(700)}/../../admin`, '/health/..;/admin', '/health/..%00/admin', '/health/%2e%2e%3b/admin', '/health/%09']) assert.equal(run(u), 403, u.slice(0, 40));
});

test('a spent canary budget does not turn the bare prefix into a canary', () => {
  const mk = () => new Shield({ seed: SEED_642 });
  let s = mk();
  const pfx = s._pfx;
  const fakes = Array.from({ length: 8 }, (_, i) => `k${i}=${pfx}_${String(i).padStart(32, '0')}`).join('; ');
  const IP = '203.0.113.10';
  const ask = (headers, path = '/api/orders') => s.decideRequest({ path, clientIp: IP, headers });
  // Eight look-alikes in a cookie use the budget up; a credential that merely contains the four characters is no canary.
  assert.equal(ask({ cookie: fakes, authorization: `Bearer xx${pfx}yy0123456789abcdef0123456789abcdef0123` }), null);
  assert.equal(ask({ cookie: fakes, 'x-api-key': `${pfx}0123456789abcdef0123456789abcdef0123456789` }), null);
  assert.equal(ask({ cookie: fakes }, `/files/${pfx}-report-0123456789abcdef0123456789abcdef`), null, 'nor is a path that contains it');
  assert.equal(ask({}), null, 'nobody was quarantined');
  assert.equal(s._quarantine.size, 0);
  assert.equal(s.stats().canarySeen, 3, 'the stuffed cookie is reported each time');
  // A real canary behind the look-alikes is still handled: refused, and the caller quarantined.
  const tok = s.mintCanary('198.51.100.9');
  assert.equal(ask({ cookie: fakes, authorization: `Bearer ${tok}` }).status, 403);
  assert.equal(ask({}).status, 403);
  // ... and so is a ninth look-alike in a credential header, in either spelling of the underscore.
  for (const cred of [`Bearer ${pfx}_${'9'.repeat(32)}`, `Bearer ${pfx}%5F${'9'.repeat(32)}`, `Bearer ${pfx}%5f${'a'.repeat(32)}`]) {
    s = mk();
    assert.equal(ask({ cookie: fakes, authorization: cred }).status, 403, cred);
    assert.equal(ask({}).status, 403);
  }
  // The value during whose scan the budget ran out counts, as before.
  s = mk();
  assert.equal(ask({ authorization: `Bearer ${fakes}` }).status, 403);
  // Control: without look-alikes the bare prefix was never a canary.
  s = mk();
  assert.equal(ask({ authorization: `Bearer xx${pfx}yy0123456789abcdef0123456789abcdef0123` }), null);
});

test('burst: quarantine does not count requests a browser assembled', () => {
  const mk = () => { const ev = []; const s = new Shield({ seed: SEED_642, burst: 'quarantine', onEvent: (e) => ev.push(e.type) }); return { s, ev, mw: s.expressMiddleware() }; };
  const hit = (mw, ip, status, headers = {}) => { let fin; let passed = false; const res = { statusCode: 0, setHeader() {}, end() {}, on(e, f) { fin = f; } }; mw({ method: 'GET', url: '/nope', headers, socket: { remoteAddress: ip } }, res, () => { passed = true; }); if (passed) { res.statusCode = status; fin?.(); } return passed; };
  let { s, ev, mw } = mk();
  for (let i = 0; i < 120; i++) assert.equal(hit(mw, '203.0.113.10', 404, { 'sec-fetch-site': 'cross-site' }), true);
  assert.equal(ev.filter((e) => e === 'burst').length, 1, 'reported');
  assert.equal(s.stats().bursts, 1);
  assert.equal(hit(mw, '203.0.113.10', 200), true, 'not quarantined');
  assert.equal(s._quarantine.size, 0);
  // The requests of a tool from the same address still count, on their own.
  for (let i = 0; i < 119; i++) assert.equal(hit(mw, '203.0.113.10', 404), true);
  assert.equal(hit(mw, '203.0.113.10', 404, { origin: 'https://other.example' }), true, 'a browser request does not complete the count');
  assert.equal(hit(mw, '203.0.113.10', 404), true);
  assert.equal(hit(mw, '203.0.113.10', 200), false, 'quarantined after 120 requests of its own');
  assert.equal(ev.filter((e) => e === 'burst').length, 1);
  s.close();
  // Control: 120 requests without browser headers are quarantined as before.
  ({ s, ev, mw } = mk());
  let passedN = 0;
  for (let i = 0; i < 130; i++) if (hit(mw, '203.0.113.20', 404)) passedN++;
  assert.equal(passedN, 120);
  assert.deepEqual([ev.filter((e) => e === 'burst').length, ev.filter((e) => e === 'quarantine').length], [1, 1]);
  s.close();
});

test('clientIpHeader never resolves to a declared proxy', () => {
  const EDGE = '104.16.1.1';
  const ev = [];
  const s = new Shield({ seed: SEED_642, clientIpHeader: 'x-forwarded-for', trustedProxies: ['104.16.0.0/13', 'private'], onEvent: (e) => ev.push(e) });
  assert.deepEqual(s.resolveClient('10.0.0.7', { 'x-forwarded-for': `198.51.100.9, ${EDGE}` }), { ip: '198.51.100.9', scope: '' });
  assert.deepEqual(s.resolveClient('10.0.0.7', { 'x-forwarded-for': `203.0.113.5, 198.51.100.9, 104.17.2.2, ${EDGE}` }), { ip: '198.51.100.9', scope: '' }, 'the right-most value that is not a declared proxy');
  const mw = s.expressMiddleware();
  const run = (url, client) => { let passed = false; const res = { statusCode: 0, setHeader() {}, end() {}, on() {} }; mw({ method: 'GET', url, headers: { 'x-forwarded-for': `${client}, ${EDGE}` }, socket: { remoteAddress: '10.0.0.7' } }, res, () => { passed = true; }); return passed ? 'pass' : res.statusCode; };
  assert.equal(run('/.env', '198.51.100.9'), 200);
  assert.equal(run('/account', '198.51.100.9'), 403);
  assert.equal(run('/account', '198.51.100.10'), 'pass', 'another visitor through the same edge is not refused');
  assert.equal(s._quarantine.has(EDGE), false);
  assert.equal(ev.filter((e) => e.type === 'log' && e.code === 'header_holds_proxy').length, 1, 'said once');
  // A header of its own that names the client alone is read as before.
  const t = new Shield({ seed: SEED_642, clientIpHeader: 'x-real-ip', trustedProxies: ['104.16.0.0/13', 'private'] });
  assert.deepEqual(t.resolveClient('10.0.0.7', { 'x-real-ip': '198.51.100.9', 'x-forwarded-for': `198.51.100.9, ${EDGE}` }), { ip: '198.51.100.9', scope: '' });
  // Nothing but proxies in the header: it says nothing, the request is resolved as without it.
  assert.deepEqual(t.resolveClient('10.0.0.7', { 'x-real-ip': EDGE, 'x-forwarded-for': `198.51.100.9, ${EDGE}` }), t.resolveClient('10.0.0.7', { 'x-forwarded-for': `198.51.100.9, ${EDGE}` }));
  // Without declared ranges the last value is taken, as before.
  const u = new Shield({ seed: SEED_642, clientIpHeader: 'x-forwarded-for' });
  assert.deepEqual(u.resolveClient('10.0.0.7', { 'x-forwarded-for': `198.51.100.9, ${EDGE}` }), { ip: EDGE, scope: '' });
});

test('reports to the rule server: a flood of decoy reports leaves room for the report of a replayed canary', async () => {
  const realFetch = globalThis.fetch;
  const sent = [];
  globalThis.fetch = async (url, init) => { if (String(url).endsWith('/v1/events')) sent.push(JSON.parse(init.body).kind); return new Response('{}', { status: 200 }); };
  process.env.REDME_SHIELD_SBOM = '0';
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: 'shs_test', seed: SEED_642 });
  s.close();
  try {
    await new Promise((r) => setTimeout(r, 15));
    for (let i = 0; i < 40; i++) assert.equal(s.decideRequest({ path: '/.env', clientIp: `45.9.${i}.1` }).status, 200);
    const tok = s.mintCanary('45.9.0.1');
    assert.equal(s.decideRequest({ path: '/api', clientIp: '45.10.0.1', headers: { authorization: `Bearer ${tok}` } }).status, 403);
    await new Promise((r) => setTimeout(r, 15));
    const decoys = sent.filter((k) => k === 'decoy_hit').length;
    assert.ok(decoys >= 15 && decoys < 40, `${decoys} decoy reports`);
    assert.equal(sent.filter((k) => k === 'canary_trip').length, 1, 'the canary report is sent');
    assert.ok(s.stats().cloud.droppedEvents >= 1);
  } finally { globalThis.fetch = realFetch; delete process.env.REDME_SHIELD_SBOM; }
});

test('the path given to onEvent and stats().recent holds no control characters', () => {
  const ev = [];
  const s = new Shield({ seed: SEED_642, extraDecoys: { '/zz-made-up\r\nx-injected: 1': 'env' }, isProtected: (req) => req.vip === true, onEvent: (e) => ev.push(e) });
  const tok = s.mintCanary('198.51.100.9');
  const path = '/api/\u001b[2J\r\nFAKE LOG LINE\u0000\u007f/end';
  assert.equal(s.decideRequest({ path, clientIp: '203.0.113.10', headers: { authorization: `Bearer ${tok}` } }).status, 403);
  assert.equal(s.decideRequest({ path: '/zz-made-up\r\nx-injected: 1', clientIp: '203.0.113.20' }).status, 200);
  assert.equal(s.decideRequest({ path: '/.env\t', clientIp: '203.0.113.30', req: { vip: true } }), null);
  assert.equal(s.decideRequest({ path: '/zz-made-up\r\nx-injected: 1', clientIp: '203.0.113.31', req: { vip: true } }), null);
  const paths = [...ev.filter((e) => typeof e.path === 'string').map((e) => e.path), ...s.stats().recent.map((r) => r.path)];
  assert.ok(paths.length >= 7 && ev.some((e) => e.type === 'protected_hit'));
  for (const p of paths) assert.ok(!/[\u0000-\u001f\u007f]/.test(p), JSON.stringify(p));
  assert.ok(paths.includes('/api/?[2j??fake log line??/end'));
  assert.ok(paths.includes('/zz-made-up??x-injected: 1'));
  // Ordinary paths are reported as they are.
  assert.equal(s.decideRequest({ path: '/.env', clientIp: '203.0.113.40' }).status, 200);
  assert.equal(s.stats().recent.at(-1).path, '/.env');
});

test('a decoy kind that is not one is answered with the default decoy, whatever its name', () => {
  const kinds = ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', 'no-such-kind'];
  const s = new Shield({ seed: SEED_642, extraDecoys: Object.fromEntries(kinds.map((k, i) => [`/zz-made-up-${i}`, k])) });
  const env = s.decideRequest({ path: '/.env', clientIp: '203.0.113.10' });
  kinds.forEach((k, i) => {
    const d = s.decideRequest({ path: `/zz-made-up-${i}`, clientIp: `203.0.${i}.10` });
    assert.equal(d.status, 200, k);
    assert.equal(d.contentType, env.contentType, k);
    assert.match(d.body, TOKEN_RX, k);
  });
  assert.equal(s._renderDecoy('constructor', '203.0.113.10', '/x').status, 200);
  // Known and legacy kinds are rendered as before.
  assert.match(s._renderDecoy('git', '203.0.113.10', '/x').body, /\[core\]/);
  assert.equal(s._renderDecoy('docker', '203.0.113.10', '/x').contentType, 'application/json; charset=utf-8');
});

test('key material is not shown when an instance is printed or serialised', async () => {
  const util = await import('node:util');
  const SECRET = 'shs_synthetic_pairing_secret_0123456789';
  const SEED = 'synthetic-seed-for-printing-0123456789';
  const TEST = 'zz-test-token-0123456789';
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response('{}', { status: 200 });
  process.env.REDME_SHIELD_SBOM = '0';
  try {
    const paired = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, testToken: TEST });
    paired.close();
    const seeded = new Shield({ seed: SEED, testToken: TEST });
    await new Promise((r) => setTimeout(r, 15));
    for (const s of [paired, seeded]) {
      const shown = util.inspect(s, { depth: Infinity, maxArrayLength: Infinity, maxStringLength: Infinity, breakLength: Infinity });
      let json = '';
      try { json = JSON.stringify(s) || ''; } catch { json = ''; }
      for (const text of [shown, json, Object.keys(s).join(' '), JSON.stringify(s.stats())]) {
        for (const secret of [SECRET, SEED, TEST, s._ck.toString('hex'), s._ck.toString('base64'), s._testDigest.toString('hex'), s._pfxU]) assert.ok(!text.includes(secret), 'a secret or a value derived from one is shown');
        for (const name of ['_sec', '_ck', '_testDigest', '_dlpKey', '_pfx']) assert.ok(!new RegExp(`\\b${name}\\b`).test(text), name);
      }
      for (const name of ['_sec', '_ck', '_testDigest', '_pfx', '_pfxU']) assert.equal(Object.prototype.propertyIsEnumerable.call(s, name), false, name);
    }
    assert.ok(JSON.stringify(seeded).length > 100, 'an instance without timers can still be serialised');
    // The instance works as before.
    assert.equal(paired._sec, SECRET);
    assert.equal(seeded.verifyCanary(seeded.mintCanary('203.0.113.10')), true);
    assert.equal(seeded.decideRequest({ path: '/.env', clientIp: '203.0.113.10', headers: { 'x-redme-shield-test': TEST } }).status, 200);
    assert.equal(seeded.stats().testRequests, 1);
  } finally { globalThis.fetch = realFetch; delete process.env.REDME_SHIELD_SBOM; }
});
