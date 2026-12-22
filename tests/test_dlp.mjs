// Response check (Node.js). Pure in-process: no sockets are opened. Responses are written to a real
// http.ServerResponse that sits on an in-memory stream, and the rule server is a stubbed fetch that signs its answers
// with a made-up pairing secret. Every key, prefix and number in these tests is made up.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import util from 'node:util';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import { Shield, dlpAnchorIsTooBroad, DLP_BROAD_WORDS } from '../node/redme-shield.mjs';

process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./dlp_vectors.json', import.meta.url), 'utf8'));
const NORMAL = JSON.parse(fs.readFileSync(new URL('./dlp_normal_samples.json', import.meta.url), 'utf8'));
const SECRET = 'shs_test_pairing_secret_0123456789';
const KEY = 'zz-test-Ab3dEf6hIj9kLmNoPqRsTuVwXyZ0123456789_-abcd';
const local = new Shield({ seed: V.seed });
// Every check in this file runs on a clock that stands still unless a test brings its own: the time limit of a
// response is a matter of the clock, and a busy machine must not end a check early.
{
  const proto = Object.getPrototypeOf(local._dlpBuild({ mode: 'swap', ct: [], maxScan: 1024, budgetUs: 100, skip: [], salt: '', rules: [], dropped: 0 }, 'swap', null));
  const realBegin = proto.begin;
  proto.begin = function begin(ip, clock) { return realBegin.call(this, ip, clock || (() => 0)); };
}

function pieces(c) {
  if (c.hex !== undefined) return [Buffer.from(c.hex, 'hex')];
  if (c.parts) return [Buffer.from(c.parts.map(([t, n]) => t.repeat(n)).join(''))];
  if (c.pieces) return c.pieces.map((p) => Buffer.from(p));
  return [Buffer.from(c.canary ? c.body.replace('{CANARY}', local.mintCanary(V.ip, 'env')) : c.body)];
}
function run(c, parts) {
  let t = 0;
  // A clock that stands still unless the case brings its own (the one that tests the time budget does): a slow
  // machine never ends a check early.
  const clock = c.clock_step_us ? () => { t += c.clock_step_us / 1000; return t; } : () => 0;
  return local._dlpTry({ ...V.policy, budget_us: 50000, ...(c.policy || {}) }, parts, { mode: c.mode || 'swap', ip: V.ip, env: c.env ? V.env : null, clock, releaseAfter: c.release_after || [] });
}
const hitTotals = (hits) => { const m = {}; for (const h of hits) { const k = `${h.rule}|${h.act}`; m[k] = (m[k] || 0) + h.n; } return m; };
const wantTotals = (hits) => { const m = {}; for (const [rule, act, n] of hits) { const k = `${rule}|${act}`; m[k] = (m[k] || 0) + n; } return m; };

for (const c of V.scan) {
  test(`scan vector: ${c.name}`, () => {
    const parts = pieces(c);
    const whole = Buffer.concat(parts);
    const want = c.expect.same ? whole : c.expect.out_hex !== undefined ? Buffer.from(c.expect.out_hex, 'hex') : Buffer.from(c.expect.out);
    const r = run(c, parts);
    const out = Buffer.concat(r.out);
    assert.equal(out.length, whole.length, 'the length never changes');
    assert.ok(out.equals(want), `output differs: ${out.toString().slice(0, 200)}`);
    assert.deepEqual(hitTotals(r.hits), wantTotals(c.expect.hits));
    assert.equal(r.why, c.expect.why);
    assert.equal(r.partial, c.expect.partial);
    if (c.split !== 'all') return;
    for (let i = 0; i <= whole.length; i++) {
      const r2 = run(c, [whole.subarray(0, i), whole.subarray(i)]);
      assert.ok(Buffer.concat(r2.out).equals(want), `cut at ${i}`);
      assert.deepEqual(hitTotals(r2.hits), wantTotals(c.expect.hits), `cut at ${i}`);
    }
    const r3 = run(c, Array.from(whole, (b) => Buffer.from([b])));
    assert.ok(Buffer.concat(r3.out).equals(want), 'one byte at a time');
  });
}

test('prefixes that ordinary text starts with are recognised', () => {
  for (const [anchor, broad] of V.broad) assert.equal(dlpAnchorIsTooBroad(anchor), broad, JSON.stringify(anchor));
});

test('the table of words no rule may be anchored on is the shared one, word for word', () => {
  assert.deepEqual([...DLP_BROAD_WORDS], V.broad_words);
  assert.ok(V.broad_words.length >= 180);
  // A prefix shaped like a field name, a path or markup is refused whatever the word in it.
  for (const a of ['"zzMadeUpField":"', "'zzfield':'", '/zz/made/up/', 'zzfield=', 'zz:made:', '<zzmade>', '{zzmade', 'zzmade&x', 'zz@made', 'zz,made']) assert.equal(dlpAnchorIsTooBroad(a), true, a);
});

test('any cutting of a response gives the bytes of the uncut response', () => {
  let seed = 7;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const env = V.env;
  const pem = '-----BEGIN PRIVATE KEY-----\n' + 'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7zzTESTzz'.repeat(3) + '\n-----END PRIVATE KEY-----\n';
  const bits = [KEY, KEY.slice(0, 30), 'zz-test-', 'zz-te', 'ZZKYABCDEFGH234567AB', 'ZZKYABCDEFGH234567ABCD', 'zzdb://app:S3cretPassw0rd!x@db', 'zzdb://app:', 'zzcache://u@h', '4111 1111 1111 1111', '"4111111111111111"', '4111 1111', ' 5500-0000-0000-0004 ',
    env.ZZ_APP_SECRET, env.ZZ_APP_SECRET.slice(0, 25), env.ZZ_SIGNING_TOKEN, 'zzm_AbCdEfGh0123456789AbCdEf', 'zzd-0123456789abcdef0123456789abcdef', pem, pem.slice(0, 80), '-----BEGIN ', '-----', ' ', '\n', '":"', ',', ': ', '{"a":', 'lorem ipsum ', '0123456789', 'z', '-', 'Z', 'Q', '안녕', '=', '/', 'https://example.com/x?y=1 '];
  for (let round = 0; round < 300; round++) {
    let body = '';
    for (let k = 3 + rnd(14); k > 0; k--) body += bits[rnd(bits.length)];
    const whole = Buffer.from(body);
    const c = { env: true };
    const want = Buffer.concat(run(c, [whole]).out);
    assert.equal(want.length, whole.length);
    for (let t = 0; t < 4; t++) {
      const parts = [];
      for (let at = 0; at < whole.length;) { const n = 1 + rnd(t === 0 ? 3 : 40); parts.push(whole.subarray(at, at + n)); at += n; }
      const got = Buffer.concat(run(c, parts).out);
      assert.ok(got.equals(want), `round ${round}: ${JSON.stringify(body)} cut as ${JSON.stringify(parts.map((p) => p.length))}`);
    }
  }
});

test('ordinary responses of many kinds: nothing is found, nothing is changed', () => {
  assert.ok(NORMAL.samples.length >= 20);
  let bytes = 0;
  for (const s of NORMAL.samples) {
    const whole = Buffer.from(s.body);
    bytes += whole.length;
    const r = run({ env: true }, [whole]);
    assert.deepEqual(r.hits, [], s.name);
    assert.equal(r.why, '', s.name);
    assert.ok(Buffer.concat(r.out).equals(whole), s.name);
    if (r.out.length === 1) assert.equal(r.out[0], whole, 'an untouched piece is passed on as the very buffer that came in');
    const parts = [];
    for (let at = 0; at < whole.length; at += 97) parts.push(whole.subarray(at, at + 97));
    const r2 = run({ env: true }, parts);
    assert.deepEqual(r2.hits, [], `${s.name} (in pieces)`);
    assert.ok(Buffer.concat(r2.out).equals(whole), `${s.name} (in pieces)`);
  }
  assert.ok(bytes > 150_000);
});

test('a piece without a candidate goes out at once and whole; only an unfinished candidate waits, and never more than a key block', () => {
  const eng = local._dlpBuild(JSON.parse(JSON.stringify({ ...V.policy, ct: [], maxScan: 1 << 20, budgetUs: 1e9, skip: [], rules: V.policy.rules.map((r) => ({ ...r, cls: r.class })) })), 'swap', null);
  const st = eng.begin(V.ip);
  const event = Buffer.from('data: {"delta":"hello"}\n\n');
  for (let i = 0; i < 1000; i++) {
    const out = eng.feed(st, event, false);
    assert.equal(out, event, 'the piece itself, not a copy');
    assert.equal(st.carry, null);
  }
  // A piece that ends inside a candidate: everything before the candidate goes out, the candidate waits.
  const out = eng.feed(st, Buffer.from(`data: ${KEY.slice(0, 20)}`), false);
  assert.equal(out.toString(), 'data: ');
  assert.equal(st.carry.toString(), KEY.slice(0, 20));
  // However long a candidate is fed, what waits stays small.
  let held = 0;
  for (let i = 0; i < 40; i++) { eng.feed(st, Buffer.from('Ab3dEf6hIj9kLmNoPqRsTuVwXyZ012'), false); held = Math.max(held, st.carry ? st.carry.length : 0); }
  assert.ok(held <= 512, `held ${held}`);
  const st2 = eng.begin(V.ip);
  eng.feed(st2, Buffer.from('-----BEGIN PRIVATE KEY-----\n'), false);
  held = 0;
  for (let i = 0; i < 400; i++) { eng.feed(st2, Buffer.from('MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQC7\n'), false); held = Math.max(held, st2.carry ? st2.carry.length : 0); }
  assert.ok(held <= 8192, `held ${held}`);
  assert.equal(st2.carry, null, 'a block that grows past the limit is let go');
});

test('the application buffer is never written to', () => {
  const body = Buffer.from(`{"key":"${KEY}"}`);
  const copy = Buffer.from(body);
  const r = run({}, [body]);
  assert.ok(body.equals(copy));
  assert.ok(!Buffer.concat(r.out).equals(copy));
});

test('a made-up value says nothing about the value it replaces', () => {
  const a = Buffer.concat(run({}, [`k=${KEY} `]).out).toString();
  const other = `zz-test-${'9z8Y7x6W5v4U3t2S1r0QpOnMlKjIhGfEdCbA_-zyxw0'}`;
  assert.equal(other.length, KEY.length);
  const b = Buffer.concat(run({}, [`k=${other} `]).out).toString();
  assert.equal(a, b, 'two different values of one length give the same bytes');
  assert.ok(local.verifyCanary(a), 'and the bytes carry a canary of this engine');
  const elsewhere = new Shield({ seed: 'zz-another-installation-seed-000' });
  const c = Buffer.concat(elsewhere._dlpTry(V.policy, [`k=${KEY} `], { ip: V.ip }).out).toString();
  assert.notEqual(a, c, 'another installation makes another value');
  const salted = Buffer.concat(local._dlpTry({ ...V.policy, salt: 'other' }, [`k=${KEY} `], { ip: V.ip }).out).toString();
  assert.notEqual(a.slice(-6), salted.slice(-6), 'and another workspace salt another filling');
});

test('values taken from the environment cannot be printed, serialised or read from the engine', () => {
  const secret = V.env.ZZ_APP_SECRET;
  process.env.ZZ_APP_SECRET = secret;
  const h = ruleServer({ dlp: 'swap', dlpEnv: ['ZZ_APP_SECRET'], dlpEnvSwap: true });
  try {
    const s = h.s;
    assert.equal(s.stats().dlp.envValues >= 2, true, 'the value above and the pairing secret');
    s._dlpApply(local._dlpTry.call(s, V.policy, []).reason ? null : validated(V.policy));
    const seen = [JSON.stringify(s.stats()), util.inspect(s, { depth: Infinity, showHidden: true, maxStringLength: Infinity, maxArrayLength: Infinity, breakLength: Infinity }), util.inspect(s._dlp, { depth: Infinity, showHidden: true }), util.inspect(s._dlpVault, { depth: Infinity, showHidden: true }), String(s._dlpVault), JSON.stringify(s._dlpVault), JSON.stringify(s._dlp), JSON.stringify(Object.keys(s._dlp)), JSON.stringify(h.events_)];
    let dumped = '';
    try { dumped = JSON.stringify(s); } catch { dumped = ''; }
    seen.push(dumped);
    for (const text of seen) {
      assert.ok(!text.includes(secret), 'the environment value');
      assert.ok(!text.includes(secret.slice(4, 24)), 'not a part of it either');
    }
    // Nothing that can be reached from the two objects by name holds it either.
    for (const o of [s._dlpVault, s._dlp]) {
      for (const k of Reflect.ownKeys(o)) {
        const shown = `${util.inspect(o[k], { depth: Infinity, showHidden: true, maxStringLength: Infinity, maxArrayLength: Infinity })} ${Buffer.isBuffer(o[k]) ? o[k].toString('latin1') : ''}`;
        assert.ok(!shown.includes(secret) && !shown.includes(secret.slice(4, 24)), `own property ${String(k)}`);
      }
    }
    // The pairing secret is one of the values looked for.
    const r = respond(s, { url: '/me', type: 'application/json', body: `{"a":"${secret}","b":"${SECRET}"}` });
    assert.ok(!r.body.includes(secret) && !r.body.includes(SECRET));
    assert.equal(r.body.length, `{"a":"${secret}","b":"${SECRET}"}`.length);
  } finally { h.restore(); delete process.env.ZZ_APP_SECRET; }
});

// ---- a rule server and a response in the test process ---------------------------------------------------------------

function validated(section) {
  // The cleaned section, the way a rules document delivers it.
  const s = new Shield({ seed: V.seed });
  let value = null;
  s._dlpBuild = (v) => { value = v; return { begin: () => ({}), feed: (st, c) => c, release: () => null }; };
  s._dlpTry(section, []);
  return value;
}

function ruleServer(opts = {}) {
  const srv = { doc: { version: 'v1' }, sign: true, lists: 0, usage: [], events: [], listHeaders: [] };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === '/v1/lists') {
      srv.lists++;
      srv.listHeaders.push({ ...init.headers });
      const body = JSON.stringify(srv.doc);
      const headers = {};
      if (srv.sign) headers['x-shield-resp-sig'] = crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
      return new Response(body, { status: 200, headers });
    }
    if (path === '/v1/usage') srv.usage.push(JSON.parse(init.body));
    if (path === '/v1/events') srv.events.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const events = [];
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, seed: V.seed, onEvent: (e) => events.push(e), dlpLimits: { budget_us: 10000 }, ...opts });
  s.close();
  srv.s = s;
  srv.events_ = events;
  srv.restore = () => { globalThis.fetch = realFetch; };
  return srv;
}
const settle = (ms = 15) => new Promise((r) => setTimeout(r, ms));
const tick = () => new Promise((r) => setImmediate(r));
let rev = 1;
const dlpDoc = (over = {}, extra = {}) => ({ version: `v${++rev}`, seq: 1000 + rev, ent: { plan: 'pro', features: ['dlp'] }, policy: { rev, dlp: { ...V.policy, budget_us: 50000, ...over } }, ...extra });

// A response the way Node's HTTP server builds it, on an in-memory stream instead of a socket.
function exchange(shield, { url = '/', method = 'GET', headers = {}, ip = V.ip } = {}) {
  const wire = [];
  const socket = new Duplex({ read() {}, write(chunk, enc, cb) { wire.push({ at: performance.now(), bytes: Buffer.from(chunk) }); cb(); } });
  socket.remoteAddress = ip;
  const req = new http.IncomingMessage(socket);
  req.method = method; req.url = url; req.httpVersionMajor = 1; req.httpVersionMinor = 1;
  req.headers = { host: 'app.example.com', ...headers };
  const res = new http.ServerResponse(req);
  res.assignSocket(socket);
  let passed = false;
  shield.expressMiddleware()(req, res, () => { passed = true; });
  const read = () => {
    const raw = Buffer.concat(wire.map((w) => w.bytes));
    const cut = raw.indexOf('\r\n\r\n');
    const head = raw.subarray(0, cut).toString('latin1');
    let body = raw.subarray(cut + 4);
    const hs = {};
    for (const line of head.split('\r\n').slice(1)) { const i = line.indexOf(':'); hs[line.slice(0, i).toLowerCase()] = line.slice(i + 1).trim(); }
    if (/chunked/i.test(hs['transfer-encoding'] || '')) {
      const out = [];
      for (let at = 0; at < body.length;) {
        const eol = body.indexOf('\r\n', at);
        const n = parseInt(body.subarray(at, eol).toString('latin1'), 16);
        if (!n) break;
        out.push(body.subarray(eol + 2, eol + 2 + n));
        at = eol + 2 + n + 2;
      }
      body = Buffer.concat(out);
    }
    return { status: Number(head.slice(9, 12)), headers: hs, body: body.toString(), bytes: body, raw };
  };
  return { req, res, wire, passed: () => passed, read };
}
function respond(shield, { url = '/', method = 'GET', headers = {}, type = 'application/json', body = '', status = 200, extra = {}, how = 'end' } = {}) {
  const x = exchange(shield, { url, method, headers });
  assert.equal(x.passed(), true);
  const { res } = x;
  if (how === 'writeHead') res.writeHead(status, { 'Content-Type': type, ...extra });
  else if (how === 'writeHeadArray') res.writeHead(status, ['Content-Type', type, ...Object.entries(extra).flat()]);
  else { res.statusCode = status; if (type) res.setHeader('Content-Type', type); for (const k of Object.keys(extra)) res.setHeader(k, extra[k]); }
  if (Array.isArray(body)) { for (const p of body) res.write(p); res.end(); } else res.end(body);
  return x.read();
}
async function paired(opts = {}, over = {}) {
  const h = ruleServer({ dlp: 'swap', ...opts });
  h.doc = dlpDoc(over);
  await h.s.refreshNow();
  return h;
}
const BODY = `{"key":"${KEY}"}`;

test('switched on without a paired workspace, or without rules from it: the engine says so once', async () => {
  const ev = [];
  const s = new Shield({ seed: V.seed, dlp: 'detect', onEvent: (e) => ev.push(e) });
  const said = ev.filter((e) => e.type === 'log' && e.code === 'dlp_unpaired');
  assert.equal(said.length, 1);
  assert.match(said[0].message, /dlp=detect is set, but this engine is not paired/);
  assert.deepEqual([s.stats().dlp.enabled, s.stats().dlp.local], [false, 'detect']);
  const none = [];
  new Shield({ seed: V.seed, onEvent: (e) => none.push(e) });
  assert.ok(!none.some((e) => e.code === 'dlp_unpaired'), 'nothing is said when the check is off');
  // Paired, and the policy of the workspace holds no response rules.
  const h = ruleServer({ dlp: 'swap' });
  try {
    h.doc = { version: 'n1', ent: { plan: 'free', features: [] }, policy: { rev: 1 } };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.events_.filter((e) => e.code === 'dlp_no_policy').length, 1);
    assert.ok(!h.events_.some((e) => e.code === 'dlp_unpaired'));
    h.doc = { version: 'n2', ent: { plan: 'free', features: [] }, policy: { rev: 2 } };
    await h.s.refreshNow();
    assert.equal(h.events_.filter((e) => e.code === 'dlp_no_policy').length, 1, 'once');
  } finally { h.restore(); }
});

test('off by default: nothing is announced, a policy that arrives anyway is not used, responses are untouched', async () => {
  const h = ruleServer();
  try {
    h.doc = dlpDoc();
    await h.s.refreshNow();
    assert.equal(h.listHeaders[0]['x-shield-caps'], 'p2;fleet1;chain1;usage1;td1');
    assert.equal(h.s._dlp, null);
    const st = h.s.stats();
    assert.deepEqual([st.dlp.enabled, st.dlp.local, st.dlp.mode], [false, 'off', 'off']);
    assert.deepEqual(st.cloud.policy.sections, []);
    const x = exchange(h.s, { url: '/me' });
    const { write, end, writeHead } = Object.getPrototypeOf(x.res);
    assert.ok(x.res.write === write && x.res.end === end && x.res.writeHead === writeHead, 'the response object is not touched');
    x.res.setHeader('Content-Type', 'application/json');
    x.res.end(BODY);
    assert.equal(x.read().body, BODY);
  } finally { h.restore(); }
});

test('switched on locally: announced, and a signed policy comes into force at the lower of the two modes', async () => {
  for (const [localMode, policyMode, want] of [['swap', 'swap', 'swap'], ['detect', 'swap', 'detect'], ['swap', 'detect', 'detect'], ['swap', 'off', 'off'], ['detect', 'detect', 'detect']]) {
    const h = await paired({ dlp: localMode }, { mode: policyMode });
    try {
      assert.equal(h.listHeaders[0]['x-shield-caps'], 'p2;fleet1;dlp1;chain1;usage1;td1');
      assert.equal(h.s.stats().dlp.mode, want, `${localMode} + ${policyMode}`);
      const r = respond(h.s, { url: '/me', body: BODY });
      assert.equal(r.body === BODY, want !== 'swap');
      assert.equal(r.headers['content-length'], String(BODY.length));
      assert.equal(h.s.stats().dlp.hits, want === 'off' ? 0 : 1);
    } finally { h.restore(); }
  }
  for (const env of ['detect', 'swap']) {
    process.env.REDME_SHIELD_DLP = env;
    const h = ruleServer({ dlp: undefined });
    try { assert.equal(h.s.stats().dlp.local, env); } finally { h.restore(); delete process.env.REDME_SHIELD_DLP; }
  }
  const off = ruleServer({ dlp: 'swap', policy: 'off' });
  try { assert.equal(off.s.stats().dlp.enabled, false); } finally { off.restore(); }
});

test('a policy in an answer without a valid signature never reaches a response', async () => {
  const h = ruleServer({ dlp: 'swap' });
  try {
    h.sign = false;
    h.doc = dlpDoc();
    await h.s.refreshNow();
    assert.equal(h.s._dlp, null);
    assert.equal(respond(h.s, { url: '/me', body: BODY }).body, BODY);
    // A refused section (a prefix shaped like a field name) leaves the feature off, too.
    h.sign = true;
    h.doc = dlpDoc({ rules: [{ id: 'x', kind: 'prefix_token', anchor: '"key":"z', charset: 'b64url', min: 16, max: 200, act: 'swap' }, { id: 'y', kind: 'prefix_token', anchor: 'the ', charset: 'b64url', min: 16, max: 200, act: 'swap' }] });
    await h.s.refreshNow();
    assert.equal(h.s._dlp, null);
    assert.equal(h.s.stats().cloud.policy.rejected.dlp, 'broad_anchor');
    assert.equal(respond(h.s, { url: '/me', body: 'the quick brown fox jumps over the lazy dog 0123456789' }).body, 'the quick brown fox jumps over the lazy dog 0123456789');
  } finally { h.restore(); }
});

test('a replaced value: same length, Content-Length intact, a canary that the engine recognises when it comes back', async () => {
  const h = await paired();
  try {
    const r = respond(h.s, { url: '/api/me', body: BODY });
    assert.equal(r.status, 200);
    assert.notEqual(r.body, BODY);
    assert.equal(r.bytes.length, Buffer.byteLength(BODY));
    assert.equal(r.headers['content-length'], String(Buffer.byteLength(BODY)));
    assert.equal(r.headers['cache-control'], 'private, no-store');
    const fake = JSON.parse(r.body).key;
    assert.ok(fake.startsWith('zz-test-') && fake.length === KEY.length);
    // Whoever uses the made-up value as a credential is refused and quarantined, like any replayed canary.
    const dec = h.s.decideRequest({ path: '/api/data', clientIp: '45.7.7.7', headers: { authorization: `Bearer ${fake}` } });
    assert.equal(dec.status, 403);
    assert.equal(h.s.blocked({ ip: '45.7.7.7' }), true);
    assert.ok(h.events_.some((e) => e.type === 'canary_trip'));
    // The report says that the canary is one that replaced a value in a response; any other canary does not.
    h.s.decideRequest({ path: '/api/data', clientIp: '45.7.7.8', headers: { authorization: `Bearer ${h.s.mintCanary('45.1.1.1', 'env')}` } });
    await settle();
    const trips = h.events.filter((e) => e.kind === 'canary_trip').map((e) => [e.ip, e.detail.kind, Object.keys(e.detail).sort().join()]);
    assert.deepEqual(trips, [['45.7.7.7', 'dlp', 'kind,narrow,path,ua'], ['45.7.7.8', undefined, 'narrow,path,ua']]);
    // A response that carries the made-up value again is left as it is.
    const again = respond(h.s, { url: '/api/me', body: r.body });
    assert.equal(again.body, r.body);
    assert.equal(h.s.stats().dlp.hits, 1);
  } finally { h.restore(); }
});

test('dlpNoStore: false leaves the caching headers alone; headers already sent are never touched', async () => {
  const h = await paired({ dlpNoStore: false });
  try {
    const r = respond(h.s, { url: '/api/me', body: BODY, extra: { 'Cache-Control': 'public, max-age=60' } });
    assert.notEqual(r.body, BODY);
    assert.equal(r.headers['cache-control'], 'public, max-age=60');
  } finally { h.restore(); }
  const h2 = await paired();
  try {
    const r = respond(h2.s, { url: '/api/me', body: BODY, how: 'writeHead', extra: { 'Cache-Control': 'public, max-age=60', 'Content-Length': String(BODY.length) } });
    assert.notEqual(r.body, BODY);
    assert.equal(r.headers['cache-control'], 'public, max-age=60');
    assert.equal(r.headers['content-length'], String(BODY.length));
    const d = respond(h2.s, { url: '/api/me', body: 'nothing here', extra: { 'Cache-Control': 'public, max-age=60' } });
    assert.equal(d.headers['cache-control'], 'public, max-age=60', 'a response in which nothing was replaced keeps its headers');
  } finally { h2.restore(); }
});

test('responses that are not looked at', async () => {
  const h = await paired({ dlpAllowPaths: ['/account/keys'], testToken: 'zz-test-token-0123456789' }, { skip_prefixes: ['/Downloads/'] });
  try {
    const cases = [
      ['an image', { type: 'image/png' }],
      ['no content type', { type: '' }],
      ['a type the policy does not name', { type: 'application/octet-stream' }],
      ['compressed by the application', { extra: { 'Content-Encoding': 'gzip' } }],
      ['compressed, headers given to writeHead', { how: 'writeHead', extra: { 'content-encoding': 'br' } }],
      ['compressed, headers given to writeHead as a list', { how: 'writeHeadArray', extra: { 'Content-Encoding': 'gzip' } }],
      ['a part of a file', { status: 206, extra: { 'Content-Range': 'bytes 0-58/100' } }],
      ['a download', { extra: { 'Content-Disposition': 'attachment; filename="export.json"' } }],
      ['UTF-16 text', { type: 'text/html; charset=utf-16' }],
      ['a path the operator excluded', { url: '/account/keys/new' }],
      ['a path the policy excludes', { url: '/downloads/report' }],
      ['a static file', { url: '/assets/app.3f9a.js', type: 'text/javascript' }],
      ['a request with the test token', { headers: { 'x-redme-shield-test': 'zz-test-token-0123456789' } }],
    ];
    for (const [name, c] of cases) {
      const r = respond(h.s, { url: '/api/me', body: BODY, ...c });
      assert.equal(r.body, BODY, name);
    }
    assert.equal(h.s.stats().dlp.hits, 0);
    assert.equal(h.s.stats().dlp.responses, 0);
    // The same response without any of those reasons is looked at.
    // (An `Upgrade` header of the request decides nothing: whoever sends the request could switch the check off with it.)
    for (const c of [{}, { how: 'writeHead' }, { how: 'writeHeadArray' }, { type: 'text/html; charset=utf-8' }, { type: 'text/event-stream' }, { extra: { 'Content-Encoding': 'identity' } }, { status: 500 }, { headers: { upgrade: 'websocket', connection: 'Upgrade' } }, { headers: { upgrade: 'x' } }]) {
      assert.notEqual(respond(h.s, { url: '/api/me', body: BODY, ...c }).body, BODY, JSON.stringify(c));
    }
    // HEAD: nothing to look at, and the response object is left alone.
    const x = exchange(h.s, { url: '/api/me', method: 'HEAD' });
    assert.equal(x.res.write, Object.getPrototypeOf(x.res).write);
    // What the engine answers itself (a decoy, a refusal) does not pass through the check.
    const decoy = exchange(h.s, { url: '/.env', ip: '45.3.3.3' });
    assert.equal(decoy.passed(), false);
    assert.equal(h.s.stats().dlp.responses, 9);
  } finally { h.restore(); }
});

test('a stream: every event leaves when it is written, the first one included', async () => {
  const h = await paired();
  try {
    const x = exchange(h.s, { url: '/v1/stream' });
    x.res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    const first = 'data: {"delta":"Hello"}\n\n';
    x.res.write(first);
    // Node hands a write to the socket at the end of the current tick. Right after it, with nothing else written,
    // the first event is on the wire: it did not wait for a second write, for a timer or for the end.
    await tick();
    assert.ok(Buffer.concat(x.wire.map((w) => w.bytes)).includes(first), 'the first event did not wait');
    for (let i = 0; i < 200; i++) {
      const before = x.wire.length;
      x.res.write(`data: {"delta":" token${i}"}\n\n`);
      if (i % 10) continue;
      await tick();
      assert.ok(Buffer.concat(x.wire.slice(before).map((w) => w.bytes)).includes(`token${i}"}`), `event ${i} did not wait`);
    }
    // A key spread over three events is still replaced, and nothing else is delayed.
    x.res.write(`data: ${KEY.slice(0, 11)}`);
    x.res.write(KEY.slice(11, 30));
    x.res.write(`${KEY.slice(30)}\n\n`);
    x.res.end('data: [DONE]\n\n');
    const r = x.read();
    assert.ok(!r.body.includes(KEY));
    assert.ok(r.body.includes('data: zz-test-') && r.body.endsWith('data: [DONE]\n\n'));
    assert.equal(r.bytes.length, Buffer.byteLength(first) + Array.from({ length: 200 }, (_, i) => `data: {"delta":" token${i}"}\n\n`.length).reduce((a, b) => a + b, 0) + `data: ${KEY}\n\n`.length + 14);
    assert.equal(h.s.stats().dlp.swapped, 1);
  } finally { h.restore(); }
});

test('an unfinished candidate at the end of a piece is let go after 100 ms when nothing follows', async () => {
  const h = await paired();
  try {
    const x = exchange(h.s, { url: '/v1/stream' });
    x.res.writeHead(200, { 'Content-Type': 'text/plain' });
    const t0 = performance.now();
    x.res.write(`The key starts with ${KEY.slice(0, 12)}`);
    const sent = () => Buffer.concat(x.wire.map((w) => w.bytes)).toString();
    await tick();
    assert.ok(sent().includes('The key starts with '));
    assert.ok(!sent().includes('zz-test-'), 'the candidate waits');
    // Not before 100 ms; how long after depends on how busy the machine is, so the test waits for it.
    for (let i = 0; i < 300 && !sent().includes(KEY.slice(0, 12)); i++) await settle(20);
    assert.ok(sent().includes(KEY.slice(0, 12)), 'and is let go');
    const at = x.wire.find((w) => w.bytes.includes('zz-test-')).at - t0;
    assert.ok(at >= 90, `let go after ${at.toFixed(0)} ms`);
    assert.equal(h.s.stats().dlp.partial, 1);
    x.res.end(' and that is all');
    assert.ok(x.read().body.endsWith(`${KEY.slice(0, 12)} and that is all`));
    // When the response ends first, there is no late write.
    const y = exchange(h.s, { url: '/v1/stream' });
    y.res.writeHead(200, { 'Content-Type': 'text/plain' });
    y.res.write(`prefix ${KEY.slice(0, 12)}`);
    y.res.end();
    const n = y.wire.length;
    await settle(150);
    assert.equal(y.wire.length, n);
    assert.ok(y.read().body.endsWith(KEY.slice(0, 12)));
  } finally { h.restore(); }
});

test('whatever a response is written with, the bytes arrive', async () => {
  const h = await paired();
  try {
    const want = (r) => { assert.ok(!r.body.includes(KEY)); assert.equal(r.bytes.length, Buffer.byteLength(BODY)); };
    want(respond(h.s, { url: '/a', body: Buffer.from(BODY) }));
    want(respond(h.s, { url: '/a', body: new Uint8Array(Buffer.from(BODY)) }));
    want(respond(h.s, { url: '/a', body: [BODY.slice(0, 20), Buffer.from(BODY.slice(20))] }));
    // end(callback), write(chunk, callback), write(chunk, encoding, callback)
    const x = exchange(h.s, { url: '/a' });
    x.res.setHeader('Content-Type', 'text/plain');
    const calls = [];
    x.res.write(BODY.slice(0, 10), () => calls.push('w1'));
    x.res.write(Buffer.from(BODY.slice(10)).toString('base64'), 'base64', () => calls.push('w2'));
    x.res.end(() => calls.push('end'));
    await settle();
    assert.deepEqual(calls, ['w1', 'w2', 'end']);
    want(x.read());
    // An empty response and an empty write.
    const e = exchange(h.s, { url: '/a' });
    e.res.setHeader('Content-Type', 'text/plain');
    e.res.write('');
    e.res.end();
    assert.equal(e.read().body, '');
    const z = respond(h.s, { url: '/a', status: 204, type: 'text/plain', body: '' });
    assert.equal(z.status, 204);
  } finally { h.restore(); }
});

test('fail-open: an error inside the check, or a check that takes too long, passes the bytes of the application', async () => {
  const h = await paired({}, { budget_us: 2000 });
  try {
    const eng = h.s._dlp;
    const realBegin = eng.begin;
    // The clock throws on the second piece: that piece and everything after it go out as written.
    eng.begin = function begin(ip) { let n = 0; return realBegin.call(this, ip, () => { if (++n > 2) throw new Error('boom'); return 0; }); };
    let r = respond(h.s, { url: '/a', type: 'text/plain', body: [`a=${KEY} `, `b=${KEY} `, `c=${KEY} `] });
    assert.ok(r.body.endsWith(`b=${KEY} c=${KEY} `));
    assert.equal(r.bytes.length, 3 * (KEY.length + 3));
    assert.equal(h.s.stats().dlp.skipped.error, 1);
    // begin() itself throws: the response is written as if the check were not there.
    eng.begin = () => { throw new Error('boom'); };
    r = respond(h.s, { url: '/a', type: 'text/plain', body: [`a=${KEY} `, `b=${KEY} `] });
    assert.equal(r.body, `a=${KEY} b=${KEY} `);
    // A slow clock: the budget is used up after the first piece.
    eng.begin = function begin(ip) { let t = 0; return realBegin.call(this, ip, () => { t += 2.5; return t; }); };
    r = respond(h.s, { url: '/a', type: 'text/plain', body: [`a=${KEY} `, `b=${KEY} `] });
    assert.ok(!r.body.startsWith(`a=${KEY}`) && r.body.endsWith(`b=${KEY} `));
    assert.equal(h.s.stats().dlp.skipped.budget, 1);
    eng.begin = realBegin;
    // A held piece is not lost when the next write is of a kind the check cannot read.
    const x = exchange(h.s, { url: '/a' });
    x.res.setHeader('Content-Type', 'text/plain');
    x.res.write(`a=${KEY.slice(0, 20)}`);
    assert.throws(() => x.res.write(12345));
    x.res.end('!');
    assert.equal(x.read().body, `a=${KEY.slice(0, 20)}!`);
  } finally { h.restore(); }
});

test('a policy cannot raise what one response may cost: time, bytes and kinds of content have a ceiling set here', async () => {
  const big = { budget_us: 50000, max_scan: 16777216, ct: ['text/', 'application/json', 'application/octet-stream', 'application/javascript', 'application/zz-made-up'] };
  // Nothing named locally: 2 ms and 1 MiB, and only kinds of content that carry text.
  let h = await paired({ dlpLimits: undefined }, big);
  try {
    assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan, h.s._dlp.ct], [2, 1048576, ['text/', 'application/json']]);
    // The value is past the first mebibyte of the response: it leaves as the application wrote it. (The clock
    // stands still, so that it is the size and not the time that ends the check.)
    const realBegin = h.s._dlp.begin;
    h.s._dlp.begin = function begin(ip) { return realBegin.call(this, ip, () => 0); };
    const far = `${'x'.repeat(1048576)} ${KEY} `;
    const r = respond(h.s, { url: '/big', type: 'text/plain', body: [far] });
    assert.equal(r.body, far);
    assert.equal(h.s.stats().dlp.skipped.size, 1);
    // An octet-stream is not looked at although the policy names it.
    assert.equal(respond(h.s, { url: '/bin', type: 'application/octet-stream', body: BODY }).body, BODY);
    assert.notEqual(respond(h.s, { url: '/me', body: BODY }).body, BODY);
  } finally { h.restore(); }
  // A policy that asks for less is followed.
  h = await paired({ dlpLimits: undefined }, { budget_us: 500, max_scan: 4096, ct: ['application/json'] });
  try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan, h.s._dlp.ct], [0.5, 4096, ['application/json']]); } finally { h.restore(); }
  // Raised locally: the lower of the local value and the policy, each cut to its fixed maximum.
  h = await paired({ dlpLimits: { budget_us: 5000, max_scan: 2097152 }, dlpContentTypes: ['application/zz-made-up', 'image/png', 7] }, big);
  try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan, h.s._dlp.ct], [5, 2097152, ['text/', 'application/json', 'application/zz-made-up']]); } finally { h.restore(); }
  h = await paired({ dlpLimits: { budget_us: 10 ** 9, max_scan: 10 ** 12 } }, big);
  try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan], [10, 4194304]); } finally { h.restore(); }
  h = await paired({ dlpLimits: { budget_us: 3000, max_scan: 8192 } }, { budget_us: 1000, max_scan: 1048576 });
  try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan], [1, 8192]); } finally { h.restore(); }
  // Not a whole number, or below the lowest value: the default stays.
  h = await paired({ dlpLimits: { budget_us: 1.5, max_scan: 'many' } }, big);
  try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan], [2, 1048576]); } finally { h.restore(); }
  process.env.REDME_SHIELD_DLP_BUDGET_US = '7000';
  process.env.REDME_SHIELD_DLP_MAX_SCAN = '3000000';
  process.env.REDME_SHIELD_DLP_CONTENT_TYPES = 'application/zz-made-up, not a type';
  try {
    h = await paired({ dlpLimits: undefined }, big);
    try { assert.deepEqual([h.s._dlp.budgetMs, h.s._dlp.maxScan, h.s._dlp.ct], [7, 3000000, ['text/', 'application/json', 'application/zz-made-up']]); } finally { h.restore(); }
  } finally { delete process.env.REDME_SHIELD_DLP_BUDGET_US; delete process.env.REDME_SHIELD_DLP_MAX_SCAN; delete process.env.REDME_SHIELD_DLP_CONTENT_TYPES; }
});

test('environment values: only variables the operator names, never one whose name says it is public, and only counted unless asked', async () => {
  const env = Object.fromEntries(V.env_names.filter(([, v]) => v).map(([n, v]) => [n, v]));
  const names = V.env_names.map(([n]) => n);
  const body = Buffer.from(V.env_names.map(([n, v]) => `${n.toLowerCase()}: "${v}"`).join('\n'));
  // Every name is given, and replacing is asked for: only the values that may be taken change.
  let r = local._dlpTry(V.policy, [body], { ip: V.ip, env, envNames: names, envSwap: true, clock: () => 0 });
  let out = Buffer.concat(r.out).toString();
  for (const [name, value, taken] of V.env_names) if (value) assert.equal(out.includes(value), !taken, name);
  assert.equal(out.length, body.length);
  // Not asked to replace: counted, and not one byte changes.
  r = local._dlpTry(V.policy, [body], { ip: V.ip, env, envNames: names, envSwap: false, clock: () => 0 });
  assert.ok(Buffer.concat(r.out).equals(body));
  assert.equal(r.hits.reduce((n, h) => n + h.n, 0), V.env_names.filter((e) => e[2]).length);
  assert.ok(r.hits.every((h) => h.act === 'detect'));
  // No name given: nothing is taken, whatever the variables are called.
  r = local._dlpTry(V.policy, [body], { ip: V.ip, env, envNames: [], envSwap: true, clock: () => 0 });
  assert.ok(Buffer.concat(r.out).equals(body));
  assert.equal(r.hits.length, 0);
  // "All of them" is not a list of names: nothing is taken and the engine says so.
  Object.assign(process.env, env);
  try {
    for (const all of [true, '1', 'true', 'all', ['1']]) {
      const h = await paired({ dlpEnv: all, dlpEnvSwap: true });
      try {
        assert.deepEqual([h.s.stats().dlp.envValues, h.s.stats().dlp.envNeedsNames], [0, true], JSON.stringify(all));
        assert.ok(h.events_.some((e) => e.type === 'log' && e.code === 'dlp_env_names' && e.message.includes('must name')));
        assert.equal(respond(h.s, { url: '/page', type: 'text/plain', body: body.toString() }).body, body.toString());
      } finally { h.restore(); }
    }
    process.env.REDME_SHIELD_DLP_ENV = names.join(',');
    const h = await paired({});
    try {
      const st = h.s.stats().dlp;
      assert.deepEqual([st.envNamesRefused, st.envNeedsNames, st.envSwap], [V.env_names.filter((e) => e[1] && !e[2]).length, false, false]);
      assert.equal(respond(h.s, { url: '/page', type: 'text/plain', body: body.toString() }).body, body.toString(), 'named, not asked to replace: unchanged');
      assert.ok(h.s.stats().dlp.hits >= 4);
    } finally { h.restore(); }
  } finally { delete process.env.REDME_SHIELD_DLP_ENV; for (const k of Object.keys(env)) delete process.env[k]; }
});

test('the time limit of one response ends the check inside a single piece, and a key block is looked for within its own length', async () => {
  // 400 unfinished candidates in one piece of a few kilobytes; the clock moves a millisecond each time it is read.
  const many = Buffer.from('zz-test-Ab3 '.repeat(400));
  let t = 0;
  let r = local._dlpTry({ ...V.policy, budget_us: 2000 }, [many, Buffer.from(`k=${KEY} `)], { ip: V.ip, clock: () => { t += 1; return t; } });
  assert.equal(r.why, 'budget');
  assert.ok(Buffer.concat(r.out).toString().endsWith(`k=${KEY} `), 'what follows leaves as the application wrote it');
  // A megabyte of lines that each start a key block and never end one, in one piece: nothing found, nothing changed,
  // and the time limit stops it after a handful of looks at the clock (it moves half a millisecond per look).
  const heads = Buffer.from('-----BEGIN A PRIVATE KEY-----\n'.repeat(34953));
  let reads = 0;
  r = local._dlpTry({ ...V.policy, budget_us: 2000 }, [heads], { ip: V.ip, clock: () => { reads++; return reads * 0.5; } });
  assert.ok(Buffer.concat(r.out).equals(heads));
  assert.equal(r.why, 'budget');
  assert.ok(reads <= 8, `the clock was read ${reads} times`);
  // With a clock that stands still the whole megabyte is looked at, and it is still nothing.
  r = local._dlpTry(V.policy, [heads], { ip: V.ip, clock: () => 0 });
  assert.ok(Buffer.concat(r.out).equals(heads) && r.hits.length === 0);
});

test('an engine that only observes counts and replaces nothing; a response the application compressed is counted as not looked at', async () => {
  let h = await paired({ mode: 'observe' }, { mode: 'swap' });
  try {
    assert.equal(h.s.stats().dlp.mode, 'detect');
    assert.equal(respond(h.s, { url: '/me', body: BODY }).body, BODY);
    assert.equal(h.s.stats().dlp.hits, 1);
  } finally { h.restore(); }
  h = await paired({}, { mode: 'swap' });
  try {
    assert.equal(respond(h.s, { url: '/me', body: BODY, extra: { 'Content-Encoding': 'gzip' } }).body, BODY);
    assert.equal(respond(h.s, { url: '/me', body: BODY, extra: { 'Content-Encoding': 'br' } }).body, BODY);
    assert.equal(h.s.stats().dlp.skipped.encoded, 2);
    assert.equal(h.s.stats().dlp.hits, 0);
  } finally { h.restore(); }
});

test('what is reported: kind, rule, action, count, status and the shape of the path; never a value, a path or an address', async () => {
  const h = await paired({ dlpEnv: ['ZZ_APP_SECRET'], dlpEnvSwap: true });
  try {
    process.env.ZZ_APP_SECRET = V.env.ZZ_APP_SECRET;
    const body = `{"key":"${KEY}","card":"4111 1111 1111 1111","db":"zzdb://app:S3cretPassw0rd!x@db.internal/x"}`;
    for (let i = 0; i < 5; i++) respond(h.s, { url: `/customers/cust-${90210 + i}/secrets?include=all`, body });
    await settle();
    const sent = h.events.filter((e) => e.kind === 'dlp_hit');
    assert.equal(sent.length, 3, 'one report per rule and path shape, not one per response');
    for (const e of sent) {
      assert.equal(e.ip, null);
      assert.deepEqual(Object.keys(e.detail).sort(), ['act', 'class', 'n', 'path', 'rule', 'status']);
      assert.equal(e.detail.path, '/~9/~10/~7');
      assert.equal(e.detail.status, 200);
      assert.equal(e.detail.n, 1);
    }
    assert.deepEqual(sent.map((e) => [e.detail.rule, e.detail.class, e.detail.act]).sort(), [['t1', 'api_key', 'swap'], ['t4', 'db_uri', 'untracked'], ['t5', 'card', 'mask']]);
    const wire = JSON.stringify([h.events, h.usage]);
    for (const leak of [KEY, 'Ab3dEf6h', '4111 1111', 'S3cret', 'cust-9021', 'include', V.ip, 'db.internal']) assert.ok(!wire.includes(leak), leak);
    // The local callback: the same, with the path as the application knows it.
    const told = h.events_.filter((e) => e.type === 'dlp_hit');
    assert.equal(told.length, 3);
    assert.deepEqual(Object.keys(told[0]).sort(), ['act', 'class', 'n', 'path', 'rule', 'status', 'type']);
    // The whole report, as the rule server takes it: these keys and no others, no address, no account.
    for (const e of sent) {
      assert.deepEqual(Object.keys(e).sort(), ['account', 'detail', 'ip', 'kind', 'sdk']);
      assert.deepEqual(e.account, {});
      assert.match(e.detail.path, /^(?:\/(?:~[0-9]{1,3})?){1,12}$/);
      assert.match(e.detail.class, /^[a-z][a-z0-9_]{0,23}$/);
    }
    // A path that has no shape the rule server knows is reported as "/".
    const odd = respond(h.s, { url: `/${'a/'.repeat(40)}x`, body: `{"k":"${KEY}"}` });
    assert.ok(!odd.body.includes(KEY));
    await settle();
    for (const e of h.events.filter((x) => x.kind === 'dlp_hit')) assert.match(e.detail.path, /^(?:\/(?:~[0-9]{1,3})?){1,12}$/);
    assert.equal(told[0].path, '/customers/cust-90210/secrets');
    assert.ok(!JSON.stringify(told).includes('Ab3dEf6h'));
    // Totals.
    const st = h.s.stats().dlp;
    assert.deepEqual([st.responses, st.hits, st.swapped, st.swappedUntracked, st.masked], [6, 16, 6, 5, 5]);
    assert.deepEqual(st.byClass, { api_key: 6, card: 5, db_uri: 5 });
    assert.ok(!JSON.stringify(h.s.stats()).includes('Ab3dEf6h'));
    h.s._use.nextAt = 0;
    await h.s._usageFlush();
    assert.deepEqual(h.usage[0].dlp, { scanned: 6, hits: 16, swapped: 11, skipped_budget: 0 });
    for (const v of Object.values(h.usage[0].dlp)) assert.ok(Number.isInteger(v) && v >= 0);
    await h.s._usageFlush();
    assert.equal(h.usage.length, 1, 'nothing to say, nothing sent');
  } finally { h.restore(); delete process.env.ZZ_APP_SECRET; }
});

test('the policy goes when it is withdrawn, and with it the check', async () => {
  const h = await paired();
  try {
    assert.notEqual(respond(h.s, { url: '/a', body: BODY }).body, BODY);
    h.doc = { version: 'v-none', seq: 999999, ent: { plan: 'free', features: [] }, policy: { rev: rev + 1 } };
    await h.s.refreshNow();
    assert.equal(h.s._dlp, null);
    assert.equal(respond(h.s, { url: '/a', body: BODY }).body, BODY);
    assert.equal(h.s.stats().dlp.mode, 'off');
  } finally { h.restore(); }
});

test('hit reports say whether the quarantine was narrowed to one forwarded client', async () => {
  const h = ruleServer({});
  try {
    await h.s.refreshNow();
    // A direct client: the quarantine names the address alone.
    h.s.decideRequest({ path: '/.env', clientIp: '45.5.5.5', headers: {} });
    // A client behind an undeclared proxy: the quarantine names the address and the forwarded client.
    h.s.decideRequest({ path: '/.env', clientIp: '45.6.6.6', clientScope: '45.6.6.99', headers: {} });
    const tok = h.s.mintCanary('45.5.5.5', 'env');
    h.s.decideRequest({ path: '/x', clientIp: '45.5.5.7', headers: { authorization: `Bearer ${tok}` } });
    h.s.decideRequest({ path: '/x', clientIp: '45.6.6.7', clientScope: '45.6.6.98', headers: { authorization: `Bearer ${tok}` } });
    await settle();
    const got = h.events.filter((e) => e.kind === 'decoy_hit' || e.kind === 'canary_trip').map((e) => [e.kind, e.ip, e.detail.narrow]);
    assert.deepEqual(got, [['decoy_hit', '45.5.5.5', false], ['decoy_hit', '45.6.6.6', true], ['canary_trip', '45.5.5.7', false], ['canary_trip', '45.6.6.7', true]]);
  } finally { h.restore(); }
  const ua = ruleServer({ quarantineScope: 'ip+ua' });
  try {
    await ua.s.refreshNow();
    ua.s.decideRequest({ path: '/.env', clientIp: '45.5.5.5', headers: { 'user-agent': 'curl/8' } });
    await settle();
    assert.equal(ua.events.find((e) => e.kind === 'decoy_hit').detail.narrow, true);
  } finally { ua.restore(); }
});

test('a rules document with the same sequence number is accepted, a lower one refused', async () => {
  const h = ruleServer({});
  try {
    h.doc = { version: 'a', seq: 500, ip: ['45.1.1.1'] };
    assert.equal(await h.s.refreshNow(), true);
    h.doc = { version: 'b', seq: 500, ip: ['45.1.1.2'] };
    assert.equal(await h.s.refreshNow(), true);
    assert.equal(h.s.blocked({ ip: '45.1.1.2' }), true);
    h.doc = { version: 'c', seq: 499, ip: ['45.1.1.3'] };
    assert.equal(await h.s.refreshNow(), false);
    assert.equal(h.s.blocked({ ip: '45.1.1.3' }), false);
  } finally { h.restore(); }
});

// Text without any value in it, cut at random places with the wait ending after every piece, must come out as it
// went in. The words below are the ones that begin like a value. The seed is fixed: every run checks the same texts.
test('text without a value comes out unchanged however it is cut and wherever the wait ends', () => {
  let seed = Number(process.env.REDME_SHIELD_TEST_SEED) || 0x2f6e2b1;
  const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n; };
  const words = ['The', 'file', 'starts', 'with', '-----BEGIN PRIVATE KEY-----', 'and', 'then', 'base64', 'lines', 'follow.', 'state-of-the-art',
    '{"delta":-12345}', '- milk', '$ ls -la', 'zz-test-plan', 'zz-', 'zz-testing', 'ZZKY', 'ZZKYoto', 'zzm_', 'zzdb://localhost:5432/app',
    'zzcache://cache-1:6379', 'zzdb://app:${DB_PASSWORD}@db/x', 'zzdb://app:password@db/x', 'order 5500 0000 0000 0004 1234', '2024 1215 0930 1122',
    '4111', '1111 1111', 'data: {"t":"-"}\n\n', '-----BEGIN', '-----BEGIN PRIVATE KEY-----\nis the first line', 'PRIVATE KEY-----', '-----END PRIVATE KEY-----',
    'Qw3rTy', 'Qw3rTy-zz', 'Qw3rTy-zz-violin', 'eyJhbGciOi', '\\n', '"', ',', '.', '\n', '키 머리 줄', 'sk-learn', 'token', 's', 'z',
    'zzdb://db1.internal:27017,db2.internal:27017,db3.internal:27017/app', 'zzcache://10.0.0.1:6379,zzcache://10.0.0.2:6379', 'zzdb://mq1:5672;zzdb://mq2:5672',
    'zzdb://[2001:db8::1]:5432/app', 'url(zzdb://db:3306)}.cls-a1B2c3{color:red}'];
  // Words are divided as in text: glued together, the ones above would add up to something that is a value in all but length.
  const seps = [' ', ' ', ' ', '\n', ', ', '": "', '. ', '/', '\t', '='];
  const policy = { ...V.policy, budget_us: 50000, rules: V.policy.rules.map((r) => (r.act === 'detect' ? { ...r, act: r.kind === 'luhn_card' ? 'mask' : 'swap' } : r)) };
  const scan = (parts, releaseAfter) => local._dlpTry(policy, parts, { mode: 'swap', ip: V.ip, env: V.env, clock: () => 0, releaseAfter });
  let checked = 0;
  const texts = Number(process.env.REDME_SHIELD_TEST_TEXTS) || 4000;
  for (let t = 0; t < texts; t++) {
    let text = '';
    for (let w = 3 + rnd(10); w > 0; w--) text += words[rnd(words.length)] + seps[rnd(seps.length)];
    const whole = Buffer.from(text);
    if (!Buffer.concat(scan([whole], []).out).equals(whole)) continue; // the words happened to add up to a value
    const parts = [];
    for (let at = 0; at < whole.length;) { const n = 1 + rnd(24); parts.push(whole.subarray(at, at + n)); at += n; }
    const res = scan(parts.map((p) => Buffer.from(p)), parts.map((_, i) => i));
    assert.equal(Buffer.concat(res.out).toString('latin1'), whole.toString('latin1'), `changed: ${JSON.stringify(parts.map((p) => p.toString()))}`);
    checked++;
  }
  assert.ok(checked > texts * 0.75, `only ${checked} texts were checked`);
});

// ---- 6.4.2 ---------------------------------------------------------------------------------------------------------

test('the path of a request does not switch the check off: a file extension counts only with the type it stands for', async () => {
  const h = await paired();
  try {
    // A route that answers everything below it the same way.
    for (const url of ['/api/me/', '/api/me/x.png', '/api/me/a.css', '/api/me/.js', '/api/me/app.mjs', '/api/me/logo.svg', '/api/me/app.js.map', '/api/me/x.woff2', '/api/me/x.pdf', '/api/me/x.PNG?v=1']) {
      for (const type of ['application/json', 'text/html; charset=utf-8']) {
        const r = respond(h.s, { url, type, body: BODY });
        assert.notEqual(r.body, BODY, `${url} as ${type}`);
        assert.equal(r.body.length, BODY.length);
        assert.ok(!r.body.includes(KEY));
      }
    }
    // The type of another kind of file does not excuse the path either.
    assert.notEqual(respond(h.s, { url: '/api/me/a.css', type: 'text/javascript', body: BODY }).body, BODY);
    assert.notEqual(respond(h.s, { url: '/api/me/a.js', type: 'text/css', body: BODY }).body, BODY);
    assert.notEqual(respond(h.s, { url: '/api/me/a.css', type: 'text/css-like', body: BODY }).body, BODY);
    // A script or a style sheet served as one is left alone, and is not counted as looked at.
    const before = h.s.stats().dlp.responses;
    const files = [
      ['/a.css', 'text/css'], ['/a.css', 'text/css; charset=utf-8'], ['/A.CSS', 'Text/CSS;charset=UTF-8'], ['/assets/app.3f9a.js', 'text/javascript'], ['/app.js', 'application/javascript; charset=utf-8'],
      ['/app.mjs', 'application/x-javascript'], ['/app.js', 'text/ecmascript'], ['/logo.svg', 'image/svg+xml'], ['/x.png', 'image/png'], ['/x.woff2', 'font/woff2'], ['/x.pdf', 'application/pdf'],
    ];
    for (const [url, type] of files) assert.equal(respond(h.s, { url, type, body: BODY }).body, BODY, `${url} as ${type}`);
    assert.equal(h.s.stats().dlp.responses, before);
  } finally { h.restore(); }
});

test('a path that is not settled is under no excluded prefix of the check', async () => {
  const h = await paired({ dlpAllowPaths: ['/account/keys'], neverPaths: 'off' }, { skip_prefixes: ['/Downloads/'] });
  try {
    for (const url of ['/account/keys/new', '/account/keys/a;b', '/downloads/report', '/downloads/a;v=2/x']) assert.equal(respond(h.s, { url, body: BODY }).body, BODY, url);
    const unsettled = [
      '/account/keys/..;/me', '/account/keys/.;x/me', '/account/keys/../me', '/account/keys//me', '/account/keys/%2e%2e%3b/me', '/account/keys/..%00/me', '/account/keys/%09',
      `/account/keys/${'a'.repeat(2100)}`, `/account/keys/${'%61'.repeat(700)}`, '/downloads/..;/api/me', `/downloads/${'a'.repeat(2100)}/../../api/me`,
    ];
    for (const url of unsettled) assert.notEqual(respond(h.s, { url, body: BODY }).body, BODY, url.slice(0, 40));
  } finally { h.restore(); }
});

test('a response in which bytes were changed does not keep a validator of the body the application wrote', async () => {
  const h = await paired();
  try {
    const validators = { ETag: 'W/"34-zzMadeUpValidator"', 'Content-MD5': 'enpNYWRlVXBWYWx1ZQ==', Digest: 'sha-256=enpNYWRlVXA=', 'Content-Digest': 'sha-256=:enpNYWRlVXA=:', 'Repr-Digest': 'sha-256=:enpNYWRlVXA=:' };
    const names = Object.keys(validators).map((k) => k.toLowerCase());
    const card = '<p>Card on file: 4539 1488 0343 6467 (exp 12/29)</p>';
    // One write, a card number masked.
    let r = respond(h.s, { url: '/billing', type: 'text/html; charset=utf-8', body: card, extra: validators });
    assert.notEqual(r.body, card);
    assert.match(r.body, /4539 14\*\* \*\*\*\* 6467/);
    for (const n of names) assert.equal(r.headers[n], undefined, n);
    assert.equal(r.headers['cache-control'], 'private, no-store');
    // A value replaced, in a response written in two pieces before anything went out.
    r = respond(h.s, { url: '/api/me', body: BODY, extra: validators });
    assert.notEqual(r.body, BODY);
    for (const n of names) assert.equal(r.headers[n], undefined, n);
    // With dlpNoStore: false the caching headers stay as they are; the validators still go.
    const keep = await paired({ dlpNoStore: false });
    try {
      r = respond(keep.s, { url: '/api/me', body: BODY, extra: { ...validators, 'Cache-Control': 'max-age=60' } });
      assert.notEqual(r.body, BODY);
      assert.equal(r.headers['cache-control'], 'max-age=60');
      for (const n of names) assert.equal(r.headers[n], undefined, n);
    } finally { keep.restore(); }
    // Control: nothing was changed, every header goes out as the application set it.
    const plain = '<p>No card on file.</p>';
    r = respond(h.s, { url: '/billing', type: 'text/html; charset=utf-8', body: plain, extra: validators });
    assert.equal(r.body, plain);
    for (const [k, v] of Object.entries(validators)) assert.equal(r.headers[k.toLowerCase()], v, k);
    assert.equal(r.headers['cache-control'], undefined);
    // Control: a value that is only counted changes nothing either.
    const seen = await paired({ dlp: 'detect' });
    try {
      r = respond(seen.s, { url: '/api/me', body: BODY, extra: validators });
      assert.equal(r.body, BODY);
      assert.equal(r.headers.etag, validators.ETag);
    } finally { seen.restore(); }
  } finally { h.restore(); }
});

// An HTTP/2 exchange without a listening socket: server and client are the two ends of an in-memory stream pair.
async function h2Exchange(shield, write) {
  const http2 = await import('node:http2');
  const stream = await import('node:stream');
  const pair = stream.duplexPair ? stream.duplexPair() : (() => {
    const ends = [];
    for (const i of [0, 1]) ends.push(new Duplex({ read() {}, write(c, e, cb) { ends[1 - i].push(c); cb(); }, final(cb) { ends[1 - i].push(null); cb(); } }));
    return ends;
  })();
  const [a, b] = pair;
  a.remoteAddress = V.ip;
  const mw = shield.expressMiddleware();
  const server = http2.createServer((req, res) => mw(req, res, () => write(res)));
  server.emit('connection', a);
  const client = http2.connect('http://app.example.com', { createConnection: () => b });
  client.on('error', () => {});
  try {
    return await new Promise((resolve) => {
      const rq = client.request({ ':path': '/api/me' });
      let data = '';
      let err = '';
      let headers = {};
      const t = setTimeout(() => resolve({ data, err: err || 'no end', headers }), 2000);
      rq.setEncoding('utf8');
      rq.on('response', (hs) => { headers = hs; });
      rq.on('data', (d) => { data += d; });
      rq.on('error', (e) => { err = e.code || e.message; });
      rq.on('close', () => { clearTimeout(t); resolve({ data, err, headers }); });
      rq.end();
    });
  } finally { client.destroy(); a.destroy(); b.destroy(); }
}

test('HTTP/2: a response arrives whole whatever its last byte is, and a value in it is replaced once', async () => {
  const h = await paired();
  try {
    const first = V.policy.rules.filter((r) => typeof r.anchor === 'string').map((r) => r.anchor[0]);
    const bodies = ['pong', 'status: ok - 2024', 'build 4242', 'a-b-', '{"ok":true}\n', 'Hello, world.', 'total: 7', 'range 1-', ...first.map((c) => `ends with the first byte of a prefix: ${c}`), `ends inside a prefix: ${V.policy.rules[0].anchor.slice(0, 3)}`];
    for (const body of bodies) {
      for (const how of ['end', 'write+end', 'writeHead+end']) {
        const r = await h2Exchange(h.s, (res) => {
          if (how === 'writeHead+end') { res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }); res.end(body); return; }
          res.setHeader('content-type', 'text/plain; charset=utf-8');
          if (how === 'end') res.end(body); else { res.write(body.slice(0, 2)); res.end(body.slice(2)); }
        });
        assert.deepEqual([r.data, r.err], [body, ''], `${JSON.stringify(body)} (${how})`);
        // HTTP/1 control.
        assert.equal(respond(h.s, { url: '/api/me', type: 'text/plain; charset=utf-8', body: how === 'write+end' ? [body.slice(0, 2), body.slice(2)] : body, how: how === 'writeHead+end' ? 'writeHead' : 'end' }).body, body);
      }
    }
    // The check is on for those responses: a value is replaced, the length kept, the validator dropped.
    const scanned = h.s.stats().dlp.responses;
    assert.ok(scanned >= bodies.length * 6);
    for (const how of ['end', 'write+end']) {
      const r = await h2Exchange(h.s, (res) => {
        res.setHeader('content-type', 'application/json');
        res.setHeader('etag', '"zz-made-up"');
        if (how === 'end') res.end(BODY); else { res.write(BODY.slice(0, 20)); res.end(BODY.slice(20)); }
      });
      assert.equal(r.err, '', how);
      assert.equal(r.data.length, BODY.length, how);
      assert.ok(!r.data.includes(KEY) && r.data.startsWith('{"key":"zz-test-'), how);
      if (how === 'end') assert.equal(r.headers.etag, undefined);
    }
    assert.equal(h.s.stats().dlp.partial, 0, 'nothing was released on the timer');
  } finally { h.restore(); }
});

// The same, with a rule set of the kind a workspace uses (key formats their issuers document) and the text of
// documentation and configuration: example keys cut short, rows of x, hashes, lists of hosts, IPv6 hosts. Pieces are
// of any size here, and the wait ends after some of them only, so that a first part can be long enough to count as
// the start of a value. Run twice: with a private key block replaced and everything else only counted, and with
// every rule set to replace.
for (const how of ['a key block is replaced, the rest is counted', 'every rule replaces']) test(`documentation and configuration text comes out unchanged (${how})`, () => {
  const D = JSON.parse(fs.readFileSync(new URL('./dlp_sample_rules.json', import.meta.url), 'utf8'));
  const rules = how === 'every rule replaces' ? D.policy.rules.map((r) => ({ ...r, act: r.kind === 'luhn_card' ? 'mask' : 'swap' })) : D.policy.rules;
  const policy = { ...D.policy, rules, budget_us: 50000 };
  let seed = Number(process.env.REDME_SHIELD_TEST_SEED) || 0x51ed270;
  const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n; };
  const pick = (a) => a[rnd(a.length)];
  const heads = ['-----BEGIN PRIVATE KEY-----', '-----BEGIN RSA PRIVATE KEY-----', '-----BEGIN EC PRIVATE KEY-----', '-----BEGIN OPENSSH PRIVATE KEY-----'];
  const line = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj';
  // what stands on the line after the first line of an example: in place of key material, or after a part of it
  const instead = ['x'.repeat(64), '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', 'ThisLineIsOnlyAPlaceholderForTheKeyMaterialYouGet',
    '/etc/ssl/private/server/example/keys/service/key.pem', 'https://example.com/docs/keys/how-to-make-a-key', 'REPLACE_ME', 'and then the lines of the key', '<your key here>', '...'];
  const cutShort = ['... (truncated)', '...', ' (example)', '<the rest of your key>', '", "note": "example only"'];
  const schemes = ['postgres', 'postgresql', 'mysql', 'mongodb', 'mongodb+srv', 'redis', 'rediss', 'amqp'];
  const hosts = ['localhost', '127.0.0.1', 'db1.internal', 'cache-1', '[2001:db8::1]', '[::1]', 'mq1'];
  const ports = ['5432', '3306', '27017', '6379', '5672'];
  const address = () => {
    const s = pick(schemes);
    const one = () => `${pick(hosts)}:${pick(ports)}`;
    return pick([`${s}://${one()}/app`, `${s}://${one()},${one()},${one()}/app?replicaSet=rs0`, `${s}://${one()},${s}://${one()}`, `${s}://${one()};${s}://${one()}`,
      `${s}://${Array.from({ length: 7 }, one).join(',')},ro@${pick(hosts)}/app`, `${s}://${one()},ro@${pick(hosts)}/app`,
      `${s}://user:password@${one()}/db`, `${s}://app:\${DB_PASSWORD}@${one()}`, `url(${s}://${one()})}.cls-a1B2c3{color:red}`, `${s}://USER:PASSWORD@HOST:${pick(ports)}/DB`]);
  };
  const words = ['Save', 'it', 'as', 'key.pem', 'and', 'run', 'chmod', '600', 'The', 'file', 'starts', 'with', 'Done', 'export', 'DATABASE_URL=', 'API_KEY=', 'sk-', 'sk-proj-', 'ghp_',
    'AKIA', 'xoxb-', 'glpat-', 'sk-learn', 'state-of-the-art', '- milk', '4111 1111', '2024 1215 0930 1122', '-----', '-----END PRIVATE KEY-----', '```', '키 파일 예시'];
  const seps = [' ', ' ', ' ', '\n', '\n', ', ', '": "', '. ', '\t', '\\n'];
  const part = () => {
    const k = rnd(10);
    if (k < 1) return `${pick(heads)}${pick(['\n', '\\n', '\r\n'])}${line.slice(0, 32 + rnd(33))}${pick(cutShort)}`;
    if (k < 2) return `${pick(heads)}${pick(['\n', '\\n', '\r\n'])}${pick(instead)}`;
    if (k < 3) return `${pick(heads)}${pick([' ', '\n', ', ', '. '])}`;
    if (k < 5) return address();
    return pick(words);
  };
  const scan = (parts, releaseAfter) => local._dlpTry(policy, parts, { mode: 'swap', ip: V.ip, env: V.env, clock: () => 0, releaseAfter });
  let checked = 0;
  const texts = Number(process.env.REDME_SHIELD_TEST_TEXTS) || 4000;
  for (let t = 0; t < texts; t++) {
    let text = '';
    for (let w = 3 + rnd(10); w > 0; w--) text += part() + pick(seps);
    const whole = Buffer.from(text);
    if (!Buffer.concat(scan([whole], []).out).equals(whole)) continue; // the parts happened to add up to a value
    const parts = [];
    const release = [];
    const small = rnd(3) === 0;
    for (let at = 0; at < whole.length;) { const n = 1 + rnd(small ? 6 : 60); parts.push(Buffer.from(whole.subarray(at, at + n))); at += n; if (rnd(3) === 0) release.push(parts.length - 1); }
    const res = scan(parts, release);
    assert.equal(Buffer.concat(res.out).toString('latin1'), whole.toString('latin1'), `changed: ${JSON.stringify(parts.map((p) => p.toString()))} wait ended after ${JSON.stringify(release)}`);
    checked++;
  }
  assert.ok(checked > texts * (how === 'every rule replaces' ? 0.5 : 0.9), `only ${checked} texts were checked`);
});

test('the response check leaves the engine\'s own decoys as they are: none of the built-in decoys is changed or counted as replaced', () => {
  const src = fs.readFileSync(new URL('../node/redme-shield.mjs', import.meta.url), 'utf8');
  const paths = Object.keys(JSON.parse(JSON.parse(/^const DECOY_SPEC = JSON\.parse\((".*")\);$/m.exec(src)[1])).paths);
  assert.equal(paths.length, 33);
  const s = new Shield({ seed: V.seed, mode: 'observe', logger: () => {} });
  for (const p of paths) {
    const body = s.decideRequest({ path: p, clientIp: V.ip, headers: {} }).body;
    const r = s._dlpTry({ ...V.policy, budget_us: 50000 }, [body], { mode: 'swap', ip: V.ip, clock: () => 0 });
    assert.equal(Buffer.concat(r.out).toString(), body, `${p}: a decoy that passes the check (an application that hands it on) comes out as it went in`);
  }
  s.close();
});

