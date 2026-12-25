// Planted canaries seen by the application, and how a decoy answers a conditional request. Pure in-process: no
// socket is opened; the rule server is a stubbed fetch.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Shield } from '../node/redme-shield.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const V = { seed: 'planted-canary-seed-0123456789abcdef' };
const SECRET = 'shs_test';
const settle = () => new Promise((r) => setTimeout(r, 15));

// An engine connected to a rule server that answers with `doc`, signed.
async function connected(doc, opts = {}) {
  const sent = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path !== '/v1/lists') { sent.push({ path, body: init.body ? JSON.parse(init.body) : null }); return new Response('{"ok":true}', { status: 200 }); }
    const body = JSON.stringify({ version: 'v-test', ...doc });
    sent.push({ path, caps: init.headers['x-shield-caps'] });
    return new Response(body, { status: 200, headers: { 'x-shield-resp-sig': crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex') } });
  };
  const events = [];
  const s = new Shield({ url: 'https://rules.invalid', keyId: 'sk_test_000000000000', secret: SECRET, seed: V.seed, onEvent: (e) => events.push(e), ...opts });
  s.close();
  await settle();
  assert.equal(await s.refreshNow(), true);
  return { s, sent, events, restore: () => { globalThis.fetch = realFetch; } };
}

// One request through the middleware, in front of an application that answers `app`.
function request(mw, { peer, method = 'GET', path, headers = {}, app = 404 }) {
  let finish = null;
  let passed = false;
  const res = { statusCode: 200, hdr: {}, body: undefined, setHeader(k, v) { this.hdr[k.toLowerCase()] = v; }, end(b) { this.body = b; }, on(e, f) { if (e === 'finish') finish = f; } };
  mw({ method, url: path, headers: { host: 'app.example.com', ...headers }, socket: { remoteAddress: peer } }, res, () => { passed = true; });
  if (passed) {
    res.statusCode = app;
    res.body = `app:${app}`;
    if (finish) finish();
  }
  return { passed, status: res.statusCode, body: res.body, hdr: res.hdr };
}

test('the label of a planted canary never goes to the rule server, and neither does the value', async () => {
  const h = await connected({});
  try {
    const s = h.s;
    const value = s.plantCanary('zz-label-of-mine', 'key');
    const tool = { host: 'app.example.com', 'user-agent': 'made-up-tool/1.0' };
    assert.equal(s.decideRequest({ path: '/api', clientIp: '45.9.23.1', headers: { ...tool, authorization: `Bearer ${value}` } }).status, 403);
    assert.equal(s.decideRequest({ path: '/api', clientIp: '45.9.23.2', headers: { ...tool, authorization: `Bearer ${value}`, origin: 'https://other.example' } }).status, 403);
    assert.equal(s.decideRequest({ path: `/api?k=${value}`, query: `k=${value}`, clientIp: '45.9.23.3', headers: tool }).status, 403);
    assert.equal(s.isDecoyCredential(value, { clientIp: '45.9.23.4', headers: tool, path: '/login' }), true);
    assert.equal(s.isDecoyCredential(value, { clientIp: '45.9.23.5', headers: { ...tool, origin: 'https://other.example' }, path: '/login' }), true);
    assert.equal(s.isDecoyCredential(value, { clientIp: '45.9.23.6', path: '/login' }), true);
    await settle();
    await s.flushProbes();
    await settle();
    const events = h.sent.filter((x) => x.path === '/v1/events').map((x) => x.body);
    const trips = events.filter((e) => e.kind === 'canary_trip');
    assert.deepEqual(trips.map((e) => [e.ip, e.detail.kind]), [['45.9.23.1', 'planted'], ['45.9.23.4', 'planted']], JSON.stringify(events));
    for (const e of trips) assert.deepEqual(Object.keys(e.detail).sort(), ['kind', 'narrow', 'path', 'ua']);
    const all = JSON.stringify(h.sent);
    assert.ok(!all.includes('zz-label-of-mine') && !all.includes(value) && !all.includes(value.slice(-12)), 'neither the label nor the value is in anything that was sent');
    assert.ok(s.stats().recent.some((r) => r.rule === 'planted:zz-label-of-mine'), 'the label is in the local record');
  } finally { h.restore(); }
});

// ---- a planted canary that reaches the application in a request body ----------------------------------------------

const TOOL = { host: 'app.example.com', 'user-agent': 'made-up-tool/1.0' };

test('isDecoyCredential: a tool that submits a planted canary is quarantined and reported with the label, never with the value', () => {
  const events = [];
  const s = new Shield({ seed: V.seed, onEvent: (e) => events.push(e) });
  const value = s.plantCanary('crm-admin', 'key');
  const tool = { method: 'POST', url: '/login?next=/', headers: TOOL, socket: { remoteAddress: '45.9.70.1' } };
  assert.equal(s.isDecoyCredential('correct horse battery staple', tool), false);
  assert.equal(s.isDecoyCredential(`${value.slice(0, -1)}`, tool), true, 'a value cut at its end is still this canary (only its label is lost)');
  assert.equal(s.blocked({ ip: '45.9.70.1' }), true);
  const s2 = new Shield({ seed: V.seed, onEvent: (e) => events.push(e) });
  events.length = 0;
  assert.equal(s2.isDecoyCredential(value, tool), true);
  assert.equal(s2.decideRequest({ path: '/', clientIp: '45.9.70.1', headers: {} }).status, 403);
  assert.deepEqual(events.filter((e) => e.type !== 'log').map((e) => [e.type, e.ip, e.path, e.rule]), [['quarantine', '45.9.70.1', '/login', 'canary'], ['canary_trip', '45.9.70.1', '/login', 'planted:crm-admin']]);
  assert.ok(!JSON.stringify(events).includes(value) && !JSON.stringify(s2.stats()).includes(value), 'the value is in no event and no statistic');
  assert.equal(s2.stats().byRule.canary, 1);
  // the same with the plain form of a request
  const s3 = new Shield({ seed: V.seed });
  assert.equal(s3.isDecoyCredential(value, { clientIp: '45.9.70.2', headers: TOOL, path: '/api/token' }), true);
  assert.equal(s3.blocked({ ip: '45.9.70.2' }), true);
  // a canary taken from a decoy counts as well
  const s4 = new Shield({ seed: V.seed });
  const fromDecoy = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/.exec(s4.decideRequest({ path: '/.env', clientIp: '45.9.70.3', headers: {} }).body)[0];
  assert.equal(s4.isDecoyCredential(fromDecoy, { clientIp: '45.9.70.4', headers: TOOL, path: '/login' }), true);
  assert.equal(s4.blocked({ ip: '45.9.70.4' }), true);
});

test('isDecoyCredential: nobody is quarantined for a form a browser submitted, for a protected caller, or when no request is given', () => {
  const events = [];
  const s = new Shield({ seed: V.seed, onEvent: (e) => events.push(e), allowIps: ['45.9.71.9'], isProtected: (req) => Boolean(req.headers['x-session']) });
  const value = s.plantCanary('reset-row', 'reset');
  const req = (ip, headers = {}) => ({ method: 'POST', url: '/login', headers: { ...TOOL, ...headers }, socket: { remoteAddress: ip } });
  assert.equal(s.isDecoyCredential(value), true);
  assert.equal(s.isDecoyCredential(value, null), true);
  assert.equal(events.filter((e) => e.type !== 'log').length, 0, 'without a request nothing happens besides the answer');
  for (const headers of [{ origin: 'https://other.example' }, { 'sec-fetch-site': 'same-origin' }, { 'upgrade-insecure-requests': '1' }]) {
    assert.equal(s.isDecoyCredential(value, req('45.9.71.1', headers)), true);
    assert.equal(s.blocked({ ip: '45.9.71.1' }), false, JSON.stringify(headers));
  }
  assert.deepEqual(events.filter((e) => e.type !== 'log').map((e) => [e.type, e.rule]), Array(3).fill(['canary_seen', 'browser (planted:reset-row)']));
  assert.equal(s.stats().canarySeen, 3);
  assert.equal(s.isDecoyCredential(value, req('45.9.71.9')), true);
  assert.equal(s.isDecoyCredential(value, req('45.9.71.2', { 'x-session': '1' })), true);
  // the hook is asked in the plain form too: it is handed what the application handed in
  assert.equal(s.isDecoyCredential(value, { clientIp: '45.9.71.3', headers: { ...TOOL, 'x-session': '1' }, path: '/login' }), true);
  assert.equal(s.isDecoyCredential(value, req('10.0.0.7')), true);
  assert.equal(s.isDecoyCredential(value, req('127.0.0.1')), true);
  for (const ip of ['45.9.71.9', '45.9.71.2', '45.9.71.3', '10.0.0.7', '127.0.0.1']) assert.equal(s.blocked({ ip }), false, ip);
  assert.equal(s._quarantine.size, 0);
  assert.ok(s.stats().protectedHits >= 2);
});

test('isDecoyCredential: headers in whatever form the application holds them are read, and a browser is never taken for a tool', () => {
  const browser = { Host: 'app.example.com', Origin: 'https://other.example', 'Sec-Fetch-Site': 'cross-site', 'Content-Type': 'application/x-www-form-urlencoded' };
  const tool = { Host: 'app.example.com', 'User-Agent': 'made-up-tool/1.0' };
  const forms = (h) => ({
    'names as a browser writes them': h,
    'lower-case names': Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toLowerCase(), v])),
    'UPPER-CASE names': Object.fromEntries(Object.entries(h).map(([k, v]) => [k.toUpperCase(), v])),
    'a list of values per name': Object.fromEntries(Object.entries(h).map(([k, v]) => [k, [v]])),
    'Fetch Headers': new Headers(h),
    'a Map': new Map(Object.entries(h)),
    'a list of pairs': Object.entries(h),
    'an object without a prototype': Object.assign(Object.create(null), h),
  });
  for (const [name, headers] of Object.entries(forms(browser))) {
    const events = [];
    const s = new Shield({ seed: V.seed, onEvent: (e) => events.push(e) });
    assert.equal(s.isDecoyCredential(s.plantCanary('a'), { clientIp: '45.9.73.1', headers, path: '/login' }), true, name);
    assert.equal(s._quarantine.size, 0, `${name}: a form a browser submitted quarantines nobody`);
    assert.deepEqual(events.filter((e) => e.type !== 'log').map((e) => [e.type, e.rule]), [['canary_seen', 'browser (planted:a)']], name);
  }
  for (const [name, headers] of Object.entries(forms(tool))) {
    const s = new Shield({ seed: V.seed });
    assert.equal(s.isDecoyCredential(s.plantCanary('a'), { clientIp: '45.9.73.2', headers, path: '/login' }), true, name);
    assert.equal(s.blocked({ ip: '45.9.73.2' }), true, `${name}: a tool is quarantined`);
  }
  // A Fetch Request (a route handler), with the address given beside it.
  const s = new Shield({ seed: V.seed });
  const fetchReq = new Request('https://app.example.com/login', { method: 'POST', headers: browser });
  assert.equal(s.isDecoyCredential(s.plantCanary('a'), { clientIp: '45.9.73.3', headers: fetchReq.headers, path: '/login' }), true);
  assert.equal(s.isDecoyCredential(s.plantCanary('a'), fetchReq), true, 'a request without an address: the answer only');
  assert.equal(s._quarantine.size, 0);
});

test('isDecoyCredential: in the plain form, without headers that could be read the use is reported and nobody is quarantined', () => {
  class Opaque { constructor() { this.origin = 'x'; } }
  const cases = { 'no headers given': undefined, 'null': null, 'an empty object': {}, 'empty Headers': new Headers(), 'an empty Map': new Map(), 'an empty list': [], 'a number': 7, 'text': 'origin: x',
    'an object of a class': new Opaque(), 'a list that holds no pairs': ['origin', 'x'], 'values that are no text': { origin: {}, host: null } };
  for (const [name, headers] of Object.entries(cases)) {
    const events = [];
    const s = new Shield({ seed: V.seed, onEvent: (e) => events.push(e) });
    // (the plain form: what the application put together, not the request as it was received)
    const req = { clientIp: '45.9.74.1', path: '/login' };
    if (name !== 'no headers given') req.headers = headers;
    assert.equal(s.isDecoyCredential(s.plantCanary('a'), req), true, name);
    assert.equal(s._quarantine.size, 0, `${name}: nobody is quarantined`);
    assert.deepEqual(events.filter((e) => e.type !== 'log').map((e) => [e.type, e.ip, e.rule]), [['canary_seen', '45.9.74.1', 'body (planted:a)']], name);
    assert.equal(s.decideRequest({ path: '/', clientIp: '45.9.74.1', headers: {} }), null, name);
  }
});

test('isDecoyCredential: a request object is the request as it was received, and a tool is quarantined however few headers it sent', () => {
  // What a tool can send to stay under the count of headers: nothing but a length, or nothing at all.
  for (const [name, headers] of [['only a length (HTTP/1.0)', { 'content-length': '25' }], ['only a host and a transfer encoding', { host: 'app.example.com', 'transfer-encoding': 'chunked' }], ['no header at all', {}], ['headers missing from the object', undefined]]) {
    const events = [];
    const s = new Shield({ seed: V.seed, onEvent: (e) => events.push(e) });
    const req = { method: 'POST', url: '/login', httpVersion: '1.0', socket: { remoteAddress: '45.9.76.1' } };
    if (headers !== undefined) req.headers = headers;
    assert.equal(s.isDecoyCredential(s.plantCanary('a'), req), true, name);
    assert.equal(s.blocked({ ip: '45.9.76.1' }), true, `${name}: quarantined`);
    assert.deepEqual(events.filter((e) => e.type !== 'log').map((e) => [e.type, e.rule]), [['quarantine', 'canary'], ['canary_trip', 'planted:a']], name);
  }
  // A browser's form through the same request object is still reported only.
  const s = new Shield({ seed: V.seed });
  assert.equal(s.isDecoyCredential(s.plantCanary('a'), { method: 'POST', url: '/login', headers: { origin: 'https://other.example' }, socket: { remoteAddress: '45.9.76.2' } }), true);
  assert.equal(s._quarantine.size, 0);
});

test('isDecoyCredential: never throws, costs nothing for a value that holds no prefix, and does nothing on a disabled engine', () => {
  const s = new Shield({ seed: V.seed });
  let hmacs = 0;
  const h = s._h.bind(s);
  s._h = (label) => { hmacs++; return h(label); };
  for (const v of [undefined, null, 7, {}, [], '', 'x'.repeat(36), 'x'.repeat(100_000), Symbol('x'), `${s._pfx}-not-the-form-${'0'.repeat(40)}`]) assert.equal(s.isDecoyCredential(v, { clientIp: '45.9.72.1', headers: TOOL, path: '/' }), false);
  assert.equal(hmacs, 0, 'no keyed hash for a value without the prefix and the form');
  assert.equal(s.isDecoyCredential(`${s._pfxU}${'0'.repeat(32)}`), false);
  assert.equal(hmacs, 2, 'a look-alike costs the two checks of one candidate');
  const hostile = { clientIp: '45.9.72.9', path: '/', headers: new Proxy({}, { ownKeys() { throw new Error('boom'); }, get() { throw new Error('boom'); } }) };
  for (const bad of [7, 'x', [], { headers: 7 }, { headers: null, socket: null }, { get headers() { throw new Error('boom'); } }, hostile, { clientIp: '45.9.72.9', headers: TOOL, get path() { throw new Error('boom'); } }]) assert.equal(s.isDecoyCredential(s.plantCanary('a'), bad), true);
  assert.equal(s._quarantine.size, 0);
  const off = new Shield({ seed: V.seed, disabled: true });
  assert.equal(off.isDecoyCredential(s.plantCanary('a'), { clientIp: '45.9.72.2', headers: TOOL, path: '/' }), true);
  assert.equal(off._quarantine.size, 0);
  const observe = new Shield({ seed: V.seed, mode: 'observe' });
  assert.equal(observe.isDecoyCredential(s.plantCanary('a'), { clientIp: '45.9.72.3', headers: TOOL, path: '/' }), true);
  assert.equal(observe.decideRequest({ path: '/', clientIp: '45.9.72.3', headers: {} }), null, 'observe: reported, nobody refused');
  assert.equal(observe.stats().observe.wouldBlock >= 1, true);
});

test('plantCanary: an engine without a seed makes no value, as the command line makes none', () => {
  const quiet = { logger: () => {} };
  assert.throws(() => new Shield(quiet).plantCanary('crm-admin'), /REDME_SHIELD_SEED is not set/);
  assert.throws(() => new Shield({ ...quiet, seed: 'short' }).plantCanary('crm-admin'), /REDME_SHIELD_SEED is not set/);
  // with a pairing secret the engines of the installation share a key, so there is a value
  const paired = new Shield({ ...quiet, secret: 'shs_made_up_pairing_secret_0123456789' });
  assert.equal(new Shield({ ...quiet, secret: 'shs_made_up_pairing_secret_0123456789' }).isDecoyCredential(paired.plantCanary('crm-admin')), true);
  paired.close();
});

test('the stand-in for runtimes without Node.js built-ins has every public method of the engine, and the new ones never throw there', async () => {
  const saved = console.error;
  console.error = () => {};
  try {
    const edge = await import('../node/redme-shield.edge.mjs');
    const real = Object.getOwnPropertyNames(Shield.prototype).filter((n) => n !== 'constructor' && !n.startsWith('_'));
    const standIn = Object.getOwnPropertyNames(edge.Shield.prototype);
    assert.deepEqual(real.filter((n) => !standIn.includes(n)), [], 'methods of the engine that the stand-in lacks');
    const s = new edge.Shield();
    for (const req of [undefined, null, {}, { clientIp: '45.9.75.1', headers: { host: 'a' }, path: '/login' }, new Request('https://app.example.com/login')]) {
      assert.equal(s.isDecoyCredential('zz_0123456789abcdef0123456789abcdef', req), false, 'nothing is recognised, and nothing is thrown');
    }
    assert.equal(s.verifyCanary('x'), false);
    assert.throws(() => s.plantCanary('crm-admin'), /NOT ACTIVE/, 'a value cannot be made where the engine does not run: said in so many words');
    let passed = false;
    s.upgradeMiddleware()({}, {}, null, () => { passed = true; });
    assert.equal(passed, true);
    const real2 = await import('../node/redme-shield.mjs');
    assert.deepEqual(Object.keys(real2).filter((k) => !(k in edge)), [], 'exports of the engine that the stand-in lacks');
  } finally { console.error = saved; }
});

test('a planted canary in a header is found with one more keyed hash than a decoy canary, and an ordinary request with none', () => {
  const s = new Shield({ seed: V.seed });
  const value = s.plantCanary('crm-admin', 'bearer');
  let hmacs = 0;
  const h = s._h.bind(s);
  s._h = (label) => { hmacs++; return h(label); };
  s._findCanary({ authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.made-up-signature-0123456789', cookie: 'sid=0123456789abcdef0123456789abcdef0123456789' }, 'page=2', '/api/orders');
  assert.equal(hmacs, 0);
  assert.deepEqual(s._findCanary({ authorization: `Bearer ${value}` }, '', '/api'), { nonce: `${value.slice(5, 17)}tcrm-admin`, where: 'credential' });
  assert.ok(hmacs <= 6, `${hmacs}`);
});

// ---- a decoy answers a conditional request the way a file server does ---------------------------------------------

test('a decoy and its headers agree: HEAD, If-None-Match in its forms, If-Modified-Since, Range', () => {
  const s = new Shield({ seed: V.seed, mode: 'observe' });
  const mw = s.expressMiddleware();
  const get = (path, headers = {}, method = 'GET') => request(mw, { peer: '45.9.80.1', method, path, headers });
  for (const path of ['/.env', '/.git/config', '/backup.sql', '/.docker/config.json', '/wp-config.php']) {
    const full = get(path);
    assert.equal(full.status, 200);
    assert.deepEqual(Object.keys(full.hdr).sort(), ['cache-control', 'content-type', 'etag', 'last-modified', 'x-robots-tag']);
    assert.equal(parseInt(full.hdr.etag.slice(1), 16), Buffer.byteLength(full.body), 'the validator names the size of the body');
    assert.ok(!Number.isNaN(Date.parse(full.hdr['last-modified'])) && Date.parse(full.hdr['last-modified']) < Date.now());
    if (full.hdr['content-type'].startsWith('application/json')) JSON.parse(full.body);
    assert.deepEqual(get(path), full, 'the same request again: the same answer');
    const head = get(path, {}, 'HEAD');
    assert.equal(head.status, 200);
    assert.equal(head.body, undefined);
    assert.equal(head.hdr['content-length'], Buffer.byteLength(full.body), 'HEAD names the length GET sends');
    assert.deepEqual({ ...head.hdr, 'content-length': undefined }, { ...full.hdr, 'content-length': undefined });
    const etag = full.hdr.etag;
    for (const inm of [etag, `W/${etag}`, `"zz", ${etag}`, `"zz" , W/${etag} , "yy"`, '*']) {
      for (const method of ['GET', 'HEAD']) {
        const r = get(path, { 'if-none-match': inm }, method);
        assert.deepEqual([r.status, r.body], [304, undefined], `${method} ${inm}`);
        assert.deepEqual([r.hdr.etag, r.hdr['last-modified'], r.hdr['content-type'], r.hdr['content-length']], [etag, full.hdr['last-modified'], undefined, undefined]);
      }
    }
    for (const inm of ['"zz"', etag.slice(0, -2), `${etag.slice(0, -1)}0"`, `"${'z'.repeat(2000)}", ${etag}`]) assert.equal(get(path, { 'if-none-match': inm }).status, 200, inm);
    assert.equal(get(path, { 'if-modified-since': full.hdr['last-modified'] }).status, 304);
    assert.equal(get(path, { 'if-modified-since': 'Thu, 01 Jan 1970 00:00:00 GMT' }).status, 200);
    assert.equal(get(path, { 'if-modified-since': full.hdr['last-modified'], 'if-none-match': '"zz"' }).status, 200, 'If-None-Match decides when both are sent');
    assert.equal(get(path, { 'if-none-match': etag }, 'POST').status, 200, 'only GET and HEAD are conditional');
    // No ranges are offered, and a Range request gets the whole file.
    const ranged = get(path, { range: 'bytes=0-9' });
    assert.deepEqual([ranged.status, ranged.body, ranged.hdr['accept-ranges'], ranged.hdr['content-range']], [200, full.body, undefined, undefined]);
  }
  // A refusal is not a file: a HEAD request that is refused gets no length (as before).
  const strict = new Shield({ seed: V.seed });
  const smw = strict.expressMiddleware();
  assert.equal(request(smw, { peer: '45.9.80.9', path: '/.env' }).status, 200);
  const refused = request(smw, { peer: '45.9.80.9', method: 'HEAD', path: '/' });
  assert.deepEqual([refused.status, refused.hdr['content-length'], Object.keys(refused.hdr).sort()], [403, undefined, ['cache-control', 'content-type']]);
  // No decoy carries a value in the form of a real cloud key id: the made-up secrets are canaries, nothing else.
  for (const p of ['/.aws/credentials', '/.env', '/.docker/config.json', '/backup.sql']) assert.ok(!/\b(?:AKIA|ASIA|AIza|ghp_|xox[bp]-)[A-Za-z0-9]{8}/.test(get(p).body), p);
  // decideRequest() itself always returns the file: the caller writes the response.
  assert.equal(s.decideRequest({ path: '/.env', clientIp: '45.9.80.1', headers: { 'if-none-match': '*' } }).status, 200);
});
