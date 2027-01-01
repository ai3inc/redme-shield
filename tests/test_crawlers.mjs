// 6.2.0 known-crawler tests (Node.js). Pure in-process: no sockets are opened, no DNS query is sent;
// the resolver and fetch are stubbed.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Shield, CRAWLER_SNAPSHOT, crawlerOperators, fetchCrawlerRanges } from '../node/redme-shield.mjs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const V = JSON.parse(fs.readFileSync(new URL('./crawler_vectors.json', import.meta.url), 'utf8'));
const P = JSON.parse(fs.readFileSync(new URL('./crawler_policy.json', import.meta.url), 'utf8'));
const GOOGLEBOT_UA = 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)';
const HOSTING = '203.0.113.9'; // not in any published crawler range
const G = V.sample.googlebot;

function hit(s, ip, p = '/.env', headers = {}) {
  const d = s.decideRequest({ path: p, clientIp: ip, headers: { host: 'app.example.com', ...headers } });
  return d ? d.status : 'pass';
}
function bodyOf(s, ip, p = '/.env') {
  return s.decideRequest({ path: p, clientIp: ip, headers: {} }).body;
}
const literal = (file, rx) => {
  const line = rx.exec(fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'))[0];
  return JSON.parse(line.slice(line.indexOf('"'), line.lastIndexOf('"') + 1));
};

test('one snapshot is embedded in all three engines, and it is the one the vectors were made from', () => {
  const node = literal('node/redme-shield.mjs', /^const CRAWLER_SPEC = JSON\.parse\(.*\);$/m);
  const py = literal('python/redmeshield.py', /^_CRAWLER_SPEC = json\.loads\(.*\)$/m);
  const go = literal('go/redme_shield.go', /^const crawlerSpecJSON = .*$/m);
  assert.equal(node, py);
  assert.equal(node, go);
  assert.equal(crypto.createHash('sha256').update(node).digest('hex'), V.spec_sha256);
  assert.equal(CRAWLER_SNAPSHOT, V.date);
  assert.match(CRAWLER_SNAPSHOT, /^\d{4}-\d\d-\d\d$/);
  assert.deepEqual(crawlerOperators().map((o) => o.id), V.operators);
  for (const o of crawlerOperators()) if (o.url) assert.match(o.url, /^https:\/\//);
});

test('shared vectors: which operator an address belongs to', () => {
  const s = new Shield();
  for (const c of V.lookup) assert.equal(s.crawlerOf(c.ip), c.want, c.ip);
  assert.ok(V.lookup.filter((c) => c.want).length > 100 && V.lookup.filter((c) => !c.want).length > 50);
});

test('every operator: a request from its range is not deceived, refused or quarantined, and is reported', () => {
  for (const [id, ip] of Object.entries(V.sample)) {
    if (V.asked.includes(id)) continue; // the next test
    const events = [];
    const s = new Shield({ onEvent: (e) => events.push(e) });
    assert.equal(hit(s, ip, '/.env', { 'user-agent': 'anything' }), 'pass', id);
    assert.equal(hit(s, ip, '/api/orders'), 'pass', id);
    assert.equal(s.blocked({ ip }), false);
    const st = s.stats();
    assert.equal(st.quarantine.ips, 0);
    assert.equal(st.deceived, 0);
    assert.equal(st.crawlers.passed, 1);
    assert.deepEqual(st.crawlers.byRule, { decoy: 1 });
    assert.deepEqual(st.crawlers.byCrawler, { [id]: 1 });
    const ev = events.filter((e) => e.type === 'crawler_pass');
    assert.equal(ev.length, 1);
    assert.deepEqual({ ip: ev[0].ip, rule: ev[0].rule, crawler: ev[0].crawler, path: ev[0].path }, { ip, rule: 'decoy', crawler: id, path: '/.env' });
    assert.equal(st.recent.at(-1).crawler, id);
    s.close();
  }
});

test('a service that fetches what people ask for: the decoy for that request, never a quarantine of its address', async () => {
  for (const id of ['googlebot', 'bingbot', 'naver', 'gptbot', 'oai-searchbot', 'anthropic', 'perplexitybot', 'ccbot', 'amazonbot', 'mistral-index', 'applebot', 'duckduckbot', 'meta']) assert.ok(V.sample[id] && !V.asked.includes(id), id);
  for (const id of V.asked) {
    const ip = V.sample[id];
    const events = [];
    const s = new Shield({ seed: 'crawler-test-seed-0123456789', onEvent: (e) => events.push(e), requireSignedLists: false });
    const tok = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/.exec(bodyOf(s, '198.51.100.40'))[0];
    assert.equal(hit(s, ip, '/.env'), 200, id);
    assert.equal(hit(s, ip, '/'), 'pass', id);
    assert.equal(hit(s, ip, '/api/admin', { authorization: `Bearer ${tok}` }), 403, id);
    assert.equal(hit(s, ip, '/pricing'), 'pass', id);
    assert.equal(s.blocked({ ip }), false);
    assert.equal(s._quarantine.has(ip), false);
    assert.deepEqual(events.filter((e) => e.type === 'decoy_hit' && e.ip === ip).map((e) => e.rule), [`env (${id})`]);
    assert.equal(events.filter((e) => e.type === 'quarantine' && e.ip === ip).length, 0);
    // An address of theirs on the shared blocklist still passes: many people share it.
    s._lists.block.add(ip);
    assert.equal(hit(s, ip, '/'), 'pass', id);
    assert.equal(s.stats().crawlers.byRule.blocklist, 1);
    s.close();
    const o = new Shield({ mode: 'observe', mirageMode: 'observe' });
    assert.equal(hit(o, ip, '/.env'), 'pass', id);
    o.close();
    const x = new Shield({ excludeCrawlers: [id] });
    assert.equal(hit(x, ip, '/.env'), 200);
    assert.equal(hit(x, ip, '/'), 403, 'excluded: an ordinary client');
    x.close();
  }
});

test('a crawler User-Agent from an address outside the ranges gets no special treatment', () => {
  const s = new Shield();
  for (const ua of [GOOGLEBOT_UA, 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)', 'facebookexternalhit/1.1', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)', 'ClaudeBot/1.0', 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)']) {
    const ip = `203.0.113.${10 + s.stats().deceived}`;
    assert.equal(hit(s, ip, '/.env', { 'user-agent': ua }), 200, ua);
    assert.equal(hit(s, ip, '/', { 'user-agent': ua }), 403, ua);
  }
  assert.equal(s.stats().crawlers.passed, 0);
});

test('a forwarded claim is not an address: only the trust boundary decides', () => {
  // Direct public client writing a crawler address into X-Forwarded-For.
  const s = new Shield();
  const who = s.resolveClient('203.0.113.10', { 'x-forwarded-for': G });
  assert.deepEqual(who, { ip: '203.0.113.10', scope: G });
  const d = s.decideRequest({ path: '/.env', clientIp: who.ip, clientScope: who.scope, headers: {} });
  assert.equal(d.status, 200);
  assert.equal(s.stats().crawlers.passed, 0);
  // Declared proxy: the address it attests is the crawler's.
  const t = new Shield({ trustedProxies: ['10.0.0.0/8'] });
  const w2 = t.resolveClient('10.0.0.5', { 'x-forwarded-for': `198.51.100.1, ${G}` });
  assert.deepEqual(w2, { ip: G, scope: '' });
  assert.equal(t.decideRequest({ path: '/.env', clientIp: w2.ip, clientScope: w2.scope, headers: {} }), null);
});

test('paired blocklist, local quarantine and burst quarantine do not apply to a crawler address', async () => {
  const s = new Shield({ burst: 'quarantine', burstThreshold: 10, requireSignedLists: false });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ version: 'v1', ip: [G, HOSTING], cidr: [`${V.sample.bingbot}/32`] }), { status: 200 });
  s.cloudEnabled = true; s.keyId = 'sk_test_000000000000'; s._sec = 'shs_test';
  try { assert.equal(await s.refreshNow(), true); } finally { globalThis.fetch = realFetch; s.cloudEnabled = false; }
  assert.equal(hit(s, HOSTING, '/'), 403);
  assert.equal(s.blocked({ ip: HOSTING }), true);
  assert.equal(hit(s, G, '/'), 'pass');
  assert.equal(hit(s, V.sample.bingbot, '/'), 'pass');
  assert.equal(s.blocked({ ip: G }), false);
  assert.equal(s._quarantineIp(G), false);
  assert.equal(s._quarantine.size, 0);
  for (let i = 0; i < 30; i++) s._noteStatus(404, G, '', '/missing');
  for (let i = 0; i < 30; i++) s._noteStatus(404, '198.51.100.30', '', '/missing');
  assert.equal(s.blocked({ ip: G }), false);
  assert.equal(s.blocked({ ip: '198.51.100.30' }), true);
  const st = s.stats();
  assert.equal(st.bursts, 1);
  assert.ok(st.crawlers.byRule.blocklist >= 2 && st.crawlers.byRule.burst === 1);
});

test('a replayed canary from a crawler address is let through, quarantines nobody, and is reported every time', () => {
  const events = [];
  const s = new Shield({ seed: 'crawler-test-seed-0123456789', onEvent: (e) => events.push(e) });
  const tok = /[a-z][a-z0-9]{3}_[0-9a-f]{32}/.exec(bodyOf(s, '198.51.100.40'))[0];
  for (let i = 0; i < 3; i++) assert.equal(hit(s, G, '/api/admin', { authorization: `Bearer ${tok}` }), 'pass');
  assert.equal(s._quarantine.has(G), false);
  const passes = events.filter((e) => e.type === 'crawler_pass' && e.rule === 'canary');
  assert.equal(passes.length, 3);
  assert.equal(events.filter((e) => e.type === 'canary_trip').length, 0);
  // Unchanged for everyone else: the same replay from another address is refused and that address quarantined.
  assert.equal(hit(s, '198.51.100.41', '/api/admin', { authorization: `Bearer ${tok}` }), 403);
  assert.equal(hit(s, '198.51.100.41', '/'), 403);
  // ... and a cookie canary still only reports (6.1.0 behaviour), crawler or not.
  assert.equal(hit(s, '198.51.100.42', '/', { cookie: `sid=${tok}` }), 'pass');
});

test('switches: knownCrawlers off, REDME_SHIELD_CRAWLERS=off, excludeCrawlers, allowCrawlerCidrs', () => {
  for (const off of [{ knownCrawlers: 'off' }, { knownCrawlers: false }]) {
    const s = new Shield(off);
    assert.equal(hit(s, G), 200);
    assert.equal(hit(s, G, '/'), 403);
    assert.equal(s.crawlerOf(G), '');
    assert.equal(s.stats().crawlers.enabled, false);
  }
  process.env.REDME_SHIELD_CRAWLERS = 'off';
  try { assert.equal(hit(Shield.fromEnv(), G), 200); } finally { delete process.env.REDME_SHIELD_CRAWLERS; }
  const ex = new Shield({ excludeCrawlers: ['GoogleBot'] });
  assert.equal(hit(ex, G), 200);
  assert.equal(hit(ex, V.sample.bingbot), 'pass');
  assert.ok(!ex.stats().crawlers.operators.includes('googlebot'));
  process.env.REDME_SHIELD_CRAWLERS_EXCLUDE = 'bingbot, applebot';
  try {
    const e2 = Shield.fromEnv();
    assert.equal(hit(e2, V.sample.bingbot), 200);
    assert.equal(hit(e2, G), 'pass');
  } finally { delete process.env.REDME_SHIELD_CRAWLERS_EXCLUDE; }
  const cu = new Shield({ allowCrawlerCidrs: ['203.0.113.0/24', '2001:db8:77::/48'] });
  assert.equal(cu.crawlerOf('203.0.113.200'), 'custom');
  assert.equal(hit(cu, '203.0.113.200'), 'pass');
  assert.equal(hit(cu, '2001:db8:77::5'), 'pass');
  assert.equal(hit(cu, '198.51.100.50'), 200);
  // The emergency switch still wins.
  assert.equal(new Shield({ disabled: true }).crawlerOf(G), '');
});

test('requests that pass never reach the crawler table, and nothing is fetched or resolved on its own', async () => {
  let fetched = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => { fetched++; throw new Error('no network in tests'); };
  try {
    const s = new Shield();
    let lookups = 0;
    const real = s._crawlerOf.bind(s);
    s._crawlerOf = (ip) => { lookups++; return real(ip); };
    for (let i = 0; i < 2000; i++) hit(s, i % 2 ? G : `198.51.${i % 250}.${i % 200}`, `/api/orders/${i}`, { 'user-agent': GOOGLEBOT_UA, cookie: 'sid=abc' });
    assert.equal(lookups, 0);
    assert.equal(s._crw.table, null);
    assert.equal(s._crw.dns, null);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(fetched, 0);
    assert.equal(s.stats().crawlers.dns.enabled, false);
  } finally { globalThis.fetch = realFetch; }
});

// ---- DNS verification (opt-in) ---------------------------------------------------------------------------------------

const YETI = '198.51.100.60'; // stands in for a crawler that publishes no ranges
function resolver(map, log = []) {
  return {
    reverse: async (ip) => { log.push(`ptr ${ip}`); const v = map.ptr[ip]; if (v === undefined) throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); if (v === 'hang') return new Promise(() => {}); return v; },
    resolve: async (host, fam) => { log.push(`fwd${fam} ${host}`); const v = map.fwd[host]; if (v === undefined) throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); return v; },
  };
}

test('DNS: forward-confirmed reverse DNS verifies; the first request follows the ordinary rules and is then undone', async () => {
  const log = [];
  const events = [];
  const s = new Shield({ crawlerDns: true, onEvent: (e) => events.push(e), crawlerDnsResolver: resolver({ ptr: { [YETI]: ['crawl.198-51-100-60.web.naver.com.'] }, fwd: { 'crawl.198-51-100-60.web.naver.com': ['198.51.100.61', YETI] } }, log) });
  assert.equal(hit(s, YETI), 200);                 // not known yet: ordinary rule
  assert.equal(s._quarantine.has(YETI), true);
  assert.equal(await s.verifyCrawler(YETI), 'naver');
  assert.equal(s._quarantine.has(YETI), false);    // undone
  assert.equal(hit(s, YETI), 'pass');
  assert.equal(hit(s, YETI, '/'), 'pass');
  assert.equal(s.crawlerOf(YETI), 'naver');
  assert.deepEqual(log, [`ptr ${YETI}`, 'fwd4 crawl.198-51-100-60.web.naver.com']); // one lookup, then cached
  const ev = events.find((e) => e.type === 'crawler_verified');
  assert.deepEqual({ ip: ev.ip, crawler: ev.crawler, rule: ev.rule }, { ip: YETI, crawler: 'naver', rule: 'crawl.198-51-100-60.web.naver.com' });
  const d = s.stats().crawlers.dns;
  assert.deepEqual({ lookups: d.lookups, verified: d.verified, cached: d.cached }, { lookups: 1, verified: 1, cached: 1 });
});

test('DNS: a PTR name alone proves nothing', async () => {
  const cases = {
    '198.51.100.70': { ptr: ['crawl-66-249-66-1.googlebot.com'], fwd: { 'crawl-66-249-66-1.googlebot.com': ['66.249.66.1'] } },        // forward points elsewhere
    '198.51.100.71': { ptr: ['googlebot.com.attacker.example'], fwd: { 'googlebot.com.attacker.example': ['198.51.100.71'] } },        // suffix on the wrong side
    '198.51.100.72': { ptr: ['notgooglebot.com'], fwd: { 'notgooglebot.com': ['198.51.100.72'] } },                                    // not a sub-domain
    '198.51.100.73': { ptr: ['googlebot.com'], fwd: { 'googlebot.com': ['198.51.100.73'] } },                                          // the bare suffix
    '198.51.100.74': { ptr: ['crawl-1.googlebot.com'], fwd: {} },                                                                      // forward does not exist
    '198.51.100.75': { ptr: ['ec2-198-51-100-75.compute-1.amazonaws.com'], fwd: { 'ec2-198-51-100-75.compute-1.amazonaws.com': ['198.51.100.75'] } },
    '198.51.100.76': { ptr: ['x y.googlebot.com'], fwd: { 'x y.googlebot.com': ['198.51.100.76'] } },                                  // not a host name
  };
  for (const [ip, c] of Object.entries(cases)) {
    const s = new Shield({ crawlerDns: true, allowCrawlerDomains: ['amazonaws.com', 'com', '*.example-bot.com'], crawlerDnsResolver: resolver({ ptr: { [ip]: c.ptr }, fwd: c.fwd }) });
    assert.equal(await s.verifyCrawler(ip), '', ip);
    assert.equal(hit(s, ip), 200, ip);
    assert.equal(hit(s, ip, '/'), 403, ip);
    assert.ok(s.stats().warnings.includes('crawler_domain_refused'));
    assert.ok(s.stats().crawlers.dns.suffixes.includes('example-bot.com') && !s.stats().crawlers.dns.suffixes.includes('amazonaws.com'));
  }
});

test('DNS: a domain of your own (the "allow by domain" case), IPv6, and at most two forward lookups', async () => {
  const log = [];
  const six = '2001:db8:5::9';
  const s = new Shield({ allowCrawlerDomains: ['Example-Bot.com.'], crawlerDnsResolver: resolver({
    ptr: { '198.51.100.80': ['a.example-bot.com'], [six]: ['v6.fetch.example-bot.com'], '198.51.100.81': ['n1.example-bot.com', 'n2.example-bot.com', 'n3.example-bot.com', 'n4.example-bot.com'] },
    fwd: { 'a.example-bot.com': ['198.51.100.80'], 'v6.fetch.example-bot.com': ['2001:DB8:5:0::9'], 'n1.example-bot.com': ['192.0.2.1'], 'n2.example-bot.com': ['192.0.2.1'], 'n3.example-bot.com': ['198.51.100.81'] },
  }, log) });
  assert.equal(await s.verifyCrawler('198.51.100.80'), 'example-bot.com');
  assert.equal(await s.verifyCrawler(six), 'example-bot.com');
  assert.ok(log.includes('fwd6 v6.fetch.example-bot.com'));
  assert.equal(await s.verifyCrawler('198.51.100.81'), '');           // the third name is never tried
  assert.equal(log.filter((l) => l.startsWith('fwd4 n')).length, 2);
});

test('DNS: a slow resolver costs the request nothing and is given up on at the deadline', async () => {
  const s = new Shield({ crawlerDns: true, crawlerDnsTimeoutMs: 60, crawlerDnsResolver: resolver({ ptr: { '198.51.100.90': 'hang' }, fwd: {} }) });
  s.crawlerOf('10.0.0.1'); // builds the table once, outside the timed part
  const t0 = process.hrtime.bigint();
  assert.equal(hit(s, '198.51.100.90'), 200);
  assert.ok(Number(process.hrtime.bigint() - t0) / 1e6 < 100, 'the decision does not wait for DNS');
  const t1 = Date.now();
  assert.equal(await s.verifyCrawler('198.51.100.90'), '');
  const took = Date.now() - t1;
  assert.ok(took >= 40 && took < 500, `gave up after ${took} ms`);
  const d = s.stats().crawlers.dns;
  assert.deepEqual({ failed: d.failed, inProgress: d.inProgress }, { failed: 1, inProgress: 0 });
  assert.equal(hit(s, '198.51.100.90', '/'), 403);  // not verified = the ordinary rules, nothing stricter
  // A failure is remembered for a short while only; a definite "no" for longer.
  const now = performance.now();
  assert.ok(s._crw.dns.cache.get('198.51.100.90').until - now <= 300_000);
  const n = new Shield({ crawlerDns: true, crawlerDnsResolver: resolver({ ptr: {}, fwd: {} }) });
  await n.verifyCrawler('198.51.100.91');
  assert.ok(n._crw.dns.cache.get('198.51.100.91').until - now > 3_000_000);
  assert.equal(n.stats().crawlers.dns.unverified, 1);
});

test('DNS: lookups, memory and repeated work are bounded', async () => {
  let started = 0;
  const hang = { reverse: () => { started++; return new Promise(() => {}); }, resolve: async () => [] };
  const s = new Shield({ crawlerDns: true, crawlerDnsTimeoutMs: 80, crawlerDnsResolver: hang });
  for (let i = 0; i < 500; i++) hit(s, `198.51.${100 + (i >> 8)}.${i & 255}`);
  assert.equal(started, 8);                                    // at most eight in flight
  assert.equal(s._crw.dns.flying.size, 8);
  assert.equal(s.stats().crawlers.dns.skipped, 492);
  for (let i = 0; i < 50; i++) hit(s, '198.51.100.0', '/');     // the same address again: no second lookup
  assert.equal(started, 8);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(s._crw.dns.flying.size, 0);
  // Cache: capped, oldest entries go first.
  const quick = new Shield({ crawlerDns: true, crawlerDnsResolver: resolver({ ptr: {}, fwd: {} }) });
  const d = quick._crw.dns;
  for (let i = 0; i < 6000; i++) { d.tokens = 20; await quick.verifyCrawler(`100.${128 + (i >> 16)}.${(i >> 8) & 255}.${i & 255}`); }
  assert.equal(d.cache.size, 4096);
  assert.equal(d.cache.has('100.128.0.0'), false);
  // Private and loopback addresses are never looked up.
  let asked = 0;
  const p = new Shield({ crawlerDns: true, crawlerDnsResolver: { reverse: async () => { asked++; return []; }, resolve: async () => [] } });
  for (const ip of ['10.1.2.3', '127.0.0.1', '192.168.1.1', '::1', '']) await p.verifyCrawler(ip);
  assert.equal(asked, 0);
});

// ---- Range updates (opt-in) ------------------------------------------------------------------------------------------

function stubFetch(answer) {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => { calls.push({ url: String(url), init }); return answer(String(url)); };
  return { calls, restore: () => { globalThis.fetch = realFetch; } };
}
const json = (prefixes) => new Response(JSON.stringify({ creationTime: 'x', prefixes }), { status: 200 });

test('update: only the published URLs are contacted, without redirects, and the lists are validated', async () => {
  const f = stubFetch((url) => {
    if (url.includes('common-crawlers')) return json([{ ipv4Prefix: '192.0.2.0/24' }, { ipv6Prefix: '2001:db8:1::/48' }]);
    if (url.includes('bingbot')) return new Response('', { status: 503 });
    if (url.includes('applebot')) return json([{ ipv4Prefix: '10.0.0.0/8' }]);                      // private
    if (url.includes('gptbot')) return json([{ ipv4Prefix: '192.0.2.0/24' }, { ipv4Prefix: '0.0.0.0/0' }]); // one broad entry spoils the list
    if (url.includes('searchbot')) return new Response('<html>blocked</html>', { status: 200 });
    if (url.includes('chatgpt-user')) return json([]);                                              // empty
    if (url.includes('adsbot')) return new Response(JSON.stringify({ prefixes: [{ name: 'x' }] }), { status: 200 });
    if (url.includes('telegram')) return new Response('192.0.2.128/25\n\n# note\n2001:db8:2::/48\n', { status: 200 });
    if (url.includes('perplexitybot')) return new Response('x'.repeat(1024 * 1024 + 10), { status: 200 });
    if (url.includes('discord')) throw new TypeError('fetch failed');
    return new Response('nope', { status: 404 });
  });
  try {
    const doc = await fetchCrawlerRanges({ timeoutMs: 1000 });
    const want = crawlerOperators().filter((o) => o.url).map((o) => o.url).sort();
    assert.deepEqual(f.calls.map((c) => c.url).sort(), want);
    for (const c of f.calls) {
      assert.equal(c.init.redirect, 'error');
      assert.ok(c.init.signal instanceof AbortSignal);
      assert.deepEqual(Object.keys(c.init.headers).sort(), ['accept', 'user-agent']);
      assert.match(c.init.headers['user-agent'], /^redme-shield\/\d+\.\d+\.\d+ \(crawler range update\)$/);
      assert.equal(c.init.body, undefined);
    }
    assert.deepEqual(Object.keys(doc.ops).sort(), ['googlebot', 'telegram']);
    assert.deepEqual(doc.ops.telegram, ['192.0.2.128/25', '2001:db8:2::/48']);
    for (const id of ['bingbot', 'applebot', 'gptbot', 'oai-searchbot', 'chatgpt-user', 'oai-adsbot', 'perplexitybot', 'discord', 'anthropic']) assert.ok(doc.failed[id], id);
    assert.equal(doc.failed.meta, undefined);   // snapshot only: never fetched
  } finally { f.restore(); }
});

test('update: a failed, invalid or sharply shrunk list leaves the ranges in use untouched', async () => {
  const s = new Shield();
  const telegram = V.sample.telegram;
  const f = stubFetch((url) => {
    if (url.includes('telegram')) return new Response('192.0.2.0/24\n198.51.100.0/24\n91.108.4.0/22\n91.108.8.0/22\n91.108.12.0/22\n91.108.16.0/22\n91.108.56.0/22\n', { status: 200 });
    if (url.includes('common-crawlers')) return json([{ ipv4Prefix: '192.0.2.0/24' }]);            // 1 entry instead of hundreds
    return new Response('', { status: 500 });
  });
  try {
    const rep = await s.refreshCrawlerRanges({ timeoutMs: 1000 });
    assert.deepEqual(rep.updated, ['telegram']);
    assert.match(rep.kept.googlebot, /^shrank from \d+ to 1 entries$/);
    assert.equal(rep.kept.bingbot, 'HTTP 500');
    assert.equal(s.crawlerOf(G), 'googlebot');                 // kept
    assert.equal(s.crawlerOf(V.sample.bingbot), 'bingbot');    // kept
    assert.equal(s.crawlerOf(V.sample.meta), 'meta');          // not refreshable, kept
    assert.equal(s.crawlerOf('192.0.2.77'), 'telegram');       // new
    assert.equal(s.crawlerOf('149.154.160.1'), '');            // gone from the published list
    assert.equal(s.crawlerOf(telegram), telegram.startsWith('91.108.') ? 'telegram' : '');
    const st = s.stats().crawlers;
    assert.equal(st.source, 'refreshed');
    assert.notEqual(st.updated, CRAWLER_SNAPSHOT);
    // A second update that fails everywhere changes nothing.
    f.restore();
    const g = stubFetch(() => { throw new Error('offline'); });
    try {
      const rep2 = await s.refreshCrawlerRanges();
      assert.deepEqual(rep2.updated, []);
      assert.equal(s.crawlerOf('192.0.2.77'), 'telegram');
    } finally { g.restore(); }
    const off = new Shield({ knownCrawlers: 'off' });
    assert.deepEqual((await off.refreshCrawlerRanges()).updated, []);
  } finally { f.restore(); }
});

test('ranges file: read once at start, validated, and ignored as a whole or per operator when it is not usable', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rs-crawlers-'));
  try {
    const good = path.join(dir, 'ranges.json');
    fs.writeFileSync(good, JSON.stringify({ format: 1, updated: '2027-01-02T03:04:05.000Z', ops: { discord: Array.from({ length: 12 }, (_, i) => `192.0.2.${i}/32`), bingbot: ['192.168.0.0/16'], nobody: ['192.0.2.200/32'] } }));
    const s = new Shield({ crawlersFile: good });
    assert.equal(s.crawlerOf('192.0.2.3'), 'discord');
    assert.equal(s.crawlerOf(V.sample.discord), '');
    assert.equal(s.crawlerOf(V.sample.bingbot), 'bingbot');     // its entry in the file was private: built-in kept
    assert.equal(s.crawlerOf('192.0.2.200'), '');               // unknown operator ids are not taken
    assert.deepEqual({ source: s.stats().crawlers.source, updated: s.stats().crawlers.updated }, { source: 'file', updated: '2027-01-02T03:04:05.000Z' });
    assert.ok(s.stats().warnings.includes('crawlers_file_partial'));
    process.env.REDME_SHIELD_CRAWLERS_FILE = good;
    try { assert.equal(Shield.fromEnv().crawlerOf('192.0.2.3'), 'discord'); } finally { delete process.env.REDME_SHIELD_CRAWLERS_FILE; }
    for (const [name, text] of [['broken.json', '{not json'], ['shape.json', '[1,2]'], ['empty.json', '{"ops":{}}'], ['proto.json', '{"ops":{"__proto__":["192.0.2.0/24"],"constructor":["192.0.2.0/24"]}}']]) {
      const file = path.join(dir, name);
      fs.writeFileSync(file, text);
      const b = new Shield({ crawlersFile: file });
      assert.equal(b.crawlerOf(G), 'googlebot', name);
      assert.equal(b.crawlerOf('192.0.2.1'), '', name);
      assert.ok(b.stats().warnings.includes('crawlers_file'), name);
      assert.equal(b.stats().crawlers.source, 'builtin');
    }
    const missing = new Shield({ crawlersFile: path.join(dir, 'nope.json') });
    assert.equal(missing.crawlerOf(G), 'googlebot');
    assert.equal(new Shield({ crawlersFile: dir }).crawlerOf(G), 'googlebot');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('validation floor: nothing private, reserved or broader than /12 (IPv4) and /24 (IPv6) is ever taken', () => {
  const s = new Shield();
  const base = Array.from({ length: 12 }, (_, i) => `192.0.2.${i}/32`);
  for (const bad of ['10.0.0.0/8', '192.168.1.0/24', '172.16.0.0/12', '127.0.0.1', '169.254.1.0/24', '100.64.0.0/10', '224.0.0.0/4', '0.0.0.0/0', '8.0.0.0/8', '192.160.0.0/12',
    '::/0', '2000::/3', '2001::/16', 'fc00::/7', 'fe80::/10', '::1', '::ffff:8.8.8.8', 'not-an-ip', '1.2.3.4/33', '1.2.3.4/-1', '1.2.3.4/', '2001:db8::/129', ' ', '1.2.3.4/24/1',
    '2001:db8::1%eth0', '1.2.3.4/٣٢', '01.2.3.4']) {
    const rep = s.loadCrawlerRanges({ ops: { discord: [...base, bad] } });
    assert.deepEqual(rep.updated, [], bad);
    assert.ok(rep.kept.discord, bad);
  }
  assert.deepEqual(s.loadCrawlerRanges({ ops: { discord: 'x' } }).updated, []);
  assert.deepEqual(s.loadCrawlerRanges({ ops: { discord: [1, 2] } }).updated, []);
  assert.deepEqual(s.loadCrawlerRanges(null).updated, []);
  assert.deepEqual(s.loadCrawlerRanges({ ops: [] }).updated, []);
  assert.deepEqual(s.loadCrawlerRanges({ ops: { discord: Array.from({ length: 5001 }, () => '192.0.2.1/32') } }).updated, []);
  assert.equal(s.stats().crawlers.source, 'builtin');
  // The floor is /12 and /24 per entry; what a whole list may cover is limited separately (see the next tests).
  for (const bad of ['8.0.0.0/11', '2001:db8::/23']) assert.match(s.loadCrawlerRanges({ ops: { meta: [bad] } }).kept.meta, /malformed, not public or too broad/, bad);
  const meta = crawlerOperators().find((o) => o.id === 'meta');
  const m = new Shield();
  const have = Array.from({ length: meta.entries }, (_, i) => `31.13.${i * 8}.0/24`);
  assert.deepEqual(m.loadCrawlerRanges({ ops: { meta: [...have, '8.8.0.0/12', '2001:db8::/32'] } }).updated, ['meta']);
  assert.equal(m.crawlerOf('8.15.255.255'), 'meta');
  assert.equal(m.crawlerOf('2001:db8:1::1'), 'meta');
});

test('crawler reports cannot crowd out other detections', () => {
  const events = [];
  const s = new Shield({ onEvent: (e) => events.push(e), trustProxy: false });
  // 300 different addresses of one crawler range hit decoys, then one real prober does.
  const [a, b, c] = V.sample.meta.split('.').map(Number);
  for (let i = 0; i < 300; i++) {
    const ip = `${a}.${b}.${c + (i >> 8)}.${i & 255}`;
    assert.equal(s.crawlerOf(ip), 'meta');
    assert.equal(hit(s, ip, '/.env'), 'pass');
  }
  assert.equal(s.stats().crawlers.passed, 300);
  hit(s, '198.51.100.99', '/.git/config');
  const types = events.map((e) => e.type);
  const told = types.filter((t) => t === 'crawler_pass').length;
  assert.ok(told >= 10 && told <= 11, `${told} crawler reports`);
  assert.ok(types.includes('decoy_hit') && types.includes('quarantine'));
  const recent = s.stats().recent;
  assert.ok(recent.some((r) => r.type === 'decoy_hit' && r.ip === '198.51.100.99'));
  assert.ok(s.stats().suppressedEvents > 0);
});

// ---- Reverse-DNS rules, refused domains, and what an update may bring in ---------------------------------------------

test('DNS: the host-name rules of the built-in operators (shared vectors, forward confirmed each time)', async () => {
  const ptr = {};
  const fwd = {};
  P.hosts.forEach((c, i) => { const ip = `198.51.100.${100 + i}`; ptr[ip] = [`${c.host}.`]; fwd[c.host] = [ip]; });
  const s = new Shield({ crawlerDns: true, crawlerDnsResolver: resolver({ ptr, fwd }) });
  for (const [i, c] of P.hosts.entries()) {
    const ip = `198.51.100.${100 + i}`;
    s._crw.dns.tokens = 20;
    assert.equal(await s.verifyCrawler(ip), c.id, c.host);
  }
});

test('DNS: allowCrawlerDomains takes a name only if it is yours to vouch for, and says so when it refuses', () => {
  for (const c of P.domains) {
    const warnings = [];
    const s = new Shield({ allowCrawlerDomains: [c.in], onEvent: (e) => { if (e.type === 'log' && e.code === 'crawler_domain_refused') warnings.push(e); } });
    const st = s.stats().crawlers.dns;
    if (c.ok) {
      assert.equal(st.enabled, true, c.in);
      assert.ok(st.suffixes.includes(c.suffix), `${c.in} -> ${c.suffix}`);
      assert.deepEqual(st.refused, [], c.in);
      assert.equal(warnings.length, 0, c.in);
    } else {
      assert.equal(st.enabled, false, `${c.in}: naming only refused domains does not switch the lookups on`);
      assert.equal(warnings.length, 1, c.in);
      assert.equal(warnings[0].code, 'crawler_domain_refused');
      assert.ok(warnings[0].message.includes(c.why), `${c.in}: ${warnings[0].message}`);
      assert.match(warnings[0].message, /^Configuration error in allowCrawlerDomains: ignored "/);
      const forced = new Shield({ crawlerDns: true, allowCrawlerDomains: [c.in] }).stats().crawlers.dns;
      assert.equal(forced.enabled, true);
      assert.equal(forced.refused.length, 1, c.in);
      assert.ok(forced.refused[0].includes(c.why), c.in);
    }
  }
  // One bad entry does not spoil the others.
  const mixed = new Shield({ allowCrawlerDomains: ['compute-1.amazonaws.com', 'example-bot.com', 'co.uk'] }).stats().crawlers.dns;
  assert.equal(mixed.enabled, true);
  assert.equal(mixed.refused.length, 2);
  assert.ok(mixed.suffixes.includes('example-bot.com') && !mixed.suffixes.some((x) => x.includes('amazonaws') || x === 'co.uk'));
  // Google's names are recognised only in the form Google documents.
  const sfx = new Shield({ crawlerDns: true }).stats().crawlers.dns.suffixes;
  assert.ok(sfx.includes('google-proxy-*.google.com') && sfx.includes('rate-limited-proxy-*.google.com') && sfx.includes('googlebot.com') && !sfx.includes('google.com') && sfx.includes('web.naver.com'));
});

test('DNS: excludeCrawlers also switches off the reverse-DNS rule of the same operator', async () => {
  const ip = '66.102.6.9';
  const sp = '198.51.100.120';
  const r = resolver({ ptr: { [ip]: ['google-proxy-66-102-6-9.google.com'], [sp]: ['rate-limited-proxy-198-51-100-120.google.com'] }, fwd: { 'google-proxy-66-102-6-9.google.com': [ip], 'rate-limited-proxy-198-51-100-120.google.com': [sp] } });
  const on = new Shield({ crawlerDns: true, crawlerDnsResolver: r });
  assert.equal(on.crawlerOf(ip), 'google-fetchers');       // by range
  assert.equal(await on.verifyCrawler(sp), 'google-special');
  const off = new Shield({ crawlerDns: true, excludeCrawlers: ['google-fetchers'], crawlerDnsResolver: r });
  assert.equal(off.crawlerOf(ip), '');                      // the range is gone ...
  assert.equal(await off.verifyCrawler(ip), '');            // ... and so is the host-name rule
  assert.equal(hit(off, ip), 200);                          // an ordinary client again
  assert.equal(hit(off, ip, '/'), 403);
  assert.equal(await off.verifyCrawler(sp), 'google-special'); // another operator is not affected
  assert.ok(!off.stats().crawlers.dns.suffixes.includes('google-proxy-*.google.com'));
  const both = new Shield({ crawlerDns: true, excludeCrawlers: ['google-special', 'googlebot'], crawlerDnsResolver: r });
  assert.equal(await both.verifyCrawler(sp), '');
  assert.ok(!both.stats().crawlers.dns.suffixes.some((x) => x.startsWith('rate-limited') || x === 'googlebot.com'));
});

test('address spellings: a zone identifier exists only on IPv6', () => {
  const s = new Shield();
  for (const c of P.ips) assert.equal(s.crawlerOf(c.ip), c.id, c.ip);
});

// A list of IPv4 prefixes of one size, from 11.0.0.0 up (public, never private or reserved).
const blocks = (n, bits) => Array.from({ length: n }, (_, i) => `${11 + Math.floor((i * 2 ** (32 - bits)) / 2 ** 24)}.${(Math.floor((i * 2 ** (32 - bits)) / 65536) & 255)}.${(Math.floor((i * 2 ** (32 - bits)) / 256) & 255)}.${(i * 2 ** (32 - bits)) & 255}/${bits}`);

test('update: a list that suddenly covers a large part of the address space is not taken', () => {
  const s = new Shield();
  const before = s.stats().crawlers;
  // 2,000 /12 blocks in place of the 20 addresses of an operator: refused, and the table stays as it was.
  const flood = [];
  for (let a = 11; flood.length < 2000; a++) for (let b = 0; b < 256 && flood.length < 2000; b += 16) if (![100, 127, 169, 172, 192].includes(a)) flood.push(`${a}.${b}.0.0/12`);
  const rep = s.loadCrawlerRanges({ ops: { discord: flood } });
  assert.deepEqual(rep.updated, []);
  assert.equal(rep.kept.discord, 'grew from 20 to 2000 entries');
  for (const ip of ['185.220.101.5', '1.1.1.1', '11.16.0.1']) assert.equal(s.crawlerOf(ip), '', ip);
  assert.equal(s.crawlerOf(V.sample.discord), 'discord');
  assert.equal(s.stats().crawlers.source, before.source);
  // Few entries, many addresses: 60 /12 blocks, ten /16 blocks, one /17.
  assert.match(s.loadCrawlerRanges({ ops: { discord: blocks(60, 12) } }).kept.discord, /^covers 62914560 IPv4 addresses, more than the 2097152 allowed for one operator$/);
  assert.match(s.loadCrawlerRanges({ ops: { discord: blocks(10, 16) } }).kept.discord, /^covers 655360 IPv4 addresses, more than 3 times the 20 in use$/);
  assert.match(s.loadCrawlerRanges({ ops: { discord: [...blocks(12, 32), '11.0.0.0/17'] } }).kept.discord, /more than 3 times the 20 in use$/);
  // Ordinary growth is taken: more addresses, a newly published /19.
  const ok = s.loadCrawlerRanges({ ops: { discord: [...blocks(40, 32), '11.0.0.0/19'] } });
  assert.deepEqual(ok.updated, ['discord']);
  assert.equal(s.crawlerOf('11.0.8.77'), 'discord');
  // An operator with big ranges of its own may grow to three times that, not beyond one operator's cap.
  const meta = crawlerOperators().find((o) => o.id === 'meta');
  const own = Array.from({ length: meta.entries }, (_, i) => `31.13.${i * 8}.0/24`);
  assert.deepEqual(new Shield().loadCrawlerRanges({ ops: { meta: [...own, '8.8.0.0/12'] } }).updated, ['meta']);
  assert.match(new Shield().loadCrawlerRanges({ ops: { meta: [...own, '8.0.0.0/12', '9.0.0.0/12'] } }).kept.meta, /^covers 2104064 IPv4 addresses, more than the 2097152 allowed for one operator$/);
  assert.match(new Shield().loadCrawlerRanges({ ops: { telegram: ['91.108.4.0/22', '91.108.8.0/22', '91.108.12.0/22', '91.108.16.0/22', '91.108.56.0/22', '149.154.160.0/20', '2a0a:f280::/32', '2001:db8::/24'] } }).kept.telegram, /^covers 1103806595072 IPv6 \/64s, more than the 1099511627776 allowed for one operator$/);
  assert.deepEqual(new Shield().loadCrawlerRanges({ ops: { telegram: ['91.108.4.0/22', '91.108.8.0/22', '91.108.12.0/22', '91.108.16.0/22', '91.108.56.0/22', '149.154.160.0/20', '2a0a:f280::/32', '2001:db8::/32'] } }).updated, ['telegram']);
});

test('update: all operators together are held to a limit as well', () => {
  const s = new Shield();
  // State after many successive updates: two operators already at their own limit of 2,097,152 addresses.
  s._crw.lists = { meta: ['11.0.0.0/12', '11.16.0.0/12'], 'google-agents': ['12.0.0.0/12', '12.16.0.0/12'], telegram: ['91.108.4.0/22', '91.108.8.0/22'] };
  const rep = s.loadCrawlerRanges({ ops: { telegram: ['91.108.4.0/22', '91.108.8.0/22', '149.154.160.0/20'] } });
  assert.deepEqual(rep.updated, []);
  assert.equal(rep.kept.telegram, 'the combined ranges would cover 4200448 IPv4 addresses and 0 IPv6 /64s, more than the 4194304 and 2199023255552 allowed');
  assert.equal(s.crawlerOf('149.154.160.5'), '');
  // The same list is taken when the others leave room.
  s._crw.lists.meta = ['11.0.0.0/12'];
  assert.deepEqual(s.loadCrawlerRanges({ ops: { telegram: ['91.108.4.0/22', '91.108.8.0/22', '149.154.160.0/20'] } }).updated, ['telegram']);
  assert.equal(s.crawlerOf('149.154.160.5'), 'telegram');
});

test('update: a list that is not taken is reported, by refreshCrawlerRanges and in the log', async () => {
  const flood = Array.from({ length: 200 }, (_, i) => ({ ipv4Prefix: `${11 + (i >> 4)}.${(i & 15) * 16}.0.0/12` }));
  const f = stubFetch((url) => (url.includes('discord') ? json(flood) : new Response('', { status: 500 })));
  const events = [];
  try {
    const s = new Shield({ onEvent: (e) => { if (e.type === 'log' && e.code.startsWith('crawlers_')) events.push(e); } });
    const rep = await s.refreshCrawlerRanges({ timeoutMs: 1000 });
    assert.deepEqual(rep.updated, []);
    assert.equal(rep.kept.discord, 'grew from 20 to 200 entries');
    assert.equal(rep.kept.bingbot, 'HTTP 500');
    assert.equal(s.crawlerOf('11.16.0.1'), '');
    assert.equal(s.crawlerOf(V.sample.discord), 'discord');
    assert.deepEqual(events.map((e) => e.code), ['crawlers_update_kept']);
    assert.match(events[0].message, /kept for discord \(grew from 20 to 200 entries\)/);
  } finally { f.restore(); }
});

test('update: a list that grew by more than half is taken, and logged', () => {
  const events = [];
  const s = new Shield({ onEvent: (e) => { if (e.type === 'log' && e.code.startsWith('crawlers_')) events.push(e); } });
  const meta = crawlerOperators().find((o) => o.id === 'meta');
  const own = Array.from({ length: meta.entries }, (_, i) => `31.13.${i * 8}.0/24`);
  assert.deepEqual(s.loadCrawlerRanges({ ops: { meta: [...own, '8.8.0.0/12'] } }).updated, ['meta']);
  assert.deepEqual(events.map((e) => e.code), ['crawlers_list_grew']);
  assert.match(events[0].message, /^Crawler ranges: a list grew by more than half \(meta 530432 to 1055488 IPv4 addresses\)\./);
});

test('CLI: crawlers update writes only the lists the engine would take, and says why it kept the others', async () => {
  const { runCli } = await import('../cli/redme-shield.mjs');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rs-crawlers-cli-'));
  const flood = Array.from({ length: 200 }, (_, i) => ({ ipv4Prefix: `${11 + (i >> 4)}.${(i & 15) * 16}.0.0/12` }));
  const f = stubFetch((url) => {
    if (url.includes('discord')) return json(flood);
    if (url.includes('telegram')) return new Response('91.108.4.0/22\n91.108.8.0/22\n91.108.12.0/22\n91.108.16.0/22\n91.108.56.0/22\n149.154.160.0/20\n2a0a:f280::/32\n', { status: 200 });
    return new Response('', { status: 500 });
  });
  const lines = [];
  const orig = [console.log, console.error];
  console.log = (...a) => lines.push(a.join(' '));
  console.error = (...a) => lines.push(a.join(' '));
  try {
    const file = path.join(dir, 'out.json');
    const code = await runCli(['node', 'redme-shield', 'crawlers', 'update', '--out', file], dir);
    assert.equal(code, 0);
    const written = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.deepEqual(Object.keys(written.ops), ['telegram']);
    assert.match(lines.join('\n'), /discord\s+built-in list stays in use \(grew from 20 to 200 entries\)/);
    assert.equal(new Shield({ crawlersFile: file }).crawlerOf('149.154.160.5'), 'telegram');
    // Nothing usable: nothing is written.
    f.restore();
    const g = stubFetch((url) => (url.includes('discord') ? json(flood) : new Response('', { status: 500 })));
    try {
      const other = path.join(dir, 'none.json');
      lines.length = 0;
      assert.equal(await runCli(['node', 'redme-shield', 'crawlers', 'update', '--out', other], dir), 1);
      assert.ok(!fs.existsSync(other));
      assert.match(lines.join('\n'), /No list could be used \(.*discord: grew from 20 to 200 entries/);
    } finally { g.restore(); }
  } finally { [console.log, console.error] = orig; f.restore(); fs.rmSync(dir, { recursive: true, force: true }); }
});
