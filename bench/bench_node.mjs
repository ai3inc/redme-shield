// Redme Shield — reproducible in-process micro-benchmark (Node.js). No sockets are opened.
// Usage: node bench/bench_node.mjs [--json] [--n 200000] [--sdk ../node/redme-shield.mjs]
// Measures the middleware's own cost per request (mock req/res), not network or framework time.
import crypto from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const args = process.argv.slice(2);
const argv = (k, d) => { const i = args.indexOf(k); return i >= 0 && args[i + 1] ? args[i + 1] : d; };
const N = Number(argv('--n', 200000));
const sdkPath = path.resolve(argv('--sdk', new URL('../node/redme-shield.mjs', import.meta.url).pathname));
for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];

const BIG_LISTS = {
  version: 'bench-1',
  ip: Array.from({ length: 50000 }, (_, i) => `203.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`),
  cidr: Array.from({ length: 10000 }, (_, i) => `45.${(i >> 8) & 255}.${i & 255}.0/24`),
  dynamic_decoys: { '/phpinfo.php': 'env' },
  dynamic_prefixes: Array.from({ length: 64 }, (_, i) => `/cve-probe-${i}/`),
  dynamic_uas: Array.from({ length: 64 }, (_, i) => `evilscanner-${i}`),
};
// Offline stub: the SDK's cloud calls resolve locally (no network, no listener).
// A rules document with a signed policy: 2,000 addresses quarantined by other servers of the workspace.
const FLEET_SECRET = 'shs_bench_fleet';
const fleetLists = () => ({
  version: 'bench-fleet-1',
  ent: { plan: 'pro', features: ['fleet'] },
  policy: { rev: 1, fleet: { q: Array.from({ length: 2000 }, (_, i) => [`45.${(i >> 14) & 255}.${(i >> 6) & 255}.${(i & 63) + 1}`, Math.trunc(Date.now() / 1000) + 3600]) } },
});
// A rules document with a response-check policy. Every prefix in it is made up.
const DLP_POLICY = {
  mode: 'swap', salt: 'bench', rules: [
    ...Array.from({ length: 8 }, (_, i) => ({ id: `k${i}`, kind: 'prefix_token', class: 'api_key', anchor: `zz${'bcdfghjk'[i]}-test-`, charset: 'b64url', min: 40, max: 200, act: 'swap' })),
    { id: 'f1', kind: 'fixed_token', class: 'cloud_key', anchor: 'ZZKY', charset: 'b32upper', len: 20, act: 'swap' },
    { id: 'p1', kind: 'pem_block', class: 'private_key', act: 'swap' },
    { id: 'u1', kind: 'uri_password', class: 'db_uri', schemes: ['zzdb', 'zzcache', 'zzqueue'], act: 'swap' },
    { id: 'c1', kind: 'luhn_card', class: 'card', act: 'mask' },
    { id: 'v1', kind: 'vault', class: 'env_secret', act: 'swap' },
  ],
};
globalThis.fetch = async (url, init) => {
  const headers = { 'content-type': 'application/json' };
  let body = '{}';
  if (String(url) === 'https://bench-dlp.invalid/v1/lists') {
    body = JSON.stringify({ version: 'bench-dlp-1', ent: { plan: 'pro', features: ['dlp'] }, policy: { rev: 1, dlp: DLP_POLICY } });
    headers['x-shield-resp-sig'] = crypto.createHmac('sha256', FLEET_SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
  } else
  if (String(url) === 'https://bench-fleet.invalid/v1/lists') {
    body = JSON.stringify(fleetLists());
    headers['x-shield-resp-sig'] = crypto.createHmac('sha256', FLEET_SECRET).update(`resp\n${init.headers['x-shield-nonce']}\n200\n${crypto.createHash('sha256').update(body).digest('hex')}`).digest('hex');
  } else if (String(url).endsWith('/v1/lists')) body = JSON.stringify(BIG_LISTS);
  return new Response(body, { status: 200, headers });
};

const engine = await import(pathToFileURL(sdkPath).href);
const { Shield } = engine;
const UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const baseHeaders = () => ({
  host: 'app.example.com', 'user-agent': UA, accept: 'text/html,application/json', 'accept-language': 'en-US,en;q=0.9',
  cookie: 'sid=abc123def456; theme=dark', authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.e30.abcdefghijklmnopqrstuvwxyz012345',
});
const mkRes = () => ({ statusCode: 0, setHeader() {}, end() {}, on() {}, once() {} });
const pct = (arr, p) => arr[Math.min(arr.length - 1, Math.floor(arr.length * p))];

function run(name, mw, mkReq, n = N) {
  const next = () => {};
  for (let i = 0; i < Math.min(20000, n); i++) mw(mkReq(i), mkRes(), next);
  const t = new Float64Array(n);
  const reqs = Array.from({ length: 1024 }, (_, i) => mkReq(i));
  const useFresh = mkReq.fresh === true;
  for (let i = 0; i < n; i++) {
    const req = useFresh ? mkReq(i + 50000) : reqs[i & 1023];
    const res = mkRes();
    const t0 = process.hrtime.bigint();
    mw(req, res, next);
    t[i] = Number(process.hrtime.bigint() - t0) / 1000;
  }
  t.sort();
  let sum = 0; for (const v of t) sum += v;
  return { impl: 'node', scenario: name, n, p50_us: +pct(t, 0.5).toFixed(2), p99_us: +pct(t, 0.99).toFixed(2), mean_us: +(sum / n).toFixed(2) };
}

const out = [];
const local = new Shield();
const cloud = new Shield({ url: 'https://bench.invalid', keyId: 'sk_bench_000000000000', secret: 'shs_bench' });
await cloud.refreshNow();

const normal = (i) => ({ method: 'GET', url: `/api/orders?id=${i & 1023}&page=2`, headers: baseHeaders(), socket: { remoteAddress: `198.51.${(i >> 8) & 255}.${i & 255}` } });
out.push(run('normal', local.expressMiddleware(), normal));
out.push(run('normal_biglists', cloud.expressMiddleware(), normal));
const proxied = (i) => ({ method: 'GET', url: '/api/orders?id=1', headers: { ...baseHeaders(), 'x-forwarded-for': `198.51.${(i >> 8) & 255}.${i & 255}, 172.70.1.1` }, socket: { remoteAddress: '10.0.0.7' } });
out.push(run('normal_proxied', local.expressMiddleware(), proxied));
const bigUa = 'Mozilla/5.0 ' + 'x'.repeat(8000);
const bigQ = 'q=' + 'a'.repeat(8000);
const big = (i) => ({ method: 'GET', url: `/search?${bigQ}`, headers: { ...baseHeaders(), 'user-agent': bigUa }, socket: { remoteAddress: `198.51.${(i >> 8) & 255}.${i & 255}` } });
out.push(run('big_headers_8k_biglists', cloud.expressMiddleware(), big, Math.min(N, 50000)));
const decoyS = new Shield();
const decoy = (i) => ({ method: 'GET', url: '/.env', headers: baseHeaders(), socket: { remoteAddress: `${11 + (i % 200)}.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}` } });
decoy.fresh = true;
out.push(run('decoy_flood_unique_ips', decoyS.expressMiddleware(), decoy, Math.min(N, 50000)));
const blockedS = new Shield();
blockedS.decideRequest({ path: '/.env', clientIp: '8.8.4.4' });
out.push(run('blocked_ip', blockedS.expressMiddleware(), () => ({ method: 'GET', url: '/api/orders', headers: baseHeaders(), socket: { remoteAddress: '8.8.4.4' } })));

// Known crawlers (6.2.0+; skipped when the engine under test predates them). The table is consulted only when a
// rule is about to act, so these are the paths that pay for it: a decoy path requested from a crawler range (let
// through), and a quarantined address with DNS verification on (answer already cached).
if (typeof local.crawlerOf === 'function' && local.crawlerOf('31.13.64.1')) {
  const crawlerS = new Shield();
  out.push(run('crawler_decoy_pass', crawlerS.expressMiddleware(), (i) => ({ method: 'GET', url: '/.env', headers: baseHeaders(), socket: { remoteAddress: `31.13.${64 + ((i >> 8) & 63)}.${i & 255}` } })));
  const dnsS = new Shield({ crawlerDns: true, crawlerDnsResolver: { reverse: async () => { throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); }, resolve: async () => [] } });
  dnsS.decideRequest({ path: '/.env', clientIp: '8.8.4.4' });
  await dnsS.verifyCrawler('8.8.4.4');
  out.push(run('blocked_ip_dns_on', dnsS.expressMiddleware(), () => ({ method: 'GET', url: '/api/orders', headers: baseHeaders(), socket: { remoteAddress: '8.8.4.4' } })));
}

// A paired engine with a signed policy in force (6.4.0+; skipped when the engine under test predates it): ordinary
// requests while 2,000 shared addresses are loaded and request totals are counted, and a request from one of them.
if (typeof engine.inspectPolicy === 'function') {
  const fleetS = new Shield({ url: 'https://bench-fleet.invalid', keyId: 'sk_bench_000000000000', secret: FLEET_SECRET });
  await fleetS.refreshNow();
  if (fleetS.stats().fleet.addresses !== 2000) throw new Error('the benchmark policy was not applied');
  out.push(run('normal_fleet2000', fleetS.expressMiddleware(), normal));
  out.push(run('fleet_refused', fleetS.expressMiddleware(), (i) => ({ method: 'GET', url: '/api/orders', headers: baseHeaders(), socket: { remoteAddress: `45.0.${(i >> 6) & 31}.${(i & 63) + 1}` } })));
  fleetS.close();
}

// Follow-up pages (skipped when the engine under test predates them). `normal_maze_on`: an ordinary request while
// the section is in force (one more string comparison). `maze_page`: one page written for a quarantined address.
// `maze_refused`: the same request once a limit is reached (the ordinary refusal). `normal_under_maze_flood`: an
// ordinary request with twenty requests for pages between every two of them.
if (typeof engine.callbackHost === 'function') {
  const fs = await import('node:fs');
  const MV = JSON.parse(fs.readFileSync(new URL('../tests/maze_vectors.json', import.meta.url), 'utf8'));
  const section = { ...MV.section, limits: { per_ip_min: 120, global_min: 6000, session_reqs: 2000 } };
  const mk = () => {
    const s = new Shield({ seed: MV.seed, url: MV.url, mazeLimits: { per_ip_min: 120, global_min: 6000, session_reqs: 2000 } });
    if (s._mazeTry(section, { stack: 'node' }).mode !== 'on') throw new Error('the benchmark section was not applied');
    return s;
  };
  const onS = mk();
  out.push(run('normal_maze_on', onS.expressMiddleware(), normal));
  // Pages: 512 quarantined addresses, links of layers 1 to 3, the clock moved so that no limit is reached.
  const pageS = mk();
  let clock = 0;
  pageS._mzClock = () => (clock += 1000);
  const ips = Array.from({ length: 512 }, (_, i) => `45.${70 + (i >> 6)}.${i & 63}.7`);
  const t0 = Math.trunc(Date.now() / 1000) - 7200;
  const links = ips.map((ip, i) => { pageS._quarantineIp(ip); return `${pageS._maze.prefix}${pageS._mazeToken(t0, pageS._orig(ip), i.toString(16).padStart(8, '0'), 1 + (i % 3), i)}`; });
  out.push(run('maze_page', pageS.expressMiddleware(), (i) => ({ method: 'GET', url: links[i & 511], headers: baseHeaders(), socket: { remoteAddress: ips[i & 511] } }), Math.min(N, 50000)));
  if (pageS.stats().maze.refusedCap !== 0 || pageS.stats().maze.served < 1000) throw new Error(`the benchmark pages were not served: ${JSON.stringify(pageS.stats().maze)}`);
  // Refused: one address, far over its limit of a minute.
  const capS = mk();
  capS._quarantineIp(ips[0]);
  const capLink = `${capS._maze.prefix}${capS._mazeToken(t0, capS._orig(ips[0]), 'ab12cd34', 1, 0)}`;
  out.push(run('maze_refused', capS.expressMiddleware(), () => ({ method: 'GET', url: capLink, headers: baseHeaders(), socket: { remoteAddress: ips[0] } })));
  if (capS.stats().maze.refusedCap < 1000) throw new Error('the benchmark refusals did not happen');
  // Ordinary requests while pages are being asked for all the time.
  const floodS = mk();
  for (const ip of ips) floodS._quarantineIp(ip);
  const floodLinks = ips.map((ip, i) => `${floodS._maze.prefix}${floodS._mazeToken(t0, floodS._orig(ip), i.toString(16).padStart(8, '0'), 1 + (i % 3), i)}`);
  const floodMw = floodS.expressMiddleware();
  let k = 0;
  const flooded = (req, res, next) => {
    floodMw(req, res, next);
  };
  const between = () => { for (let j = 0; j < 20; j++) { k++; floodMw({ method: 'GET', url: floodLinks[k & 511], headers: baseHeaders(), socket: { remoteAddress: ips[k & 511] } }, mkRes(), () => {}); } };
  {
    const n = Math.min(N, 20000);
    const t = new Float64Array(n);
    for (let i = 0; i < 2000; i++) { between(); flooded(normal(i), mkRes(), () => {}); }
    for (let i = 0; i < n; i++) {
      between();
      const req = normal(i);
      const res = mkRes();
      const a = process.hrtime.bigint();
      flooded(req, res, () => {});
      t[i] = Number(process.hrtime.bigint() - a) / 1000;
    }
    t.sort();
    let sum = 0; for (const v of t) sum += v;
    out.push({ impl: 'node', scenario: 'normal_under_maze_flood', n, p50_us: +pct(t, 0.5).toFixed(2), p99_us: +pct(t, 0.99).toFixed(2), mean_us: +(sum / n).toFixed(2), maze_requests: k, maze_served: floodS.stats().maze.served, maze_refused: floodS.stats().maze.refusedCap });
  }
  for (const s of [onS, pageS, capS, floodS]) s.close();
}

// Response check (6.4.0+; skipped when the engine under test predates it). Each row is the cost of one request
// AND its response through the middleware: the handler sets a content type and writes the body to a response
// object that does nothing. `dlp_off_*` is an engine with the check off, `dlp_on_*` the same response with the
// check in swap mode and nothing to find; bench/check.py limits the difference. `dlp_on_sse_piece` is the cost per
// written piece of a 1,000-piece stream.
if (typeof engine.dlpAnchorIsTooBroad === 'function') {
  let seed = 42;
  const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const words = ['account', 'report', 'summary', 'invoice', 'project', 'member', 'settings', 'release', 'pipeline', 'dashboard'];
  const hex = (n) => Array.from({ length: n }, () => '0123456789abcdef'[rnd(16)]).join('');
  const json10k = (() => { const rows = []; while (JSON.stringify(rows).length < 10000) rows.push({ id: 100000 + rnd(899999), uuid: `${hex(8)}-${hex(4)}-${hex(4)}-${hex(4)}-${hex(12)}`, name: `${words[rnd(10)]} ${words[rnd(10)]}`, at: 1765700000000 + rnd(99999), price: rnd(99999) / 100, sha: hex(40) }); return Buffer.from(JSON.stringify(rows)); })();
  const html1m = (() => { let t = '<!doctype html><html><body>'; while (t.length < 1048576) t += `<div class="row"><a href="/${words[rnd(10)]}/${rnd(99999)}">${words[rnd(10)]} ${words[rnd(10)]}</a><span>${hex(16)}</span><p>Lorem ipsum dolor sit amet, consectetur adipiscing elit ${rnd(999)}.</p></div>\n`; return Buffer.from(t); })();
  const piece = Buffer.from('data: {"id":"msg_01","index":0,"delta":{"type":"text","text":" hello"}}\n\n');
  const png = Buffer.alloc(10000, 0x89);
  const mkOut = () => ({ statusCode: 200, headersSent: false, h: {}, setHeader(k, v) { this.h[k.toLowerCase()] = v; }, getHeader(k) { return this.h[k.toLowerCase()]; }, writeHead() { this.headersSent = true; return this; }, write() { this.headersSent = true; return true; }, end() { this.headersSent = true; }, on() {}, once() {} });
  const respond = (name, shield, type, body, n, pieces = 0) => {
    const mw = shield.expressMiddleware();
    const next = () => {};
    const reqs = Array.from({ length: 1024 }, (_, i) => normal(i));
    const one = (i) => {
      const res = mkOut();
      mw(reqs[i & 1023], res, next);
      res.setHeader('Content-Type', type);
      if (pieces) { for (let k = 0; k < pieces; k++) res.write(body); res.end(); } else res.end(body);
    };
    for (let i = 0; i < Math.min(2000, n); i++) one(i);
    const t = new Float64Array(n);
    for (let i = 0; i < n; i++) { const t0 = process.hrtime.bigint(); one(i); t[i] = Number(process.hrtime.bigint() - t0) / 1000 / (pieces || 1); }
    t.sort();
    let sum = 0; for (const v of t) sum += v;
    return { impl: 'node', scenario: name, n, p50_us: +pct(t, 0.5).toFixed(3), p99_us: +pct(t, 0.99).toFixed(3), mean_us: +(sum / n).toFixed(3) };
  };
  const mk = (opts) => new Shield({ url: 'https://bench-dlp.invalid', keyId: 'sk_bench_000000000000', secret: FLEET_SECRET, ...opts });
  const off = mk({});
  const on = mk({ dlp: 'swap' });
  for (let i = 0; i < 64; i++) process.env[`ZZ_BENCH_SECRET_${i}`] = `${'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[i % 62]}zZ-Bench_0123456789-${hex(20)}`;
  const vault = mk({ dlp: 'swap', dlpEnv: Array.from({ length: 64 }, (_, i) => `ZZ_BENCH_SECRET_${i}`), dlpEnvSwap: true });
  for (let i = 0; i < 64; i++) delete process.env[`ZZ_BENCH_SECRET_${i}`];
  await Promise.all([off.refreshNow(), on.refreshNow(), vault.refreshNow()]);
  if (off.stats().dlp.mode !== 'off' || on.stats().dlp.mode !== 'swap' || vault.stats().dlp.envValues < 64) throw new Error(`the benchmark policy was not applied: ${JSON.stringify([off.stats().dlp, on.stats().dlp, vault.stats().dlp, on.stats().cloud.policy])}`);
  const M = Math.min(N, 20000);
  out.push(respond('dlp_off_10k_json', off, 'application/json', json10k, M));
  out.push(respond('dlp_on_10k_json', on, 'application/json', json10k, M));
  out.push(respond('dlp_on_vault64_10k_json', vault, 'application/json', json10k, M));
  out.push(respond('dlp_off_1m_html', off, 'text/html; charset=utf-8', html1m, 300));
  out.push(respond('dlp_on_1m_html', on, 'text/html; charset=utf-8', html1m, 300));
  // The costliest text there is for the check: a megabyte of lines that each start a key block and never end one.
  const worst1m = '-----BEGIN A PRIVATE KEY-----\n'.repeat(Math.ceil(1048576 / 30)).slice(0, 1048576);
  out.push(respond('dlp_off_worst_1m', off, 'text/plain; charset=utf-8', worst1m, 100));
  out.push(respond('dlp_on_worst_1m', on, 'text/plain; charset=utf-8', worst1m, 100));
  // The same lines, sixteen megabytes written as one piece: the end of a key block is looked for within the length
  // of a block, so the time limit still ends the check close to the limit.
  const worst16m = Buffer.from(worst1m.repeat(16));   // bytes, so that turning text into bytes is not part of what is measured
  out.push(respond('dlp_off_worst_16m', off, 'text/plain; charset=utf-8', worst16m, 20));
  out.push(respond('dlp_on_worst_16m', on, 'text/plain; charset=utf-8', worst16m, 20));
  out.push(respond('dlp_off_sse_piece', off, 'text/event-stream', piece, 300, 1000));
  out.push(respond('dlp_on_sse_piece', on, 'text/event-stream', piece, 300, 1000));
  out.push(respond('dlp_off_not_target', off, 'image/png', png, M));
  out.push(respond('dlp_on_not_target', on, 'image/png', png, M));
  if (on.stats().dlp.hits !== 0 || vault.stats().dlp.hits !== 0) throw new Error('the benchmark bodies must hold nothing to find');
  if (on.stats().dlp.skipped.budget !== 0) out.push({ impl: 'node', scenario: 'dlp_budget_skips', value: on.stats().dlp.skipped.budget });
  for (const s of [off, on, vault]) s.close();
}

// Adversarial e-mail input to the public helper (single call wall time, ms)
{
  // Ordinary address, warm: mean cost per call.
  for (let i = 0; i < 20000; i++) local.blocked({ email: `Dev.Ops+ci${i}@googlemail.com` });
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < 100000; i++) local.blocked({ email: `Dev.Ops+ci${i}@googlemail.com` });
  out.push({ impl: 'node', scenario: 'email_normal_warm', n: 100000, mean_us: +(Number(process.hrtime.bigint() - t0) / 100000 / 1000).toFixed(2) });
}
for (const [label, s] of [['email_100k_dots', 'a@' + '.'.repeat(100000) + 'x'], ['email_100k_spaces', 'a@b.co' + ' '.repeat(100000) + 'x']]) {
  const t0 = process.hrtime.bigint();
  try { local.blocked({ email: s }); } catch { /* ignore */ }
  out.push({ impl: 'node', scenario: label, n: 1, ms: +(Number(process.hrtime.bigint() - t0) / 1e6).toFixed(3) });
}
out.push({ impl: 'node', scenario: 'rss_mb', value: +(process.memoryUsage().rss / 1048576).toFixed(1), node: process.version });
if (args.includes('--json')) console.log(JSON.stringify(out));
else for (const r of out) console.log(Object.entries(r).map(([k, v]) => `${k}=${v}`).join('  '));
process.exit(0);
