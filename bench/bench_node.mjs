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
globalThis.fetch = async (url, init) => {
  const headers = { 'content-type': 'application/json' };
  let body = '{}';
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
