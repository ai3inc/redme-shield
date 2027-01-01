// Redme Shield — reproducible facts about the open-source engine (Node.js, in-process, no sockets, no network).
// Usage: node bench/facts.mjs [--json]
// Every figure shown in assets/before-after-battle.svg that is not a timing comes from this script; the timings
// come from bench/bench_node.mjs, bench/bench_python.py and `go test -bench .`.
import fs from 'node:fs';

for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) delete process.env[k];
process.env.REDME_SHIELD_QUIET = '1';
const { Shield, CRAWLER_SNAPSHOT, crawlerOperators, SDK_VERSION } = await import('../node/redme-shield.mjs');
const V = JSON.parse(fs.readFileSync(new URL('../tests/crawler_vectors.json', import.meta.url), 'utf8'));
const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
const hit = (s, ip, path, ua) => { const d = s.decideRequest({ path, clientIp: ip, headers: { host: 'app.example.com', 'user-agent': ua, cookie: 'sid=abc' } }); return d ? d.status : 0; };

// 1. Ordinary traffic: browsers, monitors, webhooks and bots asking for ordinary pages, assets, API routes and
//    mistyped URLs, from 65,536 different public addresses. Nothing may be refused or answered with a decoy.
const UAS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15',
  'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
  'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
  'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)', 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)',
  'Stripe/1.0 (+https://stripe.com/docs/webhooks)', 'Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)', 'kube-probe/1.31', 'curl/8.5.0', 'python-requests/2.32.3', 'okhttp/4.12.0', '',
];
const PATHS = ['/', '/index.html', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/login', '/signup', '/api/orders', '/api/v2/users/1842', '/static/app.9f3c.js', '/assets/logo.svg', '/_next/static/chunks/main.js',
  '/blog/2026/12/hello-world', '/products?page=3', '/healthz', '/webhooks/stripe', '/.well-known/security.txt', '/graphql', '/docs/getting-started', '/admin/', '/prodcuts', '/abuot', '/images/missing.png', '/api/ordres', '/env', '/git/config'];
const ordinary = new Shield();
const N = 200000;
let acted = 0;
for (let i = 0; i < N; i++) {
  const ip = `${[23, 45, 81, 98, 104, 151, 176, 198][i & 7]}.${(i >> 3) & 255}.${(i >> 11) & 255}.${1 + (i % 250)}`;
  if (hit(ordinary, ip, PATHS[i % PATHS.length], UAS[i % UAS.length]) !== 0) acted++;
}
// 2. Known crawlers: every address of the shared vectors that lies in a published range asks for a decoy path
//    and then for a page. Each must reach the application both times.
const crawlers = new Shield();
const inRange = V.lookup.filter((c) => c.want);
let crawlerPassed = 0;
// A service that fetches what people ask it to gets the decoy, and its address still passes afterwards.
for (const c of inRange) if (hit(crawlers, c.ip, '/.env', 'x') === (V.asked.includes(c.want) ? 200 : 0) && hit(crawlers, c.ip, '/', 'x') === 0) crawlerPassed++;
// 3. Impostors: a crawler User-Agent from 10,000 addresses outside every range asks for a decoy path, then a page.
//    Each must get the decoy (200) and then be refused (403).
const impostors = new Shield({ trustProxy: false });
let impostorTreated = 0;
for (let i = 0; i < 10000; i++) {
  const ip = `${[23, 45, 81, 98][i & 3]}.${(i >> 2) & 255}.${(i >> 10) & 255}.${200 + (i % 50)}`;
  const ua = UAS[4 + (i % 4)];
  if (hit(impostors, ip, '/.env', ua) === 200 && hit(impostors, ip, '/', ua) === 403) impostorTreated++;
}
const src = fs.readFileSync(new URL('../node/redme-shield.mjs', import.meta.url), 'utf8');
const decoyPaths = Object.keys(JSON.parse(JSON.parse(/^const DECOY_SPEC = JSON\.parse\((".*")\);$/m.exec(src)[1])).paths).length;
const out = {
  version: SDK_VERSION,
  ordinary_requests: N, ordinary_refused_or_deceived: acted,
  crawler_addresses_tested: inRange.length, crawler_addresses_passed: crawlerPassed,
  crawler_operators: crawlerOperators().length, crawler_snapshot: CRAWLER_SNAPSHOT,
  impostors_tested: 10000, impostors_treated_as_ordinary_probers: impostorTreated,
  decoy_paths: decoyPaths, runtime_dependencies: Object.keys(pkg.dependencies || {}).length,
};
if (process.argv.includes('--json')) console.log(JSON.stringify(out));
else for (const [k, v] of Object.entries(out)) console.log(`${k.padEnd(40)} ${v}`);
process.exit(out.ordinary_refused_or_deceived === 0 && crawlerPassed === inRange.length && impostorTreated === 10000 ? 0 : 1);
