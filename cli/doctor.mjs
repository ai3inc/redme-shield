// Redme Shield — `npx redme-shield doctor`: one command that checks the install, the client-IP trust settings,
// secret hygiene, clock, cloud reachability and the middleware's own overhead, and prints plain text.
// It never prints a secret, never opens a listening socket, and never creates a paired Shield instance
// (so it sends no SBOM and no telemetry): the only network call is one signed, read-only GET /v1/lists.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CLI_DIR = path.dirname(fileURLToPath(import.meta.url));
const BUNDLED = {
  node: path.resolve(CLI_DIR, '../node/redme-shield.mjs'),
  python: path.resolve(CLI_DIR, '../python/redmeshield.py'),
  go: path.resolve(CLI_DIR, '../go/redme_shield.go'),
};
const ENV_KEYS = [
  'REDME_SHIELD_URL', 'REDME_SHIELD_KEY_ID', 'REDME_SHIELD_SECRET', 'REDME_SHIELD_SEED', 'REDME_SHIELD_MODE', 'REDME_SHIELD_MIRAGE', 'REDME_SHIELD_DISABLED',
  'REDME_SHIELD_TRUSTED_PROXIES', 'REDME_SHIELD_CLIENT_IP_HEADER', 'REDME_SHIELD_TRUST_PROXY_HOPS', 'REDME_SHIELD_ALLOW_PATHS',
  'REDME_SHIELD_ALLOW_IPS', 'REDME_SHIELD_SBOM', 'REDME_SHIELD_TEST_TOKEN', 'REDME_SHIELD_LISTS_MAX_STALE_MS', 'REDME_SHIELD_REQUIRE_SIGNED_LISTS',
  'REDME_SHIELD_CRAWLERS', 'REDME_SHIELD_CRAWLERS_FILE', 'REDME_SHIELD_CRAWLER_DOMAINS', 'REDME_SHIELD_QUARANTINE_WIDEN',
  'REDME_SHIELD_POLICY', 'REDME_SHIELD_DLP', 'REDME_SHIELD_MAZE', 'REDME_SHIELD_FLEET', 'REDME_SHIELD_QUARANTINE_SCOPE',
];

// Text from a file or a server is shown without control characters.
const clean = (v, max = 200) => String(v ?? '').replace(/[^\x20-\x7e]/g, '').slice(0, max);

function readSettings(cwd) {
  const out = {};
  let envFile = null;
  const p = path.join(cwd, '.env');
  try {
    const st = fs.lstatSync(p);
    if (st.isFile() && st.size <= 1024 * 1024) {
      envFile = { mode: st.mode & 0o777 };
      for (const ln of fs.readFileSync(p, 'utf8').split(/\r?\n/)) {
        const eq = ln.indexOf('=');
        if (eq < 1) continue;
        const k = ln.slice(0, eq).trim().replace(/^export[ \t]+/, '');
        if (!ENV_KEYS.includes(k)) continue;
        let v = ln.slice(eq + 1).trim();
        if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
        out[k] = { value: v, from: '.env' };
      }
    }
  } catch { /* no .env */ }
  for (const k of ENV_KEYS) if (process.env[k]) out[k] = { value: process.env[k], from: 'environment' };
  return { settings: out, envFile };
}

function sdkVersionOf(text) {
  const m = /SDK_?VERSION\s*=\s*["']([0-9]+\.[0-9]+\.[0-9]+)["']/i.exec(text) || /SDKVersion\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"/.exec(text);
  return m ? m[1] : null;
}

function readSmall(p, max = 2 * 1024 * 1024) {
  try {
    const st = fs.lstatSync(p);
    if (!st.isFile() || st.size > max) return null;
    return fs.readFileSync(p, 'utf8');
  } catch { return null; }
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function platformHint(env = process.env) {
  if (env.VERCEL) return 'vercel';
  if (env.FLY_APP_NAME) return 'fly';
  if (env.DYNO) return 'heroku';
  if (env.K_SERVICE) return 'cloudrun';
  if (env.AWS_EXECUTION_ENV || env.ECS_CONTAINER_METADATA_URI_V4) return 'aws';
  if (env.KUBERNETES_SERVICE_HOST) return 'kubernetes';
  return '';
}

export const PROXY_GUIDE = Object.freeze({
  none: 'No proxy (clients connect straight to the app): nothing to set. The socket address is used.',
  single: 'Exactly one reverse proxy / load balancer on a private address that appends X-Forwarded-For (nginx, AWS ALB, a Kubernetes ingress) and NO CDN or other proxy in front of it: REDME_SHIELD_TRUST_PROXY_HOPS=1',
  private_chain: 'Two or more of your own private-address proxies in a row, each appending the address it saw, with no CDN and nothing in front that rewrites source addresses (SNAT, Docker bridge, externalTrafficPolicy: Cluster): REDME_SHIELD_TRUSTED_PROXIES=private',
  cloudflare_direct: 'Cloudflare straight to the app: REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip',
  cloudflare_lb: 'Cloudflare in front of a load balancer (ALB, nginx): REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip (the header is then taken only from requests that came through those ranges)',
  platform: 'Managed platforms that hand the app one client-address header (see the platform docs for its name): REDME_SHIELD_CLIENT_IP_HEADER=<that header>. Then check shield.stats().warnings in the running app.',
  origin: 'In every case: let only your CDN / proxy reach the origin (firewall or security group), and make the proxy append to or overwrite X-Forwarded-For (nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;). A client-address header declared without proxy ranges, and REDME_SHIELD_TRUST_PROXY_HOPS of 2 or more, trust whoever can connect to the proxy in front of the app — someone who reaches it directly can name any address as the client.',
});

async function overhead(sdkPath, crawlerDomains = []) {
  const saved = {};
  for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) { saved[k] = process.env[k]; delete process.env[k]; }
  process.env.REDME_SHIELD_QUIET = '1';
  try {
    const { Shield, SDK_VERSION, CRAWLER_SNAPSHOT, crawlerOperators } = await import(pathToFileURL(sdkPath).href);
    const s = new Shield({});
    const mw = s.expressMiddleware();
    const ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    const reqs = Array.from({ length: 512 }, (_, i) => ({ method: 'GET', url: `/api/orders?id=${i}`, headers: { host: 'app.example.com', 'user-agent': ua, cookie: 'sid=abc' }, socket: { remoteAddress: `198.51.${i >> 8}.${i & 255}` } }));
    const res = { statusCode: 0, setHeader() {}, end() {}, on() {} };
    const next = () => {};
    for (let i = 0; i < 20000; i++) mw(reqs[i & 511], res, next);
    const n = 50000;
    const t = new Float64Array(n);
    for (let i = 0; i < n; i++) {
      const t0 = process.hrtime.bigint();
      mw(reqs[i & 511], res, next);
      t[i] = Number(process.hrtime.bigint() - t0) / 1000;
    }
    t.sort();
    // Functional self-test on the same engine: decoy, pass-through, forged canary.
    const checks = [];
    const d = s.decideRequest({ path: '/.env', clientIp: '203.0.113.10', host: 'app.example.com' });
    checks.push(['decoy path answers with a canary', Boolean(d && d.status === 200 && /[a-z][a-z0-9]{3}_[0-9a-f]{32}/.test(d.body))]);
    checks.push(['ordinary request passes', s.decideRequest({ path: '/api/orders', clientIp: '198.51.100.7' }) === null]);
    checks.push(['prober is refused afterwards', s.decideRequest({ path: '/api/orders', clientIp: '203.0.113.10' })?.status === 403]);
    checks.push(['forged canary is ignored', s.decideRequest({ path: '/api', clientIp: '198.51.100.8', headers: { authorization: `Bearer ${s.mintCanary('198.51.100.8', 'env').slice(0, -4)}0000` } }) === null]);
    // allowCrawlerDomains from the environment, read by the engine itself: what it refuses is reported below.
    let domainsRefused = [];
    if (crawlerDomains.length) domainsRefused = new Shield({ allowCrawlerDomains: crawlerDomains, crawlerDns: true, logger: () => {} }).stats().crawlers?.dns?.refused || [];
    return { sdk: SDK_VERSION || null, n, p50Us: +t[n >> 1].toFixed(2), p99Us: +t[Math.floor(n * 0.99)].toFixed(2), checks, crawlerSnapshot: CRAWLER_SNAPSHOT || '', crawlerOperators: typeof crawlerOperators === 'function' ? crawlerOperators().length : 0, domainsRefused };
  } finally {
    delete process.env.REDME_SHIELD_QUIET;
    Object.assign(process.env, saved);
  }
}

// What the rule server says about the plan of the workspace and its optional policy, checked the way the engine
// checks it. Nothing is printed when the server sends neither.
// Returns the names of the policy sections the engine would apply, or null when that is not known.
function planRow(add, engine, doc, signed) {
  if (!engine || typeof engine.inspectPolicy !== 'function') return null;
  const r = engine.inspectPolicy(doc, { signed: signed === true });
  if (r.state === 'none') return signed === true ? [] : null;
  if (r.state === 'unsigned') {
    add('warn', 'plan', 'The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.');
    return null;
  }
  const refused = { ...r.rejected };
  if (r.state !== 'ok' && r.state !== 'absent') refused.policy = r.state;
  const bad = Object.keys(refused).sort().map((k) => `${k} (${refused[k]})`);
  const got = Object.keys(r.sections).sort();
  add(bad.length ? 'warn' : 'info', 'plan', `Plan: ${r.ent && r.ent.plan ? r.ent.plan : 'not named'}. Policy sections received: ${got.join(', ') || 'none'}.${bad.length ? ` Not applied (failed a local check): ${bad.join(', ')}.` : ''}`);
  return got;
}

// What the response check, follow-up pages and shared quarantine are set to here, one line each. They work with the
// policy of a paired workspace only, so a setting without one is said out loud. `sections`: the policy sections the
// rule server sent just now (null when it was not asked or did not answer).
const OFF_WORDS = ['off', '0', 'false', 'no'];
function featureRows(add, get, paired, sections, self) {
  const policyOff = OFF_WORDS.includes(get('REDME_SHIELD_POLICY').trim().toLowerCase());
  const row = (label, env, modes, section, idle) => {
    const raw = get(env).trim().toLowerCase();
    if (raw && !modes.includes(raw)) add('warn', 'features', `${label}: ${env}=${clean(raw, 20)} is not one of ${modes.join(', ')}. It is off: ${idle}.`, `Set ${env} to one of ${modes.join(', ')}.`);
    else if (!raw || raw === 'off') add('info', 'features', `${label}: off (${env} is ${raw ? 'off' : 'not set'}): ${idle}.`);
    else if (!paired) add('warn', 'features', `${label}: ${env}=${raw} is set, but this engine is not paired. It works only with the policy of a paired workspace: ${idle}.`, `Pair the engine (\`${self} init\`), or remove ${env}.`);
    else if (policyOff) add('warn', 'features', `${label}: ${env}=${raw} is set, but REDME_SHIELD_POLICY is off, so every policy is ignored: ${idle}.`, 'Remove REDME_SHIELD_POLICY=off.');
    else if (sections && !sections.includes(section)) add('warn', 'features', `${label}: ${env}=${raw} is set, but the policy of the workspace holds no "${section}" section right now (its plan, or a setting in the console): ${idle}.`, 'Switch it on for the workspace in the console.');
    else add('info', 'features', `${label}: ${env}=${raw}${sections ? `, and the workspace sends the "${section}" section` : ''}. A policy can lower this setting, never raise it; stats() of the running application shows what is in force.`);
  };
  row('Response check', 'REDME_SHIELD_DLP', ['off', 'detect', 'swap'], 'dlp', 'responses are not looked at');
  row('Follow-up pages', 'REDME_SHIELD_MAZE', ['off', 'observe', 'on'], 'maze', 'a decoy carries no link to further pages');
  const fleetOff = OFF_WORDS.includes(get('REDME_SHIELD_FLEET').trim().toLowerCase());
  if (!paired) add('info', 'features', 'Shared quarantine: not in use (the engine is not paired). An address is quarantined on the server that saw it.');
  else if (policyOff || fleetOff) add('info', 'features', `Shared quarantine: off (${policyOff ? 'REDME_SHIELD_POLICY' : 'REDME_SHIELD_FLEET'} is off). Addresses your other servers quarantined are not applied here.`);
  else if (get('REDME_SHIELD_QUARANTINE_SCOPE').trim().toLowerCase() === 'ip+ua') add('info', 'features', 'Shared quarantine: off, because quarantine is narrowed to address and User-Agent here (REDME_SHIELD_QUARANTINE_SCOPE=ip+ua).');
  else if (sections && !sections.includes('fleet')) add('info', 'features', 'Shared quarantine: on here, but the policy of the workspace holds no "fleet" section right now (its plan, or a setting in the console): nothing is shared.');
  else add('info', 'features', `Shared quarantine: on${sections ? ', and the workspace sends the "fleet" section' : ''}. Addresses your other servers quarantined are applied here.`);
}

async function probeCloud(url, keyId, secret, caps = '') {
  const ts = `${Math.trunc(Date.now() / 1000)}`;
  const nonce = crypto.randomBytes(16).toString('hex');
  const bh = crypto.createHash('sha256').update('').digest('hex');
  const sig = crypto.createHmac('sha256', secret).update(`${ts}\n${nonce}\nGET\n/v1/lists\n${bh}`).digest('hex');
  const started = performance.now();
  const r = await fetch(`${url}/v1/lists`, {
    method: 'GET',
    headers: { 'x-shield-key': keyId, 'x-shield-ts': ts, 'x-shield-nonce': nonce, 'x-shield-sig': sig, 'user-agent': 'redme-shield-cli-doctor', ...(caps ? { 'x-shield-caps': caps } : {}) },
    redirect: 'error',
    signal: AbortSignal.timeout(6000),
  });
  const ms = Math.round(performance.now() - started);
  const srv = Date.parse(r.headers.get('date') || '');
  const skewS = Number.isFinite(srv) ? Math.round((Date.now() - srv) / 1000) : null;
  let doc = null;
  let signed = null;
  if (r.ok) {
    const txt = (await r.text()).slice(0, 4 * 1024 * 1024);
    const rsig = r.headers.get('x-shield-resp-sig');
    if (rsig) {
      const want = crypto.createHmac('sha256', secret).update(`resp\n${nonce}\n${r.status}\n${crypto.createHash('sha256').update(txt).digest('hex')}`).digest('hex');
      signed = rsig.length === want.length && crypto.timingSafeEqual(Buffer.from(rsig), Buffer.from(want));
    }
    try { doc = JSON.parse(txt); } catch { doc = null; }
  }
  return { status: r.status, ms, skewS, doc, signed, otherSig: r.ok && Boolean(r.headers.get('x-shield-sig')), retryAfter: r.headers.get('retry-after') };
}

export async function runDoctor({ cwd = process.cwd(), url = '', json = false, offline = false, cliVersion = '', detected = null, envLoadNote = {}, checkUrl = (u) => u } = {}) {
  const rows = [];
  const add = (level, area, msg, fix = '') => rows.push({ level, area, msg, fix });
  const { settings, envFile } = readSettings(cwd);
  const get = (k) => settings[k]?.value || '';

  // 1. Runtime & install
  const major = Number(process.versions.node.split('.')[0]);
  add(major >= 18 ? 'ok' : 'fail', 'runtime', `Node.js ${process.versions.node}`, major >= 18 ? '' : 'Node.js 18 or newer is required.');
  const stack = detected?.stack || 'node';
  const bundledText = readSmall(BUNDLED[stack]);
  const releaseVer = bundledText ? sdkVersionOf(bundledText) : null;
  let installed = null;
  if (stack === 'node' && detected?.hasNpmPkg) {
    const pj = readSmall(path.join(cwd, 'node_modules', 'redme-shield', 'package.json'), 256 * 1024);
    let v = null;
    try { v = pj ? JSON.parse(pj).version : null; } catch { v = null; }
    installed = { how: 'npm package', version: v };
  } else if (detected?.targetRel) {
    const txt = readSmall(path.join(cwd, detected.targetRel));
    if (txt !== null) {
      installed = { how: detected.targetRel, version: sdkVersionOf(txt), same: bundledText ? sha256(txt) === sha256(bundledText) : null };
    }
  }
  if (!installed) {
    add('warn', 'install', `No Redme Shield engine found for this ${stack} project.`, 'Run `npx redme-shield init --offline` (or `npm i redme-shield`).');
  } else if (!installed.version) {
    add('warn', 'install', `Engine found (${installed.how}) but it predates 6.1.0 (no version marker): it lacks the 6.1.0 hardening.`, 'Re-run `npx redme-shield init --offline` or upgrade the package.');
  } else {
    const older = releaseVer && installed.version.localeCompare(releaseVer, undefined, { numeric: true }) < 0;
    add(older ? 'warn' : 'ok', 'install', `Engine ${installed.version} (${installed.how})${installed.same === false ? ' — differs from the file shipped in this CLI release' : installed.same ? ' — identical to the file shipped in this CLI release (SHA-256)' : ''}`,
      older ? `This CLI ships ${releaseVer}. Upgrade the engine.` : '');
  }

  // 2. Secrets
  const paired = Boolean(get('REDME_SHIELD_KEY_ID') && get('REDME_SHIELD_SECRET'));
  if (envFile) {
    const loose = process.platform !== 'win32' && (envFile.mode & 0o077) !== 0;
    // A warning, not a failure: init leaves the mode of an existing .env as it was, and an application that runs as
    // another account may need to read it.
    add(loose ? 'warn' : 'ok', 'secrets', `.env permissions ${envFile.mode.toString(8).padStart(3, '0')}`, loose ? 'chmod 600 .env (or chmod 640 and the application\'s group, if it runs as another account)' : '');
    const gi = readSmall(path.join(cwd, '.gitignore'), 256 * 1024) || '';
    const ignored = /^\s*\/?\.env\*?\s*$/m.test(gi);
    add(ignored ? 'ok' : 'warn', 'secrets', ignored ? '.env is git-ignored' : '.env is not listed in .gitignore', ignored ? '' : 'Add `.env` to .gitignore.');
  }
  add('info', 'pairing', paired ? `Paired (key id from ${settings.REDME_SHIELD_KEY_ID.from}; secret present, not shown)` : 'Not paired: running as the offline open-source engine (no network calls).');
  if (get('REDME_SHIELD_KEY_ID') && !/^sk_[a-z0-9-]{2,40}_[0-9a-f]{12}$/.test(get('REDME_SHIELD_KEY_ID'))) {
    add('warn', 'pairing', 'REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).', 'Re-run `npx redme-shield init`.');
  }
  const onlyFile = ['REDME_SHIELD_KEY_ID', 'REDME_SHIELD_SECRET', 'REDME_SHIELD_SEED'].filter((k) => settings[k]?.from === '.env');
  if (onlyFile.length) {
    add('warn', 'env-load', `${onlyFile.join(', ')}: set in .env but not in the environment this command runs in. The engine reads the process environment only — an application started the same way runs without these values (not paired, no seed).`, envLoadNote[detected?.stack || 'node'] || envLoadNote.node || '');
  }

  const seedLen = get('REDME_SHIELD_SEED').length;
  if (seedLen >= 16) add('ok', 'seed', `Installation seed present (from ${settings.REDME_SHIELD_SEED.from}; not shown): canaries survive restarts and are shared by every worker that has the same value. Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).`);
  else if (paired) add('info', 'seed', 'No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every instance of this key).');
  else add('warn', 'seed', seedLen ? 'REDME_SHIELD_SEED is shorter than 16 characters and is ignored.' : 'No REDME_SHIELD_SEED: canary tokens are tied to one process (lost on restart, not shared between workers).', 'Run `npx redme-shield init --offline` (writes a seed to .env) or set REDME_SHIELD_SEED to 32+ random characters, identical on every instance.');

  // 3. Mode & switches
  const mode = (get('REDME_SHIELD_MODE') || 'enforce').toLowerCase();
  const mirage = (get('REDME_SHIELD_MIRAGE') || 'deceive').toLowerCase();
  if (['1', 'true', 'on', 'yes'].includes(get('REDME_SHIELD_DISABLED').toLowerCase())) {
    add('warn', 'mode', 'REDME_SHIELD_DISABLED is set: the middleware passes every request through.', 'Unset it to re-enable protection.');
  } else {
    add('info', 'mode', `mode=${clean(mode, 20)}, mirage=${clean(mirage, 20)}` + (mode === 'observe' ? ' — nothing is refused; read shield.stats().observe before switching to enforce.' : ''));
  }
  add('info', 'rollback', 'One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through), then restart.');
  // How far a quarantine of an IPv6 client widens beyond its /64 (named only when it is not the default).
  const widen = get('REDME_SHIELD_QUARANTINE_WIDEN').trim().toLowerCase();
  if (widen === '48') add('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.');
  else if (widen === 'off') add('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.');
  else if (widen && widen !== '56') add('warn', 'quarantine', `REDME_SHIELD_QUARANTINE_WIDEN=${clean(widen, 20)} is none of 48, 56 and off: the engine uses the default, 56.`, 'Set it to 48, 56 or off.');

  // 4. Client address trust
  const hops = get('REDME_SHIELD_TRUST_PROXY_HOPS');
  const proxies = get('REDME_SHIELD_TRUSTED_PROXIES');
  const hdr = get('REDME_SHIELD_CLIENT_IP_HEADER');
  const plat = platformHint();
  if (hops || proxies || hdr) {
    add('ok', 'client-ip', `Proxy topology declared (${[hops && `hops=${clean(hops, 20)}`, proxies && `trusted proxies=${proxies.split(',').length} entr${proxies.split(',').length === 1 ? 'y' : 'ies'}`, hdr && `header=${clean(hdr, 64)}`].filter(Boolean).join(', ')}): forwarded addresses are trusted only from those proxies; quarantine is strict per client.`);
    if (Number(hops) >= 2) add('warn', 'client-ip', `REDME_SHIELD_TRUST_PROXY_HOPS=${clean(hops, 20)} assumes every request passed all ${clean(hops, 20)} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).`, 'Restrict the origin to your CDN ranges, or declare REDME_SHIELD_TRUSTED_PROXIES with those ranges instead.');
    if (hdr && !proxies) add('warn', 'client-ip', `REDME_SHIELD_CLIENT_IP_HEADER=${clean(hdr, 64)} is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.`, 'Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.');
    if (hops && !/^[1-9]\d?$/.test(hops)) add('fail', 'client-ip', 'REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.', 'Set it to the number of proxies in front of the app.');
  } else {
    add('warn', 'client-ip', 'Proxy topology not declared. Default in effect: the socket address is used for direct clients; behind a private-address peer, the right-most X-Forwarded-For entry (the one that proxy appended) is used; and whenever that address could be a shared proxy or CDN edge, quarantine is narrowed to the individual forwarded client so nobody else behind it is locked out. Known limit of this default: a prober can escape the LOCAL quarantine by adding a forged X-Forwarded-For entry (decoys, canary detection and paired blocklists still apply).',
      `Declare the topology for strict per-address quarantine — with exactly one proxy and no CDN in front of it, REDME_SHIELD_TRUST_PROXY_HOPS=1 restores the 6.0 behaviour. A running app logs a one-time "proxy_hint" (or "cdn_hint" when it sees CDN headers) once it has observed enough traffic.${plat ? ` Detected platform: ${plat}.` : ''}`);
    if (get('REDME_SHIELD_ALLOW_IPS')) add('warn', 'client-ip', 'REDME_SHIELD_ALLOW_IPS is matched only against the socket address or an address attested by your own proxy hops — never against an address a client wrote into a header. Behind an undeclared CDN the allow-list will therefore not match its clients.', 'Declare the topology so allow-listed clients are recognised.');
    for (const line of Object.values(PROXY_GUIDE)) add('info', 'client-ip', line);
  }

  // 5. Cloud link, clock, rule signature
  let sections = null;
  if (paired && !offline) {
    // A key is signed for the address that was set in the same place as the key: a .env in a checkout must not choose
    // where a key from the environment goes (and the other way round). --url is the person's own choice.
    const keyFrom = settings.REDME_SHIELD_KEY_ID?.from === settings.REDME_SHIELD_SECRET?.from ? settings.REDME_SHIELD_SECRET?.from : '';
    const urlSet = settings.REDME_SHIELD_URL;
    let target = url;
    if (!target) {
      if (urlSet && urlSet.from === keyFrom) target = urlSet.value;
      else {
        target = 'https://redme.ai';
        if (urlSet) add('warn', 'cloud', `REDME_SHIELD_URL is set in ${urlSet.from}, but the key is ${keyFrom ? `in the ${keyFrom === '.env' ? '.env file' : keyFrom}` : 'split between the environment and .env'}: this check used ${target}. A key is only sent to an address that is set in the same place as the key.`, 'Set the address and the key in the same place, or pass --url.');
      }
    }
    let origin = '';
    let refused = '';
    try { origin = checkUrl(target.replace(/\/+$/, '')); } catch (e) { refused = clean(e?.message, 200); }
    if (refused) {
      add('warn', 'cloud', `Rule server address refused: ${refused} Nothing was sent.`);
    } else try {
      let engine = null;
      try { engine = await import(pathToFileURL(BUNDLED.node).href); } catch { engine = null; }
      const c = await probeCloud(origin, get('REDME_SHIELD_KEY_ID'), get('REDME_SHIELD_SECRET'), engine && typeof engine.POLICY_CAPS === 'string' ? engine.POLICY_CAPS : '');
      if (c.skewS !== null) add(Math.abs(c.skewS) > 120 ? 'fail' : 'ok', 'clock', `Clock differs from the server by ${c.skewS}s`, Math.abs(c.skewS) > 120 ? 'Fix NTP on this host: signed requests are rejected when the clock is off.' : '');
      if (c.status === 200) {
        const d = c.doc || {};
        const cnt = (k) => (Array.isArray(d[k]) ? d[k].length : d[k] && typeof d[k] === 'object' ? Object.keys(d[k]).length : 0);
        add('ok', 'cloud', `Rule server reachable in ${c.ms} ms (HTTP 200): ${cnt('ip')} addresses, ${cnt('cidr')} ranges, ${cnt('dynamic_decoys') + cnt('dynamic_prefixes')} decoy rules, ${cnt('dynamic_uas')} agent signatures.`);
        add(c.signed === true ? 'ok' : c.signed === false ? 'fail' : 'warn', 'rule-signature', c.signed === true ? 'Rule update carries a valid response signature.' : c.signed === false ? 'Rule update carries an INVALID response signature.' : `The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules.${c.otherSig ? ' The server did send an x-shield-sig header; this release does not verify that format.' : ''} The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set.`);
        sections = planRow(add, engine, d, c.signed);
      } else if (c.status === 429) {
        add('warn', 'cloud', `Rule server answered 429 (rate limited${c.retryAfter ? `, retry after ${clean(c.retryAfter, 12)}s` : ''}). This is not an outage: local rules stay enforced and the engine waits.`);
      } else if (c.status === 401 || c.status === 403) {
        add('fail', 'cloud', `Rule server rejected the credentials (HTTP ${c.status}).`, 'Check the key pair (or the clock, above); re-run `npx redme-shield init` to re-pair.');
      } else {
        add('warn', 'cloud', `Rule server answered HTTP ${c.status} in ${c.ms} ms. Local rules stay enforced.`);
      }
    } catch (e) {
      add('warn', 'cloud', `Rule server unreachable (${String(e?.name || e?.message || e).slice(0, 60)}). Local rules stay enforced; the engine retries with backoff.`);
    }
  } else if (paired) {
    add('info', 'cloud', 'Skipped (--offline).');
  }

  featureRows(add, get, paired, sections, 'npx redme-shield');

  // 6. Overhead + functional self-test (bundled Node.js engine, in-process, no sockets)
  let perf = null;
  try {
    perf = await overhead(BUNDLED.node, get('REDME_SHIELD_CRAWLER_DOMAINS').split(',').map((x) => x.trim()).filter(Boolean));
    for (const [name, ok] of perf.checks) add(ok ? 'ok' : 'fail', 'self-test', name);
    add('ok', 'overhead', `Node.js engine ${perf.sdk}: p50 ${perf.p50Us} µs, p99 ${perf.p99Us} µs added per ordinary request on this machine (${perf.n} in-process calls).` + (stack !== 'node' ? ` For ${stack}, run the benchmark in the repository's bench/ folder; a running app reports its own numbers through stats().` : ' A running app reports its own numbers through shield.stats().overhead.'));
    if (perf.domainsRefused?.length) add('warn', 'crawlers', `REDME_SHIELD_CRAWLER_DOMAINS: ignored ${clean(perf.domainsRefused.join('; '), 400)}. No crawler is recognised through an ignored entry.`, 'Use a domain you control, or the domain of a crawler operator that documents its host names.');
    if (perf.crawlerSnapshot) {
      const off = ['off', '0', 'false', 'no'].includes(String(get('REDME_SHIELD_CRAWLERS') || '').trim().toLowerCase());
      const days = Math.floor((Date.now() - Date.parse(`${perf.crawlerSnapshot}T00:00:00Z`)) / 86_400_000);
      const file = get('REDME_SHIELD_CRAWLERS_FILE');
      if (off) add('info', 'crawlers', 'Known crawlers are switched off (REDME_SHIELD_CRAWLERS=off): search engines, link previews and AI crawlers are treated like any other client.');
      else if (days > 180 && !file) add('warn', 'crawlers', `The built-in crawler ranges are ${days} days old (snapshot of ${perf.crawlerSnapshot}). A crawler that moved to new addresses since then is treated like any other client.`, 'Upgrade the package, or run `npx redme-shield crawlers update` and set REDME_SHIELD_CRAWLERS_FILE.');
      else add('info', 'crawlers', `Known crawlers: ${perf.crawlerOperators} operators recognised by source address (snapshot of ${perf.crawlerSnapshot}${file ? `, plus REDME_SHIELD_CRAWLERS_FILE` : ''}). They are never refused, quarantined or given a decoy; \`npx redme-shield crawlers\` lists them.`);
    }
  } catch (e) {
    add('warn', 'overhead', `Could not load the bundled engine for the self-test (${String(e?.message || e).slice(0, 80)}).`, 'Install the npm package: `npm i redme-shield`.');
  }

  const fails = rows.filter((r) => r.level === 'fail').length;
  const warns = rows.filter((r) => r.level === 'warn').length;
  if (json) {
    console.log(JSON.stringify({ ok: fails === 0, cli: cliVersion, stack, fails, warns, checks: rows, overhead: perf && { p50Us: perf.p50Us, p99Us: perf.p99Us, n: perf.n } }, null, 2));
  } else {
    console.log(`Redme Shield doctor (CLI ${cliVersion}, ${stack})\n`);
    const tag = { ok: '[ ok ]', warn: '[warn]', fail: '[FAIL]', info: '[info]' };
    for (const r of rows) {
      console.log(`${tag[r.level]} ${r.area.padEnd(14)} ${r.msg}`);
      if (r.fix) console.log(`${' '.repeat(22)}-> ${r.fix}`);
    }
    console.log(`\n${fails} failed, ${warns} warning(s). ${fails ? 'Fix the failed checks above.' : 'No blocking problem found.'}`);
  }
  return fails === 0 ? 0 : 1;
}

// `npx redme-shield selftest`: what the engine does to a prober, an ordinary client, a known crawler and a local
// client, shown on the bundled engine in-process. No socket, no network, and the application is not touched.
export async function runSelftest({ port = 3000 } = {}) {
  const saved = {};
  for (const k of Object.keys(process.env)) if (/^REDME_SHIELD_/.test(k)) { saved[k] = process.env[k]; delete process.env[k]; }
  process.env.REDME_SHIELD_QUIET = '1';
  let fails = 0;
  try {
    const { Shield, SDK_VERSION } = await import(pathToFileURL(BUNDLED.node).href);
    const s = new Shield({});
    const hit = (p, ip) => { const d = s.decideRequest({ path: p, clientIp: ip, host: 'app.example.com' }); return d ? { status: d.status, body: String(d.body) } : { status: 0, body: '' }; };
    console.log(`Redme Shield selftest (Node.js engine ${SDK_VERSION}, in-process: no socket, no network, your application is not touched)\n`);
    const row = (n, what, want, ok) => { if (!ok) fails++; console.log(`  ${ok ? '[ ok ]' : '[FAIL]'} ${n}. ${what.padEnd(44)} -> ${want}`); };
    let a = hit('/.env', '203.0.113.10');
    row(1, 'GET /.env   from 203.0.113.10', '200, a decoy carrying a canary', a.status === 200 && /[a-z][a-z0-9]{3}_[0-9a-f]{32}/.test(a.body));
    row(2, 'GET /       from 203.0.113.10', '403, refused: the address is quarantined', hit('/', '203.0.113.10').status === 403);
    row(3, 'GET /       from 198.51.100.7', 'reaches the application', hit('/', '198.51.100.7').status === 0);
    a = hit('/.env', '66.249.66.1');
    row(4, 'GET /.env   from 66.249.66.1 (Googlebot range)', 'reaches the application: known crawlers are never given a decoy', a.status === 0 && hit('/', '66.249.66.1').status === 0);
    a = hit('/.env', '127.0.0.1');
    row(5, 'GET /.env   from 127.0.0.1, then GET /', 'decoy, then the application: loopback and private addresses are never refused', a.status === 200 && hit('/', '127.0.0.1').status === 0);
    s.close();
  } finally {
    delete process.env.REDME_SHIELD_QUIET;
    Object.assign(process.env, saved);
  }
  if (fails) { console.log(`\n${fails} step(s) failed.`); return 1; }
  console.log('\nAll steps behaved as designed.');
  console.log('Against your running application, curl from the same machine shows step 5 (a decoy every time, no 403). To see steps 1 and 2,');
  console.log('name a documentation address in the header a local proxy would add:');
  console.log(`  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:${port}/.env    # 200 decoy`);
  console.log(`  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:${port}/        # 403`);
  return 0;
}
