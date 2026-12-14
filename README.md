<p align="center">
  <a href="https://redme.ai/en/open-source">
    <img src="assets/hero-banner.png" alt="Redme Shield — Open-Source AI Attack Defense Harness" width="100%" />
  </a>
</p>

<p align="center">
  <strong>English</strong> ·
  <a href="docs/README.ko.md">한국어</a> ·
  <a href="docs/README.ja.md">日本語</a> ·
  <a href="docs/README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/redme-shield"><img src="https://img.shields.io/npm/v/redme-shield.svg?style=flat-square&color=cb3837" alt="npm version" /></a>
  <a href="https://github.com/ai3inc/redme-shield"><img src="https://img.shields.io/badge/GitHub-ai3inc%2Fredme--shield-0f172a.svg?style=flat-square&logo=github" alt="GitHub repository" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
  <a href="https://redme.ai/en/open-source"><img src="https://img.shields.io/badge/Runtime-Node.js_%C2%B7_Python_%C2%B7_Go-0f172a.svg?style=flat-square" alt="Node.js · Python · Go" /></a>
  <a href="https://redme.ai/en/open-source"><img src="https://img.shields.io/badge/Dependencies-Zero_(100%25_Stdlib)-34d399.svg?style=flat-square" alt="Zero Dependencies" /></a>
</p>

<p align="center">
  <a href="https://github.com/ai3inc/redme-shield"><strong>GitHub</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/en/open-source"><strong>Open-Source Hub</strong></a> &nbsp;·&nbsp;
  <a href="https://doc4.ai/v/5XFdWd"><strong>Architecture Deck</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/en/shield-safety"><strong>Fail-Open Safety</strong></a> &nbsp;·&nbsp;
  <a href="https://redme.ai/en/shield"><strong>Redme Cloud Brain</strong></a>
</p>

---

## 30-Second Quickstart

**Redme Shield** is an MIT-licensed, zero-dependency in-app edge defense harness forged across **50+ live production endpoints** defending against **748,000+ autonomous AI hacking attempts every week**. Works **100% offline**, adds about one microsecond per request in Node.js and Go and, in Python, about 8 µs in-process (on a real uvicorn or gunicorn server the whole middleware costs roughly +25–45 µs per request, measured before the final Python optimisation) ([measured](#measured-overhead)), and fails open.

Pick your language: one line installs, one line connects. Both lines work without an account; the second one offers to pair with Redme Cloud in the browser and can be run with `--offline` to skip that.

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # adds redme-shield to package.json (asks once), writes a seed to .env, pairs in the browser
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());          // Express / Connect — the CLI prints the line for the framework it finds
```

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init                # installed with the package; `python -m redme_shield init` does the same, but looks in the current folder first
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI / Starlette / any ASGI app
```

**Go** (1.21+)

```bash
go get github.com/ai3inc/redme-shield/go/v6@latest
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v6"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http, Chi
```

What `init` does, in every language: detects the framework and prints the line to add and where (it never edits your code), writes `REDME_SHIELD_SEED` to `.env`, and — unless `--offline` — opens the browser once to pair, then writes the key to `.env`. A new `.env` is readable by its owner only (mode 600); an existing `.env` keeps its mode and owner (`init` says when other users can read it) and what it already held; `.env` is checked before the browser pairing starts, so an issued key is never lost to a write error; secrets are never printed; `.gitignore` is not edited (you are told when `.env` is not listed there).

- `npx redme-shield init` asks **“Add redme-shield to this project? (Y/n)”** once and then runs your project's own package manager (npm, pnpm, yarn or bun — chosen by the lockfile) for exactly the version of the CLI that is running. `--yes` skips the question, `--no-install` never runs the package manager. When there is no terminal (CI, a pipe) nothing is run: the command is printed and a copy of the engine file is written instead, as in earlier releases. **In a checkout without `node_modules` the question defaults to No**: your package manager would install all of the project's dependencies and run their install scripts. On a repository you do not trust, use `--no-install`.
- `--offline` makes no network call at all, in any of the three. (The one exception is in Node.js: `--offline --yes` runs your package manager, which contacts its registry.)

> **The engine reads `REDME_SHIELD_*` from the process environment, not from `.env`.** A plain `node app.js` does not load `.env`: the app then runs unpaired and says once that it has no seed. Load the file — Node.js: `node --env-file=.env app.js` (20.6+) or `import 'dotenv/config'`; Next.js and NestJS's `ConfigModule` read `.env` themselves. Python: `uvicorn --env-file .env …` or `load_dotenv()` (both need python-dotenv), or `set -a; . ./.env; set +a` before gunicorn. Go: `set -a; . ./.env; set +a`, systemd `EnvironmentFile=`, or `github.com/joho/godotenv`. `doctor` tells you when the values are in `.env` but not in the environment.

### Mount it in your framework

```javascript
// Express / Connect / NestJS (after NestFactory.create) — any `(req, res, next)` stack
import { redmeShield } from 'redme-shield';
app.use(redmeShield());

// No framework: the standard http module
import http from 'node:http';
const shield = redmeShield();
http.createServer((req, res) => shield(req, res, () => handle(req, res))).listen(3000);

// Fastify: register a Connect adapter first
await app.register(import('@fastify/middie'));
app.use(redmeShield());

// Koa: wrap it
import c2k from 'koa-connect';
app.use(c2k(redmeShield()));

// Next.js on the Node.js runtime (`proxy.js` in Next 16, or a route handler): call the engine directly.
// Hono on Node.js (@hono/node-server) works the same way; `npx redme-shield init` prints that snippet.
import { Shield } from 'redme-shield';
const shield = Shield.fromEnv();
export function proxy(request) {
  // No socket address is available here: the forwarding headers set by your host are used (declare the topology, step 2 below)
  const who = shield.resolveClient('', Object.fromEntries(request.headers));
  const dec = shield.decideRequest({ method: request.method, path: request.nextUrl.pathname, query: request.nextUrl.search.slice(1),
    host: request.headers.get('host') || '', clientIp: who.ip, clientScope: who.scope, headers: Object.fromEntries(request.headers) });
  if (dec) return new Response(dec.body, { status: dec.status, headers: { 'content-type': dec.contentType, 'cache-control': 'private, no-store' } });
}
```

```python
# FastAPI / Starlette / ASGI
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)

# Flask
from redmeshield import ShieldWSGIMiddleware
app.wsgi_app = ShieldWSGIMiddleware(app.wsgi_app)

# Django — wsgi.py (asgi.py: ShieldMiddleware(get_asgi_application()))
from redmeshield import ShieldWSGIMiddleware
application = ShieldWSGIMiddleware(get_wsgi_application())
```

```go
// net/http, Chi, Gin, Echo — anything that is an http.Handler
http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(router))

// Fiber — through the net/http adaptor that ships with Fiber
app.Use(adaptor.HTTPMiddleware(redmeshield.FromEnv().Middleware))
```

The Node.js package is **ESM-only** (`import`; `require()` works from Node.js 22). Edge runtimes (Next.js `middleware.js` on the Edge runtime, Cloudflare Workers, Deno-based edge functions) are not supported: the engine is written and tested for Node.js servers. On runtimes that select the `edge-light` or `workerd` export condition, importing the package loads a stand-in that logs one line (`[redme-shield] NOT ACTIVE …`) and lets every request through instead of failing — nothing is protected until you move it to a Node.js runtime (the exported `UNSUPPORTED_RUNTIME` is `true` there).

**Go module path.** The module is `github.com/ai3inc/redme-shield/go/v6` (Go requires the major version in the path from v2 on; `…/go@v6.x` cannot resolve). Releases are tagged `go/v6.x.y`. A single-file copy is still available: `npx redme-shield init --stack go --offline` writes `internal/redmeshield/redme_shield.go`.

### See it work on your machine

```bash
npx redme-shield selftest        # or: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

It shows, on the engine in-process (no socket, no network, your app is not touched): a prober gets a decoy, the same address is then refused, an ordinary client passes, a known crawler is never given a decoy, and a local client is never refused.

That last point is why `curl http://localhost:3000/.env` looks odd: you get the decoy every time and never a 403. **Loopback and private addresses are never quarantined**, by design (health checks, your own proxy, your own machine). To see the real sequence against your running app, name a documentation address in the header a local proxy would add:

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200, a decoy carrying a canary
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 403 for the next 30 minutes
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # a Googlebot address: reaches your app (404)
```

This works because the request comes from a private address (your machine), which the engine treats as a proxy that appended the header; a client on the internet cannot do the same unless your topology lets it (step 2 below). A paired engine reports nothing about loopback and private clients, so a plain local `curl` does not show up in the console (the documentation address above is reported like any other prober).

### When you set the keys yourself (servers, CI, platforms)

Browser pairing needs a person once. Everywhere else, copy the three values `init` wrote — `REDME_SHIELD_URL`, `REDME_SHIELD_KEY_ID`, `REDME_SHIELD_SECRET` — plus `REDME_SHIELD_SEED` into the place your platform keeps secrets (or create a key in the console at [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield)). The names are the same in Node.js, Python and Go. Without the key the engine runs as the offline open-source engine; without the seed, canaries do not survive a restart.

| Where | Put them |
| :--- | :--- |
| **`.env` on a server** | The file `init` wrote, mode 600, loaded as shown above. Never commit it. |
| **Docker** | `docker run --env-file`: this flag does **not** strip quotes — write `KEY=value` without the quotes `init` uses, or pass `-e KEY`. Compose `env_file:` accepts the quoted form. Do not `COPY .env` into an image. |
| **systemd** | `EnvironmentFile=/etc/myapp/redme-shield.env` (root-owned, mode 600) in the unit; quotes are accepted. |
| **Kubernetes** | A `Secret`, mounted with `envFrom.secretRef`. Declare the proxy topology too (step 2 below). |
| **Vercel** | Project → Settings → Environment Variables. The engine runs in Node.js-runtime functions and route handlers (Next.js `proxy.js`), not in Edge Middleware. Each function instance keeps its own quarantine memory; pairing shares the blocklist between them. |
| **Netlify** | Project configuration → Environment variables. Functions (Node.js) only; Edge Functions run on Deno and are not supported. |
| **Cloudflare Workers / Pages Functions** | **Not supported.** Workers can provide Node.js modules through the `nodejs_compat` flag (on by default from compatibility date 2026-08-04), but this engine is written for Node.js servers: on Workers the package loads a stand-in that passes every request and says so. Run the engine on the origin behind Cloudflare instead and declare Cloudflare as the proxy (step 2 below). |
| **CI** | Repository or organization secrets, exposed to the job as environment variables. `npx redme-shield scan` and `doctor --json` read them from the environment; `init` is not needed in CI. |

```bash
npx redme-shield scan --app my-service     # local runtime SBOM & Dockerfile root-chain inspection for workers / containers / CI
```

---

## Why Redme Shield?

- **Daily 0-Days Are Inevitable:** Modern apps ship with hundreds of open-source dependencies—new CVEs drop daily faster than anyone can patch.
- **Static WAFs Train AI Bots:** Autonomous LLM scanners rotate 10,000+ residential IPs (`1 req/IP`) and use `403` responses as feedback to mutate payloads.
- **Detect Recon Early, Then Shut It Out:** `redme-shield` watches, in process memory, for 33 paths that common scanner wordlists include (`/.env`, `/.git/config`, `/.aws/credentials`, `/id_rsa`, `/backup.sql` …). The first hit is answered with a decoy carrying a signed canary (29 of the 33 follow the syntax of the file they stand for; the SSH-key and `.htpasswd` paths answer with a short text note), the client is refused from then on, and the canary is detected when it comes back in a header, a cookie, a Basic credential, the query string or the path (request bodies are never read)—with [built-in guards](#running-it-safely-in-production) against blocking legitimate users. A scanner that never touches one of those paths is not detected by the open-source engine on its own.

<p align="center">
  <img src="assets/how-it-works.png" alt="How it works: a scanner that asks for /.env gets a 200 decoy carrying a canary, then a 403 for the next 30 minutes; everyone else reaches your app as before" width="100%" />
</p>

### What You Get Out of the Box (MIT Open Source)

- **Zero-Dependency Native Runtimes:** Pure standard-library implementations for Node.js, Python (ASGI/WSGI), and Go (`net/http`).
- **Mirage HTTP 200 Decoys:** Known probe paths are answered once with a decoy carrying a signed canary; 29 of the 33 follow the syntax of the file type (dotenv, git config, AWS INI, Docker `auths`, SQL dump, Spring `env` …); every later request from that client is refused for the quarantine period.
- **Canary Tracking Across Addresses:** Canaries are HMAC-signed with a key derived from your installation seed (`REDME_SHIELD_SEED`), so every worker and instance recognises them, also after a restart, when they come back in a request's headers or URL: Bearer or Basic credentials, cookies, any header, the query string, the path — not in a request body (JSON, form), which the engine never reads. A tool that replays one in a credential header is quarantined. One that arrives in a URL, another header or a browser request is refused and reported (`canary_seen`) without quarantining anyone, because a page on another site can make a visitor's browser send it. One in a cookie is only reported.
- **Known Crawlers Pass:** Search engines, link-preview fetchers and AI crawlers are recognised by source address (published ranges; opt-in reverse-DNS check) and are never refused, quarantined or given a decoy — a crawler `User-Agent` alone earns nothing. [Details and limits](#4-search-engines-link-previews-and-ai-crawlers-are-let-through).
- **Strict Fail-Open & Anti-SPOF Architecture:** microsecond-level overhead on normal requests ([measured](#measured-overhead)); RFC1918/loopback IPs are structurally immune; any internal error falls straight through to your app.
- **Local Runtime SBOM & Root-Chain Scanner:** `npx redme-shield scan` inspects lockfiles and Dockerfile `root` (`UID 0`) execution locally.

---

## Running It Safely in Production

<p align="center">
  <img src="assets/fact-zero-refused.png" alt="0 ordinary requests refused out of 200,000 from browsers, monitors and webhooks — reproducible with node bench/facts.mjs" width="100%" />
</p>

A defense that blocks a paying customer gets uninstalled. These controls exist so that never happens.

**First, give the installation a seed.** `npx redme-shield init` writes `REDME_SHIELD_SEED` to `.env` (or set it yourself: 32+ random characters, the same on every instance). Canaries then survive restarts and are recognised by every worker; without a seed they are tied to one process and the engine says so once at start-up. Changing the seed invalidates every canary handed out before, so change it on all instances at once. The seed is never logged or reported.

### 1. Observe first, enforce second, roll back in one line

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # nothing is refused or deceived; hits are only counted
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // protect this route yourself
```

`stats().observe` shows what enforcement *would* have done — count by rule, top paths, and the share of hits that
carried a session cookie or credentials (a heuristic for "probably a real user"). When it looks right, remove the two
variables. If anything goes wrong after that:

```bash
REDME_SHIELD_MODE=observe      # keep counting, stop refusing
REDME_SHIELD_DISABLED=1        # emergency switch: pure pass-through, no rules, no network
```

### 2. Tell it where your proxies are

A client address is only as trustworthy as the hop that reported it. With no settings, the engine uses the socket address for direct clients and, behind a private-address peer (your proxy), the right-most `X-Forwarded-For` entry — the one that proxy appended. Anything further left in the header was written by someone else and is treated as a *claim*: it can narrow a quarantine to one forwarded client — so a probe through a shared proxy or CDN edge never locks out everyone behind it — but it is never trusted as an identity, never allow-listed, and never quarantined on its own.

**Known limit of the default.** Because an undeclared CDN edge and a client that forges a header look identical, a prober can escape the *local quarantine* by adding a forged `X-Forwarded-For` entry — also behind a single nginx/ALB, and even if it adds the entry only on its first probe. Decoys, canary detection and paired blocklists still apply; only the 30-minute local block is avoided. **If exactly one proxy sits in front of your app and no CDN or other proxy sits in front of that one, set `REDME_SHIELD_TRUST_PROXY_HOPS=1`:** that closes the gap and is the 6.0 behaviour. A running app logs a one-time `proxy_hint` once it has seen, over at least ten minutes, many different clients through a single hop and no sign of a CDN; if it sees CDN headers it logs `cdn_hint` instead and you should declare the CDN (table below), not set hops to 1.

**Two or more of your own proxies in a row** (an ingress behind a load balancer, no CDN): with no settings the right-most entry is then a private address, so IP quarantine does not act (the paired blocklist still matches the forwarded address). Declare `REDME_SHIELD_TRUSTED_PROXIES=private` — but only if each of those proxies appends the address it saw and the first of them sees real client addresses. If something in front rewrites the source address (SNAT, a Docker bridge, a Kubernetes service with `externalTrafficPolicy: Cluster`), the entry to the left is written by the client; do not declare it.

**Nothing writes the header (a NAT or a layer-4 load balancer only).** Some setups make the peer address private without any HTTP proxy in front: a Kubernetes `Service` of type `LoadBalancer` with `externalTrafficPolicy: Cluster`, a Docker published port, a NAT gateway or a TCP-only load balancer that rewrites the source address. The app then sees a private peer, and an `X-Forwarded-For` header with one entry is whatever the *client* wrote. With no declaration the engine takes that entry as the client's address, so anyone on the internet can send `X-Forwarded-For: 66.249.66.1` and be treated as Googlebot: every rule lets them through and nothing is quarantined. A client-address header declared *without* proxy ranges has the same exposure. Declare what is true. If no HTTP proxy writes the header, ignore it: `trustProxy: false` in code (Python `trust_proxy=False`, Go `NoTrustProxy: true`; there is no environment variable), or keep the real source address (for Kubernetes, `externalTrafficPolicy: Local`). If a proxy does write it, declare that proxy (`REDME_SHIELD_TRUST_PROXY_HOPS=1`, or `REDME_SHIELD_TRUSTED_PROXIES=<its addresses>`) and let only it reach the app.

**Lock the origin, and make your proxy write the header.** Whatever you declare, let only your CDN / proxy reach the origin (firewall or security group). A client-address header declared *without* proxy ranges, and `REDME_SHIELD_TRUST_PROXY_HOPS` of 2 or more, trust whoever can connect to the proxy in front of the app; someone who reaches it directly could name any address as the client and get it quarantined (the engine warns once at start-up for both settings). With ranges declared, the header is taken only from requests that came through those ranges. The proxy in front of the app must append to or overwrite `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`); a proxy that passes the client's own header through unchanged lets anyone name any address.

Declare your topology to get strict per-address quarantine:

| In front of the app | Setting |
| :--- | :--- |
| Nothing (clients connect directly) | none |
| Only a NAT or a layer-4 load balancer (nothing writes the header: Kubernetes `externalTrafficPolicy: Cluster`, Docker published ports) | in code: `trustProxy: false` (Python `trust_proxy=False`, Go `NoTrustProxy: true`) |
| One proxy / load balancer that appends `X-Forwarded-For` (nginx, AWS ALB, Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| Two or more private proxies in a row, each appending the address it saw, no CDN and no NAT in front | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare straight to the app | `REDME_SHIELD_TRUSTED_PROXIES=<ranges from cloudflare.com/ips>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → load balancer → app | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| A platform that passes one client-address header (see its documentation for the name) | `REDME_SHIELD_CLIENT_IP_HEADER=<that header>` |

The same options exist in code (`trustedProxies`, `clientIpHeader`, `trustProxyHops`). The engine logs a one-time
warning when it sees a proxy you did not declare.

### 3. Never block the wrong caller

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // VERIFIED signed-in / paying users: report, never block
  allowPaths: ['/webhooks/', '/healthz'],                // payment webhooks, health checks: bypass every rule
  allowIps: ['203.0.113.0/24'],                          // office, monitoring, your own scanners (see note below)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` matches only an address the engine can stand behind** — the socket address, or the address your own proxy hops attest. An address that merely appears in a forwarding header is never allow-listed (otherwise one forged header would switch every rule off). Behind a CDN, declare the topology (step 2) or the allow-list will not match its clients.

```python
def verified_user(scope):  # receives the ASGI scope (WSGI: the environ dict)
    return bool((scope.get("session") or {}).get("user_id"))

shield = Shield.from_env(is_protected=verified_user, allow_paths=["/webhooks/", "/healthz"])
app.add_middleware(ShieldMiddleware, shield=shield)
```

```go
sh := redmeshield.NewWithOptions(redmeshield.Options{
    IsProtected: func(r *http.Request) bool { return verifiedUserID(r) != "" }, // your own session check
    AllowPaths:  []string{"/webhooks/", "/healthz"},
})
```

**`isProtected` must test a verified identity.** Mount the shield after your session/auth middleware, or validate the
session inside the hook. A check for the mere presence of a cookie or header can be satisfied by any attacker and
would switch blocking off for them. The hook runs only when a rule is about to act, so it costs nothing on ordinary
requests.

Built-in limits you do not have to configure: quarantine is per address, in memory, 30 minutes by default; private
ranges and networks broader than a /20 are never blocked; a refusal is a plain `403 Forbidden` (`text/plain`; change it with `blockResponse`) and never says
why; rules pushed from the cloud that are generic enough to hit ordinary traffic are dropped locally; and when the
cloud is slow, down or rate limiting, local rules keep working and your app is told through `onEvent`. One limit to know: quarantine is per address, so when one person behind a shared address (office NAT, carrier NAT) touches a decoy, everyone behind that address is refused for the quarantine period. `quarantineScope: 'ip+ua'` and `quarantineEscalate: true` soften that at the price of easier evasion.

What the open-source engine does not see, as measured:

- **Scans that avoid the 33 paths.** The paths come from file-oriented wordlists (SecLists `quickhits` and `common`, dirsearch). Wordlists of directory names only, and wordlists of API routes, contain none of them.
- **A crawler that only follows links, and slow guessing** that stays below 120 not-found answers a minute from one address.
- **Template scanners are stopped late by default.** In our measurement one sent about 1,700 requests before it reached its first decoy path. Turning the observe-only signals into enforcement stops it far earlier: `scannerUa: 'block'` refuses the default User-Agents of public tools, `burst: 'quarantine'` quarantines an address after 120 not-found answers in a minute. Decide on the two separately: `burst: 'quarantine'` also catches a real user whose client produces many 404s.
- **Quarantine is per process.** With several workers, each keeps its own list, so a quarantined address is refused only by the workers that saw the probe. The seed lets every worker recognise a canary; it does not share the quarantine list (sharing it is a paired feature).
- **Canaries inside request bodies.**

### 4. Search engines, link previews and AI crawlers are let through

<p align="center">
  <img src="assets/fact-crawlers-pass.png" alt="177 of 177 known crawler addresses pass; crawlers are recognised by address, never by User-Agent — reproducible with node bench/facts.mjs" width="100%" />
</p>

A request from a known crawler is never refused, quarantined or answered with a decoy — whatever path it asks for,
and also when its address is on a paired blocklist. The rule that would have acted is reported instead
(`onEvent` → `crawler_pass`, `stats().crawlers`) and the request goes on to your application.

**A crawler is recognised by the address it comes from, never by its `User-Agent`.** A request that says
`Googlebot` from an address outside Google's published ranges gets no special treatment. The engine carries a
snapshot (`CRAWLER_SNAPSHOT`, shown by `npx redme-shield crawlers`) of the ranges each operator publishes:

| id | Crawlers | Where the operator publishes its ranges |
| :--- | :--- | :--- |
| `googlebot` | Googlebot and Google's other common crawlers | [common-crawlers.json](https://developers.google.com/static/crawling/ipranges/common-crawlers.json) ([how Google documents it](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests)) |
| `google-special` | AdsBot and Google's other special-case crawlers | [special-crawlers.json](https://developers.google.com/static/crawling/ipranges/special-crawlers.json) |
| `google-fetchers` | Fetchers Google runs at a user's request. [Google's list](https://developers.google.com/crawling/docs/crawlers-fetchers/google-user-triggered-fetchers) of them includes Site Verifier, Feedfetcher and link previews, but also Google Apps Script (`UrlFetchApp`), Cloud Tasks and Pub/Sub push: HTTP clients whose target, headers and body a user chooses (which of them send from the published ranges Google does not say) | [user-triggered-fetchers-google.json](https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json) |
| `google-agents` | Google's user-triggered agents | [user-triggered-agents.json](https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json) |
| `bingbot` | Bingbot | [bingbot.json](https://www.bing.com/toolbox/bingbot.json) |
| `applebot` | Applebot | [applebot.json](https://search.developer.apple.com/applebot.json) ([Apple](https://support.apple.com/en-us/119829)) |
| `gptbot` · `oai-searchbot` · `chatgpt-user` · `oai-adsbot` | OpenAI's crawlers and ChatGPT's user-requested fetches (`chatgpt-user` also covers GPT Actions: HTTP calls a custom GPT makes to an external API) | [gptbot.json](https://openai.com/gptbot.json) · [searchbot.json](https://openai.com/searchbot.json) · [chatgpt-user.json](https://openai.com/chatgpt-user.json) · [adsbot.json](https://openai.com/adsbot.json) ([OpenAI](https://developers.openai.com/api/docs/bots)) |
| `anthropic` | ClaudeBot, Claude-SearchBot, Claude-User | [bots.json](https://claude.com/crawling/bots.json) ([Anthropic](https://support.claude.com/en/articles/8896518)) |
| `perplexitybot` · `perplexity-user` | PerplexityBot and Perplexity's user-requested fetches | [perplexitybot.json](https://www.perplexity.ai/perplexitybot.json) · [perplexity-user.json](https://www.perplexity.ai/perplexity-user.json) ([Perplexity](https://docs.perplexity.ai/guides/bots)) |
| `duckduckbot` | DuckDuckBot | [duckduckbot.json](https://duckduckgo.com/duckduckbot.json) ([DuckDuckGo](https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot)) |
| `meta` | facebookexternalhit, meta-externalagent and Meta's other crawlers (link previews on Facebook, Instagram, Threads) | No list file. Meta's [crawler page](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers) says to allow-list by address without naming the addresses, so the snapshot holds the route objects Meta itself maintains in the public routing registry for its network (AS32934), each checked against the regional registry's holder record. Snapshot only — not refreshed by `crawlers update`. |
| `telegram` | Telegram link previews | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram's [webhook guide](https://core.telegram.org/bots/webhooks) names two of these ranges) |
| `discord` | Discordbot link previews | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // an operator you do not want treated specially
  allowCrawlerCidrs: ['203.0.113.0/24'],        // a crawler of your own, or one that is not in the table
  // knownCrawlers: 'off',                      // or REDME_SHIELD_CRAWLERS=off: no special treatment for anyone
}));
```

Python: `exclude_crawlers`, `allow_crawler_cidrs`, `known_crawlers="off"`. Go: `ExcludeCrawlers`, `AllowCrawlerCIDRs`,
`KnownCrawlers: "off"`. Environment: `REDME_SHIELD_CRAWLERS_EXCLUDE`, `REDME_SHIELD_CRAWLER_CIDRS`, `REDME_SHIELD_CRAWLERS=off`.

**Newer ranges are opt-in.** The engine never contacts anyone on its own. When you want ranges newer than the
snapshot, run `npx redme-shield crawlers update` (from a scheduled job, for instance): it downloads the lists above
— fixed `https` URLs, no redirects, 1 MB and 5 seconds per list — and writes `redme-shield-crawlers.json`; start the
engine with `REDME_SHIELD_CRAWLERS_FILE=<that file>`. In code: `await shield.refreshCrawlerRanges()`
(`refresh_crawler_ranges()`, `RefreshCrawlerRanges(ctx)`). A list that cannot be fetched, holds anything other than
public prefixes, or is less than half or more than three times as long as the one in use is not taken. Nor is one that
covers more than three times the address space of the list in use (a list may always hold 128 entries and cover 16,384 IPv4 addresses, so a small operator can publish a new /19), more than 2,097,152 IPv4
addresses (about 0.05% of the address space) for one operator, or, with all operators together, more than 4,194,304: a
source that starts publishing thousands of /12 blocks cannot turn most of the internet into "crawlers". Entries are
counted as written, so overlapping entries count higher, never lower. The ranges in use stay as they were and the reason
is returned (and logged once as `crawlers_update_kept`); `crawlers update` applies the same checks and writes only the
lists the engine would take. A list that is taken but grew by more than half is logged (`crawlers_list_grew`). If an
operator really outgrows these limits, add its new ranges yourself with `allowCrawlerCidrs`.

**Allowing a crawler by domain (opt-in).** Some operators publish no ranges and document a DNS check instead: look
up the name of the address (reverse DNS), accept it only if it lies under the operator's domain, then look that name
up again and accept only if it leads back to the same address. With `crawlerDns: true` (`REDME_SHIELD_CRAWLER_DNS=on`)
the engine does exactly that, for these suffixes and for any you add:

| Reverse name accepted | id | Documented by |
| :--- | :--- | :--- |
| any name under `googlebot.com` (`crawl-<address>.googlebot.com`, `geo-crawl-<address>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): the reverse DNS mask of the common crawlers |
| `google-proxy-<address>.google.com` | `google-fetchers` | Google: the mask of the user-triggered fetchers (the `gae.googleusercontent.com` names it also lists belong to customers' code on Google Cloud and are not accepted) |
| `rate-limited-proxy-<address>.google.com` | `google-special` | Google: the mask of the special-case crawlers |
| any name under `search.msn.com` | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): the name must end with `search.msn.com` |
| any name under `applebot.apple.com` | `applebot` | [Apple](https://support.apple.com/en-us/119829): reverse DNS in the `*.applebot.apple.com` domain |
| any name under `web.naver.com` | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) says the name should end with `.naver.com` and shows `crawl.125-209-235-169.web.naver.com`; the rule is narrowed to the `web.naver.com` names of that example |
| any name under `yandex.ru`, `yandex.net` or `yandex.com` | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): "names ending in yandex.ru, yandex.net or yandex.com" |

Google documents its `google.com` names in two forms only, and those are the only ones accepted: exactly one label under
`google.com` that starts with `google-proxy-` or `rate-limited-proxy-` and goes on with the address (digits, `a`–`f`,
`-`). `mail-sor-f41.google.com`, `ns1.google.com` and every other `google.com` name are not crawlers. Each rule carries
the id of the range list of the same operator, so `excludeCrawlers: ['google-fetchers']` switches off that operator's
ranges *and* its `google-proxy-*` names (likewise `google-special`; `naver` and `yandex` ship no range list here, so their ids
switch off their names). Yandex documents only the suffixes, so **every host under them passes the check — name servers
and mail hosts included**. Naver's other robots (Ads-Naver, Blueno) are not covered by the narrower `web.naver.com` rule;
add their addresses with `allowCrawlerCidrs` if you need them.

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // naming a domain switches it on
```

**Name a domain you control, not one copied from a reverse lookup.** The check proves that a name and an address belong
together, so it is worth exactly as much as the name. Names are matched as suffixes, and `allowCrawlerDomains` refuses
any domain that is, or lies under, one of the following. It says so with a `crawler_domain_refused` warning that names
the entry and the reason (a configuration error; `npx redme-shield doctor` reports it too), and a refused entry does not
switch the lookups on by itself.

| Refused | Why | Examples |
| :--- | :--- | :--- |
| Names a cloud or server host gives to every customer | the provider creates the reverse name and the forward record that confirms it | `amazonaws.com` (EC2: `ec2-….compute-1.amazonaws.com`), `googleusercontent.com` (also `bc.` and `gae.`), `azure.com`, `cloudapp.net`, `linode.com`, `linodeusercontent.com`, `vultr.com`, `vultrusercontent.com`, `ovh.net`, `your-server.de` (Hetzner), `oraclecloud.com`, `hwclouds-dns.com`, `contaboserver.net`, `scw.cloud`, `secureserver.net`, `hetzner.com`, `leaseweb.net`, `1e100.net`, `compute.internal`, and the reverse names of home and mobile connections (`comcast.net`, `t-ipconnect.de`, `kornet.net`) … |
| CDN edges | the edge fetches from your origin on behalf of any customer | `cloudfront.net`, `akamaitechnologies.com`, `fastly.net`, `cloudflare.com` … |
| Dynamic DNS and wildcard-address services | anyone can register a name and point it at any address | `duckdns.org`, `no-ip.com`, `ddns.net`, `nip.io`, `sslip.io` … |
| Public suffixes | shared by unrelated sites | a single label (`com`), `co.uk`, `com.au`, `or.kr`, `uk.com` … (the Public Suffix List itself is not shipped: a two-label domain under a country code is refused when its first label is `co`, `com`, `net`, `org`, `gov`, `edu`, `ac` or `mil`, or a second-level label of that country's registry — `or.kr`, `ne.jp`, `me.uk`, `gob.mx` …; the same letters under another country code — `hs.fi`, `ad.nl`, `go.co` — are an ordinary domain and are taken) |
| Names derived from an IP address | a name per address identifies a server, not a crawler | `ec2-13-124-0-10.…`, `ip-51-77-1.eu`, `static.1.1.216.95.…` |
| `google.com` and below | only the two host-name forms above are Google's crawlers | `google.com`, `mail.google.com` |

The complete list is `RENTED_PTR` in [tools/gen_crawlers.py](tools/gen_crawlers.py), one list for all three engines. It
does not name every provider: a valid domain that is not on it is taken as you wrote it. Give your own domain — not a
provider's, and not a name you saw in a reverse lookup unless you own its domain.

The lookup never delays a request. It starts in the background the first time a rule is about to act on an address
that is in no published range; that first request is handled by the ordinary rules, and once the answer is in, the
address passes and a quarantine it received meanwhile is lifted (`crawler_verified`). Answers are cached (a day
when verified, an hour when not, five minutes after a timeout or resolver error), a verification gets 300 ms
(`crawlerDnsTimeoutMs`), at most 8 run at once and about ten start per second. An address that could not be
verified is simply not a crawler: the ordinary rules apply, nothing stricter. Node.js and Go cancel a lookup at the
deadline. Python's system resolver cannot be interrupted, so it applies the time limit to the answer (a late answer counts
as a failed lookup) and a lookup holds its slot until the resolver gives up, typically after 5 seconds; so that a reverse
zone that answers slowly cannot hold all eight slots, at most two lookups run for one /24 (IPv4) or /48 (IPv6) at a time.
A lookup that has run past the time allowed (its answer will be discarded anyway) stops counting towards the eight, its
/24 or /48 gets no new lookup for five minutes, and at most 24 such lookups are left waiting on the resolver — so slow
zones spread over many blocks do not stop other crawlers from being confirmed.

What this does not do:

- **Slack cannot be recognised.** Slack documents only the `User-Agent` of its link-preview robots
  ([api.slack.com/robots](https://api.slack.com/robots)): no ranges and no DNS check. `slack.com` as a crawler domain
  would therefore verify nothing, and whether Slack's addresses carry a Slack name or a cloud provider's we could not
  establish from public sources. Slackbot is treated like any other client — which only matters if it requests a
  decoy path or comes from a quarantined or block-listed address. Discord, by contrast, publishes ranges (above).
- **Reverse names of rented servers are not accepted** (see the table above), and Google's list of fetchers that run
  customers' own code on Google Cloud (`user-triggered-fetchers.json`, names `*.gae.googleusercontent.com`) is
  deliberately not in the snapshot. Baidu documents the DNS check too, but the Baiduspider name we tried had no forward
  record, so it is not built in.
- **A fetch someone asked a crawler to make passes too, and some of those are general HTTP clients.** Link previews,
  `chatgpt-user`, `perplexity-user`, `google-fetchers` and `google-agents` fetch a URL because a person asked for it, and
  anyone can ask. Some are more than page fetchers: Google's list of user-triggered fetchers includes Google Apps Script
  (`UrlFetchApp`), Cloud Tasks and Pub/Sub push, and OpenAI's `ChatGPT-User` includes GPT Actions — clients whose target,
  headers and body a user chooses. A probe relayed through one of them reaches your application instead of a decoy (it is
  still reported as `crawler_pass`). **Why they are included by default:** leaving them out would hand anyone a cheaper
  attack. Ask one of these services to fetch `/.env` from your site and its shared address is quarantined for 30 minutes,
  and everyone else who uses that service to reach you is locked out. What passing costs is that these requests get the
  response an application without the shield would give; the 33 decoy paths are public anyway. If your application treats
  such requests as trusted input, take the operator out: `excludeCrawlers: ['chatgpt-user']` (or
  `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`). A replayed canary from a crawler address is let through
  as well and reported every time — treat that report as an alert.
- **The address must be one the engine can stand behind** — the same rule as for `allowIps`. Behind a CDN or proxy
  whose topology is not declared (step 2), a crawler's address is only a claim in a header and is not honoured. Where
  the app sees a private peer address although no HTTP proxy writes the header (NAT, a layer-4 load balancer, Kubernetes
  `externalTrafficPolicy: Cluster`; see "Nothing writes the header" in step 2), or where clients can reach the app
  directly while it sits on a private network, a forged `X-Forwarded-For: 66.249.66.1` makes anyone a Googlebot. Declare
  the topology and let only your proxy reach the origin.
- **The snapshot ages.** `npx redme-shield doctor` warns when it is older than 180 days. A crawler that moved to new
  addresses since then is treated like any other client until you update.

### 5. Check everything with one command

```bash
npx redme-shield doctor          # add --json for CI, --offline to skip the one read-only network check
```

The same command exists in Python (`python -m redme_shield doctor`) and Go (`go run …/cmd/redme-shield@latest doctor`);
each measures its own engine. It reports the installed engine version and integrity, `.env` permissions, whether the
keys are only in `.env` and not in the environment (with how to load the file), proxy settings with the exact line to
add, clock skew, rule-server reachability, a functional self-test, and the measured overhead on that machine.

**Signed rule updates.** The engine checks one kind of response signature: an HMAC over the response, keyed with your
pairing secret, in the `x-shield-resp-sig` header. When a rule update arrives without that header, `doctor` says so
(and names any other signature header it saw, which this release does not verify); integrity then rests on TLS and
on the signed request. `REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` refuses every update that lacks the header — against a
server that does not send it, that means no rule update is ever applied (local rules stay enforced and the engine
logs `unsigned_lists`). Leave it off unless `doctor` reports a valid response signature.
It never prints a secret, opens no port, and sends no telemetry. For QA traffic, set `REDME_SHIELD_TEST_TOKEN` and send
`x-redme-shield-test: <token>`: rules respond normally, but nothing is quarantined, counted or reported.

### Measured overhead

<p align="center">
  <img src="assets/fact-overhead.png" alt="About 1 µs added per request, measured in-process: Go 0.81 µs, Node.js 1.24 µs, Python 8.98 µs" width="100%" />
</p>

6.2.0 costs the same as 6.1.0 on ordinary requests: the crawler table is consulted only when a rule is about to act. On one 8-vCPU Linux machine, alternating the two versions three times (p50 (p99) µs; Go mean µs): ordinary request Node.js 1.23 (1.56) → **1.24 (1.60)**, Python 8.81 (16.7) → **8.98 (17.5)**, Go 0.82 → **0.81**; request from a quarantined address 1.21 → **1.44**, 9.77 → **10.3**, 1.25 → **1.26** (the address is checked against the crawler table before it is refused); new decoy hit 19.4 → **20.9**, 49.1 → **52.4**, 8.48 → **8.65**; a crawler address asking for a decoy path (let through) costs **1.99**, **10.9** and **1.13**. The table below is the 6.0.4 → 6.1.0 comparison on another machine. `node bench/facts.mjs` reproduces the behaviour figures in the picture above (ordinary requests refused, crawler addresses passed).

Time added by the middleware itself to one request, measured in-process (no network), on a 4-vCPU Linux x86-64 cloud instance with Node.js 22.24, Python 3.11.2 (WSGI middleware) and Go 1.22.10, best of two runs, 6.0.4 and 6.1.0 measured on the same instance in the same session:

| Request (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go mean µs |
| :--- | :---: | :---: | :---: |
| Ordinary request | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| Ordinary request with 50,000 addresses + 10,000 ranges loaded | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| Behind a proxy (`X-Forwarded-For`, two entries) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8 KB `User-Agent` + 8 KB query, lists loaded | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| Decoy hit from a new address (flood) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| Request from a quarantined address | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

Two Node.js paths are slower than in 6.0.4: behind a proxy (+0.16 µs — one more forwarded address is examined, which is what keeps a shared proxy from being quarantined as a whole) and a request from a quarantined address (+0.13 µs). A decoy answer costs 13 µs in Node.js, 44 µs in Python and 8 µs in Go, because each one is built and signed for the requester.

On real servers (wrk, minimal one-line app) the Python middleware costs about +25 µs per request under FastAPI/uvicorn and +30–45 µs under Flask/gunicorn — the same in 6.0.4 and 6.1.0; for handlers that take milliseconds this is under 1%. Express and Go `net/http` throughput is within noise with and without the middleware.

Request bodies are never read, so upload size does not matter (over real HTTP on the same instance, a 10 MB upload and a 1.2 MB JSON POST took the same time with and without the middleware, within run-to-run noise). Reproduce with `node bench/bench_node.mjs`,
`python3 bench/bench_python.py`, `cd go && go test -run '^$' -bench .`; CI fails the build if a limit in
`bench/check.py` is exceeded. A running app reports its own figures in `stats().overhead`.

Telemetry keeps path segments that read like a URL word (`wp-login.php`, `api`) and replaces everything else with `~<length>`; a lower-case user name, slug or short code in a URL that returned 404 would therefore be sent as written. Set `REDME_SHIELD_TELEMETRY_PATHS=shape` to send no path words at all, and `REDME_SHIELD_SBOM=0` to stop the dependency inventory (package names and versions). What a paired engine sends to the cloud — and what it never sends — is listed in [SECURITY.md](SECURITY.md).

---

## Optional: Connect to Redme Cloud Brain

The open-source middleware works indefinitely offline. When your team needs real-time cloud threat intelligence, live wire-speed secret leak protection, or active attacker takedown across a multi-server fleet, you can pair the exact same middleware with **Redme Cloud** in 1 click (zero API key copy-paste):

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init    # Go
```

<p align="center">
  <img src="assets/architecture.png" alt="Architecture: Redme Shield runs inside your server process, in front of your app, and works offline; Shield Pro and Ultra are optional" width="100%" />
</p>

| Capability | **Redme Shield** *(MIT Open Source)* | **Shield Pro** *(Cloud Brain)* | **Shield Ultra** *(Active Counter-Strike)* |
| :--- | :---: | :---: | :---: |
| **1-Line Zero-Dep Edge & Fail-Open (µs-level, measured)** | ✓ | ✓ | ✓ |
| **Decoys on known probe paths (Mirage HTTP 200)** | 33 built-in paths, 29 in the syntax of the file | **Self-evolving per-stack decoys** | **+ 4-Layer Polymorphic Token-Drain Maze** |
| **Canary replay detection & quarantine** | Per installation (shared seed), held in memory | Same as open source; **blocklist shared by all nodes** | **+ True C2 IP & ASN Unmasking** |
| **Live 748K+/wk Global AI Mutation Feed** | — | **✓ 60s automatic hot-push** | **✓ Priority zero-day feed** |
| **Outbound Secret & PII Canary Swap (Edge DLP)** | — | **✓ Live `sk-proj-` / AWS / JWT swap** | **✓ Wire-speed swap + trace alert** |
| **Continuous 0-Day Dependency CVE & Root-Chain Alerts** | Local `scan` CLI | **✓ Live KEV / NVD / OSV alerting** | **✓ P0 root-chain escalation** |
| **Signed AWS / Cloudflare / ISP Takedown Dossiers** | — | — | **✓ 1-Click signed abuse dossiers** |

**What the open-source engine does on its own:** it detects clients that request a built-in decoy path or replay a canary, quarantines them locally, and tells you about it (`onEvent`, `stats().recent`, one summary log line a minute). It reports — and by default does not refuse — the default User-Agents of public scanning tools and 404/401 bursts from one address. It has no learned rules and does not detect credential stuffing, enumeration or scraping.

- **Redme Shield Pro** adds the live Cloud Threat Brain: 60-second global AI attack-mutation hot-pushes, wire-speed **Outbound Secret & PII Canary Swap** (so leaked `sk-proj-…`, AWS keys, or JWTs are replaced with fake canaries before leaving your server), and continuous runtime 0-day dependency CVE alerting.
- **Redme Shield Ultra** goes beyond blocking: traps persistent AI bots in a **4-layer polymorphic Token-Drain Maze** to exhaust their GPU/API budget, unmasks their true C2 origin behind residential proxies/Tor, and generates **1-click cryptographically signed AWS / Cloudflare / ISP abuse takedown dossiers**.

Learn more about Cloud Brain plans and live telemetry at [redme.ai/en/shield](https://redme.ai/en/shield).

---

## Verify & Links

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # performance gate (3 engines)
node bench/pack_check.mjs     # npm tarball allow-list
python3 bench/wheel_check.py --no-isolation  # Python wheel and sdist allow-lists (first: pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # install round trip for the three languages — in a disposable container only (it starts local servers)
```

Release notes and migration notes: [CHANGELOG.md](CHANGELOG.md).

- **Architecture Deck:** [doc4.ai/v/5XFdWd](https://doc4.ai/v/5XFdWd) · **Open-Source Hub:** [redme.ai/en/open-source](https://redme.ai/en/open-source) · **Autonomous AI Pentesting (Redme Spear):** [redme.ai/en/attack](https://redme.ai/en/attack)
- **License & Security:** MIT ([LICENSE](LICENSE), AI3 Inc.) · Responsible disclosure: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](SECURITY.md))
