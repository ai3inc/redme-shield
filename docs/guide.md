# Full guide

**English** · [한국어](guide.ko.md) · [日本語](guide.ja.md) · [简体中文](guide.zh-CN.md)

[← Back to the README](../README.md)

---

## 30-Second Quickstart

Redme Shield is free, MIT-licensed middleware for Node.js, Python and Go. It works without an account and makes no network calls unless you connect it. It adds about 1 µs per request in Node.js and Go and about 9 µs in Python ([measured](#measured-overhead)). If Shield hits an error, the request goes straight to your app.

Pick your language. `init` finds your framework, shows you the line to add and where, and offers to connect to Redme Cloud in the browser. Neither step needs an account. Add `--offline` to skip the connection.

**Node.js** (18+, ESM)

```bash
npx redme-shield init            # adds redme-shield to package.json (asks once), writes a seed to .env, connects in the browser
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
# In an empty folder, run this first: go mod init <module name>
go get github.com/ai3inc/redme-shield/go/v6@latest
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v6"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))   // net/http, Chi
```

In every language, `init` does the same things:

- It detects your framework and prints the line to add and where. It never edits your code.
- It writes `REDME_SHIELD_SEED` to `.env`. Unless you pass `--offline`, it opens the browser once to connect to Redme Cloud and then writes the key to `.env` as well.
- A new `.env` is readable by its owner only (mode 600). An existing `.env` keeps its mode, owner and contents. `init` tells you when other users can read it.
- It checks that `.env` is writable before the browser step starts, so an issued key is never lost to a write error.
- It never prints secrets. It does not edit `.gitignore`; it tells you when `.env` is not listed there.

About the install question and `--offline`:

- `npx redme-shield init` asks **"Add redme-shield to this project? (Y/n)"** once. If you say yes, it runs your project's own package manager (npm, pnpm, yarn or bun, chosen by the lockfile) and installs exactly the version of the CLI that is running. `--yes` skips the question. `--no-install` never runs the package manager.
- When there is no terminal (CI, a pipe), nothing is run. The command is printed and a copy of the engine file is written instead.
- **In a checkout without `node_modules` the default answer is No.** Your package manager would install all of the project's dependencies and run their install scripts. On a repository you do not trust, use `--no-install`.
- `--offline` makes no network call in any of the three languages. The one exception is Node.js `--offline --yes`: it runs your package manager, which contacts its registry.
- Node.js: when the package is not installed yet, `init --offline` does not install it. It writes a copy of the engine, `redme-shield.mjs`, so `import … from 'redme-shield'` fails until you run `npm i redme-shield` (or add `--yes` to `init`). To use the copy, use the `./redme-shield.mjs` line that `init` prints.

> **The engine reads `REDME_SHIELD_*` from the process environment, not from the `.env` file.** A plain `node app.js` does not load `.env`. The app then runs unconnected and says once that it has no seed. Load the file first:
>
> - Node.js: `node --env-file=.env app.js` (20.6+) or `import 'dotenv/config'`. Next.js and NestJS's `ConfigModule` read `.env` themselves.
> - Python: `uvicorn --env-file .env …` or `load_dotenv()` (both need python-dotenv), or `set -a; . ./.env; set +a` before gunicorn.
> - Go: `set -a; . ./.env; set +a`, systemd `EnvironmentFile=`, or `github.com/joho/godotenv`.
>
> `doctor` tells you when the values are in `.env` but not in the environment.

### Add it to your framework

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

**WebSocket (Node.js).** A Node.js server hands a WebSocket handshake to its `upgrade` listener, and Express or Connect middleware never sees it. Unless you add one of the two pieces below, a blocked or quarantined address can still open a WebSocket: that is so for `ws` attached with `{ server }` and for Socket.IO, and it was so before 6.4.2.

For `ws`, put `upgradeMiddleware()` (from 6.4.2) in front of the handshake. The same address decisions apply as for HTTP: a blocked or quarantined address gets a 403, its socket is closed, and your handshake code does not run; every other connection is handed on unchanged. The adapter only refuses. It serves no decoy and no follow-up page on this channel (a handshake for a decoy path is handed to your application, and the address is quarantined from then on), and checking the handshake's credentials and the session's rights stays the job of your application.

```js
// ws: create it with noServer and let the adapter decide before the handshake
const wss = new WebSocketServer({ noServer: true });
const guard = shield.shield.upgradeMiddleware();          // `shield` is what redmeShield() returned
server.on('upgrade', (req, socket, head) => guard(req, socket, head, (rq, sk, hd) => {
  wss.handleUpgrade(rq, sk, hd, (ws) => wss.emit('connection', ws, rq));
}));
```

Socket.IO cannot be wrapped that way, and it also connects by long polling, which does not pass your Express middleware either. Give its engine the middleware: polling requests from a blocked address get a 403, its WebSocket handshake is refused, and other connections work as before.

```js
// Socket.IO: it attaches its own listeners, so give it the middleware itself
const io = new Server(server);
io.engine.use(shield);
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

The Node.js package is **ESM-only** (`import`; `require()` works from Node.js 22). Edge runtimes (Next.js `middleware.js` on the Edge runtime, Cloudflare Workers, Deno-based edge functions) are not supported, because the engine is written and tested for Node.js servers. On those runtimes the package loads a stand-in that logs one line (`[redme-shield] NOT ACTIVE …`) and lets every request through. Nothing is protected until you move to a Node.js runtime. On those runtimes the exported `UNSUPPORTED_RUNTIME` is `true`.

**Go module path.** The module is `github.com/ai3inc/redme-shield/go/v6`. Go requires the major version in the path from v2 on, so `…/go@v6.x` cannot be fetched. Releases are tagged `go/v6.x.y`. A single-file copy is still available: `npx redme-shield init --stack go --offline` writes `internal/redmeshield/redme_shield.go`.

### PHP and Ruby

The same checks as in the other languages: the same decoys, the same blocking rules and the same list of known crawlers.

```bash
# PHP 7.4+: plain PHP, WordPress, Laravel, PSR-15 (Slim, Mezzio)
composer require ai3inc/redme-shield
vendor/bin/redme-shield init                # or: init --offline

# Ruby 3.1+: Rack, including Rails and Sinatra
# No Gemfile yet? Run this first: bundle init
bundle add redme-shield
bundle exec redme-shield init               # or: init --offline
```

Laravel and Rails need nothing more: the package puts Shield at the front. For WordPress and plain PHP, `init` prints the two lines to add to `wp-config.php` or `index.php`. For Sinatra and other Rack apps, add `require 'redme_shield'` and `use RedmeShield::Middleware`. In Ruby, `close` lets reports that are already queued leave (from 6.4.2): it returns at once when nothing is queued, as soon as they have left otherwise, and after about 4 seconds when the connection hangs (about 5 when requests that are still running keep the process busy). What requests that are still running queue after `close` was called is not waited for. On PHP, a path your own app serves (an existing file, a route, WordPress's own paths) never gets a decoy. PHP forgets everything between requests, so Shield keeps what it must remember in a private folder. Details, limits and measured cost: [PHP](php.md) · [Ruby](ruby.md).

### See it work on your machine

```bash
npx redme-shield selftest        # or: python -m redme_shield selftest · go run …/cmd/redme-shield@latest selftest
```

It runs on the engine itself, with no socket and no network, and does not touch your app. It shows that a scanner gets a decoy, the same address is then refused, an ordinary client passes, a known crawler never gets a decoy, and a local client is never refused.

That last point is why `curl http://localhost:3000/.env` looks odd: you get the decoy every time and never a 403. **Loopback and private addresses are never blocked**, by design (health checks, your own proxy, your own machine). To see the whole sequence against your running app, name a documentation address in the header that a local proxy would add:

```bash
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/.env    # 200, a decoy
curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:3000/        # 403 for the next 30 minutes
curl -i -H 'X-Forwarded-For: 66.249.66.1'  http://localhost:3000/.env    # a Googlebot address: reaches your app (404)
```

This works because the request comes from a private address (your machine), so the engine treats it as a proxy that added the header. A client on the internet cannot do the same unless your proxy setup lets it (step 2 below). A connected engine reports nothing about loopback and private clients, so a plain local `curl` does not show up in the console. The documentation address above is reported like any other scanner.

### When you set the keys yourself (servers, CI, platforms)

Connecting in the browser needs a person once. Everywhere else, copy the three values `init` wrote (`REDME_SHIELD_URL`, `REDME_SHIELD_KEY_ID`, `REDME_SHIELD_SECRET`) plus `REDME_SHIELD_SEED` into the place your platform keeps secrets. You can also create a key in the console at [redme.ai/app?tab=shield](https://redme.ai/app?tab=shield). The names are the same in Node.js, Python and Go. Without the key, the engine runs as the offline open-source engine. Without the seed, canaries do not survive a restart.

| Where | Put them |
| :--- | :--- |
| **`.env` on a server** | The file `init` wrote, mode 600, loaded as shown above. Never commit it. |
| **Docker** | `docker run --env-file` does **not** strip quotes: write `KEY=value` without the quotes `init` uses, or pass `-e KEY`. Compose `env_file:` accepts the quoted form. Do not `COPY .env` into an image. |
| **systemd** | `EnvironmentFile=/etc/myapp/redme-shield.env` (root-owned, mode 600) in the unit. Quotes are accepted. |
| **Kubernetes** | A `Secret`, mounted with `envFrom.secretRef`. Declare your proxy setup too (step 2 below). |
| **Vercel** | Project → Settings → Environment Variables. The engine runs in Node.js-runtime functions and route handlers (Next.js `proxy.js`), not in Edge Middleware. Each function instance keeps its own block list in memory. Once connected, the instances share the block list. |
| **Netlify** | Project configuration → Environment variables. Functions (Node.js) only. Edge Functions run on Deno and are not supported. |
| **Cloudflare Workers / Pages Functions** | **Not supported.** Workers can provide Node.js modules through the `nodejs_compat` flag (on by default from compatibility date 2026-08-04), but this engine is written for Node.js servers. On Workers the package loads a stand-in that passes every request and says so. Run the engine on the origin behind Cloudflare instead, and declare Cloudflare as the proxy (step 2 below). |
| **CI** | Repository or organization secrets, exposed to the job as environment variables. `npx redme-shield scan` and `doctor --json` read them from the environment. `init` is not needed in CI. |

```bash
npx redme-shield scan --app my-service     # checks lockfiles and Dockerfile root use, for workers, containers and CI
```

---

## What the free version does

Redme Shield watches for requests to 33 paths that common scanner wordlists include, such as `/.env`, `/.git/config`, `/.aws/credentials`, `/id_rsa` and `/backup.sql`.

- **Decoys.** The first request to one of these paths gets a decoy: a fake file that holds a signed fake value (a "canary"). After that, requests from the same address are refused for the block period (called quarantine in the settings and logs). From 6.4.2 an IPv6 client is blocked together with its /64, the network one client usually holds, and with its /56 or /48 when many of its neighbours probe too ([limits](#3-never-block-the-wrong-caller)); reports still show the address itself. One case is different since 6.4.1: a request that a browser assembled. It carries `Sec-Fetch-Site`, `Origin` or `Upgrade-Insecure-Requests: 1` in the form a browser writes them, and a page on another site can make a visitor's browser ask for any path (a link or an image is enough). Such a request gets the decoy and is reported (marked `browser`), and nobody is blocked for it. Where that ends: a browser request that carries none of these headers is handled like a tool's, and its address is blocked. That is an old browser, some in-app views, an image on a plain-http page, and an image that a mail client loads.
- **Paths nobody asks for (from 6.5.0).** Scanners also try the same files elsewhere (`/app/.env.staging`, `/blog/.git/index`, `/backups/dump.sql.gz`), the key files of cloud and AI tools (from 6.5.2: `/.config/gcloud/…`, `/.codex/auth.json`, `/gcp-credentials.json`) and paths that climb out of the web root (`/static/../../etc/passwd`). One such request is enough: it gets a decoy and its address is blocked, like a request to one of the paths above. Left to your application: a request a browser assembled, an upload with PUT, a link preview or a search engine (by its User-Agent, which a scanner can borrow; the exact paths above ignore it), a wrong relative link (`/../img/logo.png`), the pages of a file browser or a code host (`/files/…`, `/owner/repo/blob/…`), a published template (`.env.example`), and on PHP and Ruby a path your application serves. If your application serves such a path to tools, name it in `allowPaths`, or switch the rule off with `neverPaths: 'off'` (`REDME_SHIELD_NEVER_PATHS=off`).
- **Canary replay.** If a tool sends a canary back in a credential header (Bearer or Basic credentials, `X-Api-Key` …), its address is blocked. A canary that comes back in the URL, in another header or in a browser request is refused for that one request and reported as `canary_seen`. Nobody is blocked, because a page on another site can make a visitor's browser send such a request. A canary in a cookie is only reported. When an `Authorization` header holds several credentials (several lines, or one line divided by commas), the request counts as a page load only if every one of them is a Basic credential; all five engines decide this the same way from 6.4.2. Node.js's `http` module passes on only the first `Authorization` line of a request, so a second line is not seen there. Canaries are signed with a key derived from your seed (`REDME_SHIELD_SEED`), so every worker recognises them, also after a restart. Request bodies are never read, so a canary inside a body is not seen.
- **Decoys agree with each other (6.4.3).** An attack tool now reads what a server answers and checks it with its next request. The made-up facts in the decoys are derived from your seed, so they are the same wherever a decoy names them: the database host, user and name in `/.env`, in `/actuator/env` and in the dump; the repository address, branch and clone time in `/.git/config`, `/.git/HEAD` and `/.git/logs/HEAD`; and for one client, the same database password in every file that holds it. A copy (`/.env.bak` beside `/.env`) reads like the file. The headers match the body: the validator names its size, `HEAD` names the length `GET` sends, and `If-None-Match` or `If-Modified-Since` get the 304 a file server gives. A decoy is not offered in ranges; a `Range` request gets the whole file. Two clients get different secrets, so a tool that fetches the same decoy from two addresses and compares them can tell. A decoy is meant to read like a leaked secret, so a response scanner or a web application firewall of your own that looks at outgoing responses may raise an alert on a decoy answer; the secrets in it are canaries in this engine's own form, none in the form of a real provider's key.
- **Planted canaries (6.4.3).** A canary you store in your own data catches an attack that never asks for a decoy path. See [Plant a canary in your own data](#plant-a-canary-in-your-own-data).
- **Known crawlers pass.** Search engines, link-preview fetchers and AI crawlers are recognised by the address they come from (the ranges their operators publish; a reverse-DNS check is opt-in). They are never refused, blocked or given a decoy. A crawler `User-Agent` alone earns nothing. Details and limits: [section 4](#4-search-engines-link-previews-and-ai-crawlers-are-let-through).
- **Safe by design.** Loopback and private (RFC 1918) addresses are never blocked, and any internal error falls straight through to your app. The extra time per request is measured in microseconds ([measured](#measured-overhead)).
- **Local scan.** `npx redme-shield scan` checks your lockfiles and Dockerfile on your machine, including whether a container runs as `root` (`UID 0`).

On its own, the free version finds clients that request a decoy path or replay a canary, blocks them locally and tells you (`onEvent`, `stats().recent`, one summary log line a minute). It only reports, and by default does not refuse, the default User-Agents of public scanning tools and 404/401 bursts from one address. It has no learned rules and does not detect credential stuffing, enumeration or scraping. A scanner that never touches one of the 33 paths is not detected by the open-source engine on its own.

### Plant a canary in your own data

Some attacks never touch a decoy path. They chain ordinary mistakes: an injection that reads a table, then the reset token or the admin key found in it. A planted canary is for that: a value that looks like a credential, stored where no honest client ever reads one from. When someone uses it, you know your data was read.

```bash
npx redme-shield canary crm-admin               # an API key; also: --kind bearer | session | reset
python -m redme_shield canary crm-admin         # Go, PHP and Ruby: the same command of their command line
```

The command prints the value and writes nothing. It is derived from `REDME_SHIELD_SEED` and the label, so every worker recognises it, also after a restart, without a table. In code: `shield.plantCanary('crm-admin', 'key')` (Python and Ruby `plant_canary`, Go `PlantCanary`).

- **Where to put it.** A made-up admin row, an unused entry of your secret store, a settings value nothing reads, a made-up reset token of a made-up account. **Not** in a place your sign-in or your API hands out to real users: whoever sends the value is treated as an attacker.
- **What happens when it comes back.** In a credential header (Bearer or Basic credentials, `X-Api-Key` …) it is handled like a canary from a decoy: the sender's address is blocked and you get `canary_trip` with `rule: "planted:crm-admin"`. In a URL, another header or a request a browser assembled, that one request is refused and reported, and nobody is blocked; in a cookie it is only reported (the rules of [Canary replay](#what-the-free-version-does) are unchanged). The value itself is never logged or reported. A connected engine reports the kind `planted`, not the label.
- **Request bodies are not read.** A value typed into a login form or sent in a JSON body does not pass a header. Where your code has just refused a credential, ask the engine: `if (shield.isDecoyCredential(password, req)) …` (Python `is_decoy_credential(value, request)`, Go `IsDecoyCredential(value, r)`, PHP `isDecoyCredential($value, $_SERVER)`, Ruby `decoy_credential?(value, request.env)`). Pass the request object as it is. With the request, a tool's address is blocked and reported; a form a browser submitted is reported only, because a page on another site can make a visitor's browser submit a form. A request object is judged as it was received: a request without a browser's markers was sent by a tool, however few headers it carries. Only in the plain form (`{ clientIp, headers, path }`), when you pass no headers or the engine cannot read them, the use is reported and nobody is blocked. Without the request it only answers. Calling it is optional and it never throws.
- **Check it once.** After planting, send the value once in an `Authorization` header together with your QA token (`x-redme-shield-test`, see [`REDME_SHIELD_TEST_TOKEN`](#5-check-everything-with-one-command)): the running application answers 403 and nobody is blocked. If it does not, the application runs with another seed than the one the command read (the command says where it read the seed).
- **Limits.** It catches the use of a value, not the reading of it. An attacker who reads the row and never uses the value is not seen. A new seed turns every planted value into an ordinary string: plant them again. Without a seed (and without a paired key) there is nothing to derive a value from: the command says so and `plantCanary` throws.

### Check a sign-up

The rules above look at requests. A script that tests your application may also register accounts in bulk, and generated registrations have marks that people rarely leave: a Unix timestamp in the mailbox, a running number that is repeated in the name, a word from security testing. `signupRisk()` answers whether a registration has such marks. Your own sign-up handler calls it; the middleware never does.

```javascript
const risk = shield.signupRisk({ email, name, org, ip }); // once per sign-up: input validated, account not made yet
// { level: 'none' | 'review' | 'high', reasons: ['timestamped_mailbox', …] }
if (risk.level === 'high') requireExtraVerification();
```

Python `signup_risk(email=…, name=…, org=…, ip=…)`, Go `SignupRisk(redmeshield.Signup{…})`, PHP `signupRisk(['email' => …])`, Ruby `signup_risk(email: …)`.

| Reason | What it means | Family |
| :--- | :--- | :--- |
| `timestamped_mailbox` | the mailbox holds the Unix time (seconds or milliseconds) of the last or next 6 hours | `high` on its own |
| `timestamped_mailbox_old` | the same, within 30 days | mailbox |
| `counter_echo` | a number of 5 to 8 digits in the mailbox stands again in the name or the organisation. Dates, years, sequences and repeated digits do not count, nor does a name that is simply the mailbox's own | mailbox |
| `counter_shared` | another mailbox used that number within 24 hours | mailbox |
| `test_wording` | "PrivEsc" as a whole word, or "Victim" or "Attacker" with a number after it ("Victim 8"). "Test", "QA", "Tester" and "demo" do not count, nor do IDOR, SSRF, CSRF, XSS, "exploit" and "pentest": real organisations are called so | wording |
| `address_burst` | at least two other mailboxes from the same IPv4 /24 or IPv6 /64 within 24 hours | network |

Reasons of two families make `high`, reasons of one family make `review`. One pair is an exception: `counter_shared` with nothing but `address_burst` stays `review`, because a few colleagues, or one person who corrects a typing error, cause both. One number also counts once: `victim6094735@…` with the name "Victim6094735 Nair" stays `review`.

- **It is advice.** Nobody is blocked, and nothing is logged, reported or sent. Use `high` to ask for more before the account can do anything: a confirmed mailbox, a phone number, a person who looks. `review` is a note for yourself. Do not tell the visitor the reason.
- **Do not refuse anybody on `high` alone.** An office, a school, an event or a mobile network gives `address_burst` for ordinary people, and on such a network any single further reason except `counter_shared` makes `high`. A refused customer does not come back.
- **Call it once for every sign-up**, after you have validated the input and before the account is made. A form that calls it on every attempt counts the attempts with a mistyped address as further mailboxes.
- **Who gets `high` by mistake.**
  - One person is enough once two strangers have signed up from the same network: somebody with the same number in the mailbox and the name or the organisation. Staff numbers, branch numbers and postcodes count. Student numbers count as well, unless they have 7 or 8 digits and start with a year (19 or 20).
  - Somebody who writes a number in both and corrects the mail address twice, with no stranger involved.
  - Organisations and people whose name holds one of the words: a helpline called "Victim 36" on a shared network. Organisations called IDOR, SSRF or CSRF, or with "Exploit" or "Victim" in the name, do exist. This is why most such words are not looked at, and "Victim" only with a number.
  - Your own automated tests, when they register mailboxes with a timestamp (`dev+<milliseconds>@…`): `high` every time.
- **Pass the client's address as your application knows it**, not a raw `X-Forwarded-For`. Without an address the other rules still work.
- **Edge runtimes always answer `none`.** The stand-in for Next.js middleware and other edge runtimes has the function and looks at nothing. Call it in a Node.js handler.
- **What it remembers.** Keyed hashes of mailboxes, networks and numbers, never the text. They count for 24 hours. The engines keep them in the process, at most 4,096 networks and 4,096 numbers, so each worker counts for itself and a restart forgets them. PHP keeps them in the engine's store, where the workers of one server share them; the files have [no such limit of their own](php.md#check-a-sign-up), and without a configured seed the key of the hashes is in the same store.
- **Limits.** It recognises careless scripts. A person who registers with an ordinary name and mailbox gives no reason, whatever they intend.

---

## Running It Safely in Production

Blocking a real customer is the worst thing a defense can do. The steps below help you avoid it.

**First, give the installation a seed.** `npx redme-shield init` writes `REDME_SHIELD_SEED` to `.env`. You can also set it yourself: 32 or more random characters, the same on every instance. With a seed, canaries survive restarts and every worker recognises them. Without one, canaries are tied to a single process, and the engine says so once at start-up. Changing the seed invalidates every canary handed out before, so change it on all instances at once. The seed is never logged or reported.

### 1. Observe first, enforce second, roll back in one line

```bash
REDME_SHIELD_MODE=observe REDME_SHIELD_MIRAGE=observe   # nothing is refused or answered with a decoy; hits are only counted
```

```javascript
const mw = redmeShield();
app.use(mw);
app.get('/internal/shield', (req, res) => res.json(mw.shield.stats())); // protect this route yourself
```

`stats().observe` shows what enforcement *would* have done: the count by rule, the top paths, and the share of hits that carried a session cookie or credentials (a rough sign of a real user). When it looks right, remove the two variables. If anything goes wrong after that:

```bash
REDME_SHIELD_MODE=observe      # keep counting, stop refusing
REDME_SHIELD_DISABLED=1        # emergency switch: pure pass-through, no rules, no network
```

### 2. Tell it where your proxies are

A client address is only as trustworthy as the hop that reported it. With no settings, Shield uses the socket address for direct clients. Behind a proxy with a private address, it uses the right-most `X-Forwarded-For` entry, the one your proxy added. Anything further left was written by someone else, so Shield treats it as a claim. A claim can narrow a block to one forwarded client, so a scan through a shared proxy or CDN edge never locks out everyone behind it. But a claim is never trusted as an identity, never allow-listed, and never gets an address blocked on its own.

**Known limit of the default.** Shield cannot tell an undeclared CDN edge from a client that forges a header. So, without a declaration, a scanner can avoid the 30-minute local block by adding a made-up `X-Forwarded-For` entry, even behind a single nginx or ALB. Decoys, canary detection and shared block lists still work. **If exactly one proxy sits in front of your app and no CDN or other proxy sits in front of that one, set `REDME_SHIELD_TRUST_PROXY_HOPS=1`.** That closes the gap and is the 6.0 behaviour. A running app logs a one-time `proxy_hint` once it has seen, over at least ten minutes, many different clients through a single hop and no sign of a CDN. If it sees CDN headers it logs `cdn_hint` instead. Then declare the CDN (table below) and do not set hops to 1.

**Two or more of your own proxies in a row** (an ingress behind a load balancer, no CDN): with no settings, the right-most entry is a private address, so the local block does not act. The shared block list still matches the forwarded address. Declare `REDME_SHIELD_TRUSTED_PROXIES=private`, but only if each proxy adds the address it saw and the first one sees real client addresses. If something in front rewrites the source address (SNAT, a Docker bridge, a Kubernetes service with `externalTrafficPolicy: Cluster`), the entry to the left is written by the client, so do not declare it.

**Nothing writes the header (only a NAT or a layer-4 load balancer).** Some setups make the peer address private without any HTTP proxy in front: a Kubernetes `Service` of type `LoadBalancer` with `externalTrafficPolicy: Cluster`, a published Docker port, a NAT gateway, or a TCP-only load balancer that rewrites the source address. Your app then sees a private peer, and a one-entry `X-Forwarded-For` is whatever the *client* wrote. With no declaration, Shield takes that entry as the client address, so anyone on the internet could write a crawler's address there and pass every rule. A client-address header declared *without* proxy ranges has the same problem. Declare what is true:

- If no HTTP proxy writes the header, ignore it: `trustProxy: false` in code (Python `trust_proxy=False`, Go `NoTrustProxy: true`; the PHP engine has `REDME_SHIELD_TRUST_PROXY=0` from 6.4.2, the other engines have no environment variable for it). Or keep the real source address (Kubernetes: `externalTrafficPolicy: Local`).
- If a proxy does write it, declare that proxy (`REDME_SHIELD_TRUST_PROXY_HOPS=1`, or `REDME_SHIELD_TRUSTED_PROXIES=<its addresses>`) and let only that proxy reach the app.

**Lock the origin, and make your proxy write the header.** Whatever you declare, let only your CDN or proxy reach the origin (firewall or security group). A client-address header declared *without* proxy ranges, and `REDME_SHIELD_TRUST_PROXY_HOPS` of 2 or more, trust whoever can connect to the proxy in front of the app. Someone who reaches it directly could name any address as the client and get it blocked. The engine warns once at start-up for both settings. With ranges declared, the header is taken only from requests that came through those ranges. The proxy in front of the app must add to or overwrite `X-Forwarded-For` (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`). A proxy that passes the client's own header through unchanged lets anyone name any address.

Declare your setup to get strict per-address blocking:

| In front of the app | Setting |
| :--- | :--- |
| Nothing (clients connect directly) | none |
| Only a NAT or a layer-4 load balancer (nothing writes the header: Kubernetes `externalTrafficPolicy: Cluster`, Docker published ports) | in code: `trustProxy: false` (Python `trust_proxy=False`, Go `NoTrustProxy: true`) |
| One proxy / load balancer that appends `X-Forwarded-For` (nginx, AWS ALB, Kubernetes ingress) | `REDME_SHIELD_TRUST_PROXY_HOPS=1` |
| Two or more private proxies in a row, each appending the address it saw, no CDN and no NAT in front | `REDME_SHIELD_TRUSTED_PROXIES=private` |
| Cloudflare straight to the app | `REDME_SHIELD_TRUSTED_PROXIES=<ranges from cloudflare.com/ips>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| Cloudflare → load balancer → app | `REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges>` + `REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip` |
| A platform that passes one client-address header (see its documentation for the name) | `REDME_SHIELD_CLIENT_IP_HEADER=<that header>` |

The same options exist in code (`trustedProxies`, `clientIpHeader`, `trustProxyHops`). The engine logs a one-time warning when it sees a proxy you did not declare. If the header you name is one your own proxies append to (such as `X-Forwarded-For`) and you declared their ranges, a value that is one of your proxies is never taken as the client (from 6.4.2): the client is the right-most value that is not one of them, and when there is none the header counts as absent. An address inside your declared proxy ranges is never put into quarantine: the request is answered as usual and one line is logged (`proxy_not_quarantined`), so one such request cannot refuse everything that proxy forwards.

### 3. Never block the wrong caller

```javascript
app.use(redmeShield({
  isProtected: (req) => Boolean(req.user?.id),           // VERIFIED signed-in / paying users: report, never block
  allowPaths: ['/webhooks/', '/healthz'],                // payment webhooks, health checks: bypass every rule
  allowIps: ['203.0.113.0/24'],                          // office, monitoring, your own scanners (see note below)
  onEvent: (e) => log.warn('redme-shield', e),           // decoy_hit, canary_trip, canary_seen, quarantine, scanner_ua, burst, crawler_pass, cloud_degraded, …
}));
```

**`allowIps` matches only an address the engine can stand behind**: the socket address, or the address your own proxy attests. An address that merely appears in a forwarding header is never allow-listed (otherwise one forged header would switch every rule off). Behind a CDN, declare your proxy setup (step 2), or the allow-list will not match its clients.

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

**`isProtected` must test a verified identity.** Mount the shield after your session or auth middleware, or validate the session inside the hook. A check for the mere presence of a cookie or header can be satisfied by any attacker, and would switch blocking off for them. The hook runs only when a rule is about to act, so it costs nothing on ordinary requests.

Built-in limits you do not have to configure:

- A block applies to one address, is held in memory, and lasts 30 minutes by default. For an IPv6 client it applies to the /64 of the address (from 6.4.2), and it widens when the same neighbourhood keeps probing: with 8 blocked /64s in one /56 the next one blocks that /56 for one block period. A client that was given a /56 is then blocked as a whole. The price: where a provider gives each customer one /64 out of a shared /56 (some hosting and access networks), the other customers of that /56 (at most 256 /64s) are refused for that time too. A client that holds a whole /48 is blocked /56 by /56, and in a /48 with 64 blocked /64s a further /64 is not blocked. `REDME_SHIELD_QUARANTINE_WIDEN` (`quarantineWiden` in code) sets how far this goes: `56` is the default and `off` stops at a /64. `48` also blocks a whole /48 once 64 of its /64s are blocked, which closes that gap, but 65 requests without browser markings, one from each of 65 places in a /48, then get all 65,536 /64s of that /48 refused for one block period. Such requests also come from people who did nothing wrong (an image on a plain-http page, an image a mail program loads, an old browser), and somebody else can cause them on purpose, so choose `48` only where clients cannot pick the address Shield sees. `stats()` shows how many widened blocks are in force (`quarantineWide`; `quarantine_wide` in Python, Go and Ruby), and one log line (`quarantine_widened`) is written when one is made. Allow-listed addresses, known crawlers and `isProtected` callers pass inside a widened block, and requests a browser assembled never count towards one. In an IPv4 /24, at most 64 addresses are blocked at a time, as before.
- Private ranges and networks broader than a /20 are never blocked.
- A refusal is a plain `403 Forbidden` (`text/plain`; change it with `blockResponse`). It never says why.
- Rules pushed from the cloud that are broad enough to hit ordinary traffic are dropped locally.
- When the cloud is slow, down or rate limiting, local rules keep working, and your app is told through `onEvent`.

One limit to know: a block applies to an address, so when one person behind a shared address (office NAT, carrier NAT) touches a decoy, everyone behind that address is refused for the block period. `quarantineScope: 'ip+ua'` and `quarantineEscalate: true` soften that, at the price of making evasion easier.

What the free version does not see, as measured:

- **Scans that avoid these paths.** A scanner that never asks for one of the 33 paths, or for a path of the same kind, is not noticed.
- **A crawler that only follows links, and slow guessing** that stays below 120 not-found answers a minute from one address.
- **Template scanners are stopped late by default.** They can send many requests before they reach a decoy path. Three observe-only signals stop them earlier if you turn them into enforcement: `scannerUa: 'block'` refuses the default User-Agents of public tools, `headlessUa: 'block'` (`REDME_SHIELD_HEADLESS_UA=block`) refuses explicit headless browsers (`HeadlessChrome`, `Playwright`, `Puppeteer`, `Selenium`, `PhantomJS`, `chromedp`, `Cypress`, `WebDriver`), and `burst: 'quarantine'` blocks an address after 120 not-found answers in a minute. Decide on each separately, because `headlessUa: 'block'` also catches your own Playwright/Cypress or synthetic monitors unless allowed via `allowIps`, `isProtected`, or `bypassToken`, and `burst: 'quarantine'` also catches a real user whose client produces many 404s. From 6.4.2 a request that a browser assembled is still counted and reported but no longer moves an address towards that block: a page can make a browser ask for any number of missing paths.
- **Blocks are per process.** With several workers, each keeps its own list, so a blocked address is refused only by the workers that saw the scan. The seed lets every worker recognise a canary, but it does not share the block list (sharing it needs a connected engine).
- **Canaries inside request bodies.** The engine reads no request body, so a canary sent in a form field or a JSON body is not seen unless your code asks (`isDecoyCredential`, [above](#plant-a-canary-in-your-own-data)).
- **Attacks that end before your application runs.** A memory-safety flaw in the web server, the TLS library or the language runtime is used up by the time a request would reach the middleware, or never becomes a request at all. Nothing in this package can stop that. Keeping the web server, the runtime and their libraries patched is the answer.
- **An attacker who touches no decoy and uses no canary.** Chained mistakes of the application itself (an injection, a broken access check) look like ordinary requests. They are seen only where a planted canary lies in what was read, and only when that value is used.

### 4. Search engines, link previews and AI crawlers are let through

A request from a known crawler is never refused, blocked or answered with a decoy, whatever path it asks for, and even when its address is on a shared block list. The rule that would have acted is reported instead (`onEvent` → `crawler_pass`, `stats().crawlers`), and the request goes on to your app.

**A crawler is recognised by the address it comes from, never by its `User-Agent`.** A request that says `Googlebot` from an address outside Google's published ranges gets no special treatment. The engine carries a snapshot (`CRAWLER_SNAPSHOT`, shown by `npx redme-shield crawlers`) of the ranges each operator publishes:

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
| `meta` | facebookexternalhit, meta-externalagent and Meta's other crawlers (link previews on Facebook, Instagram, Threads) | No list file. Meta's [crawler page](https://developers.facebook.com/docs/sharing/webmasters/web-crawlers) says to allow-list by address without naming the addresses, so the snapshot holds the route objects Meta itself maintains in the public routing registry for its network (AS32934), each checked against the regional registry's holder record. Snapshot only: not refreshed by `crawlers update`. |
| `telegram` | Telegram link previews | [cidr.txt](https://core.telegram.org/resources/cidr.txt) (Telegram's [webhook guide](https://core.telegram.org/bots/webhooks) names two of these ranges) |
| `discord` | Discordbot link previews | [discord.json](https://cdn.discordapp.com/ipranges/discord.json) ([Discord](https://support.discord.com/hc/en-us/articles/42500550752919)) |

```javascript
app.use(redmeShield({
  excludeCrawlers: ['chatgpt-user'],            // an operator you do not want treated specially
  allowCrawlerCidrs: ['203.0.113.0/24'],        // a crawler of your own, or one that is not in the table
  // knownCrawlers: 'off',                      // or REDME_SHIELD_CRAWLERS=off: no special treatment for anyone
}));
```

Python: `exclude_crawlers`, `allow_crawler_cidrs`, `known_crawlers="off"`. Go: `ExcludeCrawlers`, `AllowCrawlerCIDRs`, `KnownCrawlers: "off"`. Environment: `REDME_SHIELD_CRAWLERS_EXCLUDE`, `REDME_SHIELD_CRAWLER_CIDRS`, `REDME_SHIELD_CRAWLERS=off`.

**Newer ranges are opt-in.** The engine never contacts anyone on its own. When you want ranges newer than the snapshot, run `npx redme-shield crawlers update` (from a scheduled job, for instance). It downloads the lists above (fixed `https` URLs, no redirects, 1 MB and 5 seconds per list) and writes `redme-shield-crawlers.json`. Start the engine with `REDME_SHIELD_CRAWLERS_FILE=<that file>`. In code: `await shield.refreshCrawlerRanges()` (`refresh_crawler_ranges()`, `RefreshCrawlerRanges(ctx)`).

A downloaded list is not taken in these cases:

- It cannot be fetched, or it holds anything other than public prefixes.
- It is less than half or more than three times as long as the list in use.
- It covers more than three times the address space of the list in use. A list may always hold 128 entries and cover 16,384 IPv4 addresses, so a small operator can publish a new /19.
- It covers more than 2,097,152 IPv4 addresses (about 0.05% of the address space) for one operator, or more than 4,194,304 with all operators together.

The point of these limits: a source that suddenly publishes thousands of /12 blocks cannot turn most of the internet into "crawlers". When a list is not taken, the ranges in use stay as they were and the reason is returned (and logged once as `crawlers_update_kept`). `crawlers update` applies the same checks and writes only the lists the engine would take. A list that is taken but grew by more than half is logged (`crawlers_list_grew`). If an operator really outgrows these limits, add its new ranges yourself with `allowCrawlerCidrs`.

**Allowing a crawler by domain (opt-in).** Some operators publish no ranges and document a DNS check instead: look up the name of the address (reverse DNS), accept it only if it lies under the operator's domain, then look that name up again and accept only if it leads back to the same address. With `crawlerDns: true` (`REDME_SHIELD_CRAWLER_DNS=on`) the engine does exactly that, for these suffixes and for any you add:

| Reverse name accepted | id | Documented by |
| :--- | :--- | :--- |
| any name under `googlebot.com` (`crawl-<address>.googlebot.com`, `geo-crawl-<address>.geo.googlebot.com`) | `googlebot` | [Google](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests): the reverse DNS mask of the common crawlers |
| `google-proxy-<address>.google.com` | `google-fetchers` | Google: the mask of the user-triggered fetchers (the `gae.googleusercontent.com` names it also lists belong to customers' code on Google Cloud and are not accepted) |
| `rate-limited-proxy-<address>.google.com` | `google-special` | Google: the mask of the special-case crawlers |
| any name under `search.msn.com` | `bingbot` | [Bing](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot): the name must end with `search.msn.com` |
| any name under `applebot.apple.com` | `applebot` | [Apple](https://support.apple.com/en-us/119829): reverse DNS in the `*.applebot.apple.com` domain |
| any name under `web.naver.com` | `naver` (Yeti) | [Naver](https://searchadvisor.naver.com/guide/seo-basic-firewall) says the name should end with `.naver.com` and shows `crawl.125-209-235-169.web.naver.com`; the rule is narrowed to the `web.naver.com` names of that example |
| any name under `yandex.ru`, `yandex.net` or `yandex.com` | `yandex` | [Yandex](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots): "names ending in yandex.ru, yandex.net or yandex.com" |

Google documents its `google.com` names in two forms only, and those are the only ones accepted: exactly one label under `google.com` that starts with `google-proxy-` or `rate-limited-proxy-` and goes on with the address (digits, `a`–`f`, `-`). `mail-sor-f41.google.com`, `ns1.google.com` and every other `google.com` name are not crawlers. Each rule carries the id of the range list of the same operator. So `excludeCrawlers: ['google-fetchers']` switches off that operator's ranges *and* its `google-proxy-*` names (likewise `google-special`). `naver` and `yandex` ship no range list here, so their ids switch off their names. Yandex documents only the suffixes, so **every host under them passes the check, name servers and mail hosts included**. Naver's other robots (Ads-Naver, Blueno) are not covered by the narrower `web.naver.com` rule. Add their addresses with `allowCrawlerCidrs` if you need them.

```javascript
app.use(redmeShield({ crawlerDns: true, allowCrawlerDomains: ['example-bot.com'] }));   // naming a domain switches it on
```

**Name a domain you control, not one copied from a reverse lookup.** The check proves that a name and an address belong together, so it is worth exactly as much as the name. Names are matched as suffixes, and `allowCrawlerDomains` refuses any domain that is, or lies under, one of the following. It says so with a `crawler_domain_refused` warning that names the entry and the reason. This is a configuration error, and `npx redme-shield doctor` reports it too. A refused entry does not switch the lookups on by itself.

| Refused | Why | Examples |
| :--- | :--- | :--- |
| Names a cloud or server host gives to every customer | the provider creates the reverse name and the forward record that confirms it | `amazonaws.com` (EC2: `ec2-….compute-1.amazonaws.com`), `googleusercontent.com` (also `bc.` and `gae.`), `azure.com`, `cloudapp.net`, `linode.com`, `linodeusercontent.com`, `vultr.com`, `vultrusercontent.com`, `ovh.net`, `your-server.de` (Hetzner), `oraclecloud.com`, `hwclouds-dns.com`, `contaboserver.net`, `scw.cloud`, `secureserver.net`, `hetzner.com`, `leaseweb.net`, `1e100.net`, `compute.internal`, and the reverse names of home and mobile connections (`comcast.net`, `t-ipconnect.de`, `kornet.net`) … |
| CDN edges | the edge fetches from your origin on behalf of any customer | `cloudfront.net`, `akamaitechnologies.com`, `fastly.net`, `cloudflare.com` … |
| Dynamic DNS and wildcard-address services | anyone can register a name and point it at any address | `duckdns.org`, `no-ip.com`, `ddns.net`, `nip.io`, `sslip.io` … |
| Public suffixes | shared by unrelated sites | a single label (`com`), `co.uk`, `com.au`, `or.kr`, `uk.com` … (The Public Suffix List itself is not shipped. A two-label domain under a country code is refused when its first label is `co`, `com`, `net`, `org`, `gov`, `edu`, `ac` or `mil`, or a second-level label of that country's registry: `or.kr`, `ne.jp`, `me.uk`, `gob.mx` …. The same letters under another country code, such as `hs.fi`, `ad.nl` or `go.co`, are an ordinary domain and are taken.) |
| Names derived from an IP address | a name per address identifies a server, not a crawler | `ec2-13-124-0-10.…`, `ip-51-77-1.eu`, `static.1.1.216.95.…` |
| `google.com` and below | only the two host-name forms above are Google's crawlers | `google.com`, `mail.google.com` |

The complete list is `RENTED_PTR` in [tools/gen_crawlers.py](../tools/gen_crawlers.py), one list for all three engines. It does not name every provider: a valid domain that is not on it is taken as you wrote it. Give your own domain, not a provider's, and not a name you saw in a reverse lookup unless you own its domain.

How the lookup behaves:

- It never delays a request. It starts in the background the first time a rule is about to act on an address that is in no published range. That first request is handled by the ordinary rules. Once the answer is in, the address passes, and a block it received meanwhile is lifted (`crawler_verified`).
- Answers are cached: a day when verified, an hour when not, five minutes after a timeout or resolver error.
- A verification gets 300 ms (`crawlerDnsTimeoutMs`). At most 8 run at once, and about ten start per second.
- An address that could not be verified is simply not a crawler. The ordinary rules apply, nothing stricter.
- Node.js and Go cancel a lookup at the deadline. Python's system resolver cannot be interrupted, so it applies the time limit to the answer (a late answer counts as a failed lookup). To keep a slow reverse zone from using up all eight slots, at most two lookups run at a time for one /24 (IPv4) or /48 (IPv6).

What this does not do:

- **Slack cannot be recognised.** Slack documents only the `User-Agent` of its link-preview robots ([api.slack.com/robots](https://api.slack.com/robots)): no ranges and no DNS check. `slack.com` as a crawler domain would therefore verify nothing, and we could not establish from public sources whether Slack's addresses carry a Slack name or a cloud provider's. Slackbot is treated like any other client, which only matters if it requests a decoy path or comes from a blocked address. Discord, by contrast, publishes ranges (above).
- **Reverse names of rented servers are not accepted** (see the table above). Google's list of fetchers that run customers' own code on Google Cloud (`user-triggered-fetchers.json`, names `*.gae.googleusercontent.com`) is deliberately not in the snapshot. Baidu documents the DNS check too, but the Baiduspider name we tried had no forward record, so it is not built in.
- **A fetch someone asked a crawler to make passes too, and some of those are general HTTP clients.** Link previews, `chatgpt-user`, `perplexity-user`, `google-fetchers` and `google-agents` fetch a URL because a person asked for it, and anyone can ask. Some are more than page fetchers: Google's list of user-triggered fetchers includes Google Apps Script (`UrlFetchApp`), Cloud Tasks and Pub/Sub push, and OpenAI's `ChatGPT-User` includes GPT Actions. These are clients whose target, headers and body a user chooses. A scan relayed through one of them reaches your app instead of a decoy (it is still reported as `crawler_pass`). **Why they are included by default:** leaving them out would hand anyone a cheaper attack. Ask one of these services to fetch `/.env` from your site, and its shared address would be blocked for 30 minutes, locking out everyone else who uses that service to reach you. What passing costs is that these requests get the response an app without Shield would give. The 33 decoy paths are public anyway. If your app treats such requests as trusted input, take the operator out: `excludeCrawlers: ['chatgpt-user']` (or `REDME_SHIELD_CRAWLERS_EXCLUDE=chatgpt-user,google-fetchers`). A replayed canary from a crawler address is let through as well and reported every time. Treat that report as an alert.
- **The address must be one the engine can stand behind**, the same rule as for `allowIps`. Behind a CDN or proxy you have not declared (step 2), a crawler's address is only a claim in a header and is not honoured. The same goes for a setup where the app sees a private peer address although no HTTP proxy writes the header (NAT, a layer-4 load balancer, Kubernetes `externalTrafficPolicy: Cluster`; see "Nothing writes the header" in step 2), or where clients can reach the app directly while it sits on a private network: anyone could pass as a crawler by writing its address in the header. Declare your proxy setup and let only your proxy reach the origin.
- **The snapshot ages.** `npx redme-shield doctor` warns when it is older than 180 days. A crawler that moved to new addresses since then is treated like any other client until you update.

### 5. Check everything with one command

```bash
npx redme-shield doctor          # add --json for CI, --offline to skip the one read-only network check
```

The same command exists in Python (`python -m redme_shield doctor`) and Go (`go run …/cmd/redme-shield@latest doctor`). Each measures its own engine. It reports:

- the installed engine version and its integrity
- `.env` permissions
- whether the keys are only in `.env` and not in the environment (and how to load the file)
- your proxy settings, with the exact line to add
- clock skew and whether the rule server is reachable
- what the response check, follow-up pages and shared quarantine are set to, and a warning when one is switched on without a connected workspace (from 6.4.2)
- a self-test, and the overhead measured on that machine

It never prints a secret, opens no port, and sends no telemetry. For QA traffic that tests Shield itself, set `REDME_SHIELD_TEST_TOKEN` and send `x-redme-shield-test: <token>` (rules respond normally, but nothing is quarantined, counted or reported). For your own automation, Playwright E2E, or internal agents that need to pass `headlessUa: 'block'` regardless of changing IPs, set `REDME_SHIELD_BYPASS_TOKEN` (16+ chars, or `bypassToken`) and send `x-redme-shield-bypass`: this exempts **only `headlessUa`** (decoys, canaries, quarantine, `scannerUa` and DLP remain active), and supports 5-minute HMAC-signed headers (`v1.<unix_ts>.<hmac>` via `mintHeadlessBypass` / `mint_headless_bypass` / `MintHeadlessBypass`) so the raw secret never travels in headers or logs.

**Signed rule updates.** The engine checks one kind of response signature: a signature over the response, made with your connection secret, in the `x-shield-resp-sig` header. When a rule update arrives without that header, `doctor` says so (and names any other signature header it saw, which this release does not verify). Integrity then rests on TLS and on the signed request. `REDME_SHIELD_REQUIRE_SIGNED_LISTS=1` refuses every update that lacks the header. Against a server that does not send it, that means no rule update is ever applied (local rules stay in force and the engine logs `unsigned_lists`). From 6.4.1 this is the default: a rule update without a valid signature is not applied, and an unsigned "not modified" answer does not count as a fresh update. The Redme rule server signs every update. Only with a rule server that does not sign, set `REDME_SHIELD_REQUIRE_SIGNED_LISTS=0` to accept unsigned updates as 6.4.0 did.

### Measured overhead

<p align="center">
  <img src="../assets/facts.png" alt="What the free version does, measured: cost per request in Go, Node.js and Python; ordinary requests refused 0 of 200,000; known-crawler addresses passing 177 of 177. Reproducible with bench/." width="100%" />
</p>

6.2.0 costs the same as 6.1.0 on ordinary requests: the crawler table is consulted only when a rule is about to act. The numbers below were measured on one 8-vCPU Linux machine, alternating the two versions three times (Node.js and Python: p50 (p99) µs; Go: mean µs).

| Request (6.1.0 → **6.2.0**) | Node.js | Python | Go |
| :--- | :---: | :---: | :---: |
| Ordinary request | 1.23 (1.56) → **1.24 (1.60)** | 8.81 (16.7) → **8.98 (17.5)** | 0.82 → **0.81** |
| Request from a blocked address | 1.21 → **1.44** | 9.77 → **10.3** | 1.25 → **1.26** |
| New decoy hit | 19.4 → **20.9** | 49.1 → **52.4** | 8.48 → **8.65** |
| A crawler address asking for a decoy path (let through) | **1.99** | **10.9** | **1.13** |

A request from a blocked address costs a little more because the address is checked against the crawler table before it is refused. `node bench/facts.mjs` reproduces the behaviour figures in the picture above (ordinary requests refused, crawler addresses passed).

6.4.3 costs about the same as 6.4.2 on ordinary requests (the Go engine 0.04 µs more), measured the same way on one 8-vCPU Linux machine, alternating the two versions three times (median of the three): Node.js 1.28 → **1.28** µs (p50), Python 10.4 → **10.3** µs (p50), Go 0.79 → **0.83** µs (mean). A request from a blocked address: 1.59 → **1.62**, 12.0 → **11.5**, 1.21 → **1.23**. A new decoy hit costs more than before, because a decoy now holds several secrets and its validator is made from its body: 20.4 → **29.1** µs (Node.js), 57.7 → **70.0** µs (Python), 8.4 → **11.8** µs (Go). A value checked with `isDecoyCredential` that does not hold the canary prefix costs no keyed hash.

The table below is the 6.0.4 → 6.1.0 comparison on another machine. It shows the time added by the middleware itself to one request, measured in-process (no network), on a 4-vCPU Linux x86-64 cloud instance with Node.js 22.24, Python 3.11.2 (WSGI middleware) and Go 1.22.10, best of two runs, with 6.0.4 and 6.1.0 measured on the same instance in the same session:

| Request (6.0.4 → **6.1.0**) | Node.js p50 (p99) µs | Python p50 (p99) µs | Go mean µs |
| :--- | :---: | :---: | :---: |
| Ordinary request | 1.26 (2.49) → **0.84 (1.25)** | 13.6 (24.2) → **7.84 (13.5)** | 2.13 → **0.76** |
| Ordinary request with 50,000 addresses + 10,000 ranges loaded | 23.5 (32.6) → **3.68 (4.82)** | 1,990 (2,172) → **10.8 (20.0)** | 49.7 → **3.77** |
| Behind a proxy (`X-Forwarded-For`, two entries) | 1.35 (1.79) → **1.51 (2.10)** | 13.7 (24.4) → **12.8 (23.4)** | 2.18 → **0.85** |
| 8 KB `User-Agent` + 8 KB query, lists loaded | 28.3 (40.7) → **3.41 (4.47)** | 2,114 (2,289) → **25.1 (35.8)** | 188 → **2.73** |
| Decoy hit from a new address (flood) | 20.1 (54.6) → **13.3 (23.9)** | 130 (236) → **43.7 (65.3)** | 39.8 → **7.91** |
| Request from a blocked address | 0.67 (1.06) → **0.80 (1.35)** | 12.2 (22.4) → **8.55 (16.2)** | 2.05 → **1.11** |

Two Node.js paths are slower than in 6.0.4: behind a proxy (+0.16 µs, because one more forwarded address is examined, which is what keeps a shared proxy from being blocked as a whole) and a request from a blocked address (+0.13 µs). A decoy answer costs 13 µs in Node.js, 44 µs in Python and 8 µs in Go, because each one is built and signed for the requester.

On real servers (wrk, a minimal one-line app) the Python middleware costs about +25 µs per request under FastAPI/uvicorn and +30–45 µs under Flask/gunicorn. These figures are the same in 6.0.4 and 6.1.0, and were measured before the last Python optimisation. For handlers that take milliseconds, this is under 1%. Express and Go `net/http` throughput is within noise with and without the middleware.

Request bodies are never read, so upload size does not matter. Over real HTTP on the same instance, a 10 MB upload and a 1.2 MB JSON POST took the same time with and without the middleware, within run-to-run noise. Reproduce with `node bench/bench_node.mjs`, `python3 bench/bench_python.py`, `cd go && go test -run '^$' -bench .`. CI fails the build if a limit in `bench/check.py` is exceeded. A running app reports its own figures in `stats().overhead`.

---

## Connect to Redme Cloud (optional)

The free version works offline for as long as you like. If you want the paid features, connect the same middleware to Redme Cloud. Nothing in your code changes. For what each plan adds, see the [plan comparison in the README](../README.md#compare-plans).

Run `init` without `--offline` and approve it once in the browser:

```bash
npx redme-shield init                                                       # Node.js
python -m redme_shield init                                                 # Python
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init    # Go
```

You can connect for free before you pay (up to 2 domains).

`init` writes these values to `.env`:

| Variable | What it is |
| :--- | :--- |
| `REDME_SHIELD_URL` | The Redme Cloud address |
| `REDME_SHIELD_KEY_ID` | The ID of your key |
| `REDME_SHIELD_SECRET` | The secret of your key. Keep it private and never commit it |
| `REDME_SHIELD_SEED` | The installation seed. It is also used without a connection |

On servers and in CI, put the same values into your platform's secret store instead ([When you set the keys yourself](#when-you-set-the-keys-yourself-servers-ci-platforms)). Without the key, the engine runs as the offline open-source engine.

What a connected engine sends to the cloud, and what it never sends, is listed in [SECURITY.md](../SECURITY.md). One detail to know: telemetry keeps path segments that read like a URL word (`wp-login.php`, `api`) and replaces everything else with `~<length>`. A lower-case user name, slug or short code in a URL that returned 404 would therefore be sent as written. Set `REDME_SHIELD_TELEMETRY_PATHS=shape` to send no path words at all, and `REDME_SHIELD_SBOM=0` to stop the dependency inventory (package names and versions).

---

## Features for paid plans (6.4.0, Node.js, Python and Go)

These need a connected workspace, and each needs a plan that includes it ([plan comparison](../README.md#compare-plans)). The PHP and Ruby engines do not have them yet. An engine that is not connected behaves as before.

| Feature | Default when connected | Switch |
| :--- | :--- | :--- |
| Block once, on every server | on, if the plan includes it | `REDME_SHIELD_FLEET=off` |
| Request totals for the console | on | `REDME_SHIELD_USAGE=0` |
| Who a returned canary was given to | on, if the plan includes it | `REDME_SHIELD_CHAIN=off` |
| Response check | **off** | `REDME_SHIELD_DLP=detect` or `swap` |
| Environment values in the response check | **off** | `REDME_SHIELD_DLP_ENV=NAME1,NAME2` |
| Follow-up pages | **off** | `REDME_SHIELD_MAZE=observe` or `on` |
| Everything the rule server sends besides block lists | on | `REDME_SHIELD_POLICY=off` |
| Paths tailored to your workspace (6.4.3) | on | `REDME_SHIELD_TAILORED=off` |

What to look for comes from the rule server as plain data (fixed kinds, numbers, short literal text), is accepted only with a valid response signature, and is checked before use. The rule server can lower a setting of yours, never raise it.

**Go: this release is the first that applies the rules of a connected workspace.** Up to 6.3.1 the Go engine did not apply a rule update from the rule server (block lists, learned decoys, `User-Agent` rules); it ran on its built-in rules. If you run a connected Go engine, start 6.4.0 with `REDME_SHIELD_MODE=observe`, look at what it would refuse, then enforce.

### Block once, on every server

When one server of a workspace quarantines an address, the others refuse it too, usually within a minute, until that quarantine ends. Only addresses quarantined by address alone are shared, and only addresses of rented servers; an address of a phone network or a home line is not. Known crawlers, your allow-list, `isProtected` callers, private addresses and QA-token requests are never refused this way, and neither is a request that arrives through a proxy you have not declared.

### Response check

With `REDME_SHIELD_DLP=detect` the engine counts values in your text responses that look like an API key, a private key or a database password, and the console shows the kind, the count and the shape of the path. It counts by shape, so a value that is meant to be public (a public key id, a key a web page carries on purpose) is counted too. With `swap` it also replaces the kinds the workspace marks for it (by default a private key block) with a made-up value of the same length. Start with `detect` for a week or two. The check works only with the policy of a connected workspace. On an engine that is not connected, or when the workspace sends no response rules, nothing is looked at; from 6.4.2 the engine says so in one log line (`dlp_unpaired`, `dlp_no_policy`) and `doctor` shows it.

- **Where it works.** Only responses that pass through the middleware: `middleware()` (Express, Connect, Fastify, Koa, `node:http`), `ShieldMiddleware` (ASGI: FastAPI, Starlette), `ShieldWSGIMiddleware` (Flask and other WSGI apps), `Middleware()` (Go `net/http`, Gin, Echo). It does **not** apply where you call `decideRequest()` yourself (the Next.js `proxy.js` and Hono examples) or with Fiber.
- **What it does not look at.** A response your app compressed (see below), `HEAD`, `206`, `304`, downloads (`Content-Disposition: attachment`), a `.js`, `.mjs`, `.css` or `.svg` response whose `Content-Type` is that kind of file (from 6.4.2 the path alone no longer switches the check off; images, fonts, media and archives are not text and are never looked at), anything after a binary byte, UTF-16/32, and paths you exclude with `REDME_SHIELD_DLP_ALLOW_PATHS`.
- **Compression.** If a compression middleware runs after Shield, the response is already compressed when Shield sees it and nothing is looked at. Mount compression *before* Shield (outside it), or let your proxy compress. `stats().dlp.skipped.encoded` counts the responses skipped for this reason.
- **Only the first part of a large response.** One response gets at most 2 ms of processor time and 1 MiB. On Node.js and Python 2 ms is roughly the first 100 KB of text (more for plain markup on Node.js); the rest goes out unchecked. You can raise both (`REDME_SHIELD_DLP_BUDGET_US` up to 10000, `REDME_SHIELD_DLP_MAX_SCAN` up to 4194304).
- **Cost.** Each text response costs extra processor time: about 0.07 ms (Node.js), 0.2 ms (Python) and 0.03 ms (Go) for 16 KB, and about 0.3 ms, 1.8 ms and 0.2 ms for 100 KB, measured on one test machine. A process that is already at full load serves fewer large text responses (in that test, 100 KB pages: about half as many with Go, a quarter with Express, a tenth to a sixth with FastAPI and Flask). With the check off there is no cost.
- **Streams.** The bytes are the same, but where one piece ends can move: a piece that ends with the first letters of something that might be a key is held back until the next piece, for at most 100 ms (with WSGI: until the next piece arrives). Server-sent events are not affected. With `swap`, when that wait ends in the middle of a private key block, the first part has gone out as written and the rest of the key is replaced line by line: only lines of base64 characters, each when its line end has been seen (or, when the wait ends again inside a line, once 24 of its characters have been read). A sentence after an example key, an example cut short with dots, and the END line stay as written (from 6.4.2).
- **`swap` changes responses.** If your service hands a private key to its user (a service-account file, an SSH key you generate, a key shown in documentation), exclude those paths with `REDME_SHIELD_DLP_ALLOW_PATHS` first, or the user gets a key that does not work. From 6.4.2 that includes the short keys (Ed25519, X25519, X448, Ed448), which earlier versions did not take for keys. A response in which a value was replaced gets `Cache-Control: private, no-store` (`dlpNoStore: false` keeps yours; an app that sends its headers before the body keeps its own). From 6.4.2 such a response also goes out without `ETag`, `Content-MD5`, `Digest`, `Content-Digest` and `Repr-Digest`, because those were computed from the body your application wrote. Headers that have already gone out cannot be taken back (a streamed response, a value in a later piece, headers passed straight to `writeHead(status, { ETag })`), so do not put a validator computed from the body on a response that may hold a secret. With `REDME_SHIELD_MODE=observe` nothing is replaced, only counted.
- **Environment values.** `REDME_SHIELD_DLP_ENV=STRIPE_SECRET_KEY,DATABASE_PASSWORD` also looks for the values of the variables you name. Name them one by one: `=1` is not accepted, because many variables with `KEY` in their name hold public keys. A variable whose name says it is public or not a secret (`PUBLIC`, `PUBLISHABLE`, `SITE_KEY`, `ANON`, `CLIENT_ID`, a name starting with `VITE_`, `REACT_APP_` or `GATSBY_`, a name part `ID`, `NAME`, `REALM`, `PATH` or `URL`), or whose value starts with `pk_`, is left out even if you name it. Such a value is counted; it is replaced only if you also set `REDME_SHIELD_DLP_ENV_SWAP=1`. **Do not name a variable whose value is sent to browsers** (a maps, search, Firebase or Mapbox key and other public keys): the engine cannot tell from the name that it is public. A name that is not set in the environment (a typo, different letter case) is skipped without a message; `stats().dlp.envValues` shows how many values are looked for, and that number includes the engine's own key.

### Follow-up pages

With `REDME_SHIELD_MAZE=on`, a client that took a decoy and follows the link in it gets further made-up pages instead of the plain refusal. This makes an automated tool spend more requests, tokens and time on your decoys. `observe` only counts the requests that would have been answered. Only a quarantined address with a link signed for it gets a page; known crawlers, your allow-list, `isProtected` callers and private addresses never do, and following a link quarantines nobody. Pages are text with links back into the pages, never call your application, and carry no script.

| Limit | Default | Highest you can set (`mazeLimits`) |
| :--- | :--- | :--- |
| Slow downloads at once | 8 | 64 |
| Pages per address per minute | 30 | 120 |
| Pages per process per minute | 600 | 6000 |
| Bytes per page | 65536 | 262144 |
| Slow download: duration, speed | 20 s, 512 B/s | 60 s, 2048 B/s |
| Pages per decoy link | 400 | 2000 |
| Pages per process per second | 100 | fixed |
| How long a link is valid | 24 hours | fixed |

Over a limit the answer is the ordinary refusal. The slow download is written only by the Node.js middleware, Go `net/http` and the ASGI middleware; with WSGI, and where you call `decideRequest()` yourself, such a link gets an ordinary page.

### Who a returned canary was given to

When a canary comes back from another address, the report says which address it had been given to (as a keyed mark, not the address) and what kind of canary it is. If the attacker's tool touches one of the traps directly, the console can show the real server behind the changing addresses. When a request that a rule already acted on names a call-back host in a known attack form, that host name is reported.

### Paths tailored to your workspace (6.4.3)

The rule server can turn a path that scanners asked your service for, and that your service does not have, into a decoy for your workspace. Before it does, it can ask the engine to look at the path first: a request to a watched path is passed to your application untouched (no decoy, nobody blocked, nothing added to the response), and the engine reports which class of status your application answered with (`2xx`, `3xx`, `auth` for 401 and 403, `404`, `other`), the method, whether the request differed from the path in letter case, and the client address. A path your application really serves, for any caller, therefore does not become a decoy. One of the 33 built-in decoy paths, or a decoy path you set yourself (`extraDecoys`), cannot be watched: it stays a decoy. Tailored paths are taken only from a rules document with a valid signature, also where you allowed unsigned rule updates. The engine answers only for the paths it was asked about and reports nothing about any other path, so the rule server never receives a list of your routes. A tailored decoy matches exactly as written, upper and lower case included, and only for `GET` and `HEAD` unless the entry names other methods. Decoy paths from the rule server that are not tailored, and the 33 built-in ones, match as before.

Where you call `decideRequest()` yourself the engine does not see the response, so a watched path is passed on and nothing is reported. `REDME_SHIELD_TELEMETRY_PATHS=shape` sends no such report either. `REDME_SHIELD_TAILORED=off` switches all of it off, and so does `REDME_SHIELD_POLICY=off`.

Everything a connected engine sends is listed in [SECURITY.md](../SECURITY.md#what-leaves-your-server).

---

## Run the checks, and links

```bash
npm test
python3 -m unittest discover -s tests -p "test_*.py"
cd go && go test -race ./...
python3 bench/check.py        # performance gate (3 engines)
node bench/pack_check.mjs     # npm tarball allow-list
python3 bench/wheel_check.py --no-isolation  # Python wheel and sdist allow-lists (first: pip install --require-hashes -r tools/release-requirements.txt)
bash tests/e2e/run.sh         # install round trip for the three languages — in a disposable container only (it starts local servers)
```

Release notes and migration notes: [CHANGELOG.md](../CHANGELOG.md).

- **Slides:** [doc4.ai/v/5XFdWd](https://doc4.ai/v/5XFdWd) · **Product page:** [redme.ai/en/open-source](https://redme.ai/en/open-source) · **How Shield stays safe if it fails:** [redme.ai/en/shield-safety](https://redme.ai/en/shield-safety) · **Find your own weak points (Redme Spear):** [redme.ai/en/attack](https://redme.ai/en/attack)
- **License and security:** MIT ([LICENSE](../LICENSE), AI3 Inc.) · Report a vulnerability: [support@redme.ai](mailto:support@redme.ai) ([SECURITY.md](../SECURITY.md))
