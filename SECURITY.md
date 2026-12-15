# Security Policy

## Reporting a Vulnerability

Redme Shield runs in front of live web apps and APIs, so we take security reports seriously.

Please **do not** report security vulnerabilities through public GitHub issues. Instead, send a detailed report to:

- **Email:** [support@redme.ai](mailto:support@redme.ai)
- **Well-Known Security Contact:** `https://redme.ai/.well-known/security.txt`

We acknowledge verified reports within **24 hours** and release fixes promptly. Please include the engine
(Node.js / Python / Go / PHP / Ruby), the version printed by its `doctor` command, and your proxy setup if the report
is about how client addresses are handled.

## Supported Versions

Security fixes are released for the latest minor version. 6.1.0 contains fixes that are not back-ported to 6.0.x;
see [CHANGELOG.md](./CHANGELOG.md).

## What Redme Shield Promises

These are the promises the code is built around. The Node.js, Python, Go, PHP and Ruby engines keep them, apart from the one difference noted under promise 4.

1. **No third-party dependencies.** The Node.js, Python, Go, PHP and Ruby engines and their command line tools use only the standard library of their language (the PHP engine needs only PHP's `json` extension). The npm package, the Composer package and the gem have no install scripts.
2. **It never breaks your service.** Network timeouts, upstream errors and malformed input never crash or stall your app's traffic. The engine never waits for the network while it handles a request. Rule updates and reports run in the background.
3. **Local rules keep working.** If the rule server is slow, down, rate limiting or rejecting credentials, the built-in decoys, canary detection, local blocks and the last rules received stay in force. A rate-limit response is respected and is not counted as an outage. State changes are reported locally (`onEvent`, `logger`), not only through the rule server.
4. **It does not block your own network.** Loopback, private and link-local addresses, and very broad address ranges, are never blocked. Cloud rules that are broad enough to match ordinary traffic are dropped locally. Blocks are time-limited and are held in memory only. (The PHP engine, whose process lives for one request, keeps them in files in a private folder instead, and the Ruby engine can share them between worker processes through such a folder.)
5. **Client addresses are trusted only as far as you declare.** `X-Forwarded-For` and similar headers are trusted only from proxies you declare (`trustedProxies`, `clientIpHeader`, `trustProxyHops`). Without a declaration, Shield uses the socket address and, behind a private-address proxy, the last `X-Forwarded-For` entry that proxy added. Every other forwarded value is a claim: it can narrow a block to one client, but it is never allow-listed and never gets another address blocked. With a declaration, the guarantee is only as good as the declaration: a client-address header without proxy ranges, or `trustProxyHops` of 2 or more, trusts whoever can reach your proxy, so restrict the origin to your CDN. Without a declaration, a forged forwarding entry can let a scanner skip the *local* block. If exactly one proxy sits in front of your app, set `REDME_SHIELD_TRUST_PROXY_HOPS=1`.
6. **Limited work per request.** Long paths, `User-Agent` values, headers and e-mail values are cut to a fixed length before matching, and the work done per request has an upper limit, whatever the request contains. Request bodies are never read.
7. **Your installation seed stays private.** Canaries are tied to `REDME_SHIELD_SEED` (or, when connected, to the pairing secret). The seed never appears in logs, telemetry, `stats()` or `doctor` output. Without a seed, the key is random per process. Rotating the seed invalidates every canary handed out before, so set the new value on all instances and restart them together. There is no overlap period with two seeds.
8. **A canary alone does not get an address blocked.** Only a tool that sends a canary in a credential header gets its address blocked. A canary in the URL, in another header, in a cookie or in a browser-made request never blocks anyone: the request is refused or only reported (`canary_seen`), because a page on another site can make a visitor's browser send such a request. One narrow case remains. If your own app copies a value from a URL, a deep link or a cookie into an authentication header, a visitor could be blocked by a link or cookie someone else gave them. If your app works that way, mark signed-in users with `isProtected` or exempt the endpoint with `allowPaths`.
9. **You can see what happens locally.** Decoy hits, canary replays and new blocks are delivered to `onEvent`, kept in `stats().recent` (the last 20) and summarised in one log line a minute. `maskIps` hides the last part of addresses in all three.
10. **`init` handles secrets carefully.** `npx redme-shield init` writes credentials straight into `.env` and never prints secrets to the terminal. The file is replaced atomically (temporary file, then rename). If the temporary file cannot be written (a full disk, a quota), the existing file is left exactly as it was. Where a rename is not possible, the file is rewritten in place without being emptied first, and the old bytes are put back if the write fails. A new `.env` is created owner-only (`0600`). An existing one keeps the mode, owner and group it had, and `init` warns when group or others can read it. The file is checked before the browser pairing starts, so an issued key is never lost to a write error. A symbolic link is never written through: not `.env`, not the engine file `init` copies, not the `--out` file of `crawlers update`. `.gitignore` is never edited; `init` and `doctor` tell you when `.env` is not listed there. Engine files are copied from the npm package, and `init` downloads nothing. `doctor` never prints a secret. The PHP and Ruby command lines work the same way, and neither creates the engine's state folder (the web server's first request does).
11. **Known crawlers are recognised by address only.** A request counts as a known crawler only when its address (as established by promise 5) is in a range its operator publishes, is in `allowCrawlerCidrs`, or, with DNS verification switched on, has a reverse name under an accepted domain that resolves back to the same address. A `User-Agent`, a forwarded claim or a reverse name on its own never counts. Such a request is not refused, blocked or given a decoy. Every rule it matched is counted and reported (`crawler_pass`), and a replayed canary is reported each time.
    - Range lists are checked before use: they must be public ranges of a sensible size. An update that fails, does not validate, or differs too much from the list in use changes nothing and reports why, so a poisoned source cannot turn a large part of the address space into "crawlers".
    - DNS verification never delays a request. Lookups run in the background with a short deadline and a small cap, answers are cached, private addresses are never looked up, and an address that could not be verified gets the ordinary rules, never stricter ones.
    - A reverse name counts only in the form its operator documents. `allowCrawlerDomains` refuses, with a logged configuration error, domains that cloud and server hosts give to every customer (`amazonaws.com`, `googleusercontent.com`, …), CDN edges, dynamic-DNS and wildcard-address services, public suffixes, and names derived from an IP address.
    - Fetches that a user can ask an operator's service to make (link previews, `chatgpt-user`, `perplexity-user`, `google-fetchers`, `google-agents`) are included by default. Google's list includes Apps Script, Cloud Tasks and Pub/Sub push, and OpenAI's `ChatGPT-User` includes GPT Actions, so these services relay requests that a user chooses. Without them, anyone could get a service's shared address blocked, and lock out everyone else who uses that service, by asking it to fetch a decoy path. Exclude an operator with `excludeCrawlers` if your app trusts such requests.
    - The feature is only as trustworthy as the client address. Where your proxy setup is undeclared and clients can reach the app directly, or where only a NAT or a layer-4 load balancer sits in front (Kubernetes `externalTrafficPolicy: Cluster`, published Docker ports) and nothing writes `X-Forwarded-For`, a forged `X-Forwarded-For` can name a crawler address. Declare your setup (promise 5; with nothing in front that writes the header, `trustProxy: false`).
    - `REDME_SHIELD_CRAWLERS=off` removes the feature.
12. **What the rule server sends is data, and you decide whether a response may change.** (Node.js, Python, Go, from 6.4.0.) A policy holds fixed kinds, numbers and short literal text: no pattern language, no code, no address to fetch. It is accepted only from a response with a valid signature (made with your pairing secret), every part is checked before use, and a part that fails is dropped as a whole. The rule server can lower a setting of yours, never raise it: the response check and follow-up pages do nothing until you switch them on locally, a value in a response is replaced only with `REDME_SHIELD_DLP=swap`, and an engine in `observe` mode replaces nothing. What one response may cost the check has a fixed ceiling in the engine. Whoever holds the pairing secret can sign a policy, so within what you switched on, a rule server can choose what is counted or replaced: with `swap` on, any token-like value of 16 characters or more that starts with a fixed prefix (never an ordinary word, a field name, a path or a signed web token). Any error, timeout or missing data means your response goes out as your application wrote it.

## What Leaves Your Server

Nothing, unless you pair the engine (`REDME_SHIELD_KEY_ID` / `REDME_SHIELD_SECRET`). When paired, the engine sends:

| Call | When | Contents |
| :--- | :--- | :--- |
| `GET /v1/lists` | every 30 s, or at the interval the rule server suggests (15 s to 5 min; backoff on failure) | the signed request headers and, from 6.4.0 (Node.js, Python, Go), the header `x-shield-caps`: the names of the features this engine understands, for example `p2;fleet1;chain1;usage1` (a feature you switched off is not named) |
| `POST /v1/events` | decoy hit, canary replay, protected hit (≤ 1 per address per 10 s, budgeted) | event kind, client IP, `User-Agent` (≤ 160 chars), decoy kind, and the path: the decoy path itself for a decoy hit, the shaped path (see below) for a canary replay, and **shape only** (`/~7/~5/~64`) for a protected hit, because that caller is one of your real users. From 6.4.0 (Node.js, Python, Go) also: whether the quarantine named the address alone (`narrow`); for a returned canary its kind (`kind`: `decoy`, `maze` or `dlp`) and, when the workspace has the tracing feature, a keyed mark of the address it had been given to (`orig`, 8 characters, never the address); a canary seen in a URL sent by a tool (`canary_seen`) is reported only when it ties two addresses together; and, when a request that a rule already acted on names a call-back host in a known attack form, that one host name and the form (`cb`) |
| `POST /v1/events`, kind `dlp_hit` (6.4.0; only with the response check on) | at most once per rule and path shape in 10 min | the kind of value, the rule name, what was done (`detect`, `swap`, `mask`, `untracked`), a count, the response status and the **shape** of the path. Never the value, the path as written, or the address the response went to |
| `POST /v1/events`, kinds `maze_step`, `maze_rotate` (6.4.0; only with follow-up pages on or observing) | at most once per address per 10 s | the client address, a mark of the link (`sid`) and of the address the link was signed for (`orig`), the layer, and counts (pages, bytes, seconds). `maze_rotate`: a link was asked for from another address than the one it was signed for, which can also be a visitor who was sent the link. No page content |
| `POST /v1/usage` (6.4.0; Node.js, Python, Go) | every 5 min when there is something to report | a random value that changes with every start (`inst`), the start and end of the window, the number of requests handled, the **number** of site names seen (never the names), totals per feature (shared quarantine, response check, follow-up pages), and which parts of a policy failed the local check and why (a short code) |
| `POST /v1/probes` | every 3 s when there is something to report (Node.js, Python; PHP and Ruby send the same call from their background work) | for decoy hits, `User-Agent` rule hits and requests your app answered with 404: timestamp, client IP, method, host, status, `User-Agent` (≤ 180 chars), the **shaped path**, and query-string **key names** taken from `key=value` pairs only (never values, never a bare `?value`; keys that look like credentials are removed) |
| `POST /v1/sbom` | at start and every 12 h | package names and versions of the running app (up to 600; for PHP from `composer.lock`, for Ruby from `Gemfile.lock`; names include private scopes such as `@your-org/…`; a version is sent only if it reads like a version, so URLs, git specs and anything with credentials or control characters are dropped), runtime version, numeric uid and whether it is root. No file paths. `npx redme-shield scan` (run by you) also sends the manifest file names it found, whether a Dockerfile runs as root, and whether a Dockerfile copies a `.env` file into the image. It reads manifests and the Dockerfile only, never application source files |

**Shaped path.** A path segment is sent as written only if it reads like a word of a URL scheme: lower-case, starting with a letter (or a dot), at most 24 characters, at most three digits (`wp-login.php`, `.env`, `api`). Every other segment (tokens, ids, e-mail addresses, file names, non-ASCII text) is replaced by `~<length>`. **Limit of this rule:** lower-case user names (`/u/johnsmith`), name slugs, lower-case invite or magic-link codes and lower-case file names look like such words. They are sent as written when the request ended in a 404, matched a `User-Agent` rule or replayed a canary. Set `REDME_SHIELD_TELEMETRY_PATHS=shape` (`telemetryPaths: 'shape'`) to replace every segment, at the cost of less precise scan analysis on the server.

Never sent: request or response bodies, cookies, `Authorization` / API-key header values, query-string values,
canary token values, and anything the response check found (not the value, not the path as written, not who received
the response). The request `Host` is sent with `POST /v1/probes` only, as it has been since before 6.4.0.

Switches (6.4.0): `REDME_SHIELD_USAGE=0` stops the usage report. `REDME_SHIELD_CHAIN=off` stops `orig` and `cb`.
`REDME_SHIELD_FLEET=off` ignores addresses quarantined by your other servers (the engine still reports its own
quarantines, as before). `REDME_SHIELD_DLP=off` and `REDME_SHIELD_MAZE=off` (the defaults) mean no `dlp_hit` and no
`maze_*` reports. `REDME_SHIELD_POLICY=off` ignores everything the rule server sends besides the lists of the rules document (blocks,
decoys, `User-Agent` rules) and removes
all feature names except `usage1` from `x-shield-caps`. The PHP and Ruby engines have none of the 6.4.0 features: they
send no `x-shield-caps`, no usage report and none of the new report fields.

What the engine receives from 6.4.0 on: the plan of the workspace, the addresses your other servers quarantined (with
their end times), and, for the features you switched on, what to look for in responses and what follow-up pages look
like. You can turn off the dependency inventory with `REDME_SHIELD_SBOM=0`. Decoy and rule hits of requests
marked with the QA token are not reported. Engines that are not paired make no network calls.

Two features contact other hosts, and only when you switch them on or call them. They are never on by default, paired or not:

| Feature | When | Who is contacted | What is sent |
| :--- | :--- | :--- | :--- |
| Crawler range update (`npx redme-shield crawlers update`, `refreshCrawlerRanges()`) | when you run or call it | the fixed `https` URLs at which each crawler operator publishes its ranges (listed by `npx redme-shield crawlers`) | a plain `GET` with `Accept` and a `User-Agent` naming this package and its version; nothing about your application or its visitors |
| Crawler DNS verification (`crawlerDns`, `allowCrawlerDomains`) | when a rule is about to act on an address that is in no published range (cached afterwards) | your system's DNS resolver | a reverse lookup of that client address and a forward lookup of the name it returned |

## Installing Safely

Each language has its own package, and each is published from this repository (version 6.2.1 or later for PyPI and the Go module; PHP and Ruby from 6.3.0).

- **Node.js:** `npm i redme-shield`. The npm registry checks integrity. The package has zero dependencies and no lifecycle scripts.
- **Python:** `pip install redme-shield` ([PyPI](https://pypi.org/project/redme-shield/)). The package has no dependencies. Releases are uploaded from this repository's GitHub Actions workflow through PyPI Trusted Publishing, so there is no upload token to leak.
- **Go:** `go get github.com/ai3inc/redme-shield/go/v6@latest`. The module path ends in `/v6`, and releases are tagged `go/v6.x.y`. The module has no third-party dependencies. Your `go.mod` records the version and your `go.sum` records its checksum, so commit both.
- **PHP and Ruby** (added in 6.3.0): `composer require ai3inc/redme-shield` and `bundle add redme-shield`. Neither has dependencies or install scripts. The Composer package holds the PHP engine and, because the Go module is read from the same repository archive, the Go module's files; tests and tools are not in it. The gem lists its files one by one and holds the engine only.
- **Single-file copy:** the npm package also contains the Python (`python/redmeshield.py`) and Go (`go/redme_shield.go`) engine files. `npx redme-shield init --stack go --offline` copies the Go file into your project as `internal/redmeshield/redme_shield.go`, so you can commit it.
