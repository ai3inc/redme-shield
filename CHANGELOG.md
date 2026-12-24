# Changelog

## 6.5.2 — the key files of cloud and AI tools

### When you upgrade

- Nothing has to be configured. If your application serves one of the paths below to tools on purpose, name it in
  `allowPaths` first.

### Added (all five engines)

- **One request for a key file of a cloud or AI tool is enough.** Scanners now also look for the Google Cloud folder
  (`/.config/gcloud/…`, `/application_default_credentials.json`), `/.codex/auth.json`, `/.claude/.credentials.json`,
  `/.composer/auth.json`, `/.s3cfg`, `/.boto`, `/.env1`, and files in the web root named after a provider (`/gcp-credentials.json`,
  `/vertex-ai-credentials.json`, `/firebase-adminsdk.json`, `/google-service-account.json`). They are treated like the
  other paths nobody asks an application for: a decoy, and the address is blocked. The exceptions are the same as well
  (requests a browser assembled, uploads with PUT, link previews, file browsers and code hosts). Names an application may
  have a file or a page of its own for (`/credentials.json`, `/service-account.json`, `/secrets.yml`,
  `/.claude/settings.json`, `/docs/aws-credentials.json`, the page data of Next.js) still go to your application. `neverPaths: 'off'` switches the rule off, as before.

## 6.5.1 — headless browser blocking and least-privilege bypass headers

### When you upgrade

- Nothing has to be configured. `headlessUa` defaults to `observe`, so existing Playwright/Cypress suites and synthetic
  monitors keep working until you opt in to blocking.

### Added (all five engines)

- **Explicit headless browser User-Agent detection and opt-in blocking (`headlessUa` / `REDME_SHIELD_HEADLESS_UA`).**
  Matches `HeadlessChrome`, `Playwright`, `Puppeteer`, `Selenium`, `PhantomJS`, `chromedp`, `Cypress`, and `WebDriver`
  (`'observe'` by default, `'block'` to refuse with 403, `'off'` to disable). Known crawlers, `allowIps`, and
  `isProtected` callers pass as before, and hits are counted in `stats().headlessUa` (`headless_ua`) and reported as
  `headless_ua` events (rate-limited per address).
- **Least-privilege bypass token for authorized automation (`bypassToken` / `REDME_SHIELD_BYPASS_TOKEN`).**
  Requests carrying a valid `x-redme-shield-bypass` header (16+ character secret) are exempt from `headlessUa` **only** —
  decoys, canaries, quarantine, `scannerUa`, and DLP stay active so a leaked header can never weaken security rules.
  Supports 5-minute HMAC-signed headers (`v1.<unix_ts>.<hmac>`) minted with `mintHeadlessBypass` / `mint_headless_bypass`
  / `MintHeadlessBypass` / `Shield::mintHeadlessBypass` / `RedmeShield.mint_headless_bypass` so the raw secret never
  travels in headers or logs.

## 6.5.0 — one request for a secret file is enough, and advice for your sign-up form

### When you upgrade

- Nothing has to be configured. The new path rule below is on: if your application serves such a path to tools on purpose,
  name it in `allowPaths` first.

### Added (all five engines)

- **One request for a path nobody asks an application for is enough.** Besides the 33 decoy paths, the same files under
  another name or in another folder (`/app/.env.staging`, `/blog/.git/index`, `/backups/dump.sql.gz`), paths that climb out
  of the web root to a system file, system files and the cloud metadata address are now answered with a decoy, and the address is blocked.
  This is on after an upgrade. Requests a browser assembled, uploads with PUT, link previews and search engines (by the name they give, so a scanner can
  borrow it; the 33 exact paths ignore that name), the pages of a file
  browser, a code host or an object store, `.env.example`, a wrong relative link (`/../img/logo.png`) and (PHP, Ruby) paths
  your application serves go to your application as before. `allowPaths` exempts a path of your own;
  `neverPaths: 'off'` (Python and Ruby `never_paths`, Go `NeverPaths`, `REDME_SHIELD_NEVER_PATHS=off`) switches it off.
- **`signupRisk({ email, name, org, ip })`** for your own sign-up handler (Python and Ruby `signup_risk`, Go
  `SignupRisk`, PHP `signupRisk`). It answers whether a registration has the marks of a generated one:
  `{ level: 'none' | 'review' | 'high', reasons }`. A mailbox stamped with the current Unix time is `high` on its own;
  otherwise two reasons of different families are needed: the mailbox (a number that stands again in the name or the
  organisation, or that another mailbox used), the wording ("PrivEsc", or "Victim" with a number; "Test", "QA" and what
  real organisations are called do not count) and the network (several mailboxes from one IPv4 /24 or IPv6 /64). A shared
  number and a busy network alone stay `review`, and so does one number that gives two reasons. It is advice: nobody is blocked, nothing is logged, reported or sent,
  and the middleware does not call it. Use `high` to ask for more verification, not to refuse: on a shared network
  ordinary people get it too. Call it once per sign-up, after validating the input. What it compares counts for 24 hours
  and is kept as keyed hashes, in the process with a fixed upper limit, or with PHP in the state store within the limit of
  that store. It never throws, and the stand-in for edge runtimes always answers `none`. Who gets `high` by mistake is in
  the [guide](docs/guide.md#check-a-sign-up).

## 6.4.3 — decoys that agree with each other, canaries you plant yourself, paths tailored to a workspace

Attack tools now read what a server answers and check it with their next request, and some attacks never ask for a
decoy path at all. This release answers both. Ordinary requests are answered as in 6.4.2: the tests of every engine
compare the responses byte for byte with and without the new rules in force.

### When you upgrade

- Nothing has to be configured. A canary handed out by 6.4.2 is still recognised.
- **The files a decoy path serves are new.** The paths and kinds are the same; the made-up names in them now come from
  your seed, and the dump (`/backup.sql` and the other three) is a PostgreSQL dump, like the database the other decoys
  name. If you compare decoy bodies in your own tests, they changed.
- A connected engine sends a few more things, all listed in SECURITY.md: `kind: planted` in the report of a planted
  canary that came back (all five engines; never the label, never the value); the words `au` and `ck` in `hdr_sig`
  (an `Authorization` or a `Cookie` header was present; Node.js, Python, Go); and, when the rule server asks for it, what class of status your application
  answered on a path it named (Node.js, Python, Go). `REDME_SHIELD_TAILORED=off` switches the last one off.
- PHP: `Decision::notModified()` takes two more arguments (the `If-Modified-Since` value and the method); the old
  call with one argument still works.

### Added (all five engines)

- **Canaries you plant in your own data.** `redme-shield canary <label>` (all five command lines; `--kind key`,
  `bearer`, `session` or `reset`) prints a value that looks like a credential. Store it where no honest client reads
  one from: a made-up admin row, an unused entry of a secret store. The value is derived from `REDME_SHIELD_SEED` and
  the label, so every worker recognises it, also after a restart, and nothing is stored or sent. When it arrives in a
  credential header the sender is blocked exactly as for a canary from a decoy, and the event says which one it was
  (`canary_trip`, `rule: "planted:<label>"`). In a URL, another header, a cookie or a request a browser assembled the
  rules of 6.4.1 hold unchanged: reported, nobody blocked. The value is never logged or reported, and the label is not
  readable in the value. In code: `plantCanary(label, kind)` (Python and Ruby `plant_canary`, Go `PlantCanary`). An
  engine without a seed (and without a pairing secret) makes no value: the call fails and says why, as the command
  does. After planting, check once that the running application recognises the value (the guide says how).
- **`isDecoyCredential(value, request)`** for the place the engine cannot look into: a request body. Call it where
  your code has just refused a password or a token (Python `is_decoy_credential`, Go `IsDecoyCredential`, PHP
  `isDecoyCredential`, Ruby `decoy_credential?`). It answers whether the value holds a canary of this installation, a
  planted one or one from a decoy. Pass the request object as it is. With the request, a tool's address is blocked
  and reported; a form a browser submitted is reported only; protected callers (the `isProtected` hook is handed
  what you handed in), your allow-list and private addresses are never blocked. Headers are read in the form the
  application holds them (any letter case, a list of values per name, a Fetch `Headers`, a `Map`, pairs, any Python
  mapping, PSR-7). A request object is judged as it was received: without a browser's markers it was sent by a tool,
  however few headers it carries. Only in the plain form (an address, headers and a path the application put
  together), when no headers are given or they are empty or cannot be read, is the use reported and nobody blocked. Without the request it only answers. It is optional and never throws, also in the stand-in that edge
  runtimes load in place of the Node.js engine (it recognises nothing there). A value without the canary prefix
  costs no keyed hash.

### Changed (all five engines)

- **Decoys agree with each other.** The made-up facts in the decoys are derived from the seed and are the same
  wherever a decoy names them: the database host, user and name (`/.env`, `/actuator/env`, the dump), the repository
  address, the deploy user, the branch and the time of the clone (`/.git/config`, `/.git/HEAD`, `/.git/logs/HEAD`).
  For one client the database password is the same in every decoy that holds it, the repository credential is the
  same in the two files that hold it, and no secret stands twice in one file under two names (before, the two values
  of `/.aws/credentials`, of `/.env` and of `wp-config.php` were one and the same canary). Every secret in a decoy is a
  canary in this engine's own form; none has the form of a real provider's key. A copy (`/.env.bak` beside
  `/.env`, `wp-config.php.bak`) reads like the file. The three files of a clone carry one date, and no file is older
  than the clone. The dump names the date its headers give.
- **Headers that match the body.** A decoy's validator is made from its body and names its size. A `GET` or `HEAD`
  with `If-None-Match` (one validator, a list, a weak one, `*`) or, without it, `If-Modified-Since` with the date of
  the file gets `304`, as from a file server; before, only an `If-None-Match` that was exactly the validator did.
  Node.js: a `HEAD` answer for a decoy names the length `GET` sends. PHP: a 304 for a decoy carries no `Content-Type`. No ranges are offered, and a `Range` request gets the whole
  file. `decideRequest()` itself always returns the file: the caller writes the response.
- **What is not covered:** two clients get different secrets, so a tool that fetches one decoy from two addresses and
  compares them can tell. That is what lets a returned canary say who took it.

### Added (connected workspaces: Node.js, Python, Go)

- **Paths tailored to your workspace.** The rule server can make a path that scanners asked your service for, and
  that your service does not have, a decoy of your workspace. Such a decoy matches exactly as written, upper and lower
  case included, and only for `GET` and `HEAD` unless the entry names other methods. Before a path becomes a decoy the
  rule server can ask the engine to look at it: the request goes to your application untouched, and the engine reports
  the class of status your application answered with (`2xx`, `3xx`, `auth`, `404`, `other`), so that a path your
  application really serves does not become a decoy. The engine answers only for the paths it was asked about; what
  your application answers on any other path is reported nowhere. A watched path gets no decoy from the lists of the
  rule server; a built-in decoy path, or a decoy path of your own (`extraDecoys`), cannot be watched and stays a
  decoy. The paths are taken from a rules document with a valid signature only (also with `requireSignedLists: false`)
  and go when it goes; an entry with a field the engine does not
  know is dropped by itself. An engine of 6.4.2 or earlier ignores them, and a rule server that does not send them
  changes nothing. `REDME_SHIELD_TAILORED=off` (`tailored: false`) switches it off; `REDME_SHIELD_POLICY=off` does too.
  The decoy paths the rule server sent before, and the 33 built-in ones, match as they did.
- The engine announces this with `td1` in `x-shield-caps`. The Go engine sends `POST /v1/probes` for the first time,
  and only for these reports.

### Fixed

- **`init` shows the plan the rule server reported.** After pairing, a workspace that had not paid was shown as
  "Active Plan: Redme Shield Pro". The line now says Free, Pro or Ultra as reported, and the heading no longer names a
  plan (all five command lines).
- **Response check (Node.js, Python, Go):** a short private key whose wrapping says version 1 (the same wrapping with
  room for the public key) is taken for a key, as version 0 already was. With `swap`, exclude the paths on which your
  service hands such keys to its users (`REDME_SHIELD_DLP_ALLOW_PATHS`), as for the other short keys.
- The guide's list of what the free version does not see had an entry without its sentence ("Canaries inside request
  bodies"). It is written out now.

### Cost

Measured on one 8-vCPU Linux machine, alternating 6.4.2 and 6.4.3 three times (median). An ordinary request:
Node.js 1.28 → 1.28 µs (p50), Python 10.4 → 10.3 µs (p50), Go 0.79 → 0.83 µs (mean). A request from a blocked address:
1.59 → 1.62, 12.0 → 11.5, 1.21 → 1.23. A new decoy hit costs more, because a decoy now holds several secrets and its
validator is made from its body: 20.4 → 29.1 µs, 57.7 → 70.0 µs, 8.4 → 11.8 µs. The performance gate (`bench/check.py`)
passes unchanged.

### Limits (also in the README and the guide)

- A planted canary catches the use of a value, not the reading of it, and only where you planted one.
- Request bodies are still never read: a canary in a form or a JSON body is seen only where your code asks.
- Nothing here stops an attack that ends before a request reaches your application, such as a memory-safety flaw in
  the web server or the language runtime. Patching is the answer to those.

### Tests

- The PHP and Ruby tests of bounded work count the keyed hashes one request costs, and keep a time limit on a step
  that is three times as wide as before (the narrow one failed on a busy machine).
- A rule update is asked for by the version the document names, not by a validator from the response headers; a
  signed "not modified" answer to that request confirms the rules in use (Node.js, Python, Go).
- `tests/tailored_vectors.json` (Node.js, Python, Go) and new parts of `tests/vectors.json` (all five): what one
  client finds in several decoys, planted canaries, and that a reported path is shaped as in 6.4.2 (a segment with a
  capital letter, a name or a code included, is replaced). `tools/gen_seeded_vectors.mjs`
  rewrites the parts that are derived from a seed.

## 6.4.2 — fixes

Upgrade is recommended for every install. Nothing has to be configured. Ordinary requests are answered as in 6.4.1.

### When you upgrade

- An engine that is not connected: nothing changes for requests and responses. If `REDME_SHIELD_DLP` is set on
  such an engine, one new line appears in the log at start (`dlp_unpaired`).
- A connected engine sends three more things, all listed in SECURITY.md: a report for a canary that a browser
  sent in a credential header, the word list `hdr_sig` in reports it already made, and `dlp_local` in the usage
  report. `REDME_SHIELD_USAGE=0` stops the usage report, as before.
- With `REDME_SHIELD_DLP=swap`: a value written in two pieces with a pause between them is replaced within
  narrower bounds than in 6.4.1. A value written in one piece is handled as before, with two exceptions that are
  now found: the password of an address with a list of hosts, and a short private key (Ed25519, X25519, X448,
  Ed448). If your service hands such keys to its users, exclude those paths (`REDME_SHIELD_DLP_ALLOW_PATHS`).
- IPv6: when 8 /64s of one /56 are quarantined, the next one quarantines that /56 (see below). Where a provider gives
  each customer one /64 out of a shared /56, the other customers of that /56 (at most 256 /64s) are refused for one
  quarantine time too. `REDME_SHIELD_QUARANTINE_WIDEN=off` keeps every /64 apart. `48` goes further and is not the
  default: read what it can cost below before you set it.
- PHP: a state folder (`REDME_SHIELD_STATE_DIR`) inside the document root is no longer used. The engine keeps its
  state in the default folder and does not read the old one, so quarantines that were running end with the upgrade.
  Set a folder outside the document root. Apart from that, 6.4.2 does not read the quarantines of IPv6 clients that
  6.4.1 wrote (those of IPv4 clients are kept): they end with the upgrade, 30 minutes early at the most with the
  default time.
- Ruby with a shared state folder: during a rolling upgrade a 6.4.1 worker does not see the IPv6 entries and the
  entries naming a forwarded client that 6.4.2 workers write (see below).
- Node.js with WebSocket: `upgradeMiddleware()` does nothing until you put it in front of your `upgrade` listener,
  and Socket.IO needs `io.engine.use(...)` instead. The guide shows both.

### Fixed (all five engines)

- **An IPv6 client is quarantined together with its /64.** A client on IPv6 usually holds a whole /64 and can use
  any address in it. A quarantine therefore names the /64 of an address in global unicast space (`2000::/3`); before,
  it named one address, and the next request came from another one. Teredo and NAT64 addresses, which stand for one
  IPv4 client each, and addresses outside `2000::/3` are quarantined one by one as before, with no limit per
  neighbourhood. Reports, `stats()` and events show the client address itself, as before. Block lists from the rule
  server, and the addresses an installation shares with others through the rule server, are single addresses and
  are matched as sent.
- **A client that holds more than a /64.** Many providers hand a customer a /56. When 8 quarantined /64s lie in one
  /56, the next one quarantines that /56 as a whole. Such an entry runs out like any quarantine and is renewed only by
  a new hit from inside it; as requests from inside it are refused before they reach a decoy, it lasts one quarantine
  time in practice. Only what quarantines a /64 counts: a request a browser assembled, an allow-listed address and a
  known crawler never count, and they pass inside such an entry as they pass inside a /64. **What this can cost:**
  where a provider gives each customer one /64 out of a shared /56, the other customers of that /56 (at most 256 /64s)
  are refused for that time once 9 of its /64s took a decoy. **What it does not cover:** a client that holds a whole
  /48 is quarantined /56 by /56, and in a /48 that already holds 64 quarantined /64s a further /64 is not quarantined,
  as a 65th address of an IPv4 /24 is not.
- **`quarantineWiden` (`REDME_SHIELD_QUARANTINE_WIDEN`) sets how far this goes:** `56` (default), `off` (a /64 at the
  most, 64 of them in a /48) or `48`. With `48`, when 64 quarantined /64s lie in one /48 the next one quarantines that
  /48 (one /56 counts for at most 8 of the 64), which closes the gap named above. Its price is the reason it is not
  the default: 65 requests that carry no browser marking, one from each of 65 places in a /48, are enough, and all
  65,536 /64s of that /48 are then refused for one quarantine time. Such requests also come from people who did
  nothing wrong (an image on a plain-http page, an image a mail program loads, an old browser), so somebody else can
  cause them on purpose; and where a proxy at a private address passes `X-Forwarded-For` on unchanged, or one hop too
  many is declared, a single client can name the 65 places itself (SECURITY.md, promise 5). Set `48` only where
  clients cannot choose the address the engine sees. `stats()` shows the number of /56 and /48 entries, one line is
  logged when one is made (at most once a minute), and `doctor` names the setting when it is not the default. The
  limit of 64 addresses in an IPv4 /24 is unchanged: a 65th address of a /24 is not quarantined.
- **The limit of 64 quarantines in one /24 counts the ones that are still running.** Before (Node.js, Python, Go),
  quarantines that had run out kept their place until their address came back, so a network that had once reached
  the limit got no new quarantine until the process was restarted. Ruby: an entry read from the shared state folder
  is taken only while the network is below the limit.
- **`allowPaths` and unusual paths, continued.** A path longer than 2048 characters, a path with a control character
  (as written or percent-encoded), and a path with a `.` or `..` segment that ends at a `;` are never exempt.
- **A request filled with look-alike canaries.** Once the look-alikes have used up what a request may cost, a later
  value counts only when it holds a complete look-alike. Before, a later value that merely contained the four
  characters of the prefix counted as a canary.
- **`burst: quarantine` and browsers.** A request a browser assembled (see 6.4.1) is still counted and reported, and
  no longer moves an address towards a quarantine: a page can make a browser ask for any number of missing paths.
  The default (`observe`) is unchanged.
- **`clientIpHeader` naming a header your proxies append to.** With proxy ranges declared (`trustedProxies`), a
  value of that header that is one of your own proxies is never taken as the client: the client is the right-most
  value that is not one of them, and when there is none the header counts as absent. One line is logged. Without
  declared ranges nothing changes. When the header counts as absent and nothing else names a client, the proxy that
  connected stands for the client; an address inside your declared proxy ranges is then answered as before and is
  never put into quarantine, so one such request cannot refuse what that proxy forwards. One line is logged.
- **Rule updates** (paired installs): an answer whose body is not a rules document (`null`, a number, a list)
  confirms nothing, and whether a "not modified" answer was signed is judged from that answer alone. When unsigned
  lists are allowed, an unsigned answer no longer stops a later "not modified" answer from confirming the policy
  already in force, unless that unsigned answer held plan or policy data: the policy on the rule server may then
  have changed, and the one in force is confirmed again only by a signed answer or after an answer without policy
  data.
- **Reports to the rule server:** of the 20 reports a burst may send, the last 5 are kept for a returned canary, so
  a flood of decoy hits cannot keep that report from being sent.
- **Paths in `onEvent` and `stats().recent`** show `?` in place of a control character.
- **Several credentials in one `Authorization` header** (several lines, or one line divided by commas): the
  request counts as a page load only if every credential is a Basic one. Before, the Node.js, Python, PHP and Ruby
  engines looked at how the joined value began and the Go engine at the line that held the canary, so the same
  request could quarantine its sender on one engine and not on another. Node.js's `http` module passes on only
  the first `Authorization` line of a request.

### Fixed (the response check: Node.js, Python, Go)

- **The path of a request no longer switches the check off.** Before, a response to a path that ended like a static
  file (`.png`, `.css`, `.js`, …) was not looked at, whatever the response was. Now a `.js`, `.mjs`, `.css` or `.svg`
  response is left alone only when its `Content-Type` is that kind of file. Images, fonts, media and archives are
  not text and were never looked at. The excluded prefixes of the check (`dlpAllowPaths` and the policy's own)
  follow the rule for unusual paths above.
- **A changed response does not keep a validator of the unchanged one.** When a value is replaced or masked before
  the headers have gone out, `ETag`, `Content-MD5`, `Digest`, `Content-Digest` and `Repr-Digest` are removed: they
  were computed from the body the application wrote. A response in which nothing was changed keeps them. See
  SECURITY.md for the case in which the headers are already out.
- **Node.js: responses over HTTP/2** (the compatibility API of `node:http2`) arrive whole. Before, with the check
  on, a body that ended in a digit, a hyphen or the first character of a prefix lost its last characters.
- **Go: the wait for the second piece of a value** never writes to the response while the handler may be setting
  headers. A first piece that is held as a whole goes out with the handler's next `Write`, `Flush` or return, and
  whether the response is looked at is decided from the headers of that moment.
- **After a pause, less text is changed.** When a value is written in two pieces and the wait for the second
  one ends, what follows of the value is replaced (6.4.1). For a private key block this now happens in whole lines
  of base64 characters only, each when its line end has been seen. The sentence after an example key in
  documentation, an example cut short with dots, a row of `x`, a hash, and the END line are no longer changed. The
  first line of a key block counts as begun only with 32 characters that hold small letters, capitals and digits.
  When a second pause falls inside a line of which fewer than 24 characters have been read, that one line goes out
  as written. **What this costs:** a real key is replaced a little less often when a response pauses more than
  once inside it. A key whose first line holds no digit in what had been written (about one key in a thousand at 40
  characters) is not taken as begun, and each further pause near the start of a line lets one line through. In a
  test that cuts a key in up to eight places with a pause after each, 45% of the lines of the key went out as
  written, against 40% in 6.4.1. With a single pause the share is the same as in 6.4.1: the part written before the
  pause.
- **Addresses.** A list of hosts (`mongodb://a:27017,b:27017`), several addresses in a row and an IPv6 host with a
  port are no longer taken for the start of a password. In an address with a list of hosts, the password ends at
  the `@` before the first host: before, a user name further on in the list could make the range too long, and
  the password went out as written. A password with an `@` in it is replaced up to the host, as before.
- **Limits.** What follows a prefixed value is replaced as far as the longest value of its rule goes (it was 512
  bytes for every rule, so the end of a longer value could go out as written). A key block is followed as far as a
  whole block is looked at (8 KiB; it was 16 KiB).
- **Short private keys.** A key block whose body was shorter than 100 characters was not taken for a key, so the keys
  of the short curves went out as written: Ed25519 and X25519 (one line of 64 characters), X448 and Ed448. Such a
  block now counts when its body is a whole key in the common wrapping (PKCS#8): its first bytes say "a structure of
  exactly this length, version 0, the name of an algorithm". A short block that is anything else (a row of `x`, the
  first line of a longer key, a placeholder, a public key) is left as it is, as before.

### Fixed (one engine)

- **Ruby: `Sec-Fetch-Site`, `Origin` and `Upgrade-Insecure-Requests` of any length are read in a fixed, small amount
  of work.** A value longer than 300 bytes counts as absent. Ruby installs should upgrade.
- **Ruby:** `unquarantine` also lifts the entries that name a forwarded client and removes them from the shared
  state folder, and a worker that had taken an entry from the folder drops it within about a second. The calls to
  the rule server count every byte they read against their size limit, and connecting is inside their time limit.
  The command line sets mode and owner of `.env` on the open file and reads it without following a link. A mount
  point and a path in different encodings are joined as bytes. During a rolling upgrade with a shared state folder,
  a 6.4.2 worker also honours the entries 6.4.1 workers wrote (for an IPv6 client: that one address); a 6.4.1 worker
  does not see the IPv6 entries and the entries naming a forwarded client that 6.4.2 workers write, until it is
  upgraded.
- **PHP: DNS verification of crawlers** (when switched on) runs at most two lookups at a time for the installation
  and one per client network; a worker that finds no free place leaves the address queued and returns at once.
- **PHP:** `REDME_SHIELD_TRUST_PROXY=0` makes the engine ignore forwarding headers (for a web server that clients
  reach directly), and `doctor` names it. A state folder inside the document root is not used: the engine keeps its state in the default folder (under
  the system's temporary folder) instead, logs one line, and `doctor` names both folders; what the old folder holds
  is not read. Set a folder outside the document root. If the default folder cannot be used either, quarantines do
  not last between requests, and `doctor` reports that as a failure. When the store is full, quarantines that are still running are the last to go. `doctor` says when `ext-intl`
  or `ext-mbstring` is missing and what that means for the comparison of e-mail addresses, and one line is logged
  when the shared store is not used because its owner could not be checked (no `ext-posix`).
- **Python (ASGI, WSGI):** a request the engine decided to answer itself is never passed on to the application,
  also when sending that answer fails. `doctor`
  reads a response signature that is not plain text as invalid, and notes that a WSGI server cannot tell
  `X_Forwarded_For` from `X-Forwarded-For`.
- **Node.js:** `upgradeMiddleware()` applies the same client-address decisions to a Node `upgrade` listener, so an
  address already refused over HTTP can be refused during a WebSocket handshake too. A refused handshake closes its
  socket. `REDME_SHIELD_DISABLED=1` remains pure pass-through. A rule that names an unknown kind of decoy gets the
  default decoy. `util.inspect` and `JSON.stringify` of an engine show no key material. `npx redme-shield scan` sends
  a key to the address that is set in the same place as the key (the environment, or `.env`), as `doctor` does;
  `--url` decides otherwise.
- **Ruby:** `close` gives already queued event and probe reports a bounded grace period to leave before its cloud
  thread stops. With nothing queued it returns at once, and otherwise as soon as what was queued when it was called
  has left; what requests that are still running queue after that is not waited for. A stalled transport or a busy
  process cannot keep shutdown open indefinitely: no new send is started after 2 seconds, and `close` gives up after 4
  seconds. Where other threads keep the interpreter busy (requests still running), it then waits for its turn and can
  take about 5 seconds. It starts no rule update, a second `close` does nothing, and a forked worker does not wait
  for anything of its parent's. In a multi-worker setup, the 8 quarantined /64s that widen a quarantine to a /56 are
  counted in each worker by itself (the widened entry is then shared through the state folder).
- **Go:** a single IPv6 address in a block list is taken from global unicast space only, as ranges already were.
  `MaskIPs` also applies to the log line about an undeclared proxy. `CallbackHost` with an empty suffix finds
  nothing. The command line takes content, mode and owner of `.env` from the same open file.

### Reports of a connected engine (Node.js, Python, Go)

What is sent is listed in SECURITY.md, "What Leaves Your Server". New in this release:

- A canary in a credential header of a request a browser assembled was refused without a report. It is now reported
  (`canary_seen`, marked `browser`). Nobody is quarantined for it, as before.
- Reports of decoy hits, and the probe reports of Node.js and Python, carry `hdr_sig`: a few words from a fixed
  list that say how the request was put together (`ac:html`, `al`, `sf`, `sf:xsite`, `ch` …). No value of a header.
- The usage report carries `dlp_local`: `off`, `detect` or `swap`, what you allow the response check to do here.

### Said out loud (Node.js, Python, Go)

- **The response check switched on, but nothing to work with.** `REDME_SHIELD_DLP=detect` or `swap` on an engine
  that is not connected did nothing and said nothing. The engine now writes one line at start (`dlp_unpaired`), and
  one line when it is connected but the workspace sends no response rules (`dlp_no_policy`). No request and no
  response is handled differently.
- **`doctor` shows the optional features** (Node.js, Python and Go command lines): the response check, follow-up
  pages and shared quarantine, each with what it is set to here and, when the rule server was asked, whether the
  workspace sends what it needs. A feature switched on without a connected workspace is a warning.

### Documentation and tests

- The Ruby example in the README has the `require 'redme_shield'` line that a plain `config.ru` needs.
- The guide shows how to put `upgradeMiddleware()` in front of a `ws` server, what it does not do (no decoy on that
  channel; the handshake's credentials stay the application's job), and what Socket.IO needs instead. Without one of
  the two, a quarantined address can still open a WebSocket, as before this release.
- README and guide say what a request made by a browser gets on a decoy path, and where that ends (6.4.1), and
  describe the changes of this release: the /64 of an IPv6 client, `burst: quarantine` and browsers,
  `clientIpHeader` with declared proxy ranges, which responses the response check leaves out, and the validators of
  a changed response.
- The PHP page: `REDME_SHIELD_TRUST_PROXY=0`, the two places for DNS lookups, a state directory inside the document
  root, the `doctor` lines about `intl` and `mbstring`, and what PHP's built-in server does with a decoy path when
  it runs without a router script.
- Tests that depended on how busy the machine is no longer measure the clock: the inventory collector (its test
  counts the work done in one turn of the event loop), the report budget, and DNS verification of crawlers.

## 6.4.1 — fixes

Upgrade is recommended for every install. Nothing has to be configured. Ordinary requests are answered as in 6.4.0.

### Fixed (all five engines)

- **A decoy path asked for by a browser no longer gets the visitor blocked.** A request that carries `Sec-Fetch-Site`,
  `Origin` or `Upgrade-Insecure-Requests: 1`, in the form a browser writes them, was assembled by a browser, and a page
  can make a browser ask for any path. Such a request still gets the decoy and is still reported (marked `browser`),
  and nobody is quarantined for it. A browser request without any of these headers (an old browser, an image loaded
  by a mail client or on a plain-http site) is handled as before. `stats()` counts these requests (`decoyBrowser`;
  `decoy_browser` in Python and Ruby, `DecoyBrowser` in Go). A tool that sets one of these headers on its own requests
  is not quarantined for a decoy either; it still gets the decoy, and a canary it takes from there and sends in a
  credential header is handled as in 6.4.0.
- **`Sec-Fetch-Site` and `Origin` count only in the form a browser writes them**, for canaries as well.
- **`clientIpHeader` with several values.** When the header you name holds more than one value, the last one (the one
  your proxy wrote) is used, not the first. If you named `X-Forwarded-For` itself as that header behind more than one
  proxy, the address now is the one the last proxy saw: declare the proxies instead (`trustedProxies` or
  `trustProxyHops`), which is what those settings are for.
- **`allowPaths` and unusual paths.** A path with a `.` or `..` segment, a doubled slash, a backslash or an encoded
  slash or dot is never exempt. `allowPaths` entries are prefixes, as before: write `/health/` or the whole path if
  `/healthcheck` must not be covered.
- **A request filled with look-alike canaries.** Eight values in the form of a canary that are none, or the canary
  prefix hundreds of times, count as a canary. Before, a real canary behind them was not looked at. A canary in a
  credential header is also found behind any number of other headers.
- **Rule updates** (paired installs):
  - **A rules document is applied only when the rule server signed it** (`requireSignedLists` is now on by
    default). An unsigned document is refused as a whole and the rules in use stay in force. The Redme rule server
    signs every rules document. With another rule server that does not sign, set `requireSignedLists: false`
    (`REDME_SHIELD_REQUIRE_SIGNED_LISTS=0`; in Go: `AllowUnsignedLists`) to get the behaviour of 6.4.0.
  - A "not modified" answer confirms the rules in use only when it is signed. Without a signature the rules keep
    their age, and the whole document is asked for again within about an hour.
  - The version of a rules document is sent back to the server only when it is a short printable token.
  - A block list takes IPv6 addresses and ranges of global unicast space (`2000::/3`) only.
  - More rules are recognised as too broad and dropped: a `User-Agent` rule that names a browser by a version number,
    a path rule that covers a common folder with a few letters (`/api/u`), and a decoy on a common route
    (`/checkout`, `/dashboard`).
  - The report of a decoy hit holds the path as written only when the path is a decoy path itself. Under a prefix
    rule, the path is reported in the shortened form every other report uses.

### Fixed (one engine)

- **PHP: an IPv6 range in a block list could match IPv4 addresses.** IPv4 and IPv6 entries are now looked up
  separately. PHP installs that are paired should upgrade. The stored copy of the rules has a new layout: after the
  upgrade the rules from the rule server are empty until the first update (usually within a minute).
- **Ruby: the calls to the rule server have a total time limit**, and a limit on the size and number of response
  headers and interim responses.
- **Ruby: request text that is not valid UTF-8** gets the same decision as any other request.
- **Ruby: shared state.** A state folder that others can write to is not used, and no entry read from it lasts longer
  than the longest quarantine.
- **Python: WebSocket connections (ASGI)** get the address rules: a quarantined or blocked address is refused before
  the application sees the connection.
- **Python: the saved copy of the rules** is written without following links, is tied to your pairing secret, and is
  read only by a paired engine.
- **Node.js, Python, Go: the response check** no longer skips a response because the request carried an `Upgrade`
  header.
- **Node.js, Python, Go: a value written in two pieces.** When your application writes a value in two pieces and the
  wait for the second one ends (100 ms; WSGI waits for the next piece and replaces the whole value), the first piece
  still goes out as written, as before, and what follows of the value is now replaced, so the two pieces do not add
  up to the value. This happens only when the first piece was the start of a value beyond doubt: the first line of
  a key block with 32 characters of the key after it, a prefix with eight characters of more than one kind after
  it, twelve characters of a value you named, eight characters of a password in an address (not one kind of
  character only, not starting like a placeholder). Text that only begins like a value (a hyphen, the first letters
  of a prefix, the first line of a key block named in a sentence, the port of an address with one host) is not
  touched, and neither are digits: a card number is only known by its last digit. Text with the same beginning as
  a value is changed like one when a pause falls inside it: an example key printed in documentation (the first
  line and 32 or more characters that look like key material), and, where `swap` is chosen for addresses, a list of
  hosts in one address or an IPv6 host with a port. SECURITY.md has the details.
- **Go: follow-up pages.** A page that was not written takes back only what was counted for it.
- **Go: a request with a very large number of header lines** costs a fixed, small amount of work.
- **Go: the response check** decides from the headers that are actually sent whether a response is looked at; a
  response the application compressed is never changed, also when `Content-Encoding` is set late.
- **Go and Python command lines:** the temporary file for `.env` is handled through its open file, so a link put in
  its place is not followed, and a pipe or device in place of `.env` is refused instead of being read.
- **PHP: file store.** Counters are updated under a lock, old entries are removed regularly, and a state folder that
  another user created or can write to is not used.
- **PHP: DNS verification of crawlers** (when switched on) asks at most once per address in a while.

### Documentation

- SECURITY.md says what a private-address proxy must do for the default client-address rule to hold, that shared
  quarantine follows the same rule as local quarantine when a forwarding header is forged, and what the response
  check does with a value written in two pieces and when its time limit is reached.

### Packages

- All five packages are version 6.4.1.

## 6.4.0 — more for paired workspaces on a paid plan

An install that is not paired with a workspace behaves exactly as in 6.3.1: the same decisions, the same responses, and
no call to any server. Everything below needs a paired workspace, and most of it needs a paid plan.

For a paired install: shared quarantine, the request totals and the canary reports are **on** (the first and the last
when the plan includes them; each has an off switch below). The response check, environment values in it and follow-up
pages are **off** until you switch them on. A paired engine that gets no policy from the rule server answers requests
exactly as 6.3.1 does; what it sends differs in four ways, listed under "What a paired engine now sends".

### Added (Node.js, Python and Go)

- **Block once, on every server.** When one server of a workspace quarantines an address, the other servers of the
  same workspace refuse it too, usually within a minute. It applies to addresses quarantined by address alone, it never
  applies to known crawlers, your allow-list, `isProtected` callers or private addresses, and it ends when the
  quarantine ends. On when the plan of the workspace includes it; `REDME_SHIELD_FLEET=off` switches it off.
- **Response check** (off by default). With `REDME_SHIELD_DLP=detect` the engine counts values in your text responses
  that look like an API key, a private key or a database password. With `REDME_SHIELD_DLP=swap` it also replaces the
  kinds the workspace marks for it with a made-up value of the same length, and recognises that value if someone
  sends it back. The response is never collected as a whole and its bytes arrive in order; only the last few bytes of
  a piece can wait for the next piece (at most 100 ms; with WSGI until the next piece), so where a piece ends can
  move. Paths that show a user their own key can be excluded (`REDME_SHIELD_DLP_ALLOW_PATHS`); a service that hands
  private keys to its users must exclude those paths before using `swap`. One response gets at most 2 ms of processor
  time and 1 MiB (you can raise both locally with `dlpLimits`, up to 10 ms and 4 MiB): the time is read inside a
  piece too, and what lies past the limit goes out unchecked. A response your app compressed is not looked at
  (`stats().dlp.skipped.encoded` counts them). An engine in `observe` mode counts and replaces nothing.
- **Environment values in the response check** (off by default). `REDME_SHIELD_DLP_ENV=NAME1,NAME2` also looks for
  the values of the variables you name. They must be named one by one (`=1` is not accepted), a variable whose name
  says the value is public is left out, and a value found this way is only counted unless you also set
  `REDME_SHIELD_DLP_ENV_SWAP=1`.
- **Follow-up pages** (off by default). With `REDME_SHIELD_MAZE=on`, a client that took a decoy and follows the link
  in it gets further made-up pages instead of the plain refusal, so an automated tool spends more requests and time.
  Only a quarantined address with a signed link gets them, they never call your application, and they are limited in
  number, size and time. `REDME_SHIELD_MAZE=observe` only counts.
- **Who a returned canary was given to.** When a canary comes back from another address, the report says which
  address it had been given to (as a keyed mark, not the address) and what kind of canary it is. When a request that
  a rule already acted on names a call-back host in one of three fixed attack forms, the host name is reported.
  `REDME_SHIELD_CHAIN=off` switches both off.
- **Request totals for the console.** A paired engine reports how many requests it handled and how many site names it
  saw (the count, never the names), every five minutes. `REDME_SHIELD_USAGE=0` switches it off.
- `doctor` shows the plan of the workspace and which of these the rule server sent.

### How it is kept safe

- What to look for and what the pages look like comes from the rule server as plain data: fixed kinds, numbers and
  short literal text. No pattern language, no code, no address to fetch. The engine checks every part before using it
  and drops a part that fails, and it accepts none of it without a valid response signature.
- The rule server can lower a setting, never raise it. A response is only ever changed when you switched that on
  here, and `REDME_SHIELD_POLICY=off` ignores all of it.
- A rule for the response check cannot be anchored on text that ordinary responses carry: common words, field names
  of a login or API answer, or anything shaped like a field name, a path or markup.
- Errors, timeouts and missing data all mean the same thing: your response goes out as your application wrote it.

### What a paired engine now sends

Compared with 6.3.1, a paired engine that gets no policy differs in these four ways:

- the version number in its `User-Agent`;
- with a rule update, the header `x-shield-caps`: the names of the features this engine understands;
- with a decoy, canary or quarantine report, whether the quarantine named the address alone (`narrow`);
- every five minutes, the request totals (`POST /v1/usage`).

With the features in force it also sends: for a returned canary its kind and the mark of the address it was given to;
a response-check finding (kind, rule name, count, status and the shape of the path — never the value, the path or the
address the response went to); steps through follow-up pages (address, marks and counts); and the call-back host
named in an attack request. The new reports carry no request or response body, no header value, no site name and no
value the response check found. (`POST /v1/probes` sends the request host, as it did before 6.4.0.) The full table is
in SECURITY.md.

### Fixed

- Go: a rule update in which a field arrives in another form than the engine expects (a list sent as an object, for
  instance) is applied, and only that field is left out, as in the other engines. Before, the Go engine refused such
  an update as a whole. **For a paired Go install this is the first release that applies the rules of its workspace**
  (block lists, learned decoys, `User-Agent` rules): start it with `REDME_SHIELD_MODE=observe` if you want to see what
  it would refuse first.

### Not in this release

- PHP and Ruby: the engines are those of 6.3.1 with the new version number. They do not announce the features above,
  so a rule server sends them the same rules as before.

### Documentation

- The guide (four languages) has a section on these features: how to switch each on, what it does not see, what it
  costs. SECURITY.md lists everything a paired engine sends.

### Packages

- All five packages are version 6.4.0.

## 6.3.1 — the command line does only what you ask

### Changed

- **`--version`, `-v`, `-V` and `version`** print the version on one line and exit with code 0. **`--help`, `-h` and
  `help`** print the help and exit with code 0. This is the same in all five command lines (Node.js, Python, Go, PHP,
  Ruby), and neither writes a file nor contacts a server.
- **With no command, the help is printed** (exit code 0). `init` runs only when you type `init`.
- **An unknown command, an unknown option, or an option without its value** prints one line —
  `Unknown command: foo.`, `Unknown option: --foo.` or `Option --url needs a value.` — followed by
  ``Run `<command> --help`.``, and exits with code 2. Nothing is written and no server is contacted. Options come after
  the command (`init --offline`, not `--offline init`).
- Python: `redmeshield.__version__` and `redme_shield.__version__` are the version of the package. `VERSION` is
  unchanged (`"6-oss"`).

### Documentation

- Node.js: `init --offline` does not install the package, it writes a copy of the engine (`redme-shield.mjs`). The
  README and the guide say how to use the package (`npm i redme-shield`) and how to use the copy.
- `node --env-file=.env` needs Node.js 20.6 or later; the README says so as well.
- Go: in an empty folder, run `go mod init` first. Ruby: without a Gemfile, run `bundle init` first.

### Packages

- All five packages are version 6.3.1. The engines are those of 6.3.0.

## 6.3.0 — PHP and Ruby

### Added

- **PHP engine** (`composer require ai3inc/redme-shield`, PHP 7.4+, no dependencies): plain PHP, WordPress
  (`wp-config.php` line or must-use plugin), Laravel (auto-discovered), PSR-15. The decisions are those of the other
  engines and the shared vectors in `tests/` run against it. See [docs/php.md](docs/php.md).
- **Ruby engine** (`bundle add redme-shield`, Ruby 3.1+, standard library only): Rack middleware for Rails (Railtie),
  Sinatra and any Rack app. Thread-safe; optional shared quarantine between forked workers. See
  [docs/ruby.md](docs/ruby.md).
- Both come with a command line (`init`, `doctor`, `crawlers`; PHP also `tick` and `wordpress-install`) that speaks
  the pairing protocol of the other three.
- **A path the application serves itself is not answered with a decoy** (PHP and Ruby): an existing file, a route
  (Laravel and Rails routers, any HTTP method), WordPress's own paths. On WordPress, a rule received from a paired
  rule server that names any other URL is applied only after WordPress has answered 404 for it, so a permalink
  (`/shop/`, a post) and an address that WordPress or a plugin redirects are never decoys.

### How the PHP engine keeps state and settings

PHP forgets everything between requests, which gives this engine parts the others do not have. They are built so
that they cannot become a way into the site or a way to take it down:

- **State is kept in files in a private directory** (mode `0700`, owned by the PHP user; values are JSON), or in
  the memory of one process for long-running servers. There is no store in shared memory: a cache shared by every
  PHP-FPM pool of one master process can be read, emptied and written to by the other sites on that master, so
  `REDME_SHIELD_STORE=apcu` is not supported (the engine uses files, with one warning). The name of the default
  directory is derived from the installation seed.
- **The settings file is data.** For WordPress and plain PHP, `init` writes `NAME="value"` lines to a file outside
  the web root and prints the line that names it (`define('REDME_SHIELD_CONFIG', …)`). The engine never searches for
  a settings file, never executes one, refuses one inside the document root and one that another user could have
  written, and lets a variable set in the environment win over the file.
- **Long-running servers** (Laravel Octane, Swoole, RoadRunner): every table the engine keeps in memory has the same
  upper bound as in the other engines, and nothing is carried from one request to the next.
- **When the state directory cannot be used**, requests pass, the failure and every other notice of the engine are
  logged once a day (not per request), the directory is left alone for a minute, and `stats()['storeFault']` and
  `doctor` say that quarantine is off and how to fix it (`REDME_SHIELD_STATE_DIR`).
- **The Composer package holds the PHP engine and the Go module's files** (`.gitattributes` keeps tests, tools and the
  other languages out of the archive; the Go files stay because the Go toolchain reads the same archive). Every PHP
  file in it is a definition or returns at once when requested directly. The gem lists its files one by one.
- On a PHP older than 7.4 the entry points do nothing instead of failing the site.

### Command line (PHP and Ruby)

- `init` keeps the owner, group and mode of an existing `.env` or settings file, also when it is run as root (the
  file is rewritten in place when it cannot be replaced); a new file is created `0600` and given to the owner of the
  project directory.
- What the pairing server sends is checked rather than cleaned up: a key that does not have the form of a key, or an
  authorization address on another site, ends the command and nothing is stored. Control characters never reach the
  terminal, whatever their source.
- No file is written through a symbolic link (`wordpress-install`, `crawlers update`, settings).
- `doctor` sends its signed check to the address that came with the key, not to an address from another source.
- `doctor` and `tick` look at the state directory and never create it: the web server's first request does, as the
  user PHP runs as. `doctor` says when the directory does not exist yet, belongs to another user or is open to others,
  and which account the check ran as. A directory of another user is a warning, not a failure, unless the web server
  has reported that it cannot use it.

### Command lines of all five engines

- **A full disk does not cost you your `.env`.** If the temporary file cannot be written, the existing file is left as
  it was and the command says it could not write. A file that has to be rewritten in place is written over, not
  emptied first, and the old content is put back if the write fails. This applies to `init` and to `crawlers update`
  (Node.js, Python, Go, PHP, Ruby).
- `--help` shows the three plans with the names, prices and one-line descriptions of the comparison table in the
  README, a line that points to https://redme.ai for the latest prices, and the commands. The first line of the help
  and of the banner reads "open-source AI hacking shield". A test in CI (`bench/plans_check.py`) fails when a command
  line and the README table differ.

### Packages

- The Node.js, Python and Go packages are version 6.3.0 as well; apart from the command-line changes above their
  engines are those of 6.2.1.

### Kept in step with 6.2.1

- The PHP and Ruby engines apply the 6.2.1 rules: the per-country-code public-suffix list, the 113 refused
  reverse-DNS suffixes, the wider update floors (128 entries, a /18, four /48s), no reports about loopback and
  private clients, and `rules_rejected` as a note instead of a warning.
- Limits that are constants in the code are compared with the Node.js engine's source by a test in each of the
  two engines, so they cannot fall behind unnoticed. CI runs both engines (PHP 7.4, 8.1, 8.3, 8.4; Ruby 3.1, 3.2,
  3.3).

## 6.2.1 — one line to install, one line to connect, in every language

### Added

- **Node.js: `npx redme-shield init` is the whole installation.** In a project that does not have the engine yet it
  asks once — “Add redme-shield to this project? (Y/n)” — and runs the project's own package manager (npm, pnpm, yarn
  or bun, chosen by the lockfile, then the `packageManager` field) for exactly the version of the CLI that is running,
  saved as an exact version. The package manager is started with an argument array, never through a shell. `--yes`
  skips the question; `--no-install` never runs it. Without a terminal (CI, a pipe) nothing is run: the command is
  printed and, as before, a copy of the engine file is written. `--offline` does not run the package manager unless
  `--yes` is given, so it still makes no network call.
- **Python: `pip install redme-shield`, then `python -m redme_shield init`** (also installed as the `redme-shield`
  command). The Python distribution now carries its own command line — `init`, `status`, `doctor`, `selftest`,
  `crawlers [list | check | update]` — written with the standard library only, so no Node.js is needed. The engine is
  still the single module `redmeshield`; `import redme_shield` re-exports it.
- **Go: `go get github.com/ai3inc/redme-shield/go/v6@latest`, then
  `go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init`.** The Go command line has `init`,
  `status`, `doctor`, `selftest` and `crawlers [list | check]`, standard library only.
- The three command lines speak the same pairing protocol, write `.env` the same way and print the same messages
  (`tests/cli_vectors.json` and `tests/test_cli_parity.py` hold them to it).
- **The line to add, and where.** `init` detects Express, Fastify, Koa, Hono, NestJS, Next.js; FastAPI, Starlette,
  Flask, Django; net/http, Chi, Gin, Echo, Fiber — and prints the snippet for that framework and the file it most
  likely belongs in. It never edits your code.
- **`selftest`** (all three): shows on the engine, in-process, that a prober gets a decoy and is then refused, an
  ordinary client passes, a known crawler is never given a decoy and a local client is never refused — and prints the
  `curl` lines that show the same against a running app.
- `doctor` (all three; Python and Go measure their own engine) now says when the key or the seed is in `.env` but not
  in the environment — the engine reads the process environment only — and how to load the file. `init` ends with the
  same advice.
- README (four languages): a quick start per language, “See it work on your machine”, “When you set the keys
  yourself” (`.env`, Docker, systemd, Kubernetes, Vercel, Netlify, Cloudflare Workers — not supported —, CI), a
  standard `http` module example, and what `REDME_SHIELD_REQUIRE_SIGNED_LISTS` does today.
- `bench/wheel_check.py` (wheel and sdist allow-lists, zero dependencies, `twine check`) and `tests/e2e/` (an install
  round trip for the three languages against a local test double, for disposable containers).

### Changed

- **Go module path: `github.com/ai3inc/redme-shield/go/v6`.** Go requires the major version in the module path from
  v2 on, so the previous path (`…/go`) could never be fetched at a v6 version. Change the import to
  `redmeshield "github.com/ai3inc/redme-shield/go/v6"`; the package name and the API are unchanged. Releases are
  tagged `go/v6.x.y` (the folder of the module is part of the tag name); a tag cannot be moved or removed once the Go
  module proxy has seen it, so a fix is always a new patch release. A project that vendored the single file is not
  affected.
- **`.env`: `init` leaves what it finds as it is.** A new `.env` is created owner-only (mode 600). An existing `.env`
  keeps its mode — as in 6.2.0 — and now also its owner and group, even when `init` runs as root: an application that
  runs as another account can still read it. When group or others can read it, `init` says so and `doctor` shows a
  warning (never a failure); changing the mode is left to you (`chmod 600 .env`, or `chmod 640` and the application's
  group). Where a rename is not possible (a single file mounted into a container, a file with more than one name) the
  file is rewritten in place. The file is read and written as bytes in all three command lines, so a line in another
  encoding is kept exactly as it was, and a line `export REDME_SHIELD_SEED=…` counts as an existing seed.
- **`.env` is checked before the pairing starts.** If it cannot be updated (a symbolic link, a folder, no permission),
  `init` says so and stops before it asks the server for anything, so a key that was issued is never lost to a write
  error. A symbolic link is never written through: not by `.env`, not by the engine copy that `npx redme-shield init`
  writes (a link at the file, or in a folder on the way to it, is refused and nothing is copied), not by
  `crawlers update --out`.
- **What the server sends is checked before it is used.** A key is written to `.env` only in the shape the service
  issues (letters, digits, `_` and `-`, within sensible lengths); the approval address is opened in the browser only when
  it is on the same origin as the pairing server (otherwise it is shown and left to you); the times the server gives
  (`expires_in`, `interval`) are bounded; a redirect is never followed and ends the pairing at once; text from the
  server and values read from `.env` are shown without control characters (including what `scan` prints). `http` is
  accepted only for `127.0.0.1`, `localhost` and `[::1]` as written, in all three command lines.
- **`doctor` sends a key only to an address set in the same place as the key** — the environment or `.env` — and
  refuses an address that is not `https` (or `localhost`) before anything is sent. `--url` is still your own choice.
- **Python: the command line runs the engine that was installed with the package.** `python -m` looks in the current
  folder first, so a file named `redmeshield.py` there (an older copy made by hand) used to be run in place of the
  installed engine. It no longer is, and `doctor` says when such a copy is in the folder (an application started there
  imports it instead of the package: delete it). The same rules now apply to the single copied file:
  `python3 redmeshield.py init` requires `https`, prints no control characters from the server, checks `.env` first and
  leaves an existing one as it is.
- **Node.js: the install question defaults to No when there is no `node_modules`**, and says what the package manager
  will do (install all of the project's dependencies and run their install scripts). With `node_modules` the default is
  Yes, as before; `--yes` and `--no-install` are unchanged.
- **Windows:** the browser is started as `%SystemRoot%\System32\rundll32.exe`, and `bun` is found on `PATH` without the
  current folder, so a file of that name in a repository is never run.
- **Nothing of the secret is printed.** 6.2.0 showed the first eight characters of a new pairing secret; `init` now
  prints “written to .env (not shown)”. Text received from the pairing server is printed without control characters.
- **The pairing server must be `https`** (`http` is accepted for `localhost` only): `--url` and `REDME_SHIELD_URL` are
  checked before anything is sent.
- **A paired engine reports nothing about loopback, private and link-local clients.** Decoy hits from `127.0.0.1` or a
  private address (local tests, health checks) no longer appear in the console. The local behaviour is unchanged.
- `rules_rejected` is an informational line, not a warning, and says why: how many address ranges were broader than
  /20 (IPv4) or /48 (IPv6) or private, and how many path or User-Agent rules were broad enough to match ordinary
  traffic. It is no longer listed in `stats().warnings`; the count stays in `stats().cloud`.
- `doctor` no longer says that the server “does not sign rule updates yet”. It says what this release can check (the
  HMAC response signature, `x-shield-resp-sig`), names any other signature header the server sent, and that this
  release does not verify that one.
- **`allowCrawlerDomains`: fewer wrong refusals, more names refused.** A two-label domain under a country code is
  refused as a public suffix only when its first label is `co`, `com`, `net`, `org`, `gov`, `edu`, `ac` or `mil`, or a
  second-level label of that country's registry (`or.kr`, `ne.jp`, `me.uk`, `gob.mx` …). Registered domains such as
  `hs.fi`, `ad.nl`, `go.co`, `int.pl`, `ms.dk` are now taken. Newly refused: more server hosts
  (`secureserver.net`, `hetzner.com`, `leaseweb.net`, `kimsufi.com`, `colocrossing.com`, `scaleway.com` …), the reverse
  names of home and mobile connections (`comcast.net`, `t-ipconnect.de`, `kornet.net` …), more dynamic-DNS services,
  and registries that sell third-level names under a generic domain (`uk.com`, `eu.org`, `co.com` …).
- **Range updates: a small list may grow.** An updated list may always hold 128 entries (was 64) and cover 16,384
  IPv4 addresses (was 4,096) and 262,144 IPv6 /64s (was 65,536), so an operator with a few addresses can publish a new
  /19 without the update being refused. The other limits (three times the list in use, 2,097,152 IPv4 addresses for
  one operator, 4,194,304 for all) are unchanged.
- **Python, crawler DNS:** a lookup that has run past the time allowed no longer counts towards the eight slots, its
  /24 or /48 gets no new lookup for five minutes, and at most 24 such lookups are left waiting on the resolver. As long
  as no more than 24 are waiting, slow reverse zones spread over many blocks no longer stop other crawlers from being
  confirmed; with more than that the behaviour is the one of 6.2.0.
- **Documentation corrected:** Netlify's menu is “Project configuration → Environment variables”; Cloudflare Workers
  can provide Node.js modules (`nodejs_compat`) but this engine is written for Node.js servers and is not supported
  there; `--offline` makes no network call, except that Node.js `--offline --yes` runs your package manager.

### Upgrading from 6.2.0

What behaves differently, in one list:

- **Go:** the import path is `github.com/ai3inc/redme-shield/go/v6` (the old `…/go` path cannot be fetched at v6).
- **Node.js `init`** asks once whether to add the package with your package manager (default Yes; default No without
  `node_modules`); without a terminal it runs nothing and prints the command. `--no-install` and `--offline` run no
  package manager.
- **Python:** `pip install redme-shield` now carries a command line (`redme-shield`, `python -m redme_shield`). If an old
  copy `redmeshield.py` sits in a project folder, delete it: an application started there imports the copy, not the
  package.
- **`.env`:** as in 6.2.0 a new file is mode 600 and an existing one keeps its mode; it now keeps its owner and group
  too. `doctor` reports a readable `.env` as a warning. `init` no longer prints the first characters of a new secret.
- **The pairing server must be `https`**, a key is written only in the shape the service issues, and the browser is
  opened only on the pairing server's own origin.
- **A paired engine** no longer reports loopback, private or link-local clients, and `rules_rejected` is not part of
  `stats().warnings`.
- **`allowCrawlerDomains`** refuses more names and takes registered domains under country codes it used to refuse;
  an updated crawler list may be larger (128 entries, 16,384 IPv4 addresses).
- **`doctor`** counts one more warning in a project that keeps its settings only in `.env` (the engine reads the
  environment, not the file); the exit code does not change for that. It sends a key only to an address that is set in
  the same place as the key (or given with `--url`), and a readable `.env` is a warning, never a failure.
- **`python3 redmeshield.py init`** (the single file copied into a project) follows the same rules as the command
  lines: `https` only, no control characters from the server, `.env` kept as it is.
- **Windows:** the browser is started as `%SystemRoot%\System32\rundll32.exe` and `bun` is looked up on `PATH`
  without the current folder.

### Unchanged

- Rules, decoys, canaries, the crawler snapshot (2026-12-14) and every default. Ordinary requests cost what they did
  in 6.2.0; no network call is made unless you pair or ask for one; zero runtime dependencies in all three engines.

## 6.2.0 — known crawlers are let through

### Added

- **Search engines, link-preview fetchers and AI crawlers are no longer refused, quarantined or given a decoy.**
  They are recognised by source address only — a `User-Agent` or a forwarded claim never counts. The three engines
  embed one snapshot (2026-12-14) of the ranges the operators publish: Googlebot and Google's special crawlers,
  Google's own user-triggered fetchers and agents, Bingbot, Applebot, OpenAI (GPTBot, OAI-SearchBot, ChatGPT-User,
  OAI-AdsBot), Anthropic, Perplexity, DuckDuckBot, Meta, Telegram and Discord. The rule a crawler request matched is
  reported (`onEvent` → `crawler_pass`, `stats().crawlers`, the summary log line). The crawler table is consulted
  only when a rule is about to act, so ordinary requests cost what they did in 6.1.0.
- `excludeCrawlers`, `allowCrawlerCidrs`, `knownCrawlers: 'off'` (`REDME_SHIELD_CRAWLERS_EXCLUDE`,
  `REDME_SHIELD_CRAWLER_CIDRS`, `REDME_SHIELD_CRAWLERS=off`), and the same options in Python and Go.
- **Opt-in range update.** `npx redme-shield crawlers update` and `refreshCrawlerRanges()` /
  `refresh_crawler_ranges()` / `RefreshCrawlerRanges(ctx)` download the published lists (fixed `https` URLs, no
  redirects, 1 MB and 5 s per list). A list that fails, does not validate, is less than half or more than three times
  as long as the one in use, or covers far more address space (three times the list in use, 2,097,152 IPv4 addresses
  for one operator, 4,194,304 for all together) is not taken; the reason is returned and logged
  (`crawlers_update_kept`, `crawlers_list_grew`), and `crawlers update` writes only lists the engine would take.
  `REDME_SHIELD_CRAWLERS_FILE` loads a ranges file at start. Nothing is downloaded unless you ask.
- **Opt-in verification by domain** (`crawlerDns`, `allowCrawlerDomains`, `REDME_SHIELD_CRAWLER_DNS`,
  `REDME_SHIELD_CRAWLER_DOMAINS`): forward-confirmed reverse DNS for operators that document it (Google, Bing, Apple,
  Naver, Yandex) and for domains you name. Runs in the background, cached, bounded, with a deadline; it never delays
  a request and never makes a rule stricter. Reverse names count in the form the operator documents (Google:
  `google-proxy-*` and `rate-limited-proxy-*` under `google.com`, reported with the id of the matching range list, so
  `excludeCrawlers` switches off both). `allowCrawlerDomains` refuses, with a logged configuration error
  (`crawler_domain_refused`, also reported by `doctor`), domains at or under names that cloud and server hosts give to
  every customer, CDN edges, dynamic-DNS services, public suffixes and names derived from an IP address.
- `npx redme-shield crawlers [list | check <ip> [--dns] | update]`; `doctor` reports the snapshot and warns when it is
  older than 180 days.
- `tools/gen_crawlers.py` rebuilds the snapshot; `tests/crawler_vectors.json` is run by all three test suites.

### Behaviour you may notice

- A crawler address that requests a decoy path now reaches your application (usually a 404) instead of the decoy.
- A crawler address on a paired blocklist is no longer refused.
- Requests relayed through an operator's user-triggered fetcher (link previews, `chatgpt-user`, `perplexity-user`,
  `google-fetchers`, `google-agents`) pass like the operator's own crawler. These include general HTTP clients (Google
  Apps Script, Cloud Tasks, Pub/Sub push, GPT Actions). Exclude those ids if that is not what you want; the README
  explains why they are included by default.
- Behind NAT or a layer-4 load balancer with no proxy writing `X-Forwarded-For` (Kubernetes
  `externalTrafficPolicy: Cluster`), a forged `X-Forwarded-For: 66.249.66.1` makes anyone a Googlebot unless the
  topology is declared; the README says how (`trustProxy: false`).
- Not recognised: Slack (publishes neither ranges nor a DNS check), fetchers that run customers' code on Google Cloud
  (`user-triggered-fetchers.json`, left out on purpose), Baidu.
- Everything else is as in 6.1.0. No setting changed its default and no existing option was removed.

### Repository

- The source repository is public: https://github.com/ai3inc/redme-shield (`repository` and `bugs` are set in
  `package.json`; README images and links point into the repository).

## 6.1.0 — first public release

Versions 6.0.0–6.0.4 were withdrawn from npm. 6.1.0 is the first release meant for general use. If you run a 6.0.x
copy (from a mirror, a lockfile cache or a vendored file), replace it and read **Coming from a 6.0.x copy** below:
6.0.x had defects that this release fixes, and canaries issued by 6.0.x are not recognised by 6.1.0.

### What the open-source engine does — and what it does not

- It answers 33 well-known probe paths (the ones public scanner wordlists contain and an application has no reason
  to serve) with a decoy carrying a signed canary (29 of the 33 follow the syntax of the file they stand for); it then
  refuses that client for 30 minutes and detects the canary when it comes back in a header, a cookie, a Basic
  credential, the query string or the path — not in a request body. A tool that replays it in a credential header
  is quarantined; a canary arriving in a URL or a browser request is refused and reported, nobody is quarantined;
  one in a cookie is only reported.
- It tells you: `onEvent`, `stats().recent`, one summary log line a minute.
- It observes and reports the default User-Agents of public scanning tools and 404/401 bursts per address. It does
  not refuse them unless you opt in.
- It does **not** detect a scanner that avoids those 33 paths, credential stuffing, enumeration or scraping, and it
  has no learned rules. Detection is per address: a client that changes address starts over.

### Before you deploy — two things

**1. Give the installation a seed.** `npx redme-shield init` writes `REDME_SHIELD_SEED` to `.env`; use the same value
on every instance. Without it canaries are tied to one process (lost on restart, not shared between workers).

**2. How many proxies sit in front of your app?**

- **Exactly one** (one nginx, ALB or ingress, no CDN): set `REDME_SHIELD_TRUST_PROXY_HOPS=1`. Without it, an address
  that probed can invent one `X-Forwarded-For` entry and escape the 30-minute local quarantine (a gap 6.0.4 did not
  have). Decoys, canaries and paired blocklists keep working either way.
- **Behind a CDN**: 6.0.4 could lock out every visitor behind the same CDN edge for up to 30 minutes after a single
  probe. 6.1.0 prevents that with no settings. For strict per-address quarantine declare
  `REDME_SHIELD_TRUSTED_PROXIES=<CDN ranges>` (plus `private` if a load balancer sits in between) together with
  `REDME_SHIELD_CLIENT_IP_HEADER`.
- **Declaring only `clientIpHeader`, or `trustProxyHops` of 2 or more, is safe only when the origin (load balancer)
  is reachable from the CDN ranges alone.** Anyone who can reach the origin directly can name an arbitrary address as
  the client and get that address quarantined.
- The proxy in front of the app must append to or overwrite `X-Forwarded-For`
  (nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`).
- `allowIps` applies only to the socket address or to an address attested by a declared proxy. Behind an undeclared
  CDN the allow-list does not match.
- If you still run a 6.0.x copy, replace it: there, one 100 KB string passed to `blocked({ email })` stalled the
  process for about 14 seconds.
- On edge runtimes (Next.js `middleware`, Workers) the engine does not run and **every request passes through**
  (one log line). Use a Node.js runtime (`proxy.js`).

No API was removed. Existing code keeps working without changes; new protections are either safe defaults or opt-in.
Read **Before you deploy** first.

### Hardening since 6.0.x

- **Client address trust boundary (Node.js, Python, Go).** With a CDN or a second proxy in front of the app, 6.0 could
  attribute a probe to the shared proxy address and quarantine it, refusing every other user behind that address for
  up to 30 minutes. In an Express app configured with a permissive `trust proxy`, a forged `X-Forwarded-For` could also
  get a third party's address quarantined. Forwarded addresses are now trusted only from declared proxies; with an
  undeclared topology, quarantine is narrowed to the individual forwarded client. An allow-list entry is matched
  only against the address established by that boundary, and with proxy ranges declared a client-address header is
  honoured only from requests that came through those ranges.
- **Telemetry could be used to cut the engine off from its rule server (paired mode).** A flood of probe requests
  produced one outbound call per request (unbounded in Node.js), enough to exhaust the workspace's rate limit so rule
  updates were refused for as long as the flood lasted. Automatic telemetry is now coalesced per address and budgeted;
  a rate-limit response is honoured (`Retry-After`) and never treated as an outage.
- **Unbounded work on client-controlled input.** Header, path, query and e-mail strings are now cut to fixed lengths
  before matching (Go accepted headers up to 1 MB and scanned them with every signature; Python's e-mail
  canonicalisation ran IDNA encoding on arbitrarily long input). In 6.0.x a single 100 KB e-mail-shaped string
  passed to `blocked({ email })` stalled the Node.js or Python process for about 14 seconds.
- **Over-broad rules from the rule server are refused locally.** A decoy prefix such as `/ap`, a `User-Agent`
  signature such as `mozi`, or a decoy on `/` or `/login` would have matched ordinary traffic. Such rules are dropped
  and counted (`stats().cloud.rejectedRules`). The Go engine now applies the same list-size caps as the other two.
- **Host header reflection.** Decoy bodies echoed the raw `Host` header; decoys no longer contain the request host at all.
- **SDK files.** `init` copies the engine file from inside the npm package and downloads nothing (6.0.x fetched it
  again from a server, and during pairing fetched a workspace-specific build). A missing file is an error that
  says how to reinstall. Install from npm; there is no hosted install script.
- **`.env` handling by `init` (Node.js and Python CLIs alike).** Written through a temporary file and a rename; a new
  `.env` is `0600`, an existing one keeps its mode (with a warning when group or others can read it); a symbolic
  link is left untouched and you are told to set the values where it points; `.gitignore` is no longer edited —
  you are told when `.env` is not listed.
- **Only `REDME_SHIELD_*` environment variables are read.** Earlier builds also accepted an undocumented second
  prefix for the URL, key id, secret and SBOM switch; it is gone.

### Added

- **Installation seed** (`REDME_SHIELD_SEED`, `seed`): canaries survive restarts and are shared by all workers and
  instances; written by `init`, checked (never shown) by `doctor`.
- **Operator visibility**: `onEvent` now also delivers `decoy_hit`, `canary_trip`, `canary_seen`, `quarantine`,
  `scanner_ua` and `burst` (`canary_trip` and `quarantine` have budgets of their own, so a flood of other events
  cannot hide them) (budgeted to about 30 a minute; the rest is counted in `stats().suppressedEvents`; `scanner_ua` is reported once
  per address per 10 minutes and counted per request), `stats().recent` holds
  the last 20 detections, and one summary line a minute goes to the logger. `maskIps` hides the last part of
  addresses.
- **Observe-only signals**: default User-Agents of public scanning tools (`scannerUa: 'block'` to refuse) and
  404/401 bursts per address (`burst: 'quarantine'`, `burstThreshold`).
- `quarantineScope: 'ip+ua'` and `quarantineEscalate` (both off by default), `blockResponse`, `decoyNotice`.

- **Hardened dependency inventory (SBOM)**, developed in parallel and integrated here: the runtime collector never
  follows a symlinked `package.json` / lockfile, enforces size caps, validates package names (`__proto__`,
  `constructor`, path traversal are rejected) and versions (a URL, git spec or control characters in a `version`
  field is never reported), prefers the lockfile over a `node_modules` walk, and runs without blocking the event
  loop (`collectRuntimeSbomAsync`; lockfiles above 1 MB fall back to a yielding directory walk). `npx redme-shield
  scan` reads project files only inside the real project root, parses every manifest line by line in linear time
  (a crafted 64 KB lockfile used to take about 6 s), and `--json` prints JSON only. It inspects manifests and the
  Dockerfile (dependencies, root execution, a copied `.env`) and no application source files.
- `telemetryPaths: 'shape'` / `REDME_SHIELD_TELEMETRY_PATHS=shape`; `UNSUPPORTED_RUNTIME` export; one-time start-up
  warnings for `clientIpHeader` without proxy ranges and for `trustProxyHops` ≥ 2.

- `trustedProxies`, `clientIpHeader` (plus `REDME_SHIELD_TRUSTED_PROXIES`, `REDME_SHIELD_CLIENT_IP_HEADER`) and a
  one-time warning when the engine sees an undeclared proxy.
- False-positive guards: `isProtected(req)` hook (report instead of block), `allowPaths` (webhooks, health checks),
  `allowIps`, `quarantineTtlMs`, and expiry of rule lists that could not be refreshed for 24 h (`listsMaxStaleMs`).
- Cloud link state machine: `ok` / `degraded` / `auth_failed` / paused, exponential backoff with jitter, and local
  notification through `onEvent` and `logger` (the app learns about a degraded link without relying on that link).
  Local decoys, canaries, quarantine and the last received lists stay enforced in every state.
- `shield.stats()`: counts by rule, what enforcement *would* have done in observe mode (top paths, share of hits that
  carried a session), self-measured decision time (p50/p99), cloud link state, warnings.
- `REDME_SHIELD_MODE`, `REDME_SHIELD_MIRAGE`, and the emergency switch `REDME_SHIELD_DISABLED=1`.
- QA marker: requests carrying `x-redme-shield-test: <REDME_SHIELD_TEST_TOKEN>` exercise the rules without quarantine,
  statistics or telemetry.
- `npx redme-shield doctor` (`--json`, `--offline`).
- Optional response signature verification for rule updates (`requireSignedLists`); effective once the server signs.
- Exact SDK version in the `User-Agent` of cloud calls (`redmeshield-node/6-oss sdk/6.1.0`).
- Go: `Options` / `NewWithOptions`, `ResolveClient`, `Stats`, `RefreshNow`, decoy bodies by kind, `ExtraDecoys`.
- Python: `event(wait=True)` no longer waits on a paused or degraded link and still answers `block` from local lists.
- Reproducible benchmarks (`bench/`), a CI performance gate and an npm tarball allow-list gate.

### Coming from a 6.0.x copy — everything that behaves differently with no configuration change

Decoys and canaries
- Canaries are `<4-character prefix>_<32 hex>` with prefix and key derived from the installation seed (6.0.x:
  `rms1_…` with an identifier that was the same for every unpaired installation and a timestamp inside). Tokens
  issued by 6.0.x are not recognised. Each requester gets its own stable value.
- Decoy bodies follow the syntax of the file type for 29 of the 33 paths (the SSH-key and `.htpasswd` paths answer
  with a short text note), no longer contain the line
  `# Authorized security telemetry active.` (set `decoyNotice` if you need a notice) and no longer echo the request
  `Host`. Decoys carry `ETag` / `Last-Modified`, `Cache-Control: private, no-cache` and
  `X-Robots-Tag: noindex, nofollow` (no `nosniff`); conditional and `HEAD` requests are answered accordingly.
  No decoy contains a private-key block or a value in the format of a real service's credentials.
- A refusal is a stock `403` (`Forbidden`, `text/plain`, `Cache-Control: private, no-store`) instead of the JSON body
  `{"error":"forbidden"}`; `blockResponse` customises it.
- 26 more decoy paths (version-control metadata, environment backups, SSH keys, cloud and cluster credentials, CI
  files, editor deployment settings, agent tool configuration). If your app really serves one of them, list it in
  `allowPaths`.
- Replayed canaries are also found in Basic credentials, cookies, any header, the path, and URL-encoded.
- Server-supplied `server_notice` text is no longer inserted into decoys.

Client address and quarantine
1. **Undeclared proxy topology** (no `trustedProxies` / `clientIpHeader` / `trustProxyHops`): quarantine is tied to
   the address that connected to your infrastructure *and*, when another `X-Forwarded-For` entry precedes it, to that
   forwarded client only. 6.0 quarantined the whole address, which locked out every user behind a CDN edge.
   `shield.blocked({ ip })` for a shared address alone therefore returns `false`.
2. **Known limit of that default.** A prober can escape the *local quarantine* by adding a forged
   `X-Forwarded-For` entry: when it connects directly, **and also behind a single nginx/ALB**, and it is enough to add
   the entry on the first probe only. 6.0.4 did not have this gap in those two layouts. Decoys, canary detection and
   paired blocklists are unaffected. **With exactly one proxy in front of the app, set
   `REDME_SHIELD_TRUST_PROXY_HOPS=1`** — this closes the gap and restores the 6.0 behaviour (except that Express
   `req.ip` is no longer trusted from a public peer). A running app logs a one-time `proxy_hint` once its traffic
   has shown, for at least ten minutes, many different clients through one hop and no sign of a CDN (`cdn_hint`
   instead when CDN headers are seen); follow it only if no CDN or other proxy sits in front. A direct client that sends no forwarding header is quarantined by socket address, as
   before.
3. Two or more private-address proxies in a row with no settings: as in 6.0, the right-most `X-Forwarded-For`
   entry is then a private address and IP quarantine does not act (6.1 still matches the paired blocklist against the
   forwarded address). Declare `REDME_SHIELD_TRUSTED_PROXIES=private` if each proxy appends the address it saw and
   nothing in front rewrites source addresses.
4. Express `req.ip` computed by a permissive `trust proxy` is no longer trusted from a public peer.
5. Node.js compares IPv6 addresses in canonical form and resolves hex IPv4-mapped addresses; it now enforces IPv6
   ranges (/48 or narrower) from the rule server, as Python and Go already did.
6. Node.js percent-decodes the path and accepts absolute-form request targets before decoy matching (`/%2eenv`).
7. A full quarantine store drops expired entries and then the oldest quarter instead of everything.

Rules and detection
8. Rule lists expire 24 h after the last successful refresh (`listsMaxStaleMs: 0` keeps them indefinitely).
9. Rules from the server that are broad enough to match ordinary traffic, and private ranges, are dropped locally —
   a rule that used to fire may stop firing.
10. `User-Agent` signatures are matched against the first 512 characters only. Canary tokens are looked for in every header value
    (first 64 headers, first 64 KB of each), in Basic credentials, the query string and the path; at most 8
    candidates are verified per request. **Only a canary that a tool sends in a credential header quarantines the
    sender** (6.0.x quarantined on a canary in the query string too, which let a page on another site get its
    visitors quarantined with an image link). Elsewhere — URL, `Referer`, other headers, any browser
    request — the request is refused and reported as `canary_seen`. In a `Cookie` it is reported and the request
    goes on.
11. `blocked({ email })` ignores input longer than 1,280 characters; `canonicalEmail` / `emailHash` examine the
    first 320 characters (results for valid addresses are unchanged).
12. Decoy bodies echo the `Host` header only when it is a plain hostname and carry `X-Content-Type-Options: nosniff`.

Cloud link and telemetry
13. Node.js telemetry for decoy/canary hits: at most once per address per 10 s and within a budget; the rest is
    dropped and counted. `shield.event()` called by your own code is not budgeted.
14. A 429 pauses **every** cloud call, including list refresh, for `Retry-After` (5 minutes at most) and is not
    counted as a failure. Refresh runs on a 10 s tick with backoff instead of a fixed 30 s timer; a failed dependency
    inventory is retried after 10 minutes.
15. Telemetry paths: only segments that read like a URL-dictionary word are sent; every other segment is replaced by
    `~<length>` (`REDME_SHIELD_TELEMETRY_PATHS=shape` replaces all of them). Paths of `protected_hit` events are
    sent as shape only. Query keys are sent only from `key=value`
    pairs. Server-side statistics keyed on raw paths will see fewer distinct values.
16. The `User-Agent` of cloud calls is `redmeshield-<lang>/6-oss sdk/6.1.0` (prefix unchanged).
17. New one-time log lines on `console.warn` / stderr: `xff_chain`, `proxy_hint`, `cdn_hint`, `untrusted_proxy`,
    `header_untrusted_hop`, `header_no_ranges`, `hops_multi`, `rules_rejected`, `cloud_*`, `lists_expired`, `hook_error`, `bad_mode`
    (`REDME_SHIELD_QUIET=1` silences them).
18. Python `event(wait=True)` answers from local lists instead of waiting when the link is paused or degraded.

Packaging and API defaults
19. `init` uses the SDK file inside the npm package instead of downloading it.
20. Python `Shield(trust_proxy_hops=...)` defaults to `None` (undeclared) instead of `1`; Go `New()` reads the
    `REDME_SHIELD_*` settings.
21. The npm tarball no longer contains the three image files (about 1.8 MB → 0.1 MB) and now contains the
    localized READMEs. On edge runtimes the package resolves to a stand-in that logs one line and passes every
    request (6.0 failed at import time there).
22. `REDME_SHIELD_MODE` / `REDME_SHIELD_MIRAGE` are read by `redmeShield()` / `fromEnv()` only, and an explicit
    `mode` option wins over the variable. `REDME_SHIELD_DISABLED=1` always applies.

### Known limitations (tracked for the next release)

- **Undeclared topology with two or more private hops** (ingress behind a load balancer, Kubernetes services with
  `externalTrafficPolicy: Cluster`, Docker bridge NAT): IP quarantine does not act, because a private right-most
  entry cannot be told apart from an address rewritten by SNAT, where the entry to its left is client-written. An
  earlier draft of this release skipped private entries automatically; that was withdrawn because it let a forged
  header get a third party quarantined behind SNAT. Declare `trustedProxies: ['private']` where it is true.
- **A proxy that forwards the client's `X-Forwarded-For` unchanged** (nginx without `proxy_set_header`) lets anyone
  name any address — in every release. The proxy must append or overwrite the header.

- **Local quarantine under an undeclared topology** can be escaped with a forged forwarding entry (item 2 above).
  Planned: built-in ranges for major CDNs and platform auto-detection.
- **Declared `clientIpHeader` without proxy ranges, and `trustProxyHops` ≥ 2**, trust whoever can reach the proxy in
  front of the app: restrict the origin to your CDN. `doctor` warns about both.
- **A scanner that skips the built-in decoy paths is not detected.** The list (33 paths, each taken from public
  scanner wordlists) and the decoy bodies are public: someone who has read this package can recognise a decoy by its
  text and skip the paths. Only the values inside (canary, prefix, hashes) differ per installation.
  A directory-only wordlist (for example `raft-small-directories`, a common default) contains none of them: such a
  scan shows up only as a 404 burst and, with its default User-Agent, as a `scanner_ua` sighting.
- Local quarantine is **per process**: with N workers, a quarantined address is refused by the worker that saw the
  probe (canaries are shared once a seed is set; quarantine state is not). IPv6 quarantine is per /128; an attacker with thousands of addresses can push older
  entries out of the store; the 65th address of one /24 is not quarantined (NAT protection).
- Shared addresses (carrier NAT, offices): one probing user gets the address quarantined for 30 minutes for
  everyone behind it. `quarantineScope: 'ip+ua'` narrows that to the same User-Agent (a prober evades it by changing
  its User-Agent); `quarantineEscalate` starts at two minutes (a prober gets more attempts per hour).
- `isProtected` hooks that throw are treated as "protected" (with a one-time warning): a hook that throws only for
  anonymous requests disables enforcement for them.
- Code that calls `shield.event()` on every request can still exhaust the workspace rate limit under load.
- The local guard against over-broad server rules is a fixed list and does not cover every common client string;
  response signatures use the same shared secret as requests, so they do not protect against a compromised server.
- Decoy matching is exact: `//.env`, `/./.env`, `/.env/`, `/.env;x` are not decoys. Canaries are not detected in
  request bodies or in upper case, and at most 8 candidates are verified per request. A `User-Agent` signature beyond 512 characters is not seen.
- Telemetry path shaping keeps lower-case word-like segments of up to 24 characters with at most three digits: user
  names, name slugs, lower-case invite codes and lower-case file names in a URL that returned 404 are sent as
  written (`REDME_SHIELD_TELEMETRY_PATHS=shape` turns that off).
- Decoys answer `200` with `X-Robots-Tag: noindex, nofollow` so that search engines and archives do not keep them.
  That header, on a file that looks static, is itself something a careful scanner can notice. Exposure scanners
  and security-rating services run by third parties may still record a decoy as a leaked secret.
- A canary in a cookie is reported (`canary_seen`) and nothing else, so a planted cookie cannot lock a visitor out;
  the price is that a prober replaying a canary as a cookie is not refused for it.
- An application that copies a value from a URL, a deep link or a cookie into an authentication header, used from a
  client that sends neither `Sec-Fetch-Site` nor `Origin` (older browsers, native apps), can have a user quarantined
  by someone who hands that user a canary. Use `isProtected` or `allowPaths` for such endpoints.
- Not seen at all: a crawler that only follows links; guessing slower than 120 not-found answers a minute from one
  address; wordlists of directory names or API routes (none of the 33 paths is in them). With default settings a
  template scanner sent about 1,700 requests before its first decoy path in our measurement.
- With several workers, quarantine is split between them (each process keeps its own list) even when a seed is set.
- `burst: 'quarantine'` also quarantines a real user whose client produces many 404s.
- Inside one decoy every secret is the same canary value, and every canary has the same shape and length, so a
  reader can tell them from real keys of other formats. Decoy response headers are the engine's own, not those of
  your framework's static files. Two requesters get different values for the same decoy path: comparing two
  downloads shows it is generated. Planned for a later release.
- A prober that adds `Sec-Fetch-Site` or `Origin` to a canary replay is refused and reported but not quarantined.
- **Rotating `REDME_SHIELD_SEED`** invalidates every canary handed out before; there is no overlap period.
- When paired: the rule server does not currently record `canary_trip`, `decoy_hit` and `protected_hit` events sent
  to `/v1/events` (decoy hits are recorded through `/v1/probes`). Canary replays are therefore visible locally
  only (`onEvent`, `stats()`, log).
- A security scanner you run yourself may report
  the decoys as exposures: allow-list it or use the QA marker.
- A maximum-size rule list (about 4 MB) blocks the Node.js event loop for roughly 0.1 s while it is compiled.
- Koa needs `koa-connect`; Fastify needs `@fastify/middie`; CommonJS `require()` works from Node.js 22 only; the Go
  module path is not fetchable while the repository is private; the package is not on PyPI.
- The CLI accepts an `http://` `--url` that the user sets themselves.

### Compatibility

- Verified against the rule-server source: its SDK-version parser reads the major version from the unchanged
  `redmeshield-<lang>/6` prefix, so the longer `User-Agent` is handled exactly like 6.0.x.
- Wire protocol unchanged: same endpoints, same request signature, same payload fields. A 6.1 client works against a
  6.0 server (response signatures are simply absent) and a 6.0 client is unaffected by server-side signing.
- `VERSION` stays `"6-oss"`; the new `SDK_VERSION` carries the exact release.
