<p align="center">
  <a href="https://redme.ai/en/open-source">
    <img src="assets/hero-banner.png" alt="Redme Shield, the world's first open-source AI hacking shield" width="100%" />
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
  <a href="https://pypi.org/project/redme-shield/"><img src="https://img.shields.io/pypi/v/redme-shield.svg?style=flat-square&color=3775a9" alt="PyPI version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981.svg?style=flat-square" alt="MIT License" /></a>
</p>

# Redme Shield

**The world's first open-source AI hacking shield.** Free, under the MIT license.

AI hacking tools scan servers all day, looking for exposed keys, settings files and backups. Add Redme Shield to your server and it places decoys on the paths they look for, then blocks whoever touches one.

- **Free, and it stays on your server.** It works without an account and makes no network calls unless you connect it.
- **Your visitors pass.** Search engines, link previews and known AI crawlers get through too.
- **Your service keeps running.** If Shield hits an error, requests go straight to your app.
- **Fast.** It adds about 1 µs per request in Node.js and Go, and about 10 µs in Python. ([How we measured](docs/guide.md#measured-overhead))
- **No package dependencies.**

We run Redme Shield in front of more than 50 of our own live services, which receive over 748,000 AI hacking attempts a week.

<p align="center">
  <img src="assets/facts.png" alt="Measured, and reproducible on your own machine: 0 of 200,000 ordinary requests refused, 177 of 177 known crawler addresses pass, about 1 µs per request (Go 0.81, Node.js 1.24, Python 8.98 µs)" width="100%" />
</p>

## Install

`init` finds your framework and prints the line to add. It does not edit your code. Add `--offline` to skip connecting to Redme Cloud.

**Node.js** (18+, ESM)

```bash
npx redme-shield init
```
```javascript
import { redmeShield } from 'redme-shield';
app.use(redmeShield());
```

`init --offline` does not install the package. It writes a copy of the engine, `redme-shield.mjs`, so `import … from 'redme-shield'` fails until you run `npm i redme-shield` (or add `--yes`). To use the copy, use the `./redme-shield.mjs` line that `init` prints.

**Python** (3.9+)

```bash
pip install redme-shield
redme-shield init
```
```python
from redmeshield import ShieldMiddleware
app.add_middleware(ShieldMiddleware)      # FastAPI, Starlette, any ASGI app
```

**Go** (1.21+)

```bash
# In an empty folder, run this first: go mod init <module name>
go get github.com/ai3inc/redme-shield/go/v6@latest
go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest init
```
```go
import redmeshield "github.com/ai3inc/redme-shield/go/v6"

http.ListenAndServe(":8080", redmeshield.FromEnv().Middleware(mux))
```

**PHP** (7.4+)

```bash
composer require ai3inc/redme-shield
vendor/bin/redme-shield init
```

Laravel needs nothing more. For WordPress and plain PHP, `init` prints the two lines to add. More: [PHP](docs/php.md).

**Ruby** (3.1+)

```bash
# No Gemfile yet? Run this first: bundle init
bundle add redme-shield
bundle exec redme-shield init
```
```ruby
require 'redme_shield'                    # a plain config.ru needs this line
use RedmeShield::Middleware               # Sinatra and any Rack app (Rails needs nothing more)
```

More: [Ruby](docs/ruby.md).

Flask, Django, Next.js, Fastify, Koa, Gin, Fiber and others: see [Adding it to your framework](docs/guide.md#add-it-to-your-framework). A Node.js server with its own `upgrade` listener (WebSocket) needs one more line, shown there.

The engine reads its settings from environment variables, not from the `.env` file itself. If your app does not load `.env`, start it with `node --env-file=.env app.js` (Node.js 20.6+) or [the equivalent for your stack](docs/guide.md#30-second-quickstart).

## Check that it works

```bash
npx redme-shield selftest     # shows a scanner being blocked and a normal visitor passing
npx redme-shield doctor       # checks your settings and tells you what to fix
```

Python: `python -m redme_shield selftest`. Go: `go run github.com/ai3inc/redme-shield/go/v6/cmd/redme-shield@latest selftest`. PHP: `vendor/bin/redme-shield doctor`. Ruby: `bundle exec redme-shield doctor`.

## Before you turn it on in production

1. **Watch first.** Set `REDME_SHIELD_MODE=observe` and `REDME_SHIELD_MIRAGE=observe`. Nothing is blocked, and you can see what would have been.
2. **Tell it about your proxy.** Behind one nginx or load balancer, set `REDME_SHIELD_TRUST_PROXY_HOPS=1`. For Cloudflare and other setups, use [this table](docs/guide.md#2-tell-it-where-your-proxies-are).
3. **Turn it on** by removing the two variables from step 1.
4. **To undo it,** set `REDME_SHIELD_MODE=observe`. In an emergency, `REDME_SHIELD_DISABLED=1` lets everything through.

You can also exempt signed-in customers, payment webhooks and your office address. See [Never block the wrong caller](docs/guide.md#3-never-block-the-wrong-caller).

A visitor is not blocked for a decoy path that a web page made their browser ask for (a link or an image on another site): the browser gets the decoy, the request is reported, and nobody is blocked. [How a browser request is told apart, and where that ends](docs/guide.md#what-the-free-version-does).

## What the free version does not do

- It cannot spot an attacker who never touches a decoy path, unless that attacker uses a canary you planted in your own data ([how](docs/guide.md#plant-a-canary-in-your-own-data), from 6.4.3).
- It cannot stop an attack that ends before a request reaches your app, such as a memory-safety flaw in the web server or the language runtime. Patching is the answer to those.
- It does not detect password guessing or bulk data collection.
- It does not check your responses for API keys that are leaking.
- Each server blocks on its own. A block on one server does not reach the others.
- People who share one address, such as an office, can be blocked together for a while if one of them touches a decoy.

Shield Pro and Shield Ultra cover the new attacks, data leaks and shared blocking.

## Compare plans

<p align="center">
  <img src="assets/cloud-brain.png" alt="Redme Shield (open source), Shield Pro and Shield Ultra side by side" width="100%" />
</p>

| | **Open source** | **Shield Pro** | **Shield Ultra** |
| :--- | :--- | :--- | :--- |
| **Price** | **$0**, free forever | **$49/mo**<br>$490/yr (2 months free) | **$199/mo**<br>$1,990/yr (2 months free) |
| **Best for** | Stopping common scans | Live services that handle customer data | Attacks that keep coming back |
| **Coverage** | Unlimited, on your own servers | 5 domains, 5M requests/mo | 15 domains, 20M requests/mo |
| **Blocking rules** | Built-in rules only | Updated every 60 seconds as new attacks appear | Same as Pro |
| **Keys leaking in responses** | No | Found and reported; the kinds you choose can be replaced before they leave (reporting: switch it on in the engine; replacing: switch it on in the console and the engine; Node.js, Python, Go) | Pro, plus tracing attackers who use a replaced value |
| **Blocking across servers** | Each server on its own | A block on one server is shared with your other servers (hosting and rented-server addresses only; Node.js, Python, Go) | Same as Pro |
| **Decoys** | 33 common paths | Decoys that adapt to your service | A 4-layer maze that runs up the attacking AI's costs (off until you switch it on; Node.js, Python, Go) |
| **New vulnerability alerts** | Run the `scan` command yourself | Email when a package you use is affected | Same as Pro |
| **Tracing attackers** | No | No | Finds the real server when an attack tool touches a trap |
| **Reporting attackers** | No | No | Evidence reports for AWS, Cloudflare and ISPs (only for addresses the Shield server saw itself, not from engine reports alone) |
| | [Install](#install) | [**Get Shield Pro**](https://redme.ai/en/open-source#brain-upgrade) | [**Get Shield Ultra**](https://redme.ai/en/open-source#brain-upgrade) |

You can connect Shield for free before you pay (up to 2 domains). Run `init` without `--offline` and approve it once in the browser. Your code stays the same. A connected engine applies a rule update only when the rule server signed it (the default since 6.4.1).

## Learn more

- [Full guide](docs/guide.md): frameworks, proxies, crawlers, every setting
- [Release notes](CHANGELOG.md)
- [What leaves your server, and how to report a vulnerability](SECURITY.md)
- [Product page](https://redme.ai/en/open-source) · [Slides](https://doc4.ai/v/5XFdWd)
- Find your own weak points first with [Redme Spear](https://redme.ai/en/attack)
- Questions: [support@redme.ai](mailto:support@redme.ai)

Want to contribute? Start with [CONTRIBUTING.md](CONTRIBUTING.md). Tests run with `npm test`.

MIT License. Made by AI3 Inc.
