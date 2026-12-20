# Redme Shield for Ruby

A Rack middleware that makes the same decisions as the Node.js, Python and Go engines: the same 33 decoy paths,
canary tokens, 30-minute quarantine, client-address rules and known-crawler table. The shared test vectors in
`tests/` run against it.

- Ruby 3.1 or newer (tested on 3.2), standard library only: no gem dependencies.
- Works with any Rack server and framework: Rails, Sinatra, Hanami, Roda, plain `config.ru`.
- Unpaired, it makes no network call and starts no thread. It reads no environment variable that does not start
  with `REDME_SHIELD_`.

## Install

```bash
# No Gemfile yet? Run this first: bundle init
bundle add redme-shield
bundle exec redme-shield init --offline     # writes an installation seed to .env; no account, no network
```

To pair Redme Shield Pro / Ultra instead, run `bundle exec redme-shield init`: it prints a code and a URL, you
approve the code in a browser on any device, and the key pair is written to `.env`. Nothing is copied by hand and
the secret is never printed.

What `init` does to `.env`, also when it is run as another user than the application (for example as root):

- An existing `.env` keeps its owner, its group and its mode, and every other line it holds. If other users can
  read it you are told; nothing is changed.
- A new `.env` is created with mode `0600` and given to the owner of the project directory.
- A symbolic link is left alone; `.gitignore` is never edited (you are told when `.env` is not in it).
- What the pairing server sends is checked, not cleaned up: a key that does not look like a key, or an
  authorization address on another site, ends the command and nothing is stored.

## Mount it

### Rails

Nothing to do. The gem's Railtie puts the middleware first in the stack, reads the `REDME_SHIELD_*` lines of the
application's `.env` (values already in the environment win), and tells the engine which paths the application
serves. Check with `bin/rails middleware`: `RedmeShield::Middleware` is the first line.

### Sinatra

```ruby
require 'redme_shield'

class App < Sinatra::Base
  use RedmeShield::Middleware      # first `use`
end
```

### Any Rack app (`config.ru`)

```ruby
require 'redme_shield'
use RedmeShield::Middleware
run MyApp
```

Options are those of the engine, in snake_case (`mode:`, `trusted_proxies:`, `allow_paths:`, `is_protected:`,
`on_event:`, …). Without options, settings come from the environment; a `.env` in the working directory is read for
`REDME_SHIELD_*` values that are not set yet (`env_file: false` skips that, and nothing else in the file is read).
To share one engine between mounts, or to ask it questions from your code:

```ruby
SHIELD = RedmeShield::Shield.from_env
use RedmeShield::Middleware, shield: SHIELD

SHIELD.blocked(ip: request.ip, email: params[:email])   # for sign-up and login code
SHIELD.stats                                             # counters, recent detections, warnings
```

Then check the result:

```bash
bundle exec redme-shield doctor
```

## Workers, threads and forks

**Threads.** One engine serves all threads of a process. Its state sits behind one re-entrant lock that is never
held while your code runs (the `is_protected`, `on_event`, `logger` and `real_path` hooks). The test suite runs
16,000 requests on eight threads and checks that every request is counted exactly once.

**Worker processes (Puma cluster, Unicorn, Passenger).** Each worker has its own quarantine table, exactly like one
process of the other engines. A prober quarantined by one worker is quarantined by the next worker when it probes
there; until then that worker still answers it. Two things are shared without any setup, because they derive from
the seed: canary tokens (a canary handed out by one worker is recognised by all, and after a restart) and decoy
contents.

To share quarantine between the workers of one server, set a private directory:

```bash
REDME_SHIELD_STATE_DIR=/var/lib/myapp/redme-shield      # owned by the app user, mode 0700
```

Each quarantined address is then also an empty file whose modification time is the end of its quarantine, and a
worker that does not know an address asks with one `stat()` call per request. The directory must be a real
directory owned by the server's user with mode `0700`: a symbolic link, another owner or a directory other users
can enter is refused, and the engine goes on with per-process state and says so. At most 8,192 entries are kept. When you go from 6.4.1 to 6.4.2 one worker at a time, a 6.4.2 worker also honours the entries 6.4.1 workers wrote (for an IPv6 client: that one address). A 6.4.1 worker does not see the IPv6 entries and the entries naming a forwarded client that 6.4.2 workers write, until it is upgraded. A quarantine widened to a /56 (or, with `quarantine_widen: '48'`, a /48; `REDME_SHIELD_QUARANTINE_WIDEN`, see the guide) is shared through the same directory. The count that leads to it is kept by each worker for itself: the /56 is quarantined when one worker has quarantined 8 of its /64s, not when three workers have quarantined three each. `doctor` looks at the directory and never creates it: the application's first request does, as the user the
server runs as. Run as another user, `doctor` says that it does not exist yet or belongs to someone else, and for which
account the check ran.
Servers behind a load balancer do not share quarantine this way; a paired rule server does that job.

**Forking and the background thread.** A paired engine does its network I/O (rule refresh, queued reports, the gem
inventory from `Gemfile.lock` every 12 hours, switched off with `REDME_SHIELD_SBOM=0`) on one background thread. No
request thread ever makes a network call. The thread is started by the first request a process handles, not when
the app is built, because a forking server builds the app before it forks and threads do not survive a fork. An
unpaired engine starts no thread, except a one-minute timer for its summary log line after a detection.

## A path your application serves is never a decoy

Decoy paths are paths scanners ask for and applications do not serve. A rule can still name a path that is real in
your app, most likely a rule received from a paired rule server (`/admin/login` is a probe target on most sites and
may be your sign-in page). Before a decoy rule is applied, the engine therefore checks:

- `real_path:` a callable that returns `true` for a path the application serves. The Railtie supplies one that asks
  the Rails router, for every HTTP method (a POST-only route is real). A catch-all route (`get '*path'`) does not
  count; otherwise a single-page application would switch every decoy off.
- `public_dir:` an existing file under it is real. The Railtie passes `public/`.

A real path gets no decoy and causes no quarantine; the request is counted (`stats[:real_path_skipped]`) and the
fact is logged once. If the callable raises (anything, including `NotImplementedError` or `SecurityError`), the
path counts as real: a visitor is never answered with a decoy on doubt. Without either option (plain Rack, Sinatra), the engine behaves exactly like the other engines.

## Client address

`REMOTE_ADDR` is the socket peer. With nginx or a load balancer in front, the peer is that proxy; declare the
topology exactly as for the other engines (`REDME_SHIELD_TRUST_PROXY_HOPS=1` for exactly one proxy and no CDN,
`REDME_SHIELD_TRUSTED_PROXIES` and `REDME_SHIELD_CLIENT_IP_HEADER` behind a CDN). Until then a forwarded address is
treated as a claim, and quarantine is scoped so that users behind a shared address are never locked out together.
Rails' own `config.action_dispatch.trusted_proxies` is not consulted. `doctor` prints the setting for common
topologies.

## Cost per request

Measured on a 4-vCPU cloud VM with Ruby 3.2:

- Through the Rack middleware, in process (`doctor`): p50 about 9 µs, p99 about 50 µs for an ordinary request.
- End to end, a Sinatra route that returns two bytes, Puma with 2 workers and 4 threads, 8 connections: p50 0.62 ms
  without the middleware and 0.77 ms with it; throughput 11,600 and 9,300 requests per second. On a route that does
  real work the difference disappears in the noise.

## Crawlers

Known search, link-preview and AI crawlers are recognised by address and let through, as in the other engines.
`bundle exec redme-shield crawlers list` shows the built-in snapshot, `crawlers check <ip>` looks an address up, and
`crawlers update` downloads the published ranges (the only command that contacts those hosts), validates them and
writes a file for `REDME_SHIELD_CRAWLERS_FILE`. DNS verification (`REDME_SHIELD_CRAWLER_DNS=on`) is opt-in and runs
on a thread of its own with a 300 ms limit; until a lookup has answered, the address is treated like any other.

## Planted canaries

```ruby
shield.plant_canary('crm-admin', 'key')              # also: bundle exec redme-shield canary crm-admin
if shield.decoy_credential?(params[:password], request.env) then head :forbidden end
```

A planted canary is a value you store where no honest client reads a credential from (a made-up admin row, an unused
entry of a secret store). The engine recognises it in a credential header without any table, because it is derived
from `REDME_SHIELD_SEED` and the label; the sender is quarantined and the event carries `rule: "planted:<label>"`.
Request bodies are not read, so for a login form call `decoy_credential?` where your code has just refused the
credential. Pass the Rack env as it is. Only in the plain form (`{ client_ip: ... }`) without headers is the use reported and
nobody blocked. How to use it safely: [the guide](guide.md#plant-a-canary-in-your-own-data).

## Check a sign-up

`signup_risk` says whether a registration looks like a script that is testing the application. Call it in your own
sign-up handler, once per sign-up, after the input is validated and before the account is made. It only answers; nobody
is blocked. What the reasons mean, and who gets `high` by mistake: [the guide](guide.md#check-a-sign-up). Every worker process counts for itself.

```ruby
risk = shield.signup_risk(email: params[:email], name: params[:name], org: params[:company], ip: request.remote_ip)
require_extra_verification if risk[:level] == 'high' # risk[:reasons] => ["counter_echo", "test_wording"]
```

## Limits

- Quarantine is per process unless `REDME_SHIELD_STATE_DIR` is set, and per server in any case.
- In a forked worker the lists of a paired rule server arrive shortly after that worker's first request, not
  before it.
- Rack hands over header and path bytes as they came. The engine works on a UTF-8 copy in which invalid bytes are
  replaced by `?`; canary detection works on the raw bytes.
- A `.env` in the working directory is read for `REDME_SHIELD_*` values that are not in the environment (values in
  the environment win). A `.env` that anyone on the machine can write is not read. Pass `env_file: false` to skip it.
- JRuby and TruffleRuby are not tested.
- Maintainers: `ruby/lib/redme_shield/data/` is a copy of the snapshot the other engines embed. After
  `tools/gen_crawlers.py`, run `ruby ruby/tools/sync_spec.rb`; the tests fail while the two differ. Limits that are
  constants in the code are compared with the Node.js engine's source by `ruby/test/test_hardening.rb`.
