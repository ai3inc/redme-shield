# Redme Shield for PHP

The PHP engine makes the same decisions as the Node.js, Python and Go engines: the same 33 decoy paths, canary
tokens, 30-minute quarantine, client-address rules and known-crawler table. The shared test vectors in `tests/` run
against it. What is different is PHP itself: a PHP process forgets everything between requests, so this page is
mostly about where state is kept and how the engine avoids getting in the way of a real application.

- PHP 7.4 or newer (tested on 7.4, 8.1, 8.3 and 8.4), no Composer dependencies. On an older PHP the entry points
  (`prepend.php`, the WordPress plugin) do nothing, so a site moved to an old PHP by mistake keeps working unprotected
  instead of failing.
- Required extensions: `json` (always present since PHP 8.0). Optional: `curl` or `allow_url_fopen` (only for a
  paired rule server), `intl` and `mbstring` (fuller Unicode handling of e-mail addresses in `blocked()`), `posix`
  (ownership checks of the state directory and the settings file). From 6.4.2 `doctor` says when `intl` or
  `mbstring` is missing and what that means: without `intl` an address with characters outside ASCII is compared
  without full Unicode normalisation, without `mbstring` capitals outside ASCII are not lower-cased. Either way
  fewer addresses match a block list, never more.
- Unpaired, it makes no network call. It reads no environment variable that does not start with `REDME_SHIELD_`.

## Install

```bash
composer require ai3inc/redme-shield
vendor/bin/redme-shield init --offline     # writes an installation seed; no account, no network
```

To pair Redme Shield Pro / Ultra instead, run `vendor/bin/redme-shield init`: it prints a code and a URL, you approve
the code in a browser on any device, and the key pair is written to the settings file. Nothing is copied by hand and
the secret is never printed.

### Where the settings go

`init` writes to `.env` in Laravel, Symfony and Slim projects, and in a plain PHP project that already has one.

For WordPress and other plain PHP sites it writes a settings file **outside the web root**:

- a project with a `public/` (or `public_html/`, `web/`, `htdocs/`, `www/`, `html/`) directory keeps it in the
  project directory: `redme-shield.config.php`;
- otherwise the project directory is taken to be the web root (WordPress) and the file goes one level above it:
  `../redme-shield-<directory name>.config.php`. Choose another place with `--config /path/file`.

The engine never looks for that file. You name it, with a constant defined before the engine is loaded or with an
environment variable, and `init` prints the exact line:

```php
define('REDME_SHIELD_CONFIG', '/home/site/redme-shield-public_html.config.php');
```

How the file is treated:

- **It is read as data, never executed.** Only lines of the form `REDME_SHIELD_NAME="value"` are taken. Its first
  line is `<?php exit; ?>` so that a web server which is handed the file by mistake prints nothing.
- **A file inside the document root is refused**, also when a symbolic link leads there.
- **A file somebody else could have written is refused**: it has to be a regular file that is not group- or
  world-writable, owned by the PHP user, by root, or by the owner of the engine's own files (the deploying user).
- When the file is refused the engine runs on the environment and its defaults (it does not stop the site), says so
  in the error log once a day, and `doctor` reports it as a failure.
- **The environment wins.** A `REDME_SHIELD_*` variable set in the environment (FPM pool `env[...]`, `fastcgi_param`,
  the web server) overrides the same name in the file. So when `REDME_SHIELD_DISABLED=0` or `REDME_SHIELD_MODE` is
  set in the environment, no line in a file can switch the engine off or into observe mode.

File ownership when `init` runs as another user (for example as root on a server where PHP runs as `www-data`):

- An existing file keeps its owner, its group and its mode, and every other line it holds. If it can be read by
  other users you are told; nothing is changed.
- A new file is created with mode `0600` and given to the owner of the project directory.
- A symbolic link is left alone. `.gitignore` is never edited.

If you cannot place a file outside the web root, give the settings in code instead:
`\RedmeShield\Shield::configure(['REDME_SHIELD_SEED' => '…']);` before `prepend.php` is loaded.

## Mount it

### WordPress

Either of these; both run before any plugin.

```php
// wp-config.php, right after <?php  (fastest: probes are answered before WordPress loads)
define('REDME_SHIELD_CONFIG', '/path/outside/the/web/root/redme-shield-wordpress.config.php');
require '/path/to/vendor/ai3inc/redme-shield/php/prepend.php';
```

```bash
# or, instead of the require line, a must-use plugin (copies the engine into wp-content/mu-plugins/)
vendor/bin/redme-shield wordpress-install /path/to/wordpress
```

Keep `vendor/` outside the web root when you can (run `composer require` one level above the WordPress directory).
If it has to be inside, nothing in the package does anything when requested directly: the Composer package holds
the PHP engine (no tests, no tools; the files of the Go module are in the archive too), every PHP file in it is a
definition or returns at once, and the command-line script answers 404. Blocking `/vendor/` in the web server is still good practice for every Composer package.

`wordpress-install` copies only what a WordPress site runs, refuses to write through a symbolic link, and can be run
again to update. WP-CLI and cron scripts are not affected: the engine does nothing on the command line.

### Laravel

Nothing to do after `composer require`: the service provider is discovered and puts the middleware first in the
stack. Settings are the `REDME_SHIELD_*` lines of `.env`; they are read through the package's config, so
`php artisan config:cache` keeps working (re-run it after changing `.env`).

### PSR-15 (Slim, Mezzio, …)

```php
$app->add(new \RedmeShield\Psr15Middleware($responseFactory));   // added last = runs first
```

### Plain PHP

```php
require __DIR__ . '/vendor/ai3inc/redme-shield/php/prepend.php';   // top of index.php
```

or, without touching the code, in `php.ini` / `.user.ini` / the FPM pool:

```ini
auto_prepend_file = /path/to/vendor/ai3inc/redme-shield/php/prepend.php
```

Then check the result:

```bash
vendor/bin/redme-shield doctor
```

## A path your application serves is not a decoy

Decoy paths are paths scanners ask for and applications do not serve. On a PHP site that assumption needs checking,
because a rule may name a path that is real here: `/wp-login.php` is a probe target everywhere else and the login
page on a WordPress site. Answering it with a decoy would quarantine the site's own users.

Before any decoy rule is applied (built in, configured with `extraDecoys`, or received from a paired rule server),
the engine checks whether the application serves that path itself. If it does, the rule is not applied to this
request: no decoy, no quarantine. The request is counted (`stats()['realPathSkipped']`) and the fact is logged once
a day.

What the engine can know, and how:

1. **Existing files.** A path that is an existing file under the document root, or the script the web server
   mapped the URL to (`/wp-login.php`, `/xmlrpc.php`, an aliased `/phpmyadmin/index.php`), is real. A front
   controller that runs for every URL does not make every URL real.
2. **Preset paths.** `REDME_SHIELD_PRESET=wordpress` (set automatically when WordPress is detected) covers
   `/wp-login.php`, `/wp-admin`, `/wp-json`, `/xmlrpc.php`, `/wp-cron.php`, `/wp-content/`, `/wp-includes/`, feeds and
   sitemaps, also when WordPress is installed in a sub-directory. `laravel` is set by the service provider. For
   Bedrock and multisite layouts where WordPress is not detected, set `REDME_SHIELD_PRESET=wordpress` yourself.
3. **Routes.** The Laravel integration asks the router, for every HTTP method (a POST-only route is real); a
   fallback or catch-all route does not count, otherwise a single-page application would switch every decoy off.
   With another framework, pass `realPath` (a callable that returns `true` for a path you serve).
4. **WordPress permalinks.** `/shop/`, `/checkout/` or `/2026/hello-world/` are neither files nor preset paths;
   only WordPress knows whether such a URL is a page. The 33 built-in decoy paths are not permalinks and are answered
   at once. A rule **received from a paired rule server** that names any other URL is not applied at once on a
   WordPress site: the request goes on, and the rule is applied only after WordPress itself has answered 404 for
   that URL (`template_redirect` with `is_404()`, after every other handler of that hook, so an address that
   WordPress or a plugin redirects is left to the redirect). A page that exists is never answered with a decoy; if another
   plugin answers the request before WordPress resolves it, nothing happens. This costs an ordinary request
   nothing: it concerns only requests a server rule matched.

If the check itself fails (the callable throws), the path counts as real. The engine never answers a visitor with a
decoy on doubt.

What this does not cover: a rule you configure yourself with `extraDecoys` on a WordPress permalink is applied at
once (you named it), and outside WordPress and Laravel the engine knows only files and what `realPath` tells it.

One consequence: on a WordPress site a direct request for `/wp-config.php` is not a decoy, because the file exists
and PHP runs it (it prints nothing). `/wp-config.php.bak`, `/.env`, `/.git/config` and the other paths that do not
exist are decoys as usual.

This was tested against WordPress 7.2 with WooCommerce and a rule server that deliberately named `/wp-login.php`,
`/xmlrpc.php`, `/wp-cron.php`, `/wp-json/`, `/wp-admin/`, `/wp-content/uploads/`, `/shop/`, `/cart/`, `/checkout/`,
`/my-account/`, a post's permalink, `/category/` and `/feed/` as decoys: a session of 71 requests (logging in, the
admin screens, the REST API, a media upload, cron, XML-RPC, feeds, the shop, cart and checkout pages, comments) got
the same status code for every request as with the engine switched off, while `/.env`, `/wp-config.php.bak` and a
URL under those rules that WordPress does not have were answered with decoys.

## What reaches PHP and what does not

The engine only sees requests the web server hands to PHP.

- With the usual `try_files $uri $uri/ /index.php` (nginx) or `RewriteRule . /index.php` (Apache), a request for a
  path that does not exist reaches PHP, so `/.env` is answered with a decoy.
- A file that exists is usually served by the web server itself. If a real `.env` or `backup.sql` lies in your web
  root, the web server serves it and this engine cannot help. Move it.
- Many configurations answer `*.php` paths that do not exist with their own 404 and never start PHP. Decoys for
  such paths then do not fire.
- `php -S` with a router script ignores `auto_prepend_file`: put the `require` line at the top of the router.
- `php -S` without a router script (`php -S localhost:8000 -t public`) hands a path that matches no file to
  `index.php` only when the path has no dot in its last part. A path with a dot (`/.env`, `/backup.sql`,
  `/wp-config.php.bak`) is answered by the built-in server itself with its own 404, and PHP is not started: on such
  a server most decoy paths never fire. For a local check, start it with a router script
  (`php -S localhost:8000 -t public router.php`, where `router.php` requires the engine and then your
  `index.php`), or test behind the web server you use in production. `vendor/bin/redme-shield doctor` does not need
  a server.

## Where state is kept

Quarantine, the canary seed when none is configured, counters and (when paired) the received lists have to outlive
a request. `REDME_SHIELD_STORE` chooses where: `auto` (default, the same as `file`), `file` or `memory`.

| Store | When | Notes |
|---|---|---|
| Files | the default | One small file per key under `REDME_SHIELD_STATE_DIR`, private to the PHP user. Survives restarts. Shared with the CLI. |
| Memory | long-running servers (Laravel Octane, Swoole, RoadRunner, FrankenPHP worker mode) | Forgets everything at the end of a request under PHP-FPM. Bounded (see below). |

The file store:

- Directory: `REDME_SHIELD_STATE_DIR`. Default: a per-user directory under the system temporary directory, whose
  name is derived from the installation seed (so another user of the machine cannot work out the name and create
  the directory first); the Laravel integration uses `storage/framework/redme-shield`. Keep it outside the web root:
  from 6.4.2 a state directory inside the document root is not used (the web server could serve what is kept in
  it, the installation seed included). The engine keeps its state in the default directory instead, logs one line
  (`state_dir_moved`), and `doctor` names both directories. What the old directory holds is not read, so
  quarantines that were running end with the upgrade. Set a directory outside the document root. If the default
  directory cannot be used either, quarantine does not last between requests, and `doctor` reports that as a
  failure.
- It must be a real directory owned by the PHP user with mode `0700`, which keeps other users out of everything in it;
  the value files are `0600`. A symbolic link, another owner, or a directory other users can enter is refused.
- The command line never creates it: the web server's first request does, as the PHP user. `doctor` and `tick` look
  at it and change nothing; run as another user they say that it does not exist yet, or that it belongs to someone
  else, and for which account the check ran. Run them as the PHP user (`sudo -u www-data vendor/bin/redme-shield
  doctor`) to see what the web server sees.
- Writes go to a temporary file that is renamed into place. Updates take an advisory lock for at most about 25 ms
  and proceed without it after that.
- An entry's expiry is the file's modification time, so asking whether an address is quarantined is one `stat()`
  call, however many addresses are quarantined.
- At most 10,000 entries (`REDME_SHIELD_STATE_MAX`): about 40 MB and 10,000 inodes on a file system with 4 KB
  blocks. Beyond that, expired files are removed, then the ones that expire soonest. `vendor/bin/redme-shield tick`
  also cleans up. On hosting with a small inode quota, set a lower number.
- Values are JSON. Nothing in the directory is ever executed or turned back into PHP objects.

**When the state directory cannot be used** (another user owns it, `open_basedir` excludes it, the disk is full),
requests still pass and decoys still answer, but **quarantine is off**: a prober is not refused on its next
request. The engine then

- logs this, and every other notice of the engine, at most once a day (not once per request) and does not try the
  directory again for a minute; where not even a small marker file can be written (`open_basedir` excludes the
  temporary directory) nothing is logged, and `doctor` and `stats()['storeFault']` are the place to look;
- shows it in `stats()['storeFault']` (empty when all is well) and in `doctor`, which prints the reason and the fix;
- comes back to the directory by itself once it works.

The fix is always the same: give it a directory of its own.

```ini
; PHP-FPM pool                         ; or in the settings file: REDME_SHIELD_STATE_DIR="/home/site/redme-shield-state"
env[REDME_SHIELD_STATE_DIR] = /home/site/redme-shield-state     ; mode 0700, owned by the PHP user, outside the web root
```

With `open_basedir`, the directory has to be inside the allowed paths.

**There is no store in shared memory (APCu and the like).** That memory belongs to the PHP master process: every
PHP-FPM pool started by that master, and every virtual host of one Apache, can list it, delete from it and write to
it. Another site on the same server could lift a quarantine or put a value there for this engine to read. A directory
private to the PHP user has none of these problems, and for the engine it costs about the same per request (see
below). `REDME_SHIELD_STORE=apcu` is therefore not supported: the engine keeps state in files, logs one warning
(once a day), and `doctor` says so.

**Long-running servers.** With Laravel Octane, Swoole, RoadRunner or FrankenPHP workers one engine object serves
many requests. It resets what it looked up at the start of each request, and every table it keeps in memory has the
same upper bound as in the other engines (4,096 quarantined ranges, 2,048 scoped entries, 4,096 issued canaries,
4,096 burst counters, …), so memory stays flat: one engine served 1,000,000 requests from as many addresses within
a 64 MB `memory_limit`. Periodic work for a paired engine needs `vendor/bin/redme-shield tick` on a schedule there.

Canary tokens are derived from `REDME_SHIELD_SEED` (or the pairing secret). Without either, a random seed is created
once and kept in the state directory; canaries then work on this server only and reading the seed costs one file
read per request. `init` writes a seed for this reason. Use the same seed on every server of an installation. If you install without
running `init`, also set `REDME_SHIELD_STATE_DIR` to a directory of your own: without a seed, other users of the
machine can work out the name of the default directory.

## Background work

An unpaired engine has none. A paired engine has to refresh its lists, send queued reports and, every 12 hours, the
list of Composer packages (`composer.lock`: names and versions only; switch off with `REDME_SHIELD_SBOM=0`). With
DNS verification of crawlers switched on, the lookups are background work too. PHP has no timer between requests, so:

- Under PHP-FPM and LiteSpeed the work runs after the response has been handed to the client
  (`fastcgi_finish_request`), in a shutdown function that runs last. One worker at a time does it (a 20-second lease
  in the store); it stops at the first network failure; each call is limited by `timeoutMs` (1.5 s). DNS lookups
  have places of their own (from 6.4.2): at most two run at a time for the installation and one per client network
  (an IPv4 /24, an IPv6 /48), so a resolver that is slow for one range of addresses holds one worker and not all
  of them. A worker that finds no free place leaves the address queued and returns at once. The client never
  waits, but that worker is busy for the duration. Before it starts, the engine closes the PHP session
  (`session_write_close()`), exactly as PHP would a moment later, so the same visitor's next request does not wait
  for the session lock. This happens in the last shutdown function, when the application is done; a shutdown
  function of your own that is registered even later and still writes to `$_SESSION` would lose that write on the
  roughly one request in ten seconds that does background work. Set `REDME_SHIELD_BACKGROUND=cron` if you have one.
- Under mod_php, or anywhere a response cannot be finished early, nothing is done in requests. Add a cron entry and
  make the web server and the command line share state through files:

  ```cron
  * * * * * cd /path/to/app && vendor/bin/redme-shield tick
  ```

  Run it as the PHP user, so that both see the same state directory. The engine logs a notice when work is waiting
  and no `tick` has run for five minutes.
- `REDME_SHIELD_BACKGROUND=cron` forces the cron mode, `off` disables background work in requests.

Consequences worth knowing: a new block list reaches the site at the next tick, not within a fixed 30 seconds, and
on a site with no traffic and no cron nothing is refreshed. Lists older than 24 hours are dropped, as in the other
engines. DNS verification of a crawler takes effect after the request that triggered it, and PHP cannot bound the
resolver's own timeout, so it is kept out of requests entirely.

Refreshing the published crawler ranges is never automatic: `vendor/bin/redme-shield crawlers update` downloads
them, validates them against the built-in snapshot and writes a file for `REDME_SHIELD_CRAWLERS_FILE`.

## Cost per request

Measured on an 8-vCPU cloud VM, PHP 8.3 under nginx and PHP-FPM: time spent inside PHP for loading the engine and
deciding an ordinary request (3,000 requests per row).

| Setup | p50 | p99 |
|---|---|---|
| OPcache on, file store (the default), seed in the environment | 0.17 ms | 0.22 ms |
| OPcache on, file store, seed in the settings file | 0.20 ms | 0.26 ms |
| OPcache on, file store holding about 10,000 quarantined ranges | 0.17 ms | 0.22 ms |
| OPcache on, file store, no seed configured | 0.19 ms | 0.25 ms |
| OPcache off, file store | 3.6 ms | 3.8 ms |

A cache in shared memory measured about 0.02 ms faster per request than the file store (0.16 ms against 0.18 ms at
p50 on the same machine), which is not worth sharing it with other sites. An ordinary request makes ten `stat`-type
file-system calls and opens no file and no socket. The decision itself
takes a few microseconds; nearly all of this is PHP loading the engine and reading its settings again for every
request. Reading the settings file costs about 0.03 ms of it; where you can set environment variables for PHP
(an FPM pool, `fastcgi_param`), that is the faster place for the seed. On a WordPress page the difference is not
measurable; on a script that does nothing but `echo`, it is most of the request. Without OPcache, PHP compiles the
engine on every request; enable OPcache.

## Client address

`REMOTE_ADDR` is the client. Under nginx with PHP-FPM that is the address that connected to nginx. Say which of
these your site is:

- **Visitors connect to the web server directly** (no proxy or CDN in front, or only a load balancer or NAT that
  passes packets on without writing a header): set `REDME_SHIELD_TRUST_PROXY=0` (from 6.4.2). Forwarding headers
  are then ignored. Without it, whoever changes `X-Forwarded-For` on every request is never held by quarantine.
- **One proxy or load balancer on a private address, no CDN:** `REDME_SHIELD_TRUST_PROXY_HOPS=1`.
- **A CDN, or several proxies:** declare them exactly as for the other engines (`REDME_SHIELD_TRUSTED_PROXIES`,
  `REDME_SHIELD_CLIENT_IP_HEADER`).

Until one of these is set, a forwarded address is treated as a claim, and quarantine is scoped so that users
behind a shared address are never locked out together. `doctor` prints the setting for common topologies, and
says so when `REDME_SHIELD_TRUST_PROXY=0` is set together with one of the other three (they then have no effect).

## Using the engine directly

```php
$shield = \RedmeShield\Shield::fromEnv(['mode' => 'observe']);
[$decision, $ctx] = $shield->handle($_SERVER);      // null = let the request through
if ($decision !== null) { /* send $decision->status, ->headers, ->contentType, ->body */ }
$shield->finish($ctx, http_response_code());        // records a 404 / 401 answer
$shield->background();                              // only after the response has been sent

$shield->blocked(['ip' => $ip, 'email' => $email]); // for sign-up and login code
$shield->stats();                                   // counters, recent detections, warnings

$shield->plantCanary('crm-admin', 'key');           // a canary to plant in your own data (also: vendor/bin/redme-shield canary crm-admin)
if ($shield->isDecoyCredential($_POST['password'] ?? '', $_SERVER)) { /* refuse: a planted or decoy value was submitted */ }
```

A planted canary is a value you store where no honest client reads a credential from (a made-up admin row, an unused
entry of a secret store). The engine recognises it in a credential header without any table, because it is derived
from `REDME_SHIELD_SEED` and the label; the sender is quarantined and the event carries `rule: "planted:<label>"`.
Request bodies are not read, so for a login form call `isDecoyCredential()` where your code has just refused the
credential. Pass `$_SERVER` (or a PSR-7 server request) as it is. Only in the plain form (`['clientIp' => ...]`) without headers
is the use reported and nobody blocked. How to use it safely: [the guide](guide.md#plant-a-canary-in-your-own-data).

### Check a sign-up

For your own sign-up handler, `signupRisk()` says whether a registration looks like a script that is testing the
application. Call it once per sign-up, after the input is validated. It only answers; nobody is blocked. What the
reasons mean, and who gets `high` by mistake: [the guide](guide.md#check-a-sign-up).

```php
$risk = $shield->signupRisk(['email' => $email, 'name' => $name, 'org' => $org, 'ip' => $clientIp]);
if ($risk['level'] === 'high') { /* ask for more before the account can do anything */ }
```

The other engines remember the last 24 hours in the process. PHP keeps what it compares in the state store:

- Only keyed hashes are written, one small file for each network and one for each number. An entry counts for 24 hours.
- The limit of 4,096 networks and 4,096 numbers applies to engines that keep state in memory. In files only the limit of
  the whole store applies (`REDME_SHIELD_STATE_MAX`, 10,000 entries). Over it, these entries go before quarantines.
- An expired entry is not read any more, but its file stays on the disk until the store is cleaned up: when the store
  passes its limit, or by `vendor/bin/redme-shield tick`. Run `tick` on a schedule if you have to keep to a retention time.
- Without `REDME_SHIELD_SEED` or a pairing secret, the key of the hashes is kept in the same store. Whoever can read the
  directory can then test guesses (a mail address, a network) against the hashes. `init` writes a seed to the settings file.

### Options

Options have the names of the Node.js engine (`trustedProxies`, `allowPaths`, `isProtected`, `onEvent`, …) plus
`store`, `storeKind`, `stateDir`, `stateMax`, `preset`, `realPath`, `deferRoutedDecoys` and `background`. One-line rollback: `REDME_SHIELD_MODE=observe` stops
refusing, `REDME_SHIELD_DISABLED=1` passes everything through. PHP reads settings on every request, so no restart is
needed.

## Limits

- `stats()['requests']` and `['passed']` count the current process only: a request that matches no rule writes
  nothing. Everything else in `stats()` is kept in the store.
- The one-time notices of the other engines are given once a day per installation here, and the per-minute summary
  line is written when the next detection or `tick` comes rather than exactly 60 seconds later.
- The advice about proxy topology (`proxy_hint`, `cdn_hint`) is based on a sample of requests.
- State is per server: servers behind a load balancer do not share quarantine (they do share canaries through the
  seed).
- With `pcre.backtrack_limit` set far below its default, quarantine may not be kept (requests still pass).
- 64-bit PHP is assumed. Windows, Apache mod_php and LiteSpeed are not part of the tested set.
- Maintainers: `php/data/` is a copy of the snapshot the other engines embed. After `tools/gen_crawlers.py`, run
  `php php/tools/sync-spec.php`; the tests fail while the two differ. Limits that are constants in the code
  (update floors, table sizes, input bounds) are compared with the Node.js engine's source by
  `php/tests/test_hardening.php`, so a change there that is not made here fails the tests as well.
