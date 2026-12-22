<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// The shared vectors (tests/vectors.json, tests/crawler_vectors.json, tests/crawler_policy.json): the same files the
// Node.js, Python and Go suites run. Scenarios are run two ways: one long-lived engine (as under Swoole or
// RoadRunner), and a NEW engine for every request on a file store (as under PHP-FPM).

use RedmeShield\Crawlers;
use RedmeShield\Lists;
use RedmeShield\Shield;
use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;

const TOKEN_RX = '/[a-z][a-z0-9]{3}_[0-9a-f]{32}/';

function vectors(string $name): array
{
    static $cache = [];
    return $cache[$name] ?? ($cache[$name] = json_decode((string) file_get_contents(repo_file("tests/{$name}.json")), true));
}

function mk_opts(array $cfg, array $extra = []): array
{
    $o = $extra + ['store' => new MemoryStore(), 'background' => 'off'];
    $map = ['mode' => 'mode', 'mirage_mode' => 'mirageMode', 'trust_proxy_hops' => 'trustProxyHops', 'trusted_proxies' => 'trustedProxies', 'client_ip_header' => 'clientIpHeader',
        'allow_paths' => 'allowPaths', 'allow_ips' => 'allowIps', 'test_token' => 'testToken', 'seed' => 'seed', 'decoy_notice' => 'decoyNotice', 'scanner_ua' => 'scannerUa', 'never_paths' => 'neverPaths', 'quarantine_scope' => 'quarantineScope'];
    foreach ($map as $from => $to) {
        if (!empty($cfg[$from])) {
            $o[$to] = $cfg[$from];
        }
    }
    if (($cfg['trust_proxy'] ?? null) === false) {
        $o['trustProxy'] = false;
    }
    if (!empty($cfg['disabled'])) {
        $o['disabled'] = true;
    }
    if (!empty($cfg['block_status'])) {
        $o['blockResponse'] = ['status' => $cfg['block_status'], 'body' => $cfg['block_body'] ?? null];
        if ($o['blockResponse']['body'] === null) {
            unset($o['blockResponse']['body']);
        }
    }
    if (!empty($cfg['protected_header'])) {
        $name = 'HTTP_' . strtoupper(strtr($cfg['protected_header'], '-', '_'));
        $o['isProtected'] = static function ($req) use ($name) {
            return !empty($req[$name]);
        };
    }
    return $o;
}

/** One request through the classic-PHP entry point, as the adapters do it. */
function call_step(Shield $s, array $step, array $bodies): array
{
    $headers = ['host' => 'app.example.com'] + [];
    foreach ($step['headers'] ?? [] as $k => $v) {
        $headers[strtolower($k)] = $v;
    }
    $pad = str_repeat('x', $step['canary_pad'] ?? 0);
    $query = $step['query'] ?? '';
    $path = $step['path'];
    if (isset($step['canary_from']) || !empty($step['planted'])) {
        if (!empty($step['planted'])) {
            $tok = $s->plantCanary($step['planted'][0], $step['planted'][1]);
        } else {
            preg_match(TOKEN_RX, $bodies[$step['canary_from']], $m);
            $tok = $m[0];
        }
        $in = $step['canary_in'] ?? '';
        if ($in === 'basic') {
            $headers['authorization'] = 'Basic ' . base64_encode("ci:{$tok}");
        } elseif ($in === 'bearer_after_basic' || $in === 'bearer_after_basic_lines') {
            $headers['authorization'] = 'Basic ' . base64_encode('ci:pw') . ", Bearer {$tok}";
        } elseif ($in === 'basic_after_basic') {
            $headers['authorization'] = 'Basic ' . base64_encode('ci:pw') . ', Basic ' . base64_encode("ci:{$tok}");
        } elseif ($in === 'basic_before_bearer') {
            $headers['authorization'] = 'Basic ' . base64_encode("ci:{$tok}") . ', Bearer abc';
        } elseif ($in === 'cookie') {
            $headers['cookie'] = "theme=dark; session={$tok}; x=1";
        } elseif ($in === 'header') {
            $headers['x-internal-token'] = $tok;
        } elseif ($in === 'query_encoded') {
            $query = 'next=%2Fhome&key=' . str_replace('_', '%5F', $tok);
        } elseif ($in === 'referer') {
            $headers['referer'] = "https://forum.example/t?x={$tok}";
        } elseif ($in === 'plain_header') {
            $headers['x-request-note'] = $tok;
        } elseif ($in === 'path') {
            $path = "{$path}/{$tok}.png";
        } else {
            $headers['authorization'] = "Bearer {$pad} {$tok}";
        }
        if (!empty($step['canary_stuff'])) {
            // Look-alikes: the first five characters of the token and one hex digit repeated 32 times, joined by spaces.
            $fakes = [];
            for ($i = 0; $i < $step['canary_stuff']; $i++) {
                $fakes[] = substr($tok, 0, 5) . str_repeat(dechex($i), 32);
            }
            $fakes = implode(' ', $fakes);
            if (($step['canary_stuff_in'] ?? '') === 'same') {
                $headers['authorization'] = "Bearer {$fakes} {$tok}";
            } else {
                // The padding header is iterated before the others (where the order of headers matters).
                $headers = ['x-pad' => $fakes] + $headers;
            }
        }
        if (($step['canary_also'] ?? '') === 'plain_header') {
            $headers['x-request-note'] = $tok;
        }
        if (($step['canary_also'] ?? '') === 'query') {
            $query = "next={$tok}";
        }
    }
    if (!empty($step['canary_junk'])) {
        // N unrelated headers in front of every other header (so the canary is the (N + 1)th or later).
        $junk = [];
        for ($i = 0; $i < $step['canary_junk']; $i++) {
            $junk["x-junk-{$i}"] = '1';
        }
        $headers = $junk + $headers;
    }
    if (isset($step['canary_query_from'])) {
        preg_match(TOKEN_RX, $bodies[$step['canary_query_from']], $m);
        $query = "q={$pad}&k={$m[0]}";
    }
    $server = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $query !== '' ? "{$path}?{$query}" : $path, 'REMOTE_ADDR' => $step['peer']];
    foreach ($headers as $k => $v) {
        $server['HTTP_' . strtoupper(strtr($k, '-', '_'))] = $v;
    }
    [$dec, $ctx] = $s->handle($server);
    if ($dec === null) {
        $s->finish($ctx, 200);
        return ['got' => 'pass', 'body' => '', 'hdr' => []];
    }
    $hdr = ['content-type' => $dec->contentType];
    foreach ($dec->headers as $k => $v) {
        $hdr[strtolower($k)] = $v;
    }
    return ['got' => $dec->status, 'body' => $dec->body, 'hdr' => $hdr];
}

/** A rule server that signs its rules document, as the real one does: HMAC-SHA256 over the request nonce, the status and the body hash. */
function lists_transport(array $lists, string $secret = 'shs_test'): callable
{
    return static function ($method, $url, $headers = []) use ($lists, $secret) {
        if ($method === 'GET' && substr($url, -9) === '/v1/lists') {
            $body = json_encode(['version' => 'v-test'] + $lists);
            return ['status' => 200, 'headers' => ['x-shield-resp-sig' => resp_sig($headers, 200, $body, $secret)], 'body' => $body, 'error' => ''];
        }
        return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
    };
}

function run_scenario(array $sc, callable $storeFactory, bool $perRequest): void
{
    $store = $storeFactory();
    $extra = ['store' => $store];
    if (!empty($sc['lists'])) {
        $extra += ['url' => 'https://cloud.invalid', 'keyId' => 'sk_test_000000000000', 'secret' => 'shs_test', 'transport' => lists_transport($sc['lists'])];
    }
    if ($perRequest && empty($sc['config']['seed']) && empty($sc['lists'])) {
        // nothing: an unseeded installation keeps its random seed in the store, which is what is being tested
    }
    $make = static function () use ($sc, $extra) {
        return new Shield(mk_opts($sc['config'] ?? [], $extra));
    };
    $s = $make();
    if (!empty($sc['lists']) && empty($sc['config']['disabled'])) {
        T::eq($s->refreshNow(), true, 'lists fed through the real refresh path');
    }
    $bodies = [];
    foreach ($sc['steps'] as $i => $step) {
        if ($perRequest) {
            $s = $make();
        }
        $h0 = T::$hmacs;
        $t0 = microtime(true);
        $r = call_step($s, $step, $bodies);
        $ms = (microtime(true) - $t0) * 1000;
        $hmacs = T::$hmacs - $h0;
        $bodies[] = $r['body'];
        T::eq($r['got'], $step['want'], "step {$i} {$step['peer']} " . substr((string) $step['path'], 0, 40));
        if ($step['want'] === 200) {
            if (empty($step['no_token'])) {
                T::ok(preg_match(TOKEN_RX, $r['body']) === 1, 'a decoy carries a canary');
            }
            T::ok(!empty($r['hdr']['etag']) && !empty($r['hdr']['last-modified']), 'a decoy is served like a static file');
            T::eq($r['hdr']['cache-control'], 'private, no-cache');
            T::eq($r['hdr']['x-robots-tag'], 'noindex, nofollow');
            T::ok(strpos($r['body'], 'rms1_') === false && strpos($r['body'], '83b4d270') === false, 'no installation-independent marker');
        }
        if ($step['want'] === 403) {
            if (empty($step['custom_403'])) {
                T::eq($r['body'], 'Forbidden', 'a refusal never explains itself');
            }
            T::eq($r['hdr']['cache-control'], 'private, no-store');
        }
        if (isset($step['body_not_contains'])) {
            T::ok(strpos($r['body'], $step['body_not_contains']) === false);
        }
        if (isset($step['body_contains'])) {
            T::ok(strpos($r['body'], $step['body_contains']) !== false);
        }
        if (!empty($sc['max_ms_per_step'])) {
            // Bounded work, counted: the keyed hashes one request may cost, whatever it carries. (The other engines
            // put a time limit here; this one starts a process and opens its store for every request, and how long
            // that takes says more about the machine than about the engine.)
            T::ok($hmacs <= 64, "step {$i} computed {$hmacs} keyed hashes");
            // And a limit on the clock, for work that is no keyed hash: three times the limit of the other engines,
            // which is wide enough for a busy machine and narrow enough to notice a request that takes 200 ms.
            T::ok($ms < 3 * $sc['max_ms_per_step'], sprintf('step %d took %.0fms', $i, $ms));
        }
    }
    $st = ($perRequest ? $make() : $s)->stats();
    $want = $sc['stats'] ?? [];
    if (!empty($want['would_block_min'])) {
        T::ok($st['observe']['wouldBlock'] >= $want['would_block_min'], 'wouldBlock');
    }
    if (isset($want['blocked'])) {
        T::eq($st['blocked'], $want['blocked'], 'blocked');
    }
    if (!empty($want['protected_hits_min'])) {
        T::ok($st['protectedHits'] >= $want['protected_hits_min'], 'protectedHits');
    }
    if (isset($want['test_requests'])) {
        T::eq($st['testRequests'], $want['test_requests'], 'testRequests');
    }
    if (!empty($want['scanner_ua_min'])) {
        T::ok($st['scannerUa'] >= $want['scanner_ua_min'], 'scannerUa');
    }
    if (isset($want['canary_seen'])) {
        T::eq($st['canarySeen'], $want['canary_seen'], 'canarySeen');
    }
}

test('shared vectors: canonical e-mail', static function () {
    foreach (vectors('vectors')['canonical_email'] as $c) {
        T::eq(Shield::canonicalEmail($c['in']), $c['out'], $c['in']);
        T::eq(Shield::emailHash($c['in']), $c['sha256'], "hash of {$c['in']}");
    }
});

test('shared vectors: canonical e-mail without ext-intl (built-in width folding)', static function () {
    $fold = new ReflectionMethod(Shield::class, 'foldWidth');
    if (PHP_VERSION_ID < 80100) {
        $fold->setAccessible(true); // no effect since 8.1, deprecated since 8.5
    }
    foreach (vectors('vectors')['canonical_email'] as $c) {
        // What canonicalEmail() does when Normalizer is missing: fold first, then the same steps.
        T::eq(Shield::canonicalEmail($fold->invoke(null, $c['in'])), $c['out'], $c['in']);
    }
});

test('shared vectors: over-broad server rules are recognised', static function () {
    foreach (vectors('vectors')['rules_too_broad'] as $c) {
        T::eq(Shield::ruleIsTooBroad($c['kind'], $c['value']), $c['broad'], "{$c['kind']}:{$c['value']}");
    }
});

test('shared vectors: client address trust boundary', static function () {
    foreach (vectors('vectors')['client_ip'] as $c) {
        $who = (new Shield(mk_opts($c['config'])))->resolveClient($c['peer'], $c['headers']);
        T::eq($who, ['ip' => $c['ip'], 'scope' => $c['scope']], $c['name']);
    }
});

foreach (vectors('vectors')['scenarios'] as $sc) {
    test("shared scenario [one engine]: {$sc['name']}", static function () use ($sc) {
        run_scenario($sc, static function () {
            return new MemoryStore();
        }, false);
    });
    test("shared scenario [new engine per request, file store]: {$sc['name']}", static function () use ($sc) {
        $dir = tmp_dir('vec');
        try {
            run_scenario($sc, static function () use ($dir) {
                return new FileStore($dir . '/state');
            }, true);
        } finally {
            rm_rf($dir);
        }
    });
}

test('shared vectors: seeded canaries and decoy bodies are byte-identical in every engine', static function () {
    $sv = vectors('vectors')['seeded'];
    $s = new Shield(mk_opts([], ['seed' => $sv['seed']]));
    T::eq($s->prefix(), $sv['prefix']);
    foreach ($sv['cases'] as $c) {
        // Each case is a request of its own: addresses of one IPv6 /64 share a quarantine, so one engine and one store
        // for all of them would answer the second request of a /64 with the refusal and not with the decoy.
        $d = (new Shield(mk_opts([], ['seed' => $sv['seed']])))->decideRequest(['path' => $c['path'], 'clientIp' => $c['ip']]);
        T::eq(hash('sha256', $d->body), $c['body_sha256'], $c['path']);
        T::eq($d->contentType, $c['content_type']);
        T::eq($d->headers['ETag'], $c['etag']);
        T::eq($d->headers['Last-Modified'], $c['last_modified']);
    }
    T::eq($s->mintCanary('203.0.113.10', 'env'), $sv['mint_env_203_0_113_10']);
});

test('shared vectors: what a reported path looks like', static function () {
    foreach (vectors('vectors')['shape_path'] as $c) {
        T::eq(Shield::shapePath($c['in'], ($c['words'] ?? true) !== false), $c['out'], $c['in']);
    }
});

test('shared vectors: one client finds the same made-up server behind every decoy', static function () {
    $sv = vectors('vectors')['seeded'];
    $oc = $sv['one_client'];
    // observe: the client is not refused after its first decoy, so it can read them all
    $mk = static function () use ($sv) {
        return new Shield(mk_opts(['mode' => 'observe'], ['seed' => $sv['seed']]));
    };
    $s = $mk();
    $get = static function (string $path, ?string $ip = null, ?Shield $sh = null) use ($s, $oc) {
        return ($sh ?? $s)->decideRequest(['path' => $path, 'clientIp' => $ip ?? $oc['ip']]);
    };
    foreach ($oc['files'] as $f) {
        $d = $get($f['path']);
        foreach ($f['texts'] as $t) {
            T::ok(strpos($d->body, $t) !== false, "{$f['path']}: {$t}");
        }
        T::eq(hash('sha256', $d->body), $f['body_sha256'], $f['path']);
        T::eq($d->headers['ETag'], $f['etag']);
        T::eq($d->headers['Last-Modified'], $f['last_modified']);
        // the same file again, and from another server of the installation: the same bytes and validators
        foreach ([$get($f['path']), $get($f['path'], null, $mk())] as $again) {
            T::eq([$again->body, $again->headers], [$d->body, $d->headers], $f['path']);
        }
        T::eq(hexdec(explode('-', trim($d->headers['ETag'], '"'))[0]), strlen($d->body), 'the validator names the size of the body');
    }
    foreach ($oc['same_body'] as $group) {
        $first = $get($group[0]);
        foreach ($group as $p) {
            T::eq([$get($p)->body, $get($p)->headers['ETag']], [$first->body, $first->headers['ETag']], $p);
        }
    }
    foreach ($oc['same_date'] as $p) {
        T::eq($get($p)->headers['Last-Modified'], $get($oc['same_date'][0])->headers['Last-Modified'], 'the files of a clone carry one date');
    }
    $other = $get('/.env', '198.51.100.45')->body;
    T::ok($other !== $get('/.env')->body, 'another client gets other secrets');
    foreach (array_slice($oc['files'][0]['texts'], 1) as $t) {
        T::ok(strpos($other, $t) !== false, 'and the same server');
    }
    foreach (['/.env', '/wp-config.php', '/.aws/credentials'] as $p) {
        preg_match_all(TOKEN_RX, $get($p)->body, $m);
        T::eq(count(array_unique($m[0])), count($m[0]), "{$p}: no secret stands twice");
    }
});

test('shared vectors: a planted canary is the same value in every engine and says which one it is', static function () {
    $sv = vectors('vectors')['seeded'];
    $s = new Shield(mk_opts([], ['seed' => $sv['seed']]));
    $other = new Shield(mk_opts([], ['seed' => 'another-installation-seed-000000']));
    foreach ($sv['planted'] as $c) {
        T::eq($s->plantCanary($c['label'], $c['kind']), $c['value']);
        T::eq($s->verifyCanary($c['value']), true);
        T::eq($s->isDecoyCredential($c['value']), true);
        T::eq($other->isDecoyCredential($c['value']), false);
    }
    foreach (array_merge($sv['planted_refused'], [[null, 'key'], [7, 'key'], ['ok', null]]) as [$label, $kind]) {
        $threw = false;
        try {
            $s->plantCanary($label, $kind);
        } catch (\InvalidArgumentException $e) {
            $threw = true;
        }
        T::ok($threw, json_encode([$label, $kind]));
    }
    T::eq($s->plantCanary('crm-admin'), $sv['planted'][0]['value'], 'an API key is the default kind');
});

test('one snapshot: the data files are the text the other engines embed, and the one the vectors were made from', static function () {
    $literal = static function (string $file, string $rx) {
        preg_match($rx, (string) file_get_contents(repo_file($file)), $m);
        $line = $m[0];
        return json_decode(substr($line, strpos($line, '"'), strrpos($line, '"') - strpos($line, '"') + 1));
    };
    $V = vectors('crawler_vectors');
    $node = $literal('node/redme-shield.mjs', '/^const CRAWLER_SPEC = JSON\.parse\(.*\);$/m');
    T::eq(Crawlers::specText(), $node, 'php/data/crawlers.json is the snapshot embedded in the Node.js engine');
    T::eq(hash('sha256', Crawlers::specText()), $V['spec_sha256']);
    T::eq(Crawlers::snapshot(), $V['date']);
    T::eq(array_column(Crawlers::operators(), 'id'), $V['operators']);
    foreach (Crawlers::operators() as $o) {
        if ($o['url'] !== null) {
            T::ok(strncmp($o['url'], 'https://', 8) === 0);
        }
    }
    $decoys = $literal('node/redme-shield.mjs', '/^const DECOY_SPEC = JSON\.parse\(.*\);$/m');
    T::eq((string) file_get_contents(repo_file('php/data/decoys.json')), $decoys, 'php/data/decoys.json is the decoy table embedded in the Node.js engine');
    $paths = json_decode($decoys, true)['paths'];
    ksort($paths);
    $mine = Shield::decoyPaths();
    ksort($mine);
    T::eq($mine, $paths, 'data/decoy_paths.php matches data/decoys.json');
    T::eq(count($mine), 33);
});

test('shared vectors: which operator an address belongs to', static function () {
    $s = new Shield(mk_opts([]));
    $yes = 0;
    $no = 0;
    foreach (vectors('crawler_vectors')['lookup'] as $c) {
        T::eq($s->crawlerOf($c['ip']), $c['want'], $c['ip']);
        $c['want'] !== '' ? $yes++ : $no++;
    }
    T::ok($yes > 100 && $no > 50);
});

test('every operator: a request from its range is not deceived, refused or quarantined, and is reported', static function () {
    foreach (vectors('crawler_vectors')['sample'] as $id => $ip) {
        $events = [];
        $s = new Shield(mk_opts([], ['onEvent' => static function ($e) use (&$events) {
            $events[] = $e;
        }]));
        $hit = static function (string $p, array $h = []) use ($s, $ip) {
            $d = $s->decideRequest(['path' => $p, 'clientIp' => $ip, 'headers' => ['host' => 'app.example.com'] + $h]);
            return $d ? $d->status : 'pass';
        };
        T::eq($hit('/.env', ['user-agent' => 'anything']), 'pass', $id);
        T::eq($hit('/api/orders'), 'pass', $id);
        T::eq($s->blocked(['ip' => $ip]), false);
        $st = $s->stats();
        T::eq($st['deceived'], 0);
        T::eq($st['crawlers']['passed'], 1);
        T::eq($st['crawlers']['byCrawler'], [$id => 1]);
        $pass = array_values(array_filter($events, static function ($e) {
            return $e['type'] === 'crawler_pass';
        }));
        T::eq(count($pass), 1);
        T::eq($pass[0]['crawler'], $id);
        T::eq($pass[0]['rule'], 'decoy');
    }
});

test('a crawler User-Agent from an address outside every range is an ordinary client', static function () {
    $s = new Shield(mk_opts([]));
    $ua = ['user-agent' => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'];
    T::eq($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.9', 'headers' => $ua])->status, 200);
    T::eq($s->decideRequest(['path' => '/', 'clientIp' => '203.0.113.9', 'headers' => $ua])->status, 403);
});

function dns_resolver(array $ptr, array $fwd): array
{
    return [
        'reverse' => static function ($ip) use ($ptr) {
            if (!isset($ptr[$ip])) {
                throw new RuntimeException('ENOTFOUND');
            }
            return $ptr[$ip];
        },
        'resolve' => static function ($host) use ($fwd) {
            if (!isset($fwd[$host])) {
                throw new RuntimeException('ENOTFOUND');
            }
            return $fwd[$host];
        },
    ];
}

test('DNS: the host-name rules of the built-in operators (shared vectors, forward confirmed each time)', static function () {
    $P = vectors('crawler_policy');
    $ptr = [];
    $fwd = [];
    foreach ($P['hosts'] as $i => $c) {
        $ip = '198.51.100.' . (100 + $i);
        $ptr[$ip] = [$c['host'] . '.'];
        $fwd[$c['host']] = [$ip];
    }
    $s = new Shield(mk_opts([], ['crawlerDns' => true, 'crawlerDnsResolver' => dns_resolver($ptr, $fwd)]));
    foreach ($P['hosts'] as $i => $c) {
        T::eq($s->verifyCrawler('198.51.100.' . (100 + $i)), $c['id'], $c['host']);
    }
});

test('DNS: allowCrawlerDomains takes a name only if it is yours to vouch for, and says so when it refuses', static function () {
    foreach (vectors('crawler_policy')['domains'] as $c) {
        $warnings = [];
        $s = new Shield(mk_opts([], ['allowCrawlerDomains' => [$c['in']], 'onEvent' => static function ($e) use (&$warnings) {
            if ($e['type'] === 'log' && $e['code'] === 'crawler_domain_refused') {
                $warnings[] = $e;
            }
        }]));
        $st = $s->stats()['crawlers']['dns'];
        if ($c['ok']) {
            T::eq($st['enabled'], true, $c['in']);
            T::ok(in_array($c['suffix'], $st['suffixes'], true), "{$c['in']} -> {$c['suffix']}");
            T::eq($st['refused'], [], $c['in']);
            T::eq(count($warnings), 0, $c['in']);
        } else {
            T::eq($st['enabled'], false, "{$c['in']}: naming only refused domains does not switch the lookups on");
            T::eq(count($warnings), 1, $c['in']);
            T::ok(strpos($warnings[0]['message'], $c['why']) !== false, "{$c['in']}: {$warnings[0]['message']}");
            T::ok(strncmp($warnings[0]['message'], 'Configuration error in allowCrawlerDomains: ignored "', 53) === 0);
            $forced = (new Shield(mk_opts([], ['crawlerDns' => true, 'allowCrawlerDomains' => [$c['in']]])))->stats()['crawlers']['dns'];
            T::eq($forced['enabled'], true);
            T::eq(count($forced['refused']), 1, $c['in']);
            T::ok(strpos($forced['refused'][0], $c['why']) !== false, $c['in']);
        }
    }
    $mixed = (new Shield(mk_opts([], ['allowCrawlerDomains' => ['compute-1.amazonaws.com', 'example-bot.com', 'co.uk']])))->stats()['crawlers']['dns'];
    T::eq($mixed['enabled'], true);
    T::eq(count($mixed['refused']), 2);
    T::ok(in_array('example-bot.com', $mixed['suffixes'], true) && !in_array('co.uk', $mixed['suffixes'], true));
    $sfx = (new Shield(mk_opts([], ['crawlerDns' => true])))->stats()['crawlers']['dns']['suffixes'];
    T::ok(in_array('google-proxy-*.google.com', $sfx, true) && in_array('rate-limited-proxy-*.google.com', $sfx, true) && in_array('googlebot.com', $sfx, true) && !in_array('google.com', $sfx, true) && in_array('web.naver.com', $sfx, true));
});

test('address spellings: a zone identifier exists only on IPv6', static function () {
    $s = new Shield(mk_opts([]));
    foreach (vectors('crawler_policy')['ips'] as $c) {
        T::eq($s->crawlerOf($c['ip']), $c['id'], $c['ip']);
    }
});
