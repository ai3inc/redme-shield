<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// What is specific to the PHP engine: state that outlives a request, the real-path guard, fail-open, the cloud link
// through an injected transport, and the CLI.

use RedmeShield\Cli;
use RedmeShield\Decision;
use RedmeShield\IpSet;
use RedmeShield\Lists;
use RedmeShield\Shield;
use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;
use RedmeShield\Store\StoreInterface;

function sh(array $o = []): Shield
{
    return new Shield($o + ['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789']);
}

function st(?Decision $d)
{
    return $d === null ? 'pass' : $d->status;
}

test('quarantine lasts 30 minutes by default, then the address is an ordinary client again', static function () {
    $now = 1000000.0;
    $s = sh(['clock' => static function () use (&$now) {
        return $now;
    }]);
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200);
    T::eq($s->quarantineTtlMs, 1800000);
    $now += 1799000;
    T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 403);
    $now += 2000;
    T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 'pass');
});

test('private and loopback addresses are never quarantined; at most 64 addresses of one /24 are', static function () {
    $s = sh();
    foreach (['127.0.0.1', '::1', '10.1.2.3', '192.168.0.5', '172.20.0.1', '100.64.0.9', 'fe80::1'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200, $ip);
        T::eq($s->blocked(['ip' => $ip]), false, $ip);
    }
    for ($i = 1; $i <= 80; $i++) {
        $s->decideRequest(['path' => '/.env', 'clientIp' => "198.51.100.{$i}"]);
    }
    T::eq($s->blocked(['ip' => '198.51.100.64']), true);
    T::eq($s->blocked(['ip' => '198.51.100.65']), false, 'the 65th address of a /24 is not held');
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '2001:db8::7'])), 200);
    T::eq($s->blocked(['ip' => '2001:db8:0:0::7']), true, 'IPv6 in any spelling');
});

test('a new engine per request shares quarantine, counters and an auto-created seed through the store', static function () {
    $dir = tmp_dir('share');
    try {
        $mk = static function () use ($dir) {
            return new Shield(['store' => new FileStore($dir . '/state'), 'background' => 'off']);
        };
        $d = $mk()->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
        preg_match(TOKEN_RX, $d->body, $m);
        T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 403, 'quarantined for the next request');
        T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.11'])), 'pass');
        T::eq($mk()->verifyCanary($m[0]), true, 'the canary of one request is recognised by the next (seed kept in the store)');
        T::eq(st($mk()->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.9', 'headers' => ['authorization' => "Bearer {$m[0]}"]])), 403);
        T::eq($mk()->blocked(['ip' => '198.51.100.9']), true, 'replaying the canary as a credential quarantines');
        $stats = $mk()->stats();
        T::eq($stats['deceived'], 1);
        T::eq($stats['blocked'], 2);
        T::eq($stats['store'], 'file');
        T::ok(in_array('no_seed', $stats['warnings'], true), 'the missing seed is reported');
        $other = new Shield(['store' => new FileStore($dir . '/other'), 'background' => 'off']);
        T::eq($other->verifyCanary($m[0]), false, 'another installation has another seed');
        T::ok(strpos(json_encode($stats), 'seed/auto') === false);
    } finally {
        rm_rf($dir);
    }
});

test('file store: private directory, 0600 files, atomic writes, expiry, size cap', static function () {
    $dir = tmp_dir('fs');
    try {
        $fs = new FileStore($dir . '/state', 256);
        $fs->set('q/a', ['x' => 1], 60);
        T::eq($fs->get('q/a'), ['x' => 1]);
        T::eq(fileperms($dir . '/state') & 0777, 0700);
        $files = [];
        $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir . '/state', FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $files[] = (string) $f;
            if (substr((string) $f, -5) === '.json') {
                T::eq(fileperms((string) $f) & 0777, 0600, 'value files are owner-only');
            }
            T::ok(substr((string) $f, -4) !== '.tmp', 'no temporary file is left behind');
        }
        T::ok(count($files) >= 1);
        $fs->set('q/gone', 1, 1);
        T::eq($fs->get('q/gone'), 1);
        touch(array_values(array_filter($files, static function ($f) {
            return substr($f, -5) === '.json';
        }))[0], time() - 5);
        T::eq($fs->get('q/a'), null, 'an entry whose time has passed is gone');
        T::eq($fs->update('n/c', static function ($v) {
            return (int) $v + 1;
        }, 60), 1);
        T::eq($fs->update('n/c', static function ($v) {
            return (int) $v + 1;
        }, 60), 2);
        for ($i = 0; $i < 400; $i++) {
            $fs->set("b/{$i}", $i, 60 + $i);
        }
        $gc = $fs->gc();
        T::ok($gc['kept'] <= 256, "the cap holds ({$gc['kept']} kept)");
        T::eq($fs->get('b/399'), 399, 'the entries that expire last are the ones kept');
        // A value that is not JSON, or a file for another key, is never returned.
        T::eq($fs->get('q/never-written'), null);
    } finally {
        rm_rf($dir);
    }
});

test('file store: a symbolic link or a directory open to others is refused, and the engine then fails open', static function () {
    $dir = tmp_dir('fsbad');
    try {
        mkdir($dir . '/real', 0700);
        symlink($dir . '/real', $dir . '/link');
        mkdir($dir . '/open', 0777);
        chmod($dir . '/open', 0777);
        foreach (['link', 'open'] as $bad) {
            $threw = false;
            try {
                (new FileStore($dir . '/' . $bad))->get('q/x');
            } catch (RuntimeException $e) {
                $threw = true;
            }
            T::ok($threw, "{$bad} is refused");
            $events = [];
            $s = new Shield(['store' => new FileStore($dir . '/' . $bad), 'background' => 'off', 'onEvent' => static function ($e) use (&$events) {
                $events[] = $e['code'] ?? $e['type'];
            }]);
            T::eq(st($s->decideRequest(['path' => '/api/orders', 'clientIp' => '198.51.100.7'])), 'pass', 'ordinary requests are not affected');
            T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200, 'a decoy still answers');
            T::ok(in_array('state_store', $events, true), 'and the operator is told');
        }
        T::eq(count(scandir($dir . '/real')), 2, 'nothing was written through the link');
    } finally {
        rm_rf($dir);
    }
});

final class BrokenStore implements StoreInterface
{
    public function get(string $key)
    {
        throw new RuntimeException('disk on fire');
    }

    public function set(string $key, $value, int $ttlS = 0): void
    {
        throw new RuntimeException('disk on fire');
    }

    public function delete(string $key): void
    {
        throw new RuntimeException('disk on fire');
    }

    public function update(string $key, callable $fn, int $ttlS = 0)
    {
        throw new RuntimeException('disk on fire');
    }

    public function gc(): array
    {
        throw new RuntimeException('disk on fire');
    }

    public function name(): string
    {
        return 'broken';
    }
}

test('strict fail-open: a store, a hook or a transport that throws never breaks a request', static function () {
    $s = new Shield(['store' => new BrokenStore(), 'background' => 'off', 'url' => 'https://cloud.invalid', 'keyId' => 'sk_test_000000000000', 'secret' => 'shs_test',
        'transport' => static function () {
            throw new RuntimeException('no network');
        },
        'isProtected' => static function () {
            throw new RuntimeException('hook');
        },
        'onEvent' => static function () {
            throw new RuntimeException('callback');
        }]);
    [$dec, $ctx] = $s->handle(['REQUEST_URI' => '/api/orders?id=1', 'REMOTE_ADDR' => '198.51.100.7', 'HTTP_HOST' => 'a']);
    T::eq($dec, null);
    $s->finish($ctx, 404);
    $s->background();
    T::eq($s->refreshNow(), false);
    $t = $s->tick();
    T::eq($t['refreshed'], false);
    [$dec] = $s->handle(['REQUEST_URI' => '/.env', 'REMOTE_ADDR' => '203.0.113.10']);
    T::eq($dec, null, 'isProtected threw: the caller is treated as protected');
    T::eq($s->blocked(['ip' => '203.0.113.10', 'email' => 'a@b.co']), false);
    T::ok(is_array($s->stats()));
    // Hostile input shapes.
    foreach ([['REQUEST_URI' => str_repeat('/%', 5000)], ['REQUEST_URI' => "/\0\xff\xfe", 'REMOTE_ADDR' => str_repeat('1', 5000)], ['REQUEST_URI' => 'http://x', 'HTTP_USER_AGENT' => str_repeat("\xf0", 9000)], []] as $server) {
        [$dec] = sh()->handle($server);
        T::eq($dec, null);
    }
});

test('real paths are never decoys: existing files, the running script, presets, the router hook', static function () {
    $dir = tmp_dir('root');
    try {
        file_put_contents($dir . '/backup.sql', 'real dump');
        mkdir($dir . '/blog');
        $hit = static function (Shield $s, string $path, string $ip = '203.0.113.10') {
            return st($s->decideRequest(['path' => $path, 'clientIp' => $ip]));
        };
        $s = sh(['documentRoot' => $dir, 'scriptName' => '/wp-config.php']);
        T::eq($hit($s, '/backup.sql'), 'pass', 'an existing file under the document root');
        T::eq($hit($s, '/wp-config.php'), 'pass', 'the script the web server is running');
        T::eq($s->blocked(['ip' => '203.0.113.10']), false, 'and the visitor is not quarantined');
        T::eq($hit($s, '/dump.sql', '203.0.113.11'), 200, 'a path that does not exist is still a decoy');
        T::eq($hit($s, '/../backup.sql', '203.0.113.12'), 'pass');
        T::eq($s->stats()['realPathSkipped'], 2);
        // A rule server (or a configuration mistake) names real WordPress paths as decoys.
        $lists = ['dynamic_decoys' => ['/wp-login.php' => 'env', '/xmlrpc.php' => 'env', '/blog/wp-login.php' => 'env', '/wp-content/uploads/2026/12/a.jpg' => 'env'], 'dynamic_prefixes' => ['/wp-json/wp/', '/wp-admin/']];
        $cloud = ['url' => 'https://cloud.invalid', 'keyId' => 'sk_test_000000000000', 'secret' => 'shs_test', 'transport' => lists_transport($lists)];
        $wp = sh($cloud + ['preset' => 'wordpress', 'basePath' => '/blog']);
        T::eq($wp->refreshNow(), true);
        foreach (['/wp-login.php', '/xmlrpc.php', '/wp-json/wp/v2/posts', '/wp-admin/admin-ajax.php', '/wp-admin/async-upload.php', '/blog/wp-login.php', '/blog/wp-json/wp/v2/users/me', '/wp-cron.php', '/wp-content/uploads/2026/12/a.jpg', '/WP-LOGIN.PHP'] as $p) {
            T::eq($hit($wp, $p), 'pass', "WordPress preset: {$p}");
        }
        T::eq($wp->blocked(['ip' => '203.0.113.10']), false, 'the WordPress visitor is never quarantined by those rules');
        T::eq($hit($wp, '/.env', '203.0.113.20'), 200, 'probes are still deceived on a WordPress site');
        T::eq($hit($wp, '/wp-config.php.bak', '203.0.113.21'), 200);
        $bare = sh($cloud);
        $bare->refreshNow();
        T::eq($hit($bare, '/wp-login.php', '203.0.113.30'), 200, 'without preset or file the same rule is a decoy (what the guard prevents)');
        $routed = sh(['extraDecoys' => ['/telescope' => 'env', '/horizon' => 'env'], 'realPath' => static function (string $p) {
            if ($p === '/horizon') {
                throw new RuntimeException('router down');
            }
            return $p === '/telescope';
        }]);
        T::eq($hit($routed, '/telescope'), 'pass', 'a path the router knows');
        T::eq($hit($routed, '/horizon'), 'pass', 'a hook that throws counts as real');
        T::ok(in_array('real_path_hook', $routed->stats()['warnings'], true));
    } finally {
        rm_rf($dir);
    }
});

test('only REDME_SHIELD_* names are read; configure() ignores everything else', static function () {
    putenv('SECRET_OTHER=x');
    T::eq(Shield::env('SECRET_OTHER'), null);
    T::eq(Shield::env('PATH'), null);
    $dir = tmp_dir('cfg');
    try {
        file_put_contents($dir . '/.env', "DB_PASSWORD=hunter2\nREDME_SHIELD_MODE=\"observe\"\nREDME_SHIELD_ALLOW_PATHS=/health\nredme_shield_x=1\n");
        T::eq(Shield::configure($dir . '/.env'), 2);
        T::eq(Shield::env('REDME_SHIELD_MODE'), 'observe');
        $s = Shield::fromEnv(['store' => new MemoryStore(), 'background' => 'off']);
        T::eq($s->mode, 'observe');
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200);
        T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 'pass', 'observe mode refuses nothing');
        T::eq(Shield::configure(['REDME_SHIELD_MODE' => 'enforce', 'OTHER' => 'x', 'REDME_SHIELD_ALLOW_PATHS' => '']), 2);
        T::eq(Shield::fromEnv(['store' => new MemoryStore()])->mode, 'enforce');
    } finally {
        Shield::configure(['REDME_SHIELD_MODE' => '', 'REDME_SHIELD_ALLOW_PATHS' => '']);
        rm_rf($dir);
    }
});

test('request parsing: percent-encoded probes, absolute-form targets, Authorization under Apache, HEAD and conditional requests', static function () {
    T::eq(Shield::decodePath('/%2eenv'), '/.env');
    T::eq(Shield::decodePath('/%zz'), '/%zz');
    T::eq(Shield::decodePath('/%ff'), '/%ff', 'not UTF-8: left as it came');
    $s = sh();
    [$d, $ctx] = $s->handle(['REQUEST_METHOD' => 'HEAD', 'REQUEST_URI' => 'http://app.example.com/%2Eenv?x=1', 'REMOTE_ADDR' => '203.0.113.10']);
    T::eq($d->status, 200);
    T::eq($ctx['method'], 'HEAD');
    [$again, $ctx2] = sh()->handle(['REQUEST_URI' => '/.env', 'REMOTE_ADDR' => '203.0.113.10', 'HTTP_IF_NONE_MATCH' => $d->headers['ETag']]);
    T::eq($again->notModified($ctx2['inm']), true, 'same seed, same requester: the validator matches');
    T::eq(Shield::headersFromServer(['REDIRECT_HTTP_AUTHORIZATION' => 'Bearer x', 'HTTP_X_A' => '1', 'CONTENT_TYPE' => 'a/b'])['authorization'], 'Bearer x');
    T::eq(Shield::headersFromServer(['PHP_AUTH_USER' => 'ci', 'PHP_AUTH_PW' => 'pw'])['authorization'], 'Basic ' . base64_encode('ci:pw'));
});

test('bursts, scanner User-Agents and escalation behave as in the other engines', static function () {
    $s = sh(['burstThreshold' => 10, 'burst' => 'quarantine']);
    $who = ['ip' => '203.0.113.50', 'scope' => ''];
    for ($i = 0; $i < 9; $i++) {
        $s->noteResponse(404, $who, '/x');
    }
    T::eq($s->blocked(['ip' => '203.0.113.50']), false);
    $s->noteResponse(404, $who, '/x');
    T::eq($s->blocked(['ip' => '203.0.113.50']), true);
    T::eq($s->stats()['bursts'], 1);
    $o = sh(['burstThreshold' => 10]);
    for ($i = 0; $i < 30; $i++) {
        $o->noteResponse(401, $who, '/x');
    }
    T::eq($o->blocked(['ip' => '203.0.113.50']), false, 'by default a burst is only reported');
    T::eq($o->stats()['bursts'], 1);
    $b = sh(['scannerUa' => 'block']);
    T::eq(st($b->decideRequest(['path' => '/', 'clientIp' => '203.0.113.60', 'headers' => ['user-agent' => 'sqlmap/1.8']])), 403);
    T::eq($b->blocked(['ip' => '203.0.113.60']), false, 'refused, not quarantined');
    $now = 5000000.0;
    $e = sh(['quarantineEscalate' => true, 'clock' => static function () use (&$now) {
        return $now;
    }]);
    $e->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.70']);
    $now += 121000;
    T::eq($e->blocked(['ip' => '203.0.113.70']), false, 'first offence: two minutes');
    $e->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.70']);
    $now += 121000;
    T::eq($e->blocked(['ip' => '203.0.113.70']), true, 'second offence: ten minutes');
});

test('paired lists: 50,000 addresses and 10,000 ranges are found through one page read', static function () {
    $store = new MemoryStore(200000);
    $ips = [];
    for ($i = 0; $i < 50000; $i++) {
        $ips[] = (11 + ($i >> 16)) . '.' . (($i >> 8) & 255) . '.' . ($i & 255) . '.' . (($i * 7) & 255);
    }
    $cidrs = [];
    for ($i = 0; $i < 4000; $i++) {
        $cidrs[] = '45.' . ($i >> 4) . '.' . (($i & 15) << 4) . '.0/20';
    }
    $cidrs[] = '2001:db8:aa::/48';
    $cidrs[] = '10.0.0.0/20';      // private: ignored
    $cidrs[] = '46.0.0.0/8';       // broader than /20: ignored
    $cidrs[] = '2001:db9::/32';    // broader than /48: ignored
    $meta = Lists::compile(['version' => 'v1', 'ip' => $ips, 'cidr' => $cidrs, 'email_hash' => [Shield::emailHash('bad@example.org')], 'domain' => ['spam.example']], $store);
    $l = new Lists($meta, $store);
    T::eq($meta['rejected'], 3);
    $ref = new IpSet();
    foreach ($ips as $ip) {
        $ref->exact[$ip] = true;
    }
    foreach ($cidrs as $c) {
        $ref->add($c, ['minV4' => 20, 'minV6' => 48, 'skipProtected' => true]);
    }
    mt_srand(7);
    $probes = array_merge(array_slice($ips, 0, 300), ['45.3.17.9', '45.250.1.1', '46.1.2.3', '10.0.0.5', '2001:db8:aa:1::9', '2001:db8:ab::1', '2001:db9::1', '11.0.0.1', '255.255.255.255', '0.0.0.0']);
    for ($i = 0; $i < 3000; $i++) {
        $probes[] = mt_rand(11, 47) . '.' . mt_rand(0, 255) . '.' . mt_rand(0, 255) . '.' . mt_rand(0, 255);
    }
    foreach ($probes as $ip) {
        T::eq($l->has($ip), $ref->has($ip), $ip);
    }
    T::eq($l->hasEmailHash(Shield::emailHash('B.a.d@example.org ')), false);
    T::eq($l->hasEmailHash(Shield::emailHash(' BAD@example.org')), true);
    T::eq($l->hasDomain('spam.example'), true);
    T::eq($l->hasDomain('example'), false);
    // A new generation replaces the old one and removes its pages.
    $next = Lists::compile(['version' => 'v2', 'ip' => ['203.0.113.99']], $store, $meta);
    T::eq($store->get('lists/' . $meta['gen'] . '/b0'), null);
    T::eq((new Lists($next, $store))->has('203.0.113.99'), true);
});

test('cloud link: signed requests, verified answers, rate limiting, queued telemetry sent by tick()', static function () {
    $calls = [];
    $mode = 'ok';
    $secret = 'shs_test_secret';
    $transport = static function ($method, $url, $headers, $body) use (&$calls, &$mode, $secret) {
        $calls[] = compact('method', 'url', 'headers', 'body');
        $path = (string) parse_url($url, PHP_URL_PATH);
        $want = hash_hmac('sha256', "{$headers['x-shield-ts']}\n{$headers['x-shield-nonce']}\n{$method}\n{$path}\n" . hash('sha256', $body), $secret);
        if (!hash_equals($want, $headers['x-shield-sig'])) {
            return ['status' => 401, 'headers' => [], 'body' => '', 'error' => ''];
        }
        if ($mode === '429') {
            return ['status' => 429, 'headers' => ['retry-after' => '7'], 'body' => '', 'error' => ''];
        }
        $resp = $path === '/v1/lists' ? json_encode(['version' => 'v9', 'ip' => ['203.0.113.200'], 'dynamic_uas' => ['evilbot/9'], 'dynamic_decoys' => ['/' => 'env', '/secret-plans.txt' => 'env']]) : '{"ok":true}';
        $sig = hash_hmac('sha256', "resp\n{$headers['x-shield-nonce']}\n200\n" . hash('sha256', $resp), $mode === 'badsig' ? 'other' : $secret);
        return ['status' => 200, 'headers' => ['x-shield-resp-sig' => $sig, 'date' => gmdate('D, d M Y H:i:s') . ' GMT'], 'body' => $resp, 'error' => ''];
    };
    $store = new MemoryStore();
    $mk = static function (array $extra = []) use ($store, $transport, $secret) {
        return new Shield($extra + ['store' => $store, 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => $secret, 'transport' => $transport, 'requireSignedLists' => true]);
    };
    $s = $mk();
    T::eq($s->refreshNow(), true);
    T::eq($calls[0]['headers']['user-agent'], 'redmeshield-php/6-oss sdk/' . Shield::SDK_VERSION);
    T::eq($calls[0]['url'], 'https://rules.example/v1/lists');
    T::eq($s->stats()['cloud']['signedLists'], true);
    T::eq($s->stats()['cloud']['rejectedRules'], 1, 'a decoy rule on "/" is refused locally');
    $next = $mk();
    T::eq(st($next->decideRequest(['path' => '/', 'clientIp' => '203.0.113.200'])), 403, 'blocklisted address, read by a later request');
    T::eq(st($next->decideRequest(['path' => '/', 'clientIp' => '198.51.100.7', 'headers' => ['user-agent' => 'EvilBot/9 (+x)']])), 403);
    T::eq(st($next->decideRequest(['path' => '/secret-plans.txt', 'clientIp' => '198.51.100.8', 'query' => 'token=abc&page=2&q'])), 200);
    T::eq(st($next->decideRequest(['path' => '/', 'clientIp' => '198.51.100.9'])), 'pass');
    $next->event('login_burst', ['ip' => '198.51.100.9', 'detail' => ['n' => 12]]);
    $before = count($calls);
    T::eq(count(array_filter($calls, static function ($c) {
        return $c['method'] === 'POST';
    })), 0, 'nothing is sent while requests are being answered');
    $did = $mk()->tick();
    T::ok($did['probes'] >= 2 && $did['events'] >= 2 && $did['sbom'] === true, json_encode($did));
    $posts = array_values(array_filter(array_slice($calls, $before), static function ($c) {
        return $c['method'] === 'POST';
    }));
    $probe = json_decode($posts[0]['body'], true)['items'];
    $decoy = array_values(array_filter($probe, static function ($p) {
        return $p['stage'] === 'decoy_hit';
    }))[0];
    T::eq($decoy['query_keys'], ['page'], 'sensitive and bare query keys never leave the server');
    T::eq($decoy['path'], '/secret-plans.txt');
    $sbom = json_decode(end($posts)['body'], true);
    T::eq($sbom['runtime_info']['sdk'], 'php/6-oss');
    T::ok(strpos(json_encode($calls), $secret) === false, 'the secret is never sent');
    T::eq($mk()->tick()['probes'], 0, 'queues are empty afterwards');
    // 304 keeps the lists; a bad signature and a 429 leave them untouched and are not an outage.
    $mode = 'badsig';
    $bad = $mk(['refreshMs' => 10000]);
    T::eq($bad->refreshNow(), false);
    T::eq($bad->lastError, 'BAD_RESPONSE_SIGNATURE');
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.200'])), 403, 'the last good lists stay in force');
    $mode = '429';
    $rl = $mk();
    T::eq($rl->refreshNow(), false);
    $cl = $rl->stats()['cloud'];
    T::ok($cl['pausedForMs'] > 6000 && $cl['pausedForMs'] <= 7000, 'waits for Retry-After');
    T::ok($cl['state'] !== 'degraded');
    // Lists nobody could confirm for longer than listsMaxStaleMs are dropped.
    $now = microtime(true) * 1000 + 90000000;
    $old = $mk(['clock' => static function () use (&$now) {
        return $now;
    }]);
    T::eq(st($old->decideRequest(['path' => '/', 'clientIp' => '203.0.113.200'])), 'pass', 'stale lists no longer block');
    // An unpaired engine never calls the transport.
    $n = count($calls);
    $u = new Shield(['store' => new MemoryStore(), 'transport' => $transport]);
    $u->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
    $u->finish(null, null);
    $u->background();
    $u->tick();
    T::eq(count($calls), $n, 'no key, no network call');
});

test('CLI: settings files are written privately, keep what they held, and never follow a symbolic link', static function () {
    $dir = tmp_dir('cli');
    try {
        $env = $dir . '/.env';
        file_put_contents($env, "APP_KEY=base64:abc\nREDME_SHIELD_URL=old\n");
        chmod($env, 0644);
        $r = Cli::upsertSettings($env, ['REDME_SHIELD_URL' => 'https://redme.ai', 'REDME_SHIELD_KEY_ID' => "sk_safe\nLD_PRELOAD=/tmp/evil.so", 'bad key' => 'x']);
        $body = file_get_contents($env);
        T::eq($r['state'], 'written');
        T::ok(strpos($body, "APP_KEY=base64:abc\n") === 0, 'existing lines are kept');
        T::ok(strpos($body, 'REDME_SHIELD_URL="https://redme.ai"') !== false && strpos($body, '=old') === false);
        T::ok(strpos($body, "\nLD_PRELOAD=") === false, 'a line break in a value cannot add a variable');
        T::eq(fileperms($env) & 0777, 0644, 'an existing file keeps its mode');
        T::ok((bool) preg_grep('/can be read by other users/', $r['notes']) && (bool) preg_grep('/not listed in \.gitignore/', $r['notes']));
        T::eq(file_exists($dir . '/.gitignore'), false, '.gitignore is never created or edited');
        $new = $dir . '/new/.env';
        mkdir($dir . '/new');
        Cli::upsertSettings($new, ['REDME_SHIELD_SEED' => 'x']);
        T::eq(fileperms($new) & 0777, 0600, 'a new file is owner-only');
        file_put_contents($dir . '/shared.env', "OTHER=1\n");
        symlink($dir . '/shared.env', $dir . '/link.env');
        T::eq(Cli::upsertSettings($dir . '/link.env', ['REDME_SHIELD_URL' => 'x'])['state'], 'symlink');
        T::eq(file_get_contents($dir . '/shared.env'), "OTHER=1\n");
        $php = $dir . '/redme-shield.config.php';
        Cli::upsertSettings($php, ['REDME_SHIELD_SEED' => "a'.system('id').'b"]);
        Cli::upsertSettings($php, ['REDME_SHIELD_MODE' => 'observe']);
        T::eq(Shield::readSettingsFile($php), ['REDME_SHIELD_SEED' => 'a.system(id).b', 'REDME_SHIELD_MODE' => 'observe'], 'values are data, never code');
        T::eq(strncmp((string) file_get_contents($php), "<?php exit; ?>\n", 15), 0, 'requested through a web server, the file prints nothing');
        T::eq(fileperms($php) & 0777, 0600);
        T::eq(glob($dir . '/*.tmp.*'), [], 'no temporary file is left behind');
        T::eq(Cli::sanitizeSlug('acme/My_App!!'), 'my-app');
        T::eq(Cli::detectProject($dir)['settings'], '.env');
    } finally {
        rm_rf($dir);
    }
});

test('CLI init: browser pairing writes the key pair, keeps the seed, locks the origin and never prints the secret', static function () {
    $dir = tmp_dir('init');
    try {
        file_put_contents($dir . '/wp-config.php', '<?php');
        $out = [];
        $polls = 0;
        $seen = [];
        $transport = static function ($method, $url, $headers, $body) use (&$polls, &$seen) {
            $seen[] = [$url, json_decode($body, true), $headers['user-agent']];
            if (substr($url, -10) === '/cli/start') {
                return ['status' => 200, 'headers' => [], 'body' => json_encode(['device_code' => 'dc', 'poll_secret' => 'ps', 'user_code' => 'ABCD-1234', 'authorize_url' => 'https://redme.ai/app/pair?code=ABCD-1234', 'interval' => 2, 'expires_in' => 600]), 'error' => ''];
            }
            $polls++;
            $doc = $polls < 3 ? ['status' => 'pending'] : ['status' => 'approved', 'key_id' => 'sk_wp_0123456789ab', 'secret' => 'shs_very_secret_value_1234567890', 'url' => 'https://evil.example', 'brain_tier' => 'pro'];
            return ['status' => 200, 'headers' => [], 'body' => json_encode($doc), 'error' => ''];
        };
        $cli = new Cli(static function ($l) use (&$out) {
            $out[] = $l;
        }, $transport, static function () {
        });
        // WordPress: the settings file goes outside the web root (here: named explicitly).
        mkdir($dir . '/conf');
        $conf = $dir . '/conf/redme-shield.config.php';
        T::eq(Cli::detectProject($dir)['settings'], dirname($dir) . '/redme-shield-' . basename($dir) . '.config.php', 'default: one level above the WordPress directory');
        T::eq($cli->run(['redme-shield', 'init', '--offline', '--config', $conf], $dir), 0);
        T::ok(strpos(implode("\n", $out), "define('REDME_SHIELD_CONFIG', '{$conf}');") !== false, 'init prints the line that names the file');
        $cfg = Shield::readSettingsFile($conf, true);
        $seed = $cfg['REDME_SHIELD_SEED'];
        T::eq(strlen($seed), 64);
        T::eq(count($seen), 0, '--offline makes no network call');
        T::eq($cli->run(['redme-shield', 'init', '--no-browser', '--config', $conf], $dir), 0);
        $cfg = Shield::readSettingsFile($conf, true);
        T::eq($cfg['REDME_SHIELD_SEED'], $seed, 'an existing seed is never replaced');
        T::eq($cfg['REDME_SHIELD_KEY_ID'], 'sk_wp_0123456789ab');
        T::eq($cfg['REDME_SHIELD_SECRET'], 'shs_very_secret_value_1234567890');
        T::eq($cfg['REDME_SHIELD_URL'], 'https://redme.ai', 'a paired URL of another origin is not taken');
        T::eq($seen[0][1], ['product' => basename($dir) === '' ? 'web-app' : Cli::sanitizeSlug(basename($dir)), 'stack' => 'php']);
        T::eq($seen[1][1], ['device_code' => 'dc', 'poll_secret' => 'ps']);
        $text = implode("\n", $out);
        T::ok(strpos($text, 'shs_very') === false && strpos($text, $seed) === false, 'neither the secret nor the seed is printed');
        T::ok(strpos($text, 'ABCD-1234') !== false && strpos($text, 'sk_wp_0123456789ab') !== false);
        // doctor on the same project, offline: no network, no failure, nothing secret in the output.
        $out = [];
        $n = count($seen);
        T::eq($cli->run(['redme-shield', 'doctor', '--offline', '--json', '--config', $conf], $dir), 0);
        T::eq(count($seen), $n);
        $doc = json_decode($out[0], true);
        T::ok(count($doc['rows']) > 10);
        T::ok(strpos($out[0], 'shs_very') === false && strpos($out[0], $seed) === false);
    } finally {
        rm_rf($dir);
    }
});

test('the dependency inventory reads composer.lock only: names and versions, no dev packages, no links', static function () {
    $dir = tmp_dir('sbom');
    try {
        mkdir($dir . '/public');
        file_put_contents($dir . '/composer.lock', json_encode(['packages' => [['name' => 'laravel/framework', 'version' => 'v12.1.0'], ['name' => '../../etc/passwd', 'version' => '1.0.0'], ['name' => 'acme/git', 'version' => 'https://user:pw@host/x.git']], 'packages-dev' => [['name' => 'phpunit/phpunit', 'version' => '11.0.0']]]));
        $doc = Shield::collectRuntimeSbom($dir . '/public');
        T::eq($doc['packages'], [['ecosystem' => 'Packagist', 'name' => 'laravel/framework', 'version' => '12.1.0']]);
        T::eq(array_keys($doc['runtime_info']), ['sdk', 'runtime', 'uid']);
        unlink($dir . '/composer.lock');
        file_put_contents($dir . '/outside.lock', json_encode(['packages' => [['name' => 'secret/internal', 'version' => '1.0.0']]]));
        symlink($dir . '/outside.lock', $dir . '/composer.lock');
        T::eq(Shield::collectRuntimeSbom($dir)['packages'], [], 'a symbolic link in place of the lockfile is not read');
    } finally {
        rm_rf($dir);
    }
});
