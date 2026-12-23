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
        $fs->set('q/gone', 1, 30);   // (not one second: an entry lives until the clock reaches its last second)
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
        T::eq($hit($s, '/../backup.sql', '203.0.113.12'), 200, 'a path that climbs out of the web root is no file of the application');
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

test('a block list takes IPv6 ranges of global unicast space only, and the two address families are looked up apart', static function () {
    $opts = ['minV4' => 20, 'minV6' => 48, 'skipProtected' => true];
    // Layer 1: what a block list takes in. Only 2000::/3 is a client on the internet.
    $set = new IpSet();
    foreach (['::2/48' => false, '::ffff:0:0/96' => false, '64:ff9b::/96' => false, 'fc00::/48' => false, '100::/64' => false, '4000::/48' => false, '2001:db8:5::/48' => true, '3fff:1::/48' => true, '198.51.100.0/24' => true] as $range => $taken) {
        T::eq($set->add($range, $opts), $taken, $range);
    }
    T::eq($set->has('8.8.8.8'), false, 'not one IPv4 address matches');
    T::eq($set->has('203.0.113.9'), false);
    T::eq($set->has('2001:db8:5::1'), true);
    T::eq($set->has('198.51.100.20'), true);
    // The same through a rules document: the four ranges outside 2000::/3 are refused (and counted as such).
    $store = new MemoryStore();
    $meta = Lists::compile(['version' => 'v1', 'cidr' => ['::2/48', '::ffff:0:0/96', '64:ff9b::/96', 'fc00::/48', '2001:db8:5::/48', '198.51.100.0/24'], 'ip' => ['203.0.113.77', '2001:db8:9::7']], $store);
    T::eq([$meta['rejected'], $meta['rejectedRanges']], [4, 4]);
    $l = new Lists($meta, $store);
    foreach (['8.8.8.8', '1.1.1.1', '203.0.113.9', '223.255.255.1', '2001:db8:6::1'] as $ip) {
        T::eq($l->has($ip), false, $ip);
    }
    foreach (['2001:db8:5::1', '198.51.100.20', '203.0.113.77', '2001:db8:9::7'] as $ip) {
        T::eq($l->has($ip), true, $ip);
    }
    // Layer 2, on its own: a range that got through anyway (here: a set that did not pass those checks) cannot stand
    // for addresses of the other family, however wide it is.
    $wide = new IpSet();
    T::eq($wide->add('::2/48'), true, 'no check here');
    T::eq($wide->add('::/1'), true);
    T::eq($wide->add('198.51.100.0/24'), true);
    T::eq($wide->add('2001:db8:5::/48'), true);
    $rows = $wide->ranges(4);
    T::eq(count($rows), 1, 'only the entry added as IPv4 is in the IPv4 table');
    T::eq(bin2hex($rows[0][0]), '00000000000000000000ffffc6336400');
    T::eq(count($wide->ranges(6)), 3, 'the three entries added as IPv6 are in the IPv6 table');
    $store = new MemoryStore();
    $l = new Lists(Lists::tables($wide, $store, 'g1') + ['gen' => 'g1', 'fmt' => Lists::FMT], $store);
    foreach (['8.8.8.8', '1.1.1.1', '203.0.113.9', '223.255.255.1', '198.51.99.255', '198.51.101.0', '0.0.0.1'] as $ip) {
        T::eq($l->has($ip), false, "{$ip} is not in any IPv4 entry");
    }
    T::eq($l->has('198.51.100.1'), true);
    T::eq($l->has('198.51.100.255'), true);
    T::eq($l->has('2001:db8:5::9'), true);
    T::eq($l->has('a000::1'), false);
    T::eq($l->has('::ffff:8.8.8.8'), true, 'an address written as IPv6 is an IPv6 address: only IPv6 entries are asked (::/1 is one)');
    $v6only = new IpSet();
    $v6only->add('::/1');
    $store = new MemoryStore();
    $l = new Lists(Lists::tables($v6only, $store, 'g2') + ['gen' => 'g2', 'fmt' => Lists::FMT], $store);
    T::eq($l->has('8.8.8.8'), false, 'an IPv4 address never matches an IPv6 entry');
    T::eq($l->has('::2'), true);
    $v4only = new IpSet();
    $v4only->add('0.0.0.0/0');
    $store = new MemoryStore();
    $l = new Lists(Lists::tables($v4only, $store, 'g3') + ['gen' => 'g3', 'fmt' => Lists::FMT], $store);
    T::eq($l->has('8.8.8.8'), true);
    T::eq($l->has('::ffff:8.8.8.8'), false, 'an IPv6 address never matches an IPv4 entry');
    T::eq($l->has('2001:db8::1'), false);
    // Pages of an older layout (no `fmt`) are not read.
    $old = ['gen' => 'g3', 'pages' => 1, 'first' => $l->meta['first']];
    T::eq((new Lists($old, $store))->has('8.8.8.8'), false);
    // End to end, as the first bug report had it: one such range from the rule server and ordinary IPv4 visitors.
    $s = new Shield(['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => 'shs_0123456789abcdef', 'transport' => lists_transport(['cidr' => ['::2/80', '::2/48']], 'shs_0123456789abcdef')]);
    T::eq($s->refreshNow(), true);
    foreach (['8.8.8.8', '203.0.113.10', '198.51.100.7'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => $ip])), 'pass', $ip);
    }
    T::eq($s->stats()['cloud']['rejectedRules'], 2);
});

test('lists kept in the layout of an earlier release are fetched again, and not read meanwhile', static function () {
    $store = new MemoryStore();
    $calls = [];
    $transport = static function ($method, $url, $headers) use (&$calls) {
        $calls[] = $headers['if-none-match'] ?? null;
        $doc = (string) json_encode(['version' => 'v1', 'ip' => ['203.0.113.200']]);
        return ['status' => 200, 'headers' => ['x-shield-resp-sig' => resp_sig($headers, 200, $doc, 'shs_0123456789abcdef')], 'body' => $doc, 'error' => ''];
    };
    $mk = static function () use ($store, $transport) {
        return new Shield(['store' => $store, 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => 'shs_0123456789abcdef', 'transport' => $transport]);
    };
    T::eq($mk()->refreshNow(), true);
    $meta = $store->get('lists/meta');
    unset($meta['fmt'], $meta['pages6']);
    $store->set('lists/meta', $meta, 0);
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.200'])), 'pass', 'pages of an unknown layout are not trusted');
    T::eq($mk()->refreshNow(), true);
    T::eq($calls, [null, null], 'asked without a version');
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.200'])), 403);
});

/** A rule server for the tests: answers /v1/lists with ->doc, signed or not, or "not modified" (signed or not). */
function rule_server(): stdClass
{
    $srv = new stdClass();
    $srv->secret = 'shs_rule_server_secret';
    $srv->sign = true;
    $srv->sign304 = true;
    $srv->notModified = false;
    $srv->doc = ['version' => 'a'];
    $srv->lists = [];  // the headers of every call for the lists
    $srv->events = []; // the bodies of every event sent
    $srv->store = new MemoryStore();
    $srv->transport = static function ($method, $url, $headers, $body) use ($srv) {
        $path = (string) parse_url($url, PHP_URL_PATH);
        if ($path === '/v1/lists') {
            $srv->lists[] = $headers;
            if ($srv->notModified) {
                $h = [];
                if ($srv->sign && $srv->sign304) {
                    $h['x-shield-resp-sig'] = hash_hmac('sha256', "resp\n{$headers['x-shield-nonce']}\n304\n" . hash('sha256', ''), $srv->secret);
                }
                return ['status' => 304, 'headers' => $h, 'body' => '', 'error' => ''];
            }
            $txt = (string) json_encode($srv->doc);
            $h = [];
            if ($srv->sign) {
                $h['x-shield-resp-sig'] = hash_hmac('sha256', "resp\n{$headers['x-shield-nonce']}\n200\n" . hash('sha256', $txt), $srv->secret);
            }
            return ['status' => 200, 'headers' => $h, 'body' => $txt, 'error' => ''];
        }
        if ($path === '/v1/events') {
            $srv->events[] = json_decode($body, true);
        }
        return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
    };
    // A new engine (one per request under PHP-FPM) on the same state.
    $srv->make = static function (array $extra = []) use ($srv) {
        return new Shield($extra + ['store' => $srv->store, 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => $srv->secret, 'transport' => $srv->transport]);
    };
    return $srv;
}

test('a request counts as a browser\'s only by a marker in the form a browser writes it: first value, trimmed, any case', static function () {
    $n = 0;
    $decoy = static function (array $headers) use (&$n) {
        $s = sh();
        $ip = '203.0.113.' . (++$n);
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip, 'headers' => $headers])), 200);
        return st($s->decideRequest(['path' => '/account', 'clientIp' => $ip])) === 'pass'; // true: nobody was quarantined
    };
    foreach ([
        ['origin' => 'https://forum.example'], ['origin' => ' HTTPS://Forum.Example:8443 '], ['origin' => 'null'], ['origin' => 'chrome-extension://abcdef'],
        ['origin' => ['https://a.example', 'x']], ['sec-fetch-site' => 'Same-Site'], ['sec-fetch-site' => ' none '], ['sec-fetch-site' => ['cross-site', 'x']],
        ['sec-fetch-site' => 'same-origin'], ['upgrade-insecure-requests' => '1'], ['upgrade-insecure-requests' => ' 1 '], ['upgrade-insecure-requests' => ['1', '0']],
    ] as $h) {
        T::eq($decoy($h), true, json_encode($h));
    }
    foreach ([
        ['origin' => 'x'], ['origin' => ''], ['origin' => 'file://'], ['origin' => 'https://a b'], ['origin' => 'https://' . str_repeat('a', 300)], ['origin' => 'ab:/c'],
        ['origin' => ['x', 'https://a.example']], ['sec-fetch-site' => 'yes'], ['sec-fetch-site' => ''], ['sec-fetch-site' => ['x', 'same-site']],
        ['upgrade-insecure-requests' => '0'], ['upgrade-insecure-requests' => ''], ['upgrade-insecure-requests' => 'true'], ['upgrade-insecure-requests' => '11'], ['upgrade-insecure-requests' => ['0', '1']],
    ] as $h) {
        T::eq($decoy($h), false, json_encode($h));
    }
});

test('a canary in a credential header quarantines the sender whatever page-load header the request carries; only a Basic credential can come from a page load', static function () {
    $n = 0;
    $try = static function (string $header, bool $basic, array $extra) use (&$n) {
        $s = sh();
        $ip = '198.51.100.' . (++$n);
        $canary = $s->mintCanary('203.0.113.9');
        $value = $basic ? 'Basic ' . base64_encode('user:' . $canary) : ($header === 'authorization' ? 'Bearer ' : '') . $canary;
        T::eq(st($s->decideRequest(['path' => '/api', 'clientIp' => $ip, 'headers' => [$header => $value] + $extra])), 403, 'the canary is refused either way');
        return st($s->decideRequest(['path' => '/api', 'clientIp' => $ip])) === 'pass'; // true: nobody was quarantined
    };
    $page = ['upgrade-insecure-requests' => '1'];
    T::eq($try('authorization', false, []), false);
    T::eq($try('authorization', false, $page), false, 'Bearer + page load: still the sender');
    T::eq($try('x-api-key', false, $page), false);
    T::eq($try('authorization', false, ['origin' => 'x']), false, 'Origin that is no origin');
    T::eq($try('authorization', false, ['sec-fetch-site' => 'anything']), false);
    T::eq($try('authorization', true, []), false);
    T::eq($try('authorization', true, $page), true, 'Basic + page load: a browser asked for the address');
    T::eq($try('proxy-authorization', true, $page), true);
    T::eq($try('authorization', false, ['sec-fetch-site' => 'same-origin']), true, 'a form the browser writes counts for any credential header');
    T::eq($try('x-api-key', false, ['origin' => 'https://forum.example']), true);
});

test('signed rule updates are the default: an unsigned rules document is refused from the first answer on, and a signed one is then applied', static function () {
    $srv = rule_server();
    $srv->sign = false;
    $srv->doc = ['version' => 'u', 'ip' => ['45.7.7.7'], 'dynamic_uas' => ['zz-made-up-agent'], 'dynamic_decoys' => ['/zz-made-up.txt' => 'env']];
    $s = ($srv->make)();
    T::eq($s->requireSignedLists, true);
    T::eq($s->refreshNow(), false);
    T::eq($s->lastError, 'UNSIGNED_LISTS_REJECTED');
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.7'])), 'pass', 'nothing of the document is in force');
    T::eq(st(($srv->make)()->decideRequest(['path' => '/zz-made-up.txt', 'clientIp' => '45.7.7.8'])), 'pass');
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.9', 'headers' => ['user-agent' => 'zz-made-up-agent/1']])), 'pass');
    T::eq($s->stats()['cloud']['signedLists'], false);
    $srv->sign = true;
    T::eq(($srv->make)()->refreshNow(), true);
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.7'])), 403);
    T::eq(st(($srv->make)()->decideRequest(['path' => '/zz-made-up.txt', 'clientIp' => '45.7.7.8'])), 200);
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.9', 'headers' => ['user-agent' => 'zz-made-up-agent/1']])), 403);
    T::eq(($srv->make)()->stats()['cloud']['signedLists'], true);
});

test('signed rule updates: an unsigned document after a signed one is refused as a whole, the rules in use stay', static function () {
    $srv = rule_server();
    $s = ($srv->make)();
    $srv->doc = ['version' => 'a', 'ip' => ['45.7.7.7']];
    T::eq($s->refreshNow(), true);
    $srv->sign = false;
    $srv->doc = ['version' => 'b', 'ip' => ['45.8.8.8'], 'dynamic_uas' => ['chrome/']];
    // What the engine knows is in the state, not in the engine: the next request's engine refuses it too.
    foreach ([$s, ($srv->make)()] as $e) {
        T::eq($e->refreshNow(), false);
        T::eq($e->lastError, 'UNSIGNED_LISTS_REJECTED');
    }
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.7'])), 403, 'the signed rules stay in force');
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.8.8.8'])), 'pass');
    $srv->sign = true;
    T::eq(($srv->make)()->refreshNow(), true);
    T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.8.8.8'])), 403);
});

test('signed rule updates: requireSignedLists: false, or REDME_SHIELD_REQUIRE_SIGNED_LISTS set to an off word, takes unsigned documents as before', static function () {
    foreach ([['requireSignedLists' => false], 'env'] as $how) {
        foreach ($how === 'env' ? ['0', 'off', 'false', 'no', ' OFF '] : [''] as $word) {
            $srv = rule_server();
            $run = static function () use ($srv, $how) {
                $opts = $how === 'env' ? [] : $how;
                $s = ($srv->make)($opts);
                T::eq($s->requireSignedLists, false);
                $srv->sign = false;
                $srv->doc = ['version' => 'a', 'ip' => ['45.7.7.7']];
                T::eq($s->refreshNow(), true, 'switched off: an unsigned document is taken from the first answer on');
                T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.7.7.7'])), 403);
                $srv->sign = true;
                $srv->doc = ['version' => 'b', 'ip' => ['45.8.8.8']];
                T::eq(($srv->make)($opts)->refreshNow(), true);
                $srv->sign = false;
                $srv->doc = ['version' => 'c', 'ip' => ['45.9.9.9']];
                T::eq(($srv->make)($opts)->refreshNow(), true, 'and after a signed one, no "sticky" refusal');
                T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.9.9.9'])), 403);
            };
            if ($how === 'env') {
                with_env(['REDME_SHIELD_REQUIRE_SIGNED_LISTS' => $word], $run);
            } else {
                $run();
            }
        }
    }
    // Anything else (an unset or empty variable, 1, on) leaves it on; an explicit `true` does too.
    foreach ([null, '', '1', 'on', 'true'] as $word) {
        $srv = rule_server();
        $srv->sign = false;
        $run = static function () use ($srv) {
            T::eq(($srv->make)()->requireSignedLists, true);
            T::eq(($srv->make)()->refreshNow(), false);
        };
        if ($word === null) {
            $run();
        } else {
            with_env(['REDME_SHIELD_REQUIRE_SIGNED_LISTS' => $word], $run);
        }
    }
    $srv = rule_server();
    $srv->sign = false;
    T::eq(($srv->make)(['requireSignedLists' => true])->refreshNow(), false);
});

test('signed rule updates: lists kept from an unsigned document are not confirmed by "not modified"; only a signed answer replaces them', static function () {
    $srv = rule_server();
    $srv->sign = false;
    $srv->doc = ['version' => 'u1', 'ip' => ['45.7.7.7']];
    T::eq(($srv->make)(['requireSignedLists' => false])->refreshNow(), true, 'an earlier release took the unsigned document');
    $srv->sign = true;
    $srv->doc = ['version' => 'u1', 'ip' => ['45.7.7.7']];
    $e = ($srv->make)();
    T::eq(st($e->decideRequest(['path' => '/', 'clientIp' => '45.7.7.7'])), 403, 'the rules in use stay until a signed answer comes');
    T::eq($e->refreshNow(), true);
    T::ok(!isset(end($srv->lists)['if-none-match']), 'asked for the whole document, not for "not modified"');
    T::eq($srv->store->get('lists/meta')['signed'], true);
    T::eq(($srv->make)()->refreshNow(), true);
    T::eq(end($srv->lists)['if-none-match'], 'u1', 'now the version is sent');
});

test('not modified: an unsigned answer does not confirm signed rules, and the whole document is asked for again after a while', static function () {
    $now = 1800000000000.0;
    $clock = static function () use (&$now) {
        return $now;
    };
    $srv = rule_server();
    $mk = static function () use ($srv, $clock) {
        return ($srv->make)(['clock' => $clock]);
    };
    $srv->doc = ['version' => 'v4', 'ip' => ['45.1.2.3']];
    T::eq($mk()->refreshNow(), true);
    $now += 50000;
    $srv->notModified = true;
    $srv->sign304 = false;
    $s = $mk();
    T::eq($s->refreshNow(), true, 'the server answered');
    $c = $s->stats()['cloud'];
    T::eq($c['listsAgeS'], 50, 'the rules keep their age');
    T::eq($c['consecutiveFailures'], 0, 'the server answered: not a connection failure');
    T::eq(end($srv->lists)['if-none-match'], 'v4', 'the version is still sent');
    // After the re-check time without a signed answer the engine asks for the document itself.
    $now += 80 * 60000;
    $mk()->refreshNow();
    $srv->notModified = false;
    T::eq($mk()->refreshNow(), true);
    T::ok(!isset(end($srv->lists)['if-none-match']), 'asked without a version');
    T::eq($mk()->stats()['cloud']['listsAgeS'], 0);
    // A signed "not modified" confirms.
    $srv->notModified = true;
    $srv->sign304 = true;
    $now += 10000;
    $s = $mk();
    T::eq($s->refreshNow(), true);
    T::eq($s->stats()['cloud']['listsAgeS'], 0);
    T::eq(end($srv->lists)['if-none-match'], 'v4');
    // A "not modified" with a signature that is wrong is a failed call; one to a call that sent no version is too.
    $now += 10000;
    $badSig = $srv->transport;
    $bad = ($srv->make)(['clock' => $clock, 'transport' => static function ($m, $u, $h, $b) use ($badSig) {
        $r = $badSig($m, $u, $h, $b);
        if ($r['status'] === 304) {
            $r['headers']['x-shield-resp-sig'] = str_repeat('0', 64);
        }
        return $r;
    }]);
    T::eq($bad->refreshNow(), false);
    T::eq($bad->lastError, 'BAD_RESPONSE_SIGNATURE');
    T::eq($bad->stats()['cloud']['listsAgeS'], 10, 'nothing was confirmed');
    $fresh = rule_server();
    $fresh->notModified = true;
    $e = ($fresh->make)();
    T::eq($e->refreshNow(), false);
    T::eq($e->lastError, 'UNEXPECTED_304');
    T::eq($e->stats()['cloud']['consecutiveFailures'], 1);
    // With requireSignedLists: false, "not modified" is taken as before (the rule server need not sign).
    $plain = rule_server();
    $plain->sign = false;
    $plain->doc = ['version' => 'p', 'ip' => ['45.1.2.3']];
    T::eq(($plain->make)(['clock' => $clock, 'requireSignedLists' => false])->refreshNow(), true);
    $now += 50000;
    $plain->notModified = true;
    $p = ($plain->make)(['clock' => $clock, 'requireSignedLists' => false]);
    T::eq($p->refreshNow(), true);
    T::eq($p->stats()['cloud']['listsAgeS'], 0);
});

test('the version of a rules document goes back to the server only as a short printable token', static function () {
    $srv = rule_server();
    $s = ($srv->make)();
    foreach (["v1\r\nx-injected: 1", 'vé', 'a b', str_repeat('x', 129), 7, null, ''] as $bad) {
        $srv->doc = ['version' => $bad, 'ip' => ['45.7.7.7']];
        T::eq(($srv->make)()->refreshNow(), true, var_export($bad, true));
        $srv->doc = ['version' => 'next', 'ip' => ['45.8.8.8']];
        T::eq(($srv->make)()->refreshNow(), true, 'the update after ' . json_encode($bad));
        T::ok(!isset(end($srv->lists)['if-none-match']), 'asked without a version');
        T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '45.8.8.8'])), 403);
    }
    ($srv->make)()->refreshNow();
    T::eq(end($srv->lists)['if-none-match'], 'next');
    // A version a release before this one stored (and that is no token) is not sent either.
    $meta = $srv->store->get('lists/meta');
    $meta['version'] = "x\r\ny";
    $srv->store->set('lists/meta', $meta, 0);
    ($srv->make)()->refreshNow();
    T::ok(!isset(end($srv->lists)['if-none-match']));
});

test('a decoy report: the path as written only for a decoy path itself; a request a browser sent is marked and quarantines nobody', static function () {
    $srv = rule_server();
    $srv->doc = ['version' => 'p', 'dynamic_prefixes' => ['/backup/']];
    $s = ($srv->make)();
    T::eq($s->refreshNow(), true);
    $ask = static function (string $path, string $ip, array $headers = []) use ($srv) {
        return st(($srv->make)()->decideRequest(['path' => $path, 'clientIp' => $ip, 'host' => 'app.example.com', 'headers' => $headers]));
    };
    T::eq($ask('/backup/jane.doe@example.com/reset/tok3nvalue99887766', '45.4.0.1'), 200);
    T::eq($ask('/.env', '45.4.0.2'), 200);
    T::eq($ask('/.env', '45.4.0.3', ['sec-fetch-site' => 'cross-site', 'sec-fetch-dest' => 'image']), 200);
    T::eq($ask('/account', '45.4.0.3'), 'pass', 'the visitor is not quarantined');
    T::eq($ask('/account', '45.4.0.2'), 403);
    T::eq($ask('/.git/config', '45.4.0.4', ['upgrade-insecure-requests' => '1']), 200, 'a page load also marks a browser');
    T::eq($ask('/account', '45.4.0.4'), 'pass');
    T::eq($ask('/.git/config', '45.4.0.5', ['origin' => 'https://forum.example']), 200);
    T::eq($ask('/account', '45.4.0.5'), 'pass');
    T::eq($ask('/.git/config', '45.4.0.6', ['upgrade-insecure-requests' => '']), 200, 'an empty header is no marker');
    T::eq($ask('/account', '45.4.0.6'), 403);
    $tick = ($srv->make)();
    $tick->tick();
    $by = [];
    foreach ($srv->events as $e) {
        if (($e['kind'] ?? '') === 'decoy_hit') {
            $by[$e['ip']] = $e['detail'];
        }
    }
    T::ok(isset($by['45.4.0.1'], $by['45.4.0.2'], $by['45.4.0.3']), json_encode($srv->events));
    T::ok(strpos(json_encode($by['45.4.0.1']), 'jane') === false && strpos(json_encode($by['45.4.0.1']), 'tok3n') === false, $by['45.4.0.1']['path']);
    T::eq($by['45.4.0.1']['path'], '/backup/~20/reset/~18', 'under a prefix rule: the shape of the path');
    T::eq($by['45.4.0.2']['path'], '/.env');
    T::ok(!isset($by['45.4.0.2']['browser']) && !isset($by['45.4.0.2']['narrow']));
    T::eq([$by['45.4.0.3']['browser'], $by['45.4.0.3']['narrow']], [true, true]);
    T::eq($tick->stats()['decoyBrowser'], 3);
    $rows = array_values(array_filter($tick->stats()['recent'], static function ($r) {
        return $r['type'] === 'decoy_hit' && $r['ip'] === '45.4.0.3';
    }));
    T::eq($rows[0]['rule'], 'env (browser)', 'the local log says so too');
});

test('a request filled with look-alike canaries: eight of them, or the prefix hundreds of times, count as a canary', static function () {
    $s = sh();
    $p = $s->prefix();
    $fake = static function (int $n) use ($p) {
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $out[] = $p . '_' . str_repeat(dechex($i), 32);
        }
        return implode(' ', $out);
    };
    $ask = static function (Shield $e, string $ip, array $h) {
        return st($e->decideRequest(['path' => '/api/billing', 'clientIp' => $ip, 'headers' => $h]));
    };
    T::eq($ask($s, '198.51.100.31', ['authorization' => 'Bearer ' . $fake(7)]), 'pass', 'seven are within the budget');
    T::eq($s->blocked(['ip' => '198.51.100.31']), false);
    T::eq($ask($s, '198.51.100.32', ['authorization' => 'Bearer ' . $fake(8)]), 403, 'eight');
    T::eq($s->blocked(['ip' => '198.51.100.32']), true, 'in a credential header: quarantine, as for a canary');
    T::eq($ask($s, '198.51.100.33', ['x-pad' => $fake(8), 'authorization' => 'Bearer something']), 403, 'in a header that is no credential: refused');
    T::eq($s->blocked(['ip' => '198.51.100.33']), false, 'and nobody is quarantined for it');
    $s2 = sh();
    T::eq($ask($s2, '198.51.100.34', ['x-pad' => $fake(8), 'authorization' => 'Bearer ' . str_repeat('y', 30) . $s2->mintCanary('203.0.113.9')]), 403);
    T::eq($s2->blocked(['ip' => '198.51.100.34']), true, 'the budget is one for the whole request: a canary in the credential header is one too');
    // Once the budget is spent a value counts only when it holds a complete look-alike, not when it merely holds the prefix.
    T::eq($ask($s2, '198.51.100.44', ['x-pad' => $fake(8), 'authorization' => 'Bearer ' . str_repeat('y', 30) . $p . '_x']), 403, 'refused for the stuffed header');
    T::eq($s2->blocked(['ip' => '198.51.100.44']), false, 'a bare prefix behind a spent budget is no canary');
    $s3 = sh();
    T::eq($ask($s3, '198.51.100.35', ['authorization' => 'Bearer ' . str_repeat($p . '_ ', 255)]), 'pass', '255 places where only the prefix stands');
    T::eq($ask($s3, '198.51.100.36', ['authorization' => 'Bearer ' . str_repeat($p . '_ ', 256)]), 403, '256');
    T::eq($s3->blocked(['ip' => '198.51.100.36']), true);
    // A value longer than the scan limit is cut before it is looked at.
    T::eq($ask($s3, '198.51.100.37', ['x-note' => str_repeat('a', 70000) . $fake(8)]), 'pass');
    // verifyCanary keeps its own, plain budget.
    T::eq($s3->verifyCanary(str_repeat($p . '_ ', 40) . $s3->mintCanary('203.0.113.9')), false, 'a hit behind more than 32 places is not found');
    T::eq($s3->verifyCanary(str_repeat($p . '_ ', 5) . $s3->mintCanary('203.0.113.9')), true);
});

test('headers past the first 64: only those with a credential in their name are still searched for a canary', static function () {
    $junk = static function (int $n) {
        $h = [];
        for ($i = 0; $i < $n; $i++) {
            $h["x-junk-{$i}"] = '1';
        }
        return $h;
    };
    foreach ([63, 64, 70, 500] as $n) {
        $s = sh();
        $tok = $s->mintCanary('203.0.113.9');
        T::eq(st($s->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.40', 'headers' => $junk($n) + ['authorization' => "Bearer {$tok}"]])), 403, "{$n} headers in front: the credential header is still looked at");
        T::eq($s->blocked(['ip' => '198.51.100.40']), true, 'and it is a canary in a credential header: quarantine');
        foreach (['x-api-key', 'x-auth-token', 'proxy-authorization', 'x-client-secret'] as $name) {
            $t = sh();
            $tk = $t->mintCanary('203.0.113.9');
            T::eq(st($t->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.41', 'headers' => $junk($n) + [$name => $tk]])), 403, "{$name} behind {$n} headers");
        }
    }
    // A header that holds no credential, past the cap, is skipped (it was the same before: nothing after the 64th was read).
    $s = sh();
    $tok = $s->mintCanary('203.0.113.9');
    T::eq(st($s->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.42', 'headers' => $junk(70) + ['x-request-note' => $tok]])), 'pass');
    T::eq(st($s->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.43', 'headers' => $junk(10) + ['x-request-note' => $tok]])), 403, 'within the first 64 it is found');
    T::eq($s->blocked(['ip' => '198.51.100.43']), false, 'a canary in a header that is no credential is refused, not quarantined');
});

test('the address in clientIpHeader: when it holds several values, the last one is the one the proxy wrote', static function () {
    $s = sh(['clientIpHeader' => 'x-real-ip']);
    T::eq($s->resolveClient('10.0.0.5', ['x-real-ip' => '198.51.100.77, 203.0.113.9'])['ip'], '203.0.113.9');
    T::eq($s->resolveClient('10.0.0.5', ['x-real-ip' => ['198.51.100.77', '203.0.113.9']])['ip'], '203.0.113.9', 'a second header line');
    T::eq($s->resolveClient('10.0.0.5', ['x-real-ip' => '203.0.113.9'])['ip'], '203.0.113.9');
    T::eq($s->resolveClient('10.0.0.5', ['x-real-ip' => str_repeat('198.51.100.1,', 200) . '203.0.113.9'])['ip'], '203.0.113.9', 'only the end of a long value is looked at');
    $x = sh(['clientIpHeader' => 'x-forwarded-for']);
    T::eq($x->resolveClient('10.0.0.5', ['x-forwarded-for' => '198.51.100.77, 203.0.113.9'])['ip'], '203.0.113.9');
});

test('allowPaths: a path with a dot segment, a doubled slash or a backslash is not exempt', static function () {
    $s = sh(['allowPaths' => ['/health']]);
    foreach (['/health', '/health/live', '/health.txt'] as $path) {
        T::eq(st($s->decideRequest(['path' => $path, 'clientIp' => '203.0.113.60'])), 'pass', $path);
    }
    foreach (['/health/../.env', '/health/./.env', '/health//x/../.env', '/health/..', '/health\\..\\.env', '/health%2f..%2f.env', '/health/%2e%2e/.env'] as $i => $path) {
        // not exempt: it is looked at like any other path (and none of these is a decoy path, so it passes on its own account)
        $before = $s->stats()['requests'];
        $s->decideRequest(['path' => $path, 'clientIp' => '203.0.113.61']);
        T::eq($s->stats()['requests'] - $before, 1);
    }
    $t = sh(['allowPaths' => ['/health']]);
    T::eq(st($t->decideRequest(['path' => '/health/../admin', 'clientIp' => '203.0.113.62', 'headers' => ['authorization' => 'Bearer ' . $t->mintCanary('203.0.113.9')]])), 403, 'a canary is looked at in such a path');
    T::eq(st($t->decideRequest(['path' => '/health/live', 'clientIp' => '203.0.113.63', 'headers' => ['authorization' => 'Bearer ' . $t->mintCanary('203.0.113.9')]])), 'pass', 'and is not in an exempt one');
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

test('headlessUa observes by default, blocks when enabled, and bypassToken is least-privilege with HMAC support', static function () {
    $hl = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36';
    $obs = sh();
    T::eq($obs->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl]]), null);
    T::eq($obs->stats()['headlessUa'], 1);

    $tok = 'redme-internal-ops-bypass-2026';
    $signed = Shield::mintHeadlessBypass($tok);
    T::ok(strncmp($signed, 'v1.', 3) === 0 && strpos($signed, $tok) === false, 'signed format');
    $blk = sh(['headlessUa' => 'block', 'scannerUa' => 'block', 'bypassToken' => $tok, 'allowIps' => ['203.0.113.99']]);
    $d = $blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl]]);
    T::ok($d !== null && $d->status === 403, 'HeadlessChrome blocked');
    $d2 = $blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => 'Playwright/1.50.0']]);
    T::ok($d2 !== null && $d2->status === 403, 'Playwright blocked');
    T::eq($blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.99', 'headers' => ['user-agent' => $hl]]), null, 'allowIps passes');
    T::eq($blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => $signed]]), null, 'signed bypass passes');
    T::eq($blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => $tok]]), null, 'static bypass passes');
    $expired = Shield::mintHeadlessBypass($tok, time() - 600);
    $rExp = $blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => $expired]]);
    T::ok($rExp !== null && $rExp->status === 403, 'expired signed bypass blocked');
    $bad = $blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => 'wrong-token-value-123456']]);
    T::ok($bad !== null && $bad->status === 403, 'wrong bypass blocked');
    // Least privilege: bypass NEVER skips decoys or quarantine
    $rDecoy = $blk->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => $signed]]);
    T::ok($rDecoy !== null && $rDecoy->status === 200, 'decoy still fires');
    $rQuar = $blk->decideRequest(['path' => '/app', 'clientIp' => '203.0.113.40', 'headers' => ['user-agent' => $hl, 'x-redme-shield-bypass' => $signed]]);
    T::ok($rQuar !== null && $rQuar->status === 403, 'quarantined IP stays blocked');
});
