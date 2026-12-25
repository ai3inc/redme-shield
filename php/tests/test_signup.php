<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// signupRisk(): what an application can ask about a registration. tests/signup_vectors.json is shared with the Node.js,
// Python, Go and Ruby tests. Run two ways, like the other vectors: one long-lived engine, and a NEW engine for every
// sign-up on a file store (as under PHP-FPM).

use RedmeShield\Shield;
use RedmeShield\Signup;
use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;

const SIGNUP_NOW = 1580000000;
const SIGNUP_NONE = ['level' => 'none', 'reasons' => []];

function signup_shield(array $opts = []): Shield
{
    return new Shield($opts + ['store' => new MemoryStore(), 'seed' => 'unit-test-seed-0123456789abcdef', 'background' => 'off']);
}

function signup_run(callable $engine): void
{
    $v = json_decode((string) file_get_contents(repo_file('tests/signup_vectors.json')), true);
    T::eq($v['now'], SIGNUP_NOW);
    foreach ($v['scenarios'] as $n => $sc) {
        foreach ($sc['steps'] as $i => $st) {
            T::eq($engine($n)->signupRisk(array_intersect_key($st, ['email' => 1, 'name' => 1, 'org' => 1, 'ip' => 1]), $v['now'] + ($st['dt'] ?? 0)), $st['want'], "{$sc['name']} [{$i}]");
        }
    }
}

test('signupRisk: the shared vectors, one long-lived engine', static function () {
    $s = [];
    signup_run(static function (int $n) use (&$s): Shield {
        return $s[$n] ?? ($s[$n] = signup_shield());
    });
});

test('signupRisk: the shared vectors, a new engine for every sign-up on a file store', static function () {
    $dir = tmp_dir('signup');
    try {
        signup_run(static function (int $n) use ($dir): Shield {
            return signup_shield(['store' => new FileStore("{$dir}/{$n}")]);
        });
        $all = '';
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)) as $f) {
            $all .= file_get_contents((string) $f) . "\n";
        }
        T::ok(strpos($all, '"k":"gn/') !== false && strpos($all, '"k":"gc/') !== false, 'something was kept');
        foreach (['example', '@', '6094735', '203.0.113', 'PrivEsc', 'Priya'] as $text) {
            T::eq(strpos($all, $text), false, "{$text} is not written to the store");
        }
    } finally {
        rm_rf($dir);
    }
});

test('signupRisk: odd input never throws and is bounded', static function () {
    $s = signup_shield();
    $m = 1000000;
    $big = [str_repeat('a1', $m / 2), str_repeat('1', $m), str_repeat('A', $m), str_repeat('aB', $m / 2), str_repeat('@', $m), str_repeat("\0", $m), str_repeat("\xff", $m), str_repeat("\x80", $m), str_repeat('victim ', 150000)];
    foreach (array_merge([null, 0, 1.5, NAN, INF, true, [], ['PrivEsc'], new stdClass(), STDIN, "\0", "\xed\xa0\x80@\xff", '', '@'], $big) as $k => $v) {
        $t0 = hrtime(true);
        foreach ([['email' => $v], ['name' => $v], ['org' => $v], ['ip' => $v], ['email' => $v, 'name' => $v, 'org' => $v, 'ip' => $v], $v] as $a) {
            T::eq($s->signupRisk($a, $v)['level'], 'none', "input {$k}");
        }
        T::ok((hrtime(true) - $t0) / 1e6 < 500, "input {$k}");
    }
    mt_srand(7);
    $alphabet = ['a', 'Z', '0', '9', '@', '+', '.', '_', '-', ' ', "\0", 'é', '가', "\xff", '😀'];
    $text = static function () use ($alphabet): string {
        $out = '';
        for ($n = mt_rand(0, 39); $n > 0; $n--) {
            $out .= $alphabet[mt_rand(0, count($alphabet) - 1)];
        }
        return $out;
    };
    for ($i = 0; $i < 3000; $i++) {
        T::ok(in_array($s->signupRisk(['email' => $text(), 'name' => $text(), 'org' => $text(), 'ip' => '203.0.113.1'])['level'], ['none', 'review', 'high'], true));
    }
});

test('signupRisk: without `now` the clock of the machine counts', static function () {
    foreach ([null, 'x', INF, true] as $now) {
        T::eq(signup_shield()->signupRisk(['email' => 'u' . time() . '@one.example'], $now)['reasons'], ['timestamped_mailbox']);
    }
});

test('signupRisk: a `now` among the fields of the sign-up is not read', static function () {
    $body = ['email' => 'u' . SIGNUP_NOW . '@one.example', 'now' => SIGNUP_NOW];
    T::eq(signup_shield()->signupRisk($body), SIGNUP_NONE);
    T::eq(signup_shield()->signupRisk(['now' => 0] + $body, SIGNUP_NOW)['level'], 'high');
});

test('signupRisk: the memory is bounded and holds keyed hashes only', static function () {
    $store = new MemoryStore();
    $s = signup_shield(['store' => $store]);
    for ($i = 0; $i < 4096 + 200; $i++) {
        $s->signupRisk(['email' => 'box' . (62000000 + $i * 13) . 'x@one.example', 'ip' => '198.' . ($i >> 8 & 255) . '.' . ($i & 255) . '.9'], SIGNUP_NOW);
    }
    T::ok($store->count() <= 2 * 4096, (string) $store->count());
    T::eq($s->signupRisk(['email' => 'other62000000@one.example'], SIGNUP_NOW), SIGNUP_NONE, 'the oldest went first');
    T::eq($s->signupRisk(['email' => 'other' . (62000000 + 4295 * 13) . '@one.example'], SIGNUP_NOW)['reasons'], ['counter_shared']);
    // The whole address: the store also holds times in milliseconds, and one of those can end in 198.
    T::eq(preg_match('/example|box62\d{3}|198\.\d{1,3}\.\d/', serialize($store)), 0);
    // One network keeps the latest three mailboxes, however many ask.
    $one = new MemoryStore();
    $s = signup_shield(['store' => $one]);
    for ($i = 0; $i < 500; $i++) {
        $s->signupRisk(['email' => "p{$i}@one.example", 'ip' => '203.0.113.9'], SIGNUP_NOW);
    }
    T::eq(substr_count(serialize($one), '"gn/'), 1);
    T::eq(substr_count(serialize($one), (string) SIGNUP_NOW), 3);
});

test('signupRisk: a flood of sign-ups does not push quarantined addresses out of the file store', static function () {
    $dir = tmp_dir('signupflood');
    try {
        $store = new FileStore($dir . '/state', 256);
        $s = signup_shield(['store' => $store]);
        T::eq($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.50'])->status, 200);
        for ($i = 0; $i < 600; $i++) {
            $s->signupRisk(['email' => "p{$i}@one.example", 'ip' => '198.' . ($i >> 8) . '.' . ($i & 255) . '.9'], SIGNUP_NOW);
        }
        T::eq($s->decideRequest(['path' => '/', 'clientIp' => '203.0.113.50'])->status, 403);
    } finally {
        rm_rf($dir);
    }
});

test('signupRisk: it only answers', static function () {
    $events = [];
    $s = signup_shield(['onEvent' => static function ($e) use (&$events): void {
        $events[] = $e;
    }]);
    $events = []; // what the engine says when it is made
    $in = ['email' => 'dune6094735v' . SIGNUP_NOW . '@one.example', 'name' => 'Dune 6094735 PrivEsc', 'ip' => '203.0.113.7'];
    for ($i = 0; $i < 5; $i++) {
        T::eq($s->signupRisk($in, SIGNUP_NOW)['level'], 'high');
    }
    T::eq($events, []);
    T::eq($s->blocked(['ip' => '203.0.113.7']), false);
    T::eq($s->stats()['recent'], []);
    T::eq(signup_shield(['disabled' => true])->signupRisk($in, SIGNUP_NOW), SIGNUP_NONE, 'the kill switch');
    T::eq(signup_shield(['mode' => 'observe'])->signupRisk($in, SIGNUP_NOW)['level'], 'high');
});

test('signupRisk: a store that fails leaves the answer standing', static function () {
    $dir = tmp_dir('signupbroken');
    try {
        file_put_contents($dir . '/state', 'a file, not a directory');
        $s = signup_shield(['store' => new FileStore($dir . '/state'), 'logger' => static function (): void {
        }]);
        T::eq($s->signupRisk(['email' => 'willow6094735@one.example', 'name' => 'Dune 6094735', 'ip' => '203.0.113.7'], SIGNUP_NOW), ['level' => 'review', 'reasons' => ['counter_echo']]);
        T::eq(Signup::ordinary('6094735'), false);
    } finally {
        rm_rf($dir);
    }
});
