<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// The list of throw-away mailbox providers: isDisposable() and the `disposable_mailbox` reason of signupRisk().
// tests/mail_vectors.json is shared with the Node.js, Python, Go and Ruby tests.

use RedmeShield\Shield;
use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;

/** The rule server of test_engine.php, which also answers for the list. */
function mail_server(array $change = []): stdClass
{
    $v = json_decode((string) file_get_contents(repo_file('tests/mail_vectors.json')), true);
    $srv = rule_server();
    $srv->v = $v;
    $srv->text = $v['list'];
    $srv->status = 200;
    $srv->asked = 0;
    $srv->doc = ['version' => 'v1', 'disposable_sha' => substr(hash('sha256', $v['list']), 0, 20)];
    foreach ($change as $k => $x) {
        $srv->$k = $x;
    }
    $rest = $srv->transport;
    $srv->transport = static function ($method, $url, $headers, $body) use ($srv, $rest) {
        if ((string) parse_url($url, PHP_URL_PATH) !== '/v1/lists/disposable_domains.txt') {
            return $rest($method, $url, $headers, $body);
        }
        $srv->asked++;
        T::ok($method === 'GET' && ($headers['x-shield-sig'] ?? '') !== '', 'the call is signed');
        return ['status' => $srv->status, 'headers' => [], 'body' => $srv->text, 'error' => ''];
    };
    return $srv;
}

test('mail list: the shared addresses, a new engine for every question, in memory and in files', static function () {
    $dir = sys_get_temp_dir() . '/redme-mail-' . bin2hex(random_bytes(6));
    mkdir($dir, 0700);
    foreach ([new MemoryStore(), new FileStore($dir)] as $store) {
        $srv = mail_server(['store' => $store]);
        T::eq(($srv->make)()->refreshNow(), true);
        T::eq(($srv->make)()->refreshNow(), true);
        T::eq($srv->asked, 1, 'the same list is not fetched again');
        T::eq(($srv->make)()->stats()['cloud']['mailList'], $srv->v['count']);
        foreach ($srv->v['listed'] as $a) {
            T::eq(($srv->make)()->isDisposable($a), true, $a);
        }
        foreach (array_merge($srv->v['not_listed'], [null, 0, 1.5, true, [], new stdClass(), "\0", "\xff@\xfe", str_repeat('@', 1000000), 'a@' . str_repeat('b.', 500000), 'a@' . str_repeat('.', 1200)]) as $a) {
            T::eq(($srv->make)()->isDisposable($a), false, is_string($a) ? substr($a, 0, 60) : gettype($a));
        }
    }
    T::eq((new Shield(['store' => new MemoryStore(), 'background' => 'off']))->isDisposable('a@throwaway.example'), false, 'not paired');
});

test('mail list: signupRisk gives a note, never part of high', static function () {
    $srv = mail_server();
    $s = ($srv->make)();
    $s->refreshNow();
    T::eq($s->signupRisk(['email' => 'kim@throwaway.example', 'ip' => '203.0.113.1'], 1580000000), ['level' => 'review', 'reasons' => ['disposable_mailbox']]);
    T::eq($s->signupRisk(['email' => 'lee@burner.example', 'name' => '{{7*7}}', 'ip' => '198.51.100.1'], 1580000000), ['level' => 'review', 'reasons' => ['injection_payload', 'disposable_mailbox']]);
    T::eq($s->signupRisk(['email' => 'kim@one.example', 'ip' => '192.0.2.1'], 1580000000), ['level' => 'none', 'reasons' => []]);
});

test('mail list: another list replaces it, and a document that names none leaves it', static function () {
    $srv = mail_server();
    $s = ($srv->make)();
    $s->refreshNow();
    $srv->doc = ['version' => 'v2'];
    $s->refreshNow();
    T::eq($s->stats()['cloud']['mailList'], $srv->v['count']);
    $srv->text = $srv->v['next'];
    $srv->doc = ['version' => 'v3', 'disposable_sha' => substr(hash('sha256', $srv->text), 0, 20)];
    $s->refreshNow();
    T::eq([$s->stats()['cloud']['mailList'], $s->isDisposable('a@other.example'), $s->isDisposable('a@throwaway.example')], [$srv->v['next_count'], true, false]);
});

test('mail list: what is not the named text is not used, and the connection stays as it is', static function () {
    foreach ([['text' => "extra.example\n"], ['status' => 500], ['status' => 403], ['status' => 404]] as $change) {
        $srv = mail_server($change);
        $s = ($srv->make)();
        T::eq([$s->refreshNow(), $s->refreshNow(), $srv->asked], [true, true, 1], 'one attempt in ten minutes');
        $c = $s->stats()['cloud'];
        T::eq([$c['state'], $c['consecutiveFailures'], $c['mailList'], $s->isDisposable('a@throwaway.example')], ['ok', 0, 0, false]);
        $srv->store->set('mail/meta', ['next' => 0] + $srv->store->get('mail/meta')); // ten minutes later
        $srv->text = $srv->v['list'];
        $srv->status = 200;
        $s->refreshNow();
        T::eq($s->stats()['cloud']['mailList'], $srv->v['count']);
    }
});

test('mail list: an unsigned document and a malformed name of a list fetch nothing', static function () {
    $srv = mail_server(['sign' => false]);
    T::eq([($srv->make)(['requireSignedLists' => false])->refreshNow(), $srv->asked], [true, 0]);
    foreach ([null, 1, '', 'ABCDEF0123456789abcd', str_repeat('a', 64), str_repeat('a', 20) . "\n", [str_repeat('a', 20)], new stdClass()] as $x) {
        $srv = mail_server(['doc' => ['version' => 'v1', 'disposable_sha' => $x]]);
        T::eq([($srv->make)()->refreshNow(), $srv->asked], [true, 0], json_encode($x));
    }
});

test('mail list: a store that an earlier release filled is asked for the whole document once', static function () {
    $srv = mail_server();
    ($srv->make)()->refreshNow();
    $meta = $srv->store->get('lists/meta');
    unset($meta['mail']);
    $srv->store->set('lists/meta', $meta, 0);
    $srv->store->delete('mail/meta');
    $s = ($srv->make)();
    $s->refreshNow();
    T::ok(!isset(end($srv->lists)['if-none-match']), 'not asked for "not modified"');
    T::eq($s->stats()['cloud']['mailList'], $srv->v['count']);
    $srv->doc = ['version' => 'v2'];
    $s->refreshNow();
    $s->refreshNow();
    T::eq(end($srv->lists)['if-none-match'] ?? '', 'v2', 'a server that names no list is not asked again and again');
});
