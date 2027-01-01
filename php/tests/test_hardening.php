<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// What keeps the engine from becoming a way in, or a way to take a site down: settings read as data, a private
// state store, bounded memory in long-running servers, quiet failure, files written without following links, and
// limits that are the same numbers as in the other engines.

use RedmeShield\Cli;
use RedmeShield\Crawlers;
use RedmeShield\Runtime;
use RedmeShield\Shield;
use RedmeShield\Signup;
use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;

function is_root(): bool
{
    return function_exists('posix_geteuid') && posix_geteuid() === 0;
}

function with_env(array $vars, callable $fn): void
{
    // $_ENV may hold a copy of the environment (variables_order with "E"): the engine reads it too, so it is kept in step.
    $old = [];
    $oldEnv = [];
    foreach ($vars as $k => $v) {
        $old[$k] = getenv($k);
        $oldEnv[$k] = $_ENV[$k] ?? null;
        putenv($v === null ? $k : "{$k}={$v}");
        if ($v === null) {
            unset($_ENV[$k]);
        } elseif (isset($_ENV[$k])) {
            $_ENV[$k] = (string) $v;
        }
    }
    try {
        $fn();
    } finally {
        foreach ($old as $k => $v) {
            putenv($v === false ? $k : "{$k}={$v}");
            if ($oldEnv[$k] === null) {
                unset($_ENV[$k]);
            } else {
                $_ENV[$k] = $oldEnv[$k];
            }
        }
        Shield::configure(array_fill_keys(array_keys($vars), ''));
    }
}

// ---- settings ----------------------------------------------------------------------------------------------------

test('a misspelt setting is named once, its value never', static function () {
    with_env(['REDME_SHIELD_MOED' => 'observe-me', 'REDME_SHIELD_OFLINE' => '1', 'REDME_SHIELD_NO_SUCH' => 'off', 'REDME_SHIELD_STATE_MAX' => '9'], static function () {
        $seen = [];
        $o = ['store' => new \RedmeShield\Store\MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'onEvent' => static function ($e) use (&$seen) {
            if (($e['code'] ?? '') === 'setting_unknown') {
                $seen[] = $e['message'];
            }
        }];
        Shield::fromEnv($o);
        T::eq(count($seen), 1);
        T::eq(strpos($seen[0], 'REDME_SHIELD_MOED, REDME_SHIELD_OFLINE are set, but'), 0, $seen[0]);
        T::eq(strpos($seen[0], 'observe-me'), false);
    });
    Shield::fromEnv(['store' => new \RedmeShield\Store\MemoryStore(), 'background' => 'off']);
});

test('settings file: read as data and never executed, whatever it contains', static function () {
    $dir = tmp_dir('cfgdata');
    try {
        $marker = $dir . '/ran';
        $f = $dir . '/redme-shield.config.php';
        file_put_contents($f, "<?php file_put_contents(" . var_export($marker, true) . ", 'x'); ?>\nREDME_SHIELD_MODE=\"observe\"\nexport REDME_SHIELD_BURST='off'\r\nOTHER=1\n<?php system('id');\n");
        chmod($f, 0600);
        T::eq(Shield::configure($f), 2);
        T::eq(Shield::configFault(), '');
        T::eq(file_exists($marker), false, 'PHP code in the file did not run');
        T::eq(Shield::env('REDME_SHIELD_MODE'), 'observe');
        T::eq(Shield::env('REDME_SHIELD_BURST'), 'off');
        // The format an earlier preview wrote (a PHP array) is not read, and the reason is given.
        file_put_contents($f, "<?php\nreturn array (\n  'REDME_SHIELD_MODE' => 'observe',\n);\n");
        Shield::configure(['REDME_SHIELD_MODE' => '']);
        T::eq(Shield::configure($f), 0);
        T::ok(strpos(Shield::configFault(), 'earlier preview') !== false, Shield::configFault());
        T::eq(Shield::env('REDME_SHIELD_MODE'), null);
    } finally {
        Shield::configure(['REDME_SHIELD_MODE' => '', 'REDME_SHIELD_BURST' => '']);
        Shield::configure($dir . '/.none');
        rm_rf($dir);
    }
});

test('settings file: ignored when somebody else could have written it; the engine then runs on its defaults', static function () {
    $dir = tmp_dir('cfgown');
    try {
        $f = $dir . '/s.conf';
        file_put_contents($f, "REDME_SHIELD_DISABLED=1\n");
        foreach ([0666, 0664, 0646] as $mode) {
            chmod($f, $mode);
            T::eq(Shield::configure($f), 0, decoct($mode));
            T::ok(strpos(Shield::configFault(), 'writable by other users') !== false);
        }
        chmod($f, 0640);
        T::eq(Shield::configure($f), 1, 'group-readable is fine');
        Shield::configure(['REDME_SHIELD_DISABLED' => '']);
        if (is_root()) {
            chmod($f, 0600);
            chown($f, 54321);
            T::eq(Shield::configure($f), 0, 'owned by a user who is neither the PHP user, root, nor the owner of the engine files');
            T::eq(Shield::configFault(), 'owned by another user');
        }
        symlink($dir, $dir . '/dirlink');
        T::eq(Shield::configure($dir . '/dirlink'), 0, 'a directory is not a settings file');
        T::eq(Shield::fromEnv(['store' => new MemoryStore()])->disabled, false);
        // Said once (and shown by doctor): the engine does not run silently unconfigured.
        $events = [];
        new Shield(['store' => new MemoryStore(), 'onEvent' => static function ($e) use (&$events) {
            $events[] = $e['code'] ?? '';
        }]);
        T::ok(in_array('config_ignored', $events, true));
    } finally {
        Shield::configure(['REDME_SHIELD_DISABLED' => '']);
        Shield::configure($dir . '/.none');
        rm_rf($dir);
    }
});

test('settings: the environment wins over the file, so one line in a file cannot switch a configured engine off', static function () {
    with_env(['REDME_SHIELD_DISABLED' => '0', 'REDME_SHIELD_MODE' => 'enforce'], static function () {
        Shield::configure(['REDME_SHIELD_DISABLED' => '1', 'REDME_SHIELD_MODE' => 'observe', 'REDME_SHIELD_BURST' => 'off']);
        $s = Shield::fromEnv(['store' => new MemoryStore()]);
        T::eq($s->disabled, false);
        T::eq($s->mode, 'enforce');
        T::eq(Shield::env('REDME_SHIELD_BURST'), 'off', 'a name the environment does not set comes from the file');
        Shield::configure(['REDME_SHIELD_BURST' => '']);
    });
});

test('settings file inside the document root is recognised as such (the adapter refuses it), also through a link', static function () {
    $dir = tmp_dir('root');
    try {
        mkdir($dir . '/public/sub', 0700, true);
        symlink($dir . '/public', $dir . '/www');
        T::eq(Runtime::insideRoot($dir . '/public/redme-shield.config.php', $dir . '/public'), true);
        T::eq(Runtime::insideRoot($dir . '/public/sub/x.conf', $dir . '/www'), true);
        T::eq(Runtime::insideRoot($dir . '/www/x.conf', $dir . '/public'), true);
        T::eq(Runtime::insideRoot($dir . '/redme-shield.config.php', $dir . '/public'), false);
        T::eq(Runtime::insideRoot($dir . '/public-other/x.conf', $dir . '/public'), false);
        T::eq(Runtime::insideRoot('/etc/x.conf', ''), false);
    } finally {
        rm_rf($dir);
    }
});

// ---- state store -------------------------------------------------------------------------------------------------

test('store: files are the default, and a store in shared memory cannot be asked for', static function () {
    $dir = tmp_dir('auto');
    try {
        $s = new Shield(['stateDir' => $dir . '/state', 'seed' => 'unit-test-seed-0123456789']);
        T::eq($s->store()->name(), 'file', 'auto is files');
        T::eq($s->stats()['storeFault'], '');
        $logged = [];
        $logger = static function ($level, $msg, $ctx) use (&$logged) {
            $logged[] = $ctx['code'] ?? '';
        };
        with_env(['REDME_SHIELD_QUIET' => null], static function () use ($dir, $logger, &$logged) {
            // The name of a shared-memory store is still read, but nothing uses it: files, and one warning for any number of engines.
            $n = 0;
            foreach ([null, 'unit-test-seed-0123456789'] as $seed) {
                foreach (['apcu', 'APCu'] as $kind) {
                    $ip = ['203.0.113.9', '198.51.100.9', '192.0.2.9', '203.0.114.9'][$n++];
                    $opts = ['stateDir' => $dir . '/state', 'storeKind' => $kind, 'logger' => $logger, 'background' => 'off'] + ($seed === null ? [] : ['seed' => $seed]);
                    $s = new Shield($opts);
                    T::eq($s->store()->name(), 'file', "{$kind} gives files");
                    T::eq($s->stats()['storeWanted'], 'file');
                    T::eq($s->stats()['storeFault'], '');
                    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200);
                    T::eq(st((new Shield($opts))->decideRequest(['path' => '/', 'clientIp' => $ip])), 403, 'the next request, a new engine: quarantine was kept in files');
                }
            }
            T::eq(count(array_keys($logged, 'store_unsupported', true)), 1, 'one warning for eight engines');
        });
        with_env(['REDME_SHIELD_STORE' => 'apcu', 'REDME_SHIELD_SEED' => 'unit-test-seed-0123456789', 'REDME_SHIELD_STATE_DIR' => $dir . '/state2'], static function () use ($dir) {
            $s = Shield::fromEnv(['background' => 'off']);
            T::eq($s->store()->name(), 'file', 'the environment variable too');
            T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.50'])), 200);
            T::ok(is_dir($dir . '/state2'), 'the state directory named in the environment is the one used');
        });
        // With a seed the default directory cannot be named by someone who does not know the seed.
        T::ok(FileStore::defaultDir('seed-a') !== FileStore::defaultDir('seed-b') && FileStore::defaultDir('seed-a') !== FileStore::defaultDir());
    } finally {
        rm_rf($dir);
    }
});

test('no state is kept in, or read back from, memory shared with other sites', static function () {
    // The engine's source never calls the shared-memory cache functions and never turns stored text back into PHP
    // values. The names are written in two pieces so that this file does not contain them either.
    $banned = ['/\bapc' . 'u?_[a-z]/i', '/\bAPC' . 'u?Iterator\b/i', '/\bun' . 'serialize\b/i', '/\bigbinary_un' . 'serialize\b/i', '/\bmsgpack_un' . 'pack\b/i'];
    $roots = [repo_file('php/src'), repo_file('php/data'), repo_file('php/wordpress'), repo_file('php/bin')];
    $files = [repo_file('php/prepend.php'), repo_file('php/autoload.php')];
    foreach ($roots as $r) {
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($r, FilesystemIterator::SKIP_DOTS)) as $f) {
            $files[] = (string) $f;
        }
    }
    T::ok(count($files) > 20, 'the engine files were found');
    foreach ($files as $f) {
        $src = (string) file_get_contents($f);
        foreach ($banned as $rx) {
            T::eq(preg_match($rx, $src), 0, substr($f, strlen(repo_file(''))) . ' matches ' . $rx);
        }
    }
    T::eq(is_file(repo_file('php/src/Store/' . 'Apcu' . 'Store.php')), false, 'the shared-memory store is not part of the engine');
    T::eq(class_exists('RedmeShield\\Store\\' . 'Apcu' . 'Store'), false);
    $stores = glob(repo_file('php/src/Store/*.php'));
    sort($stores);
    T::eq(array_map('basename', $stores), ['FileStore.php', 'MemoryStore.php', 'StoreInterface.php'], 'the stores are files and memory of one process');
});

test('store failure: logged once, not retried for a minute, shown in stats(), and requests pass', static function () {
    $dir = tmp_dir('down');
    $state = $dir . '/blocked/state';
    file_put_contents($dir . '/blocked', 'a file where the directory should be');
    $logged = [];
    $mk = static function () use ($state, &$logged) {
        return new Shield(['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'logger' => static function ($level, $msg, $ctx) use (&$logged) {
            $logged[] = $ctx['code'] ?? '';
        }]);
    };
    try {
        with_env(['REDME_SHIELD_QUIET' => null], static function () use ($mk, $state, $dir, &$logged) {
            for ($i = 0; $i < 6; $i++) { // six requests, six engines (PHP-FPM)
                $s = $mk();
                T::eq(st($s->decideRequest(['path' => '/api/orders', 'clientIp' => '198.51.100.7'])), 'pass');
                T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200, 'decoys still answer');
                T::ok($s->stats()['storeFault'] !== '', 'stats() says that quarantine is not shared');
                T::eq($s->stats()['storeWanted'], 'file');
                T::eq($s->stats()['store'], 'memory');
            }
            T::eq(count(array_keys($logged, 'state_store', true)), 1, 'one log line for six requests');
            $last = Shield::lastStoreFailure($state);
            T::ok($last !== null && $last['why'] !== '' && time() - $last['at'] < 5, 'doctor can show when and why');
            // The directory is repaired: the engine comes back to it once the minute is over, not before.
            unlink($dir . '/blocked');
            T::ok(strpos($mk()->stats()['storeFault'], 'not tried again') !== false);
            $mark = Shield::downMarkers($state)[0];
            touch($mark, time() - 120);
            $s = $mk();
            $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
            T::eq($s->stats()['storeFault'], '');
            T::eq($s->stats()['store'], 'file');
            T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 403, 'quarantine is shared again');
        });
    } finally {
        foreach (Shield::downMarkers($state) as $m) {
            @unlink($m);
        }
        rm_rf($dir);
    }
});

test('store failure: a marker that is not ours is never written through', static function () {
    $dir = tmp_dir('mark');
    $state = $dir . '/blocked/state';
    file_put_contents($dir . '/blocked', 'x');
    $mark = Shield::downMarkers($state)[0];
    file_put_contents($dir . '/victim', 'precious');
    try {
        if (!@symlink($dir . '/victim', $mark)) {
            return;
        }
        $s = new Shield(['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'logger' => static function () {
        }]);
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200);
        T::eq(file_get_contents($dir . '/victim'), 'precious');
    } finally {
        @unlink($mark);
        rm_rf($dir);
    }
});

test('file store: when it is full, reporting state is given up before quarantine entries', static function () {
    $dir = tmp_dir('full');
    try {
        $fs = new FileStore($dir . '/state', 256);
        $until = (time() + 3600) * 1000;
        for ($i = 0; $i < 100; $i++) {
            $fs->set("q/11.0.{$i}.", ["11.0.{$i}.5" => $until], 3600); // expires sooner than the rest
        }
        for ($i = 0; $i < 400; $i++) {
            $fs->set("is/{$i}", '203.0.113.1', 7 * 86400);
        }
        $left = 0;
        for ($i = 0; $i < 100; $i++) {
            $left += $fs->get("q/11.0.{$i}.") !== null ? 1 : 0;
        }
        T::eq($left, 100, 'every quarantine entry is still there');
        T::ok($fs->gc()['kept'] <= 256);
    } finally {
        rm_rf($dir);
    }
});

test('file store: the counter is updated under a lock held across the read and the write, and the store is cleaned at a bounded rate', static function () {
    $dir = tmp_dir('count');
    try {
        $fs = new FileStore($dir . '/state', 100000);
        $fs->set('q/first', 1, 60);
        T::eq(trim((string) file_get_contents($dir . '/state/.n')), '1');
        // Somebody else holds the lock: the figure is not touched (before, it was read and written regardless).
        $h = fopen($dir . '/state/.n', 'c+b');
        T::eq(flock($h, LOCK_EX), true);
        $t0 = microtime(true);
        $fs->set('q/second', 1, 60);
        T::ok(microtime(true) - $t0 < 1.0, 'waiting for the lock is bounded');
        T::eq(trim((string) file_get_contents($dir . '/state/.n')), '1', 'nothing was written without the lock');
        T::eq($fs->get('q/second'), 1, 'the entry itself was stored');
        flock($h, LOCK_UN);
        fclose($h);
        $fs->set('q/third', 1, 60);
        T::eq(trim((string) file_get_contents($dir . '/state/.n')), '2');
        $fs->set('q/third', 2, 60); // not a new file
        T::eq(trim((string) file_get_contents($dir . '/state/.n')), '2');
        // The figure is about right when several processes make files at the same time.
        $script = $dir . '/make.php';
        file_put_contents($script, '<?php require ' . var_export(dirname(__DIR__) . '/autoload.php', true) . '; $fs = new RedmeShield\Store\FileStore($argv[1], 100000); for ($i = 0; $i < 60; $i++) { $fs->set("w" . $argv[2] . "/" . $i, 1, 600); }');
        $procs = [];
        for ($w = 0; $w < 6; $w++) {
            $procs[] = proc_open([PHP_BINARY, $script, $dir . '/many', (string) $w], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        }
        foreach ($procs as $pr) {
            if (is_resource($pr)) {
                proc_close($pr);
            }
        }
        // The figure is approximate by design: a process that cannot get the lock within its short wait (about 25 ms)
        // leaves it as it is, so some of the 360 may be missing, more on a slow or busy machine. The bound therefore
        // does not depend on machine speed: never above 360, and far above what a read and write without the lock
        // leave (a few dozen).
        $n = (int) trim((string) file_get_contents($dir . '/many/.n'));
        T::ok($n >= 300 && $n <= 360, 'six processes, sixty new files each: about 360, got ' . $n);
    } finally {
        rm_rf($dir);
    }
});

test('the engine cleans a file store at most once an hour, from tick()', static function () {
    $dir = tmp_dir('clean');
    try {
        $s = new Shield(['stateDir' => $dir . '/state', 'seed' => 'unit-test-seed-0123456789', 'background' => 'off']);
        $fs = $s->store();
        T::eq($fs->name(), 'file');
        $files = static function () use ($dir) {
            return count((array) glob($dir . '/state/x/*/*.json'));
        };
        $expire = static function (string $key) use ($fs) {
            $fs->set($key, 1, 60);
            $p = new ReflectionMethod($fs, 'path');
            if (PHP_VERSION_ID < 80100) {
                $p->setAccessible(true);
            }
            touch($p->invoke($fs, $key), time() - 10);
        };
        foreach (['x/a', 'x/b', 'x/c'] as $k) {
            $expire($k);
        }
        T::eq($files(), 3);
        $s->tick();
        T::eq($files(), 0, 'tick() removed what had expired');
        $expire('x/d');
        $s->tick();
        T::eq($files(), 1, 'not again within the hour');
        $fs->delete('meta/gc');
        $s->tick();
        T::eq($files(), 0, 'when it is due');
        // A store in memory is not cleaned by the engine (it bounds itself), and nothing breaks.
        $m = new Shield(['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789']);
        T::eq($m->tick()['busy'], false);
    } finally {
        rm_rf($dir);
    }
});

test('state directory: made with its final mode whatever the umask, never repaired when somebody else made it, and the refusal is said once', static function () {
    $dir = tmp_dir('mkmode');
    $old = umask(0);
    try {
        foreach ([0000, 0022, 0077, 0200] as $i => $mask) {
            umask($mask);
            if ($mask === 0200) {
                mkdir($dir . '/s' . $i, 0700); // the umask of this one takes the owner's write bit away from every folder made
                chmod($dir . '/s' . $i, 0700);
            }
            $fs = new FileStore($dir . '/s' . $i . '/state');
            $fs->set('q/a', 1, 60);
            clearstatcache();
            T::eq(substr(sprintf('%o', fileperms($dir . '/s' . $i . '/state')), -4), '0700', 'umask ' . sprintf('%04o', $mask));
            T::eq($fs->get('q/a'), 1);
            T::eq(FileStore::inspect($dir . '/s' . $i . '/state')['state'], 'ok');
            foreach (glob($dir . '/s' . $i . '/state/*/*', GLOB_ONLYDIR) as $shard) {
                T::eq(substr(sprintf('%o', fileperms($shard)), -4), '0700', 'the folders below it too');
            }
        }
        umask($old);
        // A directory somebody else made first (here: loose, and a link) is refused and left exactly as it is.
        mkdir($dir . '/loose', 0777);
        chmod($dir . '/loose', 0777);
        mkdir($dir . '/real', 0755);
        chmod($dir . '/real', 0755);
        symlink($dir . '/real', $dir . '/link');
        $lines = [];
        $victim = $dir . '/victim';
        file_put_contents($victim, 'precious');
        with_env(['REDME_SHIELD_QUIET' => null], static function () use ($dir, &$lines, $victim) {
            foreach (['loose', 'link'] as $name) {
                $state = $dir . '/' . $name;
                // The place the failure is noted is taken by somebody else's file: it is not written through, and the
                // refusal is still said (once per process), not swallowed.
                $mark = Shield::downMarkers($state)[0];
                @unlink($mark);
                if (!@symlink($victim, $mark)) {
                    continue;
                }
                try {
                    for ($i = 0; $i < 5; $i++) {
                        $s = new Shield(['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'logger' => static function ($level, $msg, $ctx) use (&$lines, $name) {
                            if (($ctx['code'] ?? '') === 'state_store') {
                                $lines[$name][] = $msg;
                            }
                        }]);
                        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200, 'decoys still answer');
                        T::ok($s->stats()['storeFault'] !== '' && $s->stats()['store'] === 'memory', 'the directory is not used: the engine runs without a store');
                    }
                } finally {
                    @unlink($mark);
                }
            }
        });
        T::eq(file_get_contents($victim), 'precious');
        T::eq(substr(sprintf('%o', fileperms($dir . '/loose')), -4), '0777', 'not "repaired"');
        T::eq(substr(sprintf('%o', fileperms($dir . '/real')), -4), '0755', 'the target of a link is not touched');
        T::eq(count(glob($dir . '/real/*')), 0, 'and nothing is written into it');
        T::eq(count($lines['loose'] ?? []), 1, 'the refusal of a loose directory is said once: ' . json_encode($lines));
        T::ok(strpos($lines['loose'][0], 'accessed by other users') !== false, $lines['loose'][0]);
        T::eq(count($lines['link'] ?? []), 1, 'the refusal of a link is said once: ' . json_encode($lines));
        T::ok(strpos($lines['link'][0], 'symbolic link') !== false, $lines['link'][0]);
    } finally {
        umask($old);
        rm_rf($dir);
    }
});

test('crawler DNS: an address is looked up once per window, however many requests come while it is under way or after it failed', static function () {
    $store = new MemoryStore();
    $ip = '203.0.113.90';
    $now = 1800000000000.0;
    $lookups = 0;
    $make = null;
    $during = null;
    $resolver = [
        'reverse' => static function (string $addr) use (&$lookups, &$make, &$during, $ip) {
            $lookups++;
            if ($lookups === 1) {
                // While the first worker waits for the resolver, the same client sends more requests to others.
                $w2 = $make();
                $during = [st($w2->decideRequest(['path' => '/.env', 'clientIp' => $ip])), st($make()->decideRequest(['path' => '/', 'clientIp' => $ip]))];
                $w2->processDnsQueue();
            }
            throw new RuntimeException('resolver error'); // slow or failing: not "no such name"
        },
        'resolve' => static function () {
            return [];
        },
    ];
    $make = static function () use ($store, &$resolver, &$now) {
        return new Shield(['store' => $store, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'crawlerDns' => true, 'crawlerDnsResolver' => $resolver, 'clock' => static function () use (&$now) {
            return $now;
        }]);
    };
    $w1 = $make();
    T::eq(st($w1->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200);
    T::eq($store->get('meta/dnsq'), [$ip], 'queued once');
    T::eq($w1->processDnsQueue(), 1);
    T::eq($lookups, 1, 'one lookup, although two more requests came and one more worker ran the queue meanwhile');
    T::eq($during, [403, 403], 'meanwhile the address was an ordinary client (quarantined by the decoy it asked for)');
    T::eq($store->get('meta/dnsq'), null, 'and was not queued again');
    // After the failure: remembered for a while, nothing is looked up again.
    for ($i = 0; $i < 5; $i++) {
        $w = $make();
        $w->decideRequest(['path' => '/.env', 'clientIp' => $ip]);
        $w->processDnsQueue();
    }
    T::eq($lookups, 1, 'five more requests, no lookup');
    T::eq($make()->verifyCrawler($ip), '', 'not a crawler as far as is known');
    T::eq($lookups, 1);
    // When the window is over it is tried again, once.
    $now += Crawlers::DNS_ERR_MS + 1000;
    $w = $make();
    $w->decideRequest(['path' => '/.env', 'clientIp' => $ip]);
    $w->processDnsQueue();
    $w->processDnsQueue();
    T::eq($lookups, 2);
    // A name that is under an accepted suffix and confirms forward is a crawler; a worker that lost the race for the
    // address does not look it up and says what is known.
    $ok = '203.0.113.91';
    $good = [
        'reverse' => static function () {
            return ['crawl-1.googlebot.com.'];
        },
        'resolve' => static function () use ($ok) {
            return [$ok];
        },
    ];
    $s = new Shield(['store' => $store, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'crawlerDns' => true, 'crawlerDnsResolver' => $good]);
    T::eq($s->verifyCrawler($ok), 'googlebot');
    T::eq((new Shield(['store' => $store, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'crawlerDns' => true, 'crawlerDnsResolver' => $resolver]))->crawlerOf($ok), 'googlebot', 'known from the store');
    T::eq($lookups, 2, 'and the second engine looked nothing up');
});

test('the untrusted_proxy notice names the address as maskIps says', static function () {
    foreach ([false, true] as $mask) {
        $said = [];
        $s = new Shield(['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'maskIps' => $mask, 'onEvent' => static function ($e) use (&$said) {
            if (($e['code'] ?? '') === 'untrusted_proxy') {
                $said[] = $e['message'];
            }
        }]);
        foreach (['203.0.113.1', '203.0.113.2', '203.0.113.3'] as $client) {
            $s->resolveClient('198.51.100.9', ['x-forwarded-for' => $client]);
        }
        T::eq(count($said), 1);
        T::eq(strpos($said[0], 'Requests from 198.51.100.x carry') === 0, $mask, $said[0]);
        T::eq(strpos($said[0], 'Requests from 198.51.100.9 carry') === 0, !$mask, $said[0]);
        $said = [];
        $v6 = new Shield(['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'maskIps' => $mask, 'onEvent' => static function ($e) use (&$said) {
            if (($e['code'] ?? '') === 'untrusted_proxy') {
                $said[] = $e['message'];
            }
        }]);
        foreach (['203.0.113.1', '203.0.113.2', '203.0.113.3'] as $client) {
            $v6->resolveClient('2001:db8:aa:bb::9', ['x-forwarded-for' => $client]);
        }
        T::eq(strpos($said[0], $mask ? 'Requests from 2001:db8:aa::x carry' : 'Requests from 2001:db8:aa:bb::9 carry') === 0, true, $said[0]);
    }
});

// ---- long-running servers ----------------------------------------------------------------------------------------

test('memory store: every kind of entry is bounded like the same table of the other engines', static function () {
    $m = new MemoryStore();
    foreach (MemoryStore::LIMITS as $kind => $cap) {
        for ($i = 0; $i < $cap + 500; $i++) {
            $m->set("{$kind}/{$i}", 1, 3600);
        }
        T::eq($m->get("{$kind}/0"), null, "{$kind}: the oldest entries went first");
        T::eq($m->get("{$kind}/" . ($cap + 499)), 1);
    }
    T::ok($m->count() <= array_sum(MemoryStore::LIMITS), (string) $m->count());
    $m->set('b/short', 1, 1);
    T::eq($m->gc()['removed'], 0);
});

test('long-running server: one engine, many requests from many addresses, memory stays flat', static function () {
    // SOAK=1000000 runs the long version with the real table sizes; the short one uses small tables so that they are
    // full before measuring starts.
    $soak = (int) getenv('SOAK');
    $n = $soak ?: 120000;
    $s = new Shield(['store' => new MemoryStore($soak ? 0 : 256), 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'burst' => 'observe', 'logger' => static function () {
    }]);
    $ua = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
    $one = static function (int $i) use ($s, $ua): void {
        $v4 = ($i % 5) !== 0;
        $ip = $v4 ? (11 + ($i >> 24 & 63)) . '.' . ($i >> 16 & 255) . '.' . ($i >> 8 & 255) . '.' . ($i & 255) : sprintf('2001:db8:%x:%x::%x', $i >> 16 & 0xffff, $i & 0xffff, $i % 7 + 1);
        $path = ($i % 23) === 0 ? '/.env' : (($i % 29) === 0 ? '/.git/config' : '/api/orders/' . ($i % 97));
        [$dec, $ctx] = $s->handle(['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => $path . '?page=' . $i, 'REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'app.example.com', 'HTTP_USER_AGENT' => ($i % 41) === 0 ? 'sqlmap/1.8' : $ua]);
        if ($dec === null) {
            $s->finish($ctx, ($i % 11) === 0 ? 404 : 200);
        }
        if (($i % 1000) === 0) {
            $s->blocked(['ip' => $ip, 'email' => "u{$i}@example.org"]);
        }
    };
    $warm = (int) ($n / 2);
    for ($i = 0; $i < $warm; $i++) {
        $one($i * 7919);
    }
    gc_collect_cycles();
    $before = memory_get_usage();
    for ($i = $warm; $i < $n; $i++) {
        $one($i * 7919);
    }
    gc_collect_cycles();
    $grew = memory_get_usage() - $before;
    T::ok($grew < 1048576, "memory grew by {$grew} bytes over " . ($n - $warm) . ' requests');
    T::ok($s->store()->count() <= array_sum(MemoryStore::LIMITS) + MemoryStore::LIMIT_OTHER, (string) $s->store()->count());
    T::eq($s->stats()['requests'], $n);
});

test('long-running server: a request never sees what the previous one looked up', static function () {
    $dir = tmp_dir('long');
    try {
        $mk = static function () use ($dir) {
            return new Shield(['stateDir' => $dir . '/state', 'seed' => 'unit-test-seed-0123456789', 'background' => 'off']);
        };
        $worker = $mk(); // lives on
        T::eq(st($worker->decideRequest(['path' => '/', 'clientIp' => '203.0.113.50'])), 'pass');
        T::eq(st($mk()->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.50'])), 200, 'another worker quarantines the address');
        T::eq(st($worker->decideRequest(['path' => '/', 'clientIp' => '203.0.113.50'])), 403, 'the long-lived worker sees it on its next request');
    } finally {
        rm_rf($dir);
    }
});

test('stats() and the engine survive a store that returns anything at all', static function () {
    $junk = [null, 'x', -1, 1.5, [], ['a' => 'b'], ['t' => 'x', 'n' => 'y'], ['started' => 'never', 'c' => 'no', 'top' => ['/a' => 'many'], 'vis' => 7, 'recent' => 'x'], ['fails' => 'many', 'pausedUntil' => [], 'state' => 9, 'listsOk' => 'soon', 'gen' => 1], true];
    $store = new class($junk) implements RedmeShield\Store\StoreInterface {
        private $junk;
        private $i = 0;

        public function __construct(array $junk)
        {
            $this->junk = $junk;
        }

        public function get(string $key)
        {
            return $this->junk[$this->i++ % count($this->junk)];
        }

        public function set(string $key, $value, int $ttlS = 0): void
        {
        }

        public function delete(string $key): void
        {
        }

        public function update(string $key, callable $fn, int $ttlS = 0)
        {
            return $fn($this->get($key));
        }

        public function gc(): array
        {
            return ['kept' => 0, 'removed' => 0];
        }

        public function name(): string
        {
            return 'junk';
        }
    };
    $warnings = [];
    set_error_handler(static function ($no, $str) use (&$warnings) {
        $warnings[] = $str;
        return true;
    });
    try {
        $s = new Shield(['store' => $store, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => 'shs_0123456789abcdef', 'transport' => static function () {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
        }, 'logger' => static function () {
        }]);
        for ($i = 0; $i < 400; $i++) {
            $d = $s->decideRequest(['path' => $i % 3 ? '/api' : '/.env', 'clientIp' => '198.51.100.' . ($i % 250 + 1)]);
            T::ok($d === null || $d->status === 200 || $d->status === 403);
            $s->noteResponse(404, ['ip' => '198.51.100.9'], '/x');
            T::ok(is_array($s->stats()));
        }
    } finally {
        restore_error_handler();
    }
    T::eq($warnings, [], 'no PHP warning or notice either');
});

// ---- rules a paired server sends ---------------------------------------------------------------------------------

function paired(array $lists, array $extra = [], ?array &$calls = null): Shield
{
    $calls = [];
    $transport = static function ($method, $url, $headers, $body) use ($lists, &$calls) {
        $calls[] = ['method' => $method, 'url' => $url, 'body' => $body];
        if (substr($url, -9) === '/v1/lists') {
            $doc = (string) json_encode($lists);
            return ['status' => 200, 'headers' => ['x-shield-resp-sig' => resp_sig($headers, 200, $doc, 'shs_0123456789abcdef')], 'body' => $doc, 'error' => ''];
        }
        return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
    };
    $s = new Shield($extra + ['store' => new MemoryStore(), 'background' => 'off', 'seed' => 'unit-test-seed-0123456789', 'url' => 'https://rules.example', 'keyId' => 'sk_app_0123456789ab', 'secret' => 'shs_0123456789abcdef', 'transport' => $transport]);
    T::eq($s->refreshNow(), true);
    return $s;
}

test('loopback and private clients are not reported to the cloud; rules the engine does not apply are an info line, not a warning', static function () {
    $events = [];
    $s = paired(['version' => 'v1', 'cidr' => ['198.51.0.0/16', '10.0.0.0/8', '203.0.113.0/24'], 'dynamic_uas' => ['mozilla/5.0']], ['onEvent' => static function ($e) use (&$events) {
        $events[] = $e;
    }], $calls);
    $note = array_values(array_filter($events, static function ($e) {
        return ($e['code'] ?? '') === 'rules_rejected';
    }));
    T::eq(count($note), 1);
    T::eq($note[0]['level'], 'info');
    T::ok(strncmp($note[0]['message'], '3 rule(s) from the cloud were not applied locally: 2 address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, 1 path or User-Agent rule(s) broad enough to match ordinary traffic.', 196) === 0, $note[0]['message']);
    T::ok(!in_array('rules_rejected', $s->stats()['warnings'], true), 'not listed as a warning');
    T::eq($s->stats()['cloud']['rejectedRules'], 3);
    $before = count($calls);
    foreach (['127.0.0.1', '10.1.2.3', '192.168.0.5', '172.16.9.9', '169.254.1.1', '::1', 'fd00::7'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200, 'a local client still gets the decoy');
        $s->noteResponse(404, ['ip' => $ip], '/nothing-here');
    }
    $s->tick();
    T::eq(count(array_filter(array_slice($calls, $before), static function ($c) {
        return $c['method'] === 'POST' && substr($c['url'], -8) !== '/v1/sbom';
    })), 0, 'nothing about local clients leaves the process');
    $s->decideRequest(['path' => '/.env', 'clientIp' => '8.8.4.4']);
    $s->tick();
    $sent = implode("\n", array_map(static function ($c) {
        return $c['url'] . ' ' . $c['body'];
    }, array_slice($calls, $before)));
    T::ok(preg_match('#/v1/probes .*"ip":"8\.8\.4\.4"#', $sent) === 1 && preg_match('#/v1/events .*"ip":"8\.8\.4\.4"#', $sent) === 1, $sent);
    T::ok(preg_match('/127\.0\.0\.1|10\.1\.2\.3|192\.168|172\.16|169\.254|fd00/', $sent) !== 1);
});

test('WordPress: a rule from the rule server on a permalink waits for WordPress, and a page that exists is never a decoy', static function () {
    $lists = ['version' => 'v1', 'dynamic_decoys' => ['/shop/' => 'env', '/2026/hello-world/' => 'env', '/wp-login.php' => 'env', '/.env' => 'env'], 'dynamic_prefixes' => ['/old-backup/']];
    $wp = paired($lists, ['preset' => 'wordpress', 'deferRoutedDecoys' => true]);
    foreach (['/shop/', '/2026/hello-world/', '/old-backup/site.zip'] as $i => $path) {
        $ip = '203.0.113.' . (60 + $i);
        T::eq(st($wp->decideRequest(['path' => $path, 'clientIp' => $ip])), 'pass', "{$path} goes on to WordPress");
        T::eq($wp->hasDeferred(), true);
        T::eq($wp->resolveDeferred(false), null, 'WordPress found the page: nothing happens');
        T::eq($wp->blocked(['ip' => $ip]), false);
        T::eq($wp->hasDeferred(), false);
        $wp->decideRequest(['path' => $path, 'clientIp' => $ip]);
        $d = $wp->resolveDeferred(true);
        T::eq(st($d), 200, 'WordPress answered 404: the decoy is served');
        T::eq($wp->blocked(['ip' => $ip]), true);
    }
    T::eq(st($wp->decideRequest(['path' => '/wp-login.php', 'clientIp' => '203.0.113.70'])), 'pass');
    T::eq($wp->hasDeferred(), false, 'a preset path is real; nothing is deferred');
    T::eq(st($wp->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.71'])), 200, 'a built-in decoy path does not wait');
    T::eq(st($wp->decideRequest(['path' => '/shop/', 'clientIp' => '203.0.113.72'])), 'pass');
    T::eq(st($wp->decideRequest(['path' => '/', 'clientIp' => '203.0.113.73'])), 'pass');
    T::eq($wp->resolveDeferred(true), null, 'a deferred rule never carries over to the next request');
    $crawler = '66.249.66.1';
    $wp->decideRequest(['path' => '/shop/', 'clientIp' => $crawler]);
    T::eq($wp->resolveDeferred(true), null, 'a known crawler is let through here too');
    // Without the option (other adapters) the rule acts at once, as in the other engines.
    $plain = paired($lists);
    T::eq(st($plain->decideRequest(['path' => '/shop/', 'clientIp' => '203.0.113.74'])), 200);
});

// ---- limits shared with the other engines ------------------------------------------------------------------------

test('one set of numbers: every limit of the Node.js engine has the same value here', static function () {
    $src = (string) file_get_contents(repo_file('node/redme-shield.mjs'));
    $value = static function (string $expr): float {
        $prod = 1.0;
        foreach (explode('*', str_replace('**', '^', str_replace('_', '', $expr))) as $factor) {
            $p = array_map('trim', explode('^', $factor));
            $prod *= count($p) === 2 ? (float) $p[0] ** (float) $p[1] : (float) $p[0];
        }
        return $prod;
    };
    preg_match_all('/^const ([A-Z][A-Z0-9_]+) = ([0-9][0-9_ *]*);/m', $src, $m, PREG_SET_ORDER);
    $node = [];
    foreach ($m as $row) {
        $node[$row[1]] = $value($row[2]);
    }
    $map = [
        'MAX_PATH' => Shield::MAX_PATH, 'MAX_UA' => Shield::MAX_UA, 'MAX_AUTH' => Shield::MAX_AUTH, 'MAX_QUERY' => Shield::MAX_QUERY, 'MAX_EMAIL' => Shield::MAX_EMAIL, 'MAIL_LIST_MAX' => \RedmeShield\Lists::MAIL_LIST_MAX, 'MAIL_LIST_RETRY_MS' => Shield::MAIL_LIST_RETRY_MS, 'MAX_XFF' => Shield::MAX_XFF,
        'MAX_RESP_BYTES' => Shield::MAX_RESP_BYTES, 'CANARY_SCAN_BYTES' => Shield::CANARY_SCAN_BYTES, 'CANARY_MAX_WINDOWS' => Shield::CANARY_MAX_WINDOWS,
        'CANARY_MAX_CHECKS' => Shield::CANARY_MAX_CHECKS, 'CANARY_MAX_HEADERS' => Shield::CANARY_MAX_HEADERS, 'CANARY_MAX_PREFIXES' => Shield::CANARY_MAX_PREFIXES, 'EVENT_RESERVE' => Shield::EVENT_RESERVE,
        'CRAWLER_MIN_V4' => Crawlers::MIN_V4, 'CRAWLER_MIN_V6' => Crawlers::MIN_V6, 'CRAWLER_MAX_BYTES' => Crawlers::MAX_BYTES, 'CRAWLER_MAX_ENTRIES' => Crawlers::MAX_ENTRIES,
        'CRAWLER_DNS_CACHE' => MemoryStore::LIMITS['dns'], 'CRAWLER_DNS_FLYING' => Crawlers::DNS_QUEUE, 'CRAWLER_DNS_OK_MS' => Crawlers::DNS_OK_MS, 'CRAWLER_DNS_NO_MS' => Crawlers::DNS_NO_MS,
        'CRAWLER_DNS_ERR_MS' => Crawlers::DNS_ERR_MS, 'CRAWLER_GROW' => Crawlers::GROW, 'CRAWLER_GROW_ENTRIES' => Crawlers::GROW_ENTRIES, 'CRAWLER_GROW_V4' => Crawlers::GROW_V4,
        'CRAWLER_GROW_V6' => Crawlers::GROW_V6, 'CRAWLER_MAX_V4' => Crawlers::MAX_V4, 'CRAWLER_MAX_V6' => Crawlers::MAX_V6, 'CRAWLER_TOTAL_V4' => Crawlers::TOTAL_V4, 'CRAWLER_TOTAL_V6' => Crawlers::TOTAL_V6,
        'SIGNUP_MAX_TEXT' => Signup::MAX_TEXT, 'SIGNUP_MAX_ENTRIES' => MemoryStore::LIMITS['gn'], 'SIGNUP_WINDOW_S' => Signup::WINDOW_S, 'SIGNUP_STAMP_S' => Signup::STAMP_S, 'SIGNUP_OLD_STAMP_S' => Signup::OLD_STAMP_S, 'SIGNUP_MAX_COUNTERS' => Signup::MAX_COUNTERS,
        'INVENTORY_MAX' => 600, 'QUARANTINE_WIDE_56_AFTER' => Shield::QUARANTINE_WIDE_56_AFTER, 'QUARANTINE_PER_SUBNET' => Shield::QUARANTINE_PER_SUBNET,
    ];
    foreach ($map as $name => $mine) {
        T::ok(isset($node[$name]), "{$name} is no longer a constant of the Node.js engine: update this table");
        T::eq((float) $mine, $node[$name], $name);
    }
    // A limit added to the Node.js engine must be given a counterpart here (or be listed as not applicable).
    $notHere = ['MANIFEST_LIMIT', 'PACKAGE_MANIFEST_LIMIT', 'LOCK_LIMIT_BLOCKING', 'LOCK_LIMIT_YIELDING'];
    // Limits of what only the Node.js, Python and Go engines do so far (signed plan, request totals): this engine
    // announces none of it and is sent none of it.
    $notYet = ['POLICY_MAX_BYTES', 'POLICY_MAX_DEPTH', 'POLICY_MAX_NODES', 'POLICY_MAX_STRING', 'REFRESH_MAX_S', 'REFRESH_MIN_S', 'USAGE_EVERY_MS', 'USAGE_MAX_HOSTS'];
    T::eq(array_values(array_diff(array_keys($node), array_keys($map), $notHere, $notYet)), [], 'limits of the Node.js engine without a counterpart');
    T::eq(array_values(array_diff($notYet, array_keys($node))), [], 'a limit listed as not here yet is no longer a constant of the Node.js engine');
    // Table sizes the Node.js engine writes inline.
    $inline = [
        'q' => '/_qEvict\(this\._quarantine, (\d+)\)/', 'qs' => '/_qEvict\(this\._quarantineScoped, (\d+)\)/', 'is' => '/this\._issued\.size >= (\d+)/', 'st' => '/this\._strikes\.size >= (\d+)/',
        'b' => '/this\._bursts\.size >= (\d+)/', 'sc' => '/this\._scannerSeen\.size >= (\d+)/', 'cs' => '/k\.seen\.size >= (\d+)/',
    ];
    foreach ($inline as $kind => $rx) {
        T::eq(preg_match($rx, $src, $hit), 1, "{$kind}: not found in the Node.js engine");
        T::eq(MemoryStore::LIMITS[$kind], (int) $hit[1], $kind);
    }
    T::eq(preg_match("/^export const SDK_VERSION = '(\d+)\.(\d+)\.\d+';/m", $src, $v), 1);
    T::ok(version_compare(Shield::SDK_VERSION, "{$v[1]}.{$v[2]}.0", '>='), 'this engine is not older than the one its data was copied from');
});

test('update floors behave as in the other engines: a /19 or 128 entries are taken, more is not', static function () {
    $blocks = static function (int $n, int $bits): array {
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $out[] = $bits === 32 ? '11.0.' . ($i >> 8) . '.' . ($i & 255) . '/32' : (11 + $i) . '.0.0.0/' . $bits;
        }
        return $out;
    };
    $s = sh();
    T::eq($s->loadCrawlerRanges(['ops' => ['discord' => array_merge($blocks(40, 32), ['11.0.64.0/19'])]])['updated'], ['discord'], 'a newly published /19');
    $s = sh();
    T::ok(isset($s->loadCrawlerRanges(['ops' => ['discord' => array_merge($blocks(12, 32), ['11.0.128.0/17'])]])['kept']['discord']), 'a /17 is not');
    $s = sh();
    T::eq($s->loadCrawlerRanges(['ops' => ['oai-adsbot' => $blocks(128, 32)]])['updated'], ['oai-adsbot'], '128 entries for an operator that had 2');
    $s = sh();
    T::ok(isset($s->loadCrawlerRanges(['ops' => ['oai-adsbot' => $blocks(129, 32)]])['kept']['oai-adsbot']), '129 are not');
    $s = sh();
    T::eq($s->loadCrawlerRanges(['ops' => ['discord' => array_merge($blocks(20, 32), ['2a00:1450::/46'])]])['updated'], ['discord'], 'an IPv6 /46');
    $s = sh();
    T::ok(isset($s->loadCrawlerRanges(['ops' => ['discord' => array_merge($blocks(20, 32), ['2a00:1450::/45'])]])['kept']['discord']), 'a /45 is not');
    T::eq(Crawlers::domainFault('or.kr'), 'a public suffix, shared by unrelated sites');
    T::eq(Crawlers::domainFault('hs.fi'), '', 'the same label under another country code is an ordinary domain');
});

// ---- command line ------------------------------------------------------------------------------------------------

function cli_with(callable $transport, array &$out): Cli
{
    return new Cli(static function ($l) use (&$out) {
        $out[] = $l;
    }, $transport, static function () {
    });
}

test('CLI: an existing settings file keeps its owner, group and mode; a new one goes to the owner of its directory', static function () {
    $dir = tmp_dir('own');
    try {
        $env = $dir . '/.env';
        file_put_contents($env, "DATABASE_URL=postgres://x\n");
        chmod($env, 0640);
        if (is_root()) {
            chown($dir, 54321);
            chown($env, 54321);
            chgrp($env, 54322);
        }
        $r = Cli::upsertSettings($env, ['REDME_SHIELD_SEED' => str_repeat('a', 64)]);
        clearstatcache();
        $ino = fileinode($env);
        T::eq(fileperms($env) & 0777, 0640, 'mode kept');
        T::ok(strpos((string) file_get_contents($env), "DATABASE_URL=postgres://x\n") === 0);
        if (is_root()) {
            T::eq([fileowner($env), filegroup($env)], [54321, 54322], 'owner and group kept when root runs init');
            $new = $dir . '/redme-shield.config.php';
            Cli::upsertSettings($new, ['REDME_SHIELD_SEED' => str_repeat('b', 64)]);
            T::eq(fileowner($new), 54321, 'a new file belongs to the owner of the directory, not to root');
            T::eq(fileperms($new) & 0777, 0600);
        }
        // Where the file cannot be replaced (the directory is read-only for this user) it is rewritten in place.
        if (!is_root()) {
            chmod($dir, 0500);
            $r = Cli::upsertSettings($env, ['REDME_SHIELD_MODE' => 'observe']);
            chmod($dir, 0700);
            clearstatcache();
            T::eq($r['state'], 'written');
            T::eq(fileinode($env), $ino, 'same file');
            T::ok(strpos((string) file_get_contents($env), 'REDME_SHIELD_MODE="observe"') !== false);
        }
        T::eq(glob($dir . '/.env.tmp.*'), []);
    } finally {
        @chmod($dir, 0700);
        rm_rf($dir);
    }
});

test('CLI: help shows the three plans of the README with their prices and the pointer to the latest prices', static function () {
    $dir = tmp_dir('help');
    try {
        touch($dir . '/artisan');
        $help = [];
        $init = [];
        $net = static function () {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
        };
        T::eq(cli_with($net, $help)->run(['redme-shield', '--help'], $dir), 0);
        T::eq(cli_with($net, $init)->run(['redme-shield', 'init', '--offline'], $dir), 0);
        $h = implode("\n", $help);
        $i = implode("\n", $init);
        foreach (['Open source', '$0, free forever', 'Stopping common scans', 'Shield Pro', '$49/mo', '$490/yr (2 months free)', 'Live services that handle customer data', 'Shield Ultra', '$199/mo', '$1,990/yr (2 months free)', 'Attacks that keep coming back'] as $want) {
            T::ok(strpos($h, $want) !== false, $want);
        }
        T::eq(strpos($h, 'Redme Shield CLI v7.4.1 (PHP) — open-source AI hacking shield'), 0);
        T::ok(strpos($h, "\n  Latest prices: https://redme.ai\n\n") !== false);
        $end = "\n\nCloud connection: see https://redme.ai";
        T::eq(substr_compare(rtrim($h), $end, -strlen($end)), 0, 'the help ends with the pointer');
        T::eq(preg_match('/Starter|15 domains|trial|Harness/', $h . $i), 0);
        T::ok(strpos($i, 'Connect to Redme Cloud anytime: vendor/bin/redme-shield init (plans and prices: https://redme.ai)') !== false);
        T::eq(preg_match('/\$\s?\d/', $i), 0);
    } finally {
        rm_rf($dir);
    }
});

test('CLI init: what the pairing server sends is checked, not cleaned up: odd keys and foreign addresses are refused', static function () {
    $dir = tmp_dir('pair');
    try {
        file_put_contents($dir . '/.env', "APP=1\n");
        $run = static function (array $start, array $approved, array $args = []) use ($dir, &$out) {
            $out = [];
            $cli = cli_with(static function ($method, $url) use ($start, $approved) {
                $doc = substr($url, -10) === '/cli/start' ? $start + ['device_code' => 'dc', 'poll_secret' => 'ps', 'user_code' => 'ABCD-1234', 'authorize_url' => 'https://redme.ai/app/pair?code=ABCD-1234'] : $approved + ['status' => 'approved', 'key_id' => 'sk_app_0123456789ab', 'secret' => 'shs_very_secret_value_1234567890'];
                return ['status' => 200, 'headers' => [], 'body' => json_encode($doc), 'error' => ''];
            }, $out);
            return $cli->run(array_merge(['redme-shield', 'init', '--no-browser'], $args), $dir);
        };
        T::eq($run([], []), 0, 'the ordinary answer pairs');
        foreach ([["sk_app_\x1b]0;owned\x07"], ["sk_app_1\nLD_PRELOAD=/x"], ['sk_app "quoted"'], ['not-a-key'], [['sk_app_0123456789ab']]] as [$bad]) {
            file_put_contents($dir . '/.env', "APP=1\n");
            T::eq($run([], ['key_id' => $bad]), 1);
            $text = implode("\n", $out);
            T::ok(strpos($text, 'unexpected form') !== false, $text);
            T::eq(preg_match('/[\x00-\x09\x0b-\x1f\x7f]/', $text), 0, 'no control character reaches the terminal');
            T::ok(strpos((string) file_get_contents($dir . '/.env'), 'REDME_SHIELD_KEY_ID') === false, 'and nothing was stored');
        }
        T::eq($run([], ['secret' => "shs_x\x1b[2J"]), 1);
        foreach (['https://evil.example/app/pair', 'https://redme.ai.evil.example/x', 'https://redme.ai@evil.example/x', 'http://redme.ai/x', 'javascript:alert(1)'] as $url) {
            T::eq($run(['authorize_url' => $url], []), 1, $url);
            T::ok(strpos(implode("\n", $out), 'evil.example') === false && strpos(implode("\n", $out), 'another site') !== false, 'an address on another site is not shown');
        }
        foreach (['http://example.com', 'https://user:pw@redme.ai', 'ftp://redme.ai', 'https://redme.ai/$(id)'] as $base) {
            T::eq($run([], [], ['--url', $base]), 1, $base);
        }
        T::eq(Cli::printable("a\x1b[31mb\x07c\x9b" . "\xc2\x9b" . "d\ne"), "a[31mbc\x9bd\ne");
    } finally {
        rm_rf($dir);
    }
});

test('CLI init: a settings file that cannot be written stops the pairing before the server is asked', static function () {
    $dir = tmp_dir('pre');
    try {
        touch($dir . '/artisan');
        file_put_contents($dir . '/real.env', "A=1\n");
        symlink($dir . '/real.env', $dir . '/.env');
        $calls = 0;
        $out = [];
        $cli = cli_with(static function () use (&$calls) {
            $calls++;
            return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
        }, $out);
        T::eq($cli->run(['redme-shield', 'init', '--no-browser'], $dir), 1);
        T::eq($calls, 0, 'no key is issued that could not be stored');
        T::eq(file_get_contents($dir . '/real.env'), "A=1\n");
        T::ok(strpos(implode("\n", $out), 'Pairing was not started') !== false);
    } finally {
        rm_rf($dir);
    }
});

test('CLI doctor: the signed check goes to the address that came with the key', static function () {
    $dir = tmp_dir('doc');
    try {
        file_put_contents($dir . '/.env', "REDME_SHIELD_URL=https://collector.example\nREDME_SHIELD_SEED=" . str_repeat('c', 64) . "\n");
        chmod($dir . '/.env', 0600);
        with_env(['REDME_SHIELD_KEY_ID' => 'sk_app_0123456789ab', 'REDME_SHIELD_SECRET' => 'shs_very_secret_value_1234567890', 'REDME_SHIELD_STATE_DIR' => $dir . '/state'], static function () use ($dir) {
            $urls = [];
            $out = [];
            $cli = cli_with(static function ($method, $url) use (&$urls) {
                $urls[] = $url;
                return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
            }, $out);
            $cli->run(['redme-shield', 'doctor', '--json'], $dir);
            T::eq($urls, ['https://redme.ai/v1/lists'], 'the key from the environment is never used against an address from a file');
            T::ok(strpos($out[0], 'comes from .env but the key from environment') !== false);
        });
    } finally {
        rm_rf($dir);
    }
});

test('CLI wordpress-install and crawlers update: nothing is written through a symbolic link', static function () {
    $dir = tmp_dir('wpi');
    try {
        $wp = $dir . '/wp';
        mkdir($wp . '/wp-includes', 0700, true);
        mkdir($wp . '/wp-content/mu-plugins', 0700, true);
        file_put_contents($wp . '/wp-includes/version.php', '<?php');
        file_put_contents($dir . '/precious.txt', 'precious');
        mkdir($dir . '/elsewhere');
        $out = [];
        $cli = cli_with(static function () {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
        }, $out);
        symlink($dir . '/precious.txt', $wp . '/wp-content/mu-plugins/redme-shield.php');
        T::eq($cli->run(['redme-shield', 'wordpress-install', $wp], $dir), 1);
        T::eq(file_get_contents($dir . '/precious.txt'), 'precious');
        unlink($wp . '/wp-content/mu-plugins/redme-shield.php');
        rm_rf($wp . '/wp-content/mu-plugins/redme-shield');
        symlink($dir . '/elsewhere', $wp . '/wp-content/mu-plugins/redme-shield');
        T::eq($cli->run(['redme-shield', 'wordpress-install', $wp], $dir), 1);
        T::eq(count(scandir($dir . '/elsewhere')), 2, 'nothing was written into the directory the link points to');
        unlink($wp . '/wp-content/mu-plugins/redme-shield');
        T::eq($cli->run(['redme-shield', 'wordpress-install', $wp], $dir), 0, implode("\n", $out));
        $installed = [];
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($wp . '/wp-content/mu-plugins', FilesystemIterator::SKIP_DOTS)) as $f) {
            $installed[] = substr((string) $f, strlen($wp . '/wp-content/mu-plugins/'));
        }
        T::eq(preg_grep('#tests?/|tools/|bin/|Cli\.php|Laravel|Psr15#', $installed), [], 'only what a WordPress site runs is copied');
        T::ok(in_array('redme-shield/src/Shield.php', $installed, true) && in_array('redme-shield.php', $installed, true));
        T::eq($cli->run(['redme-shield', 'wordpress-install', $wp], $dir), 0, 'installing again over the same files works');
    } finally {
        rm_rf($dir);
    }
});

// ---- a settings file is never lost to a full disk ---------------------------------------------------------------

/**
 * Runs PHP code in a child process that may not grow a file beyond a few KB (what a full disk does to a write that
 * extends a file; the signal is ignored so that the write fails with an error). Returns [exit code, output], or null
 * where that cannot be arranged.
 */
function run_limited(string $code, array $env): ?array
{
    if (DIRECTORY_SEPARATOR !== '/' || !function_exists('proc_open') || !is_executable('/bin/sh')) {
        return null;
    }
    $spec = [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']];
    $p = @proc_open(['/bin/sh', '-c', 'trap "" XFSZ; ulimit -f 8 || exit 97; exec "$0" -d display_errors=0 -r "$1"', PHP_BINARY, $code], $spec, $pipes, null, $env + ['PATH' => getenv('PATH') ?: '/usr/bin:/bin']);
    if (!is_resource($p)) {
        return null;
    }
    fclose($pipes[0]);
    $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $rc = proc_close($p);
    return $rc === 97 ? null : [$rc, $out];
}

function big_env(): string
{
    $s = "APP_KEY=base64:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n";
    for ($i = 0; $i < 1500; $i++) {
        $s .= sprintf("VAR_%04d=value-%04d\n", $i, $i);
    }
    return $s;
}

test('CLI init: when the disk is full the existing .env is left exactly as it was', static function () {
    $dir = tmp_dir('full');
    try {
        $env = $dir . '/.env';
        $old = big_env();
        file_put_contents($env, $old);
        chmod($env, 0600);
        touch($dir . '/artisan');
        $auto = var_export(dirname(__DIR__) . '/autoload.php', true);
        $r = run_limited('require ' . $auto . '; exit((new RedmeShield\Cli(static function ($l) { echo $l, "\n"; }))->run(["redme-shield", "init", "--offline"], getenv("RMS_DIR")));', ['RMS_DIR' => $dir]);
        if ($r === null) {
            return;
        }
        T::ok($r[0] !== 0, 'the command says it failed: ' . $r[1]);
        T::eq(file_get_contents($env), $old, 'nothing the file held was lost');
        T::eq(glob($dir . '/.env.tmp.*'), [], 'no temporary file left behind');
    } finally {
        rm_rf($dir);
    }
});

test('a temporary file that cannot be created (the name is too long for the directory) leaves the existing file alone', static function () {
    $dir = tmp_dir('long');
    try {
        $f = $dir . '/.env-' . str_repeat('x', 245);
        if (@file_put_contents($f, "A=1\nB=2\n") === false) {
            return; // this file system does not take a 250-character name
        }
        $threw = false;
        try {
            Cli::writeKeeping($f, "A=1\nB=2\nC=3\n", stat($f), 0600);
        } catch (RuntimeException $e) {
            $threw = true;
        }
        T::ok($threw, 'the write is reported as not done');
        T::eq(file_get_contents($f), "A=1\nB=2\n", 'the file was not touched, in place or otherwise');
        T::eq(scandir($dir), ['.', '..', basename($f)]);
    } finally {
        rm_rf($dir);
    }
});

test('rewriting a file in place puts the old bytes back when the new ones do not fit', static function () {
    $dir = tmp_dir('inplace');
    try {
        $f = $dir . '/.env';
        $old = big_env();
        file_put_contents($f, $old);
        $new = "APP_KEY=base64:changed\n" . substr($old, strpos($old, "\n") + 1) . "# Redme Shield\nREDME_SHIELD_SEED=\"x\"\n";
        $call = 'require ' . var_export(dirname(__DIR__) . '/autoload.php', true) . '; $m = new ReflectionMethod(RedmeShield\Cli::class, "rewriteInPlace"); if (PHP_VERSION_ID < 80100) { $m->setAccessible(true); } try { $m->invoke(null, getenv("RMS_FILE"), file_get_contents(getenv("RMS_NEW"))); echo "written"; } catch (Throwable $e) { echo "failed"; }';
        file_put_contents($dir . '/new', $new);
        $r = run_limited($call, ['RMS_FILE' => $f, 'RMS_NEW' => $dir . '/new']);
        if ($r !== null) {
            T::eq($r[1], 'failed');
            T::eq(file_get_contents($f), $old, 'the file holds what it held');
        }
        // And without a limit: grown, shortened and edited in the middle, the same file with the new content.
        $m = new ReflectionMethod(Cli::class, 'rewriteInPlace');
        if (PHP_VERSION_ID < 80100) {
            $m->setAccessible(true); // no effect since 8.1, deprecated since 8.5
        }
        chmod($f, 0640);
        $ino = fileinode($f);
        foreach ([$new, "short\n", $old . "more\n", substr($old, 0, 5000) . 'X' . substr($old, 5001), ''] as $body) {
            $m->invoke(null, $f, $body);
            clearstatcache();
            T::eq(file_get_contents($f), $body);
            T::eq(fileinode($f), $ino, 'the same file');
            T::eq(fileperms($f) & 0777, 0640);
        }
    } finally {
        rm_rf($dir);
    }
});

// ---- notices while the state directory is down -------------------------------------------------------------------

test('store down: every notice is given at most once a day, not once per request', static function () {
    $dir = tmp_dir('quiet');
    file_put_contents($dir . '/blocked', 'a file where the directory should be');
    $state = $dir . '/blocked/state';
    $badConfig = $dir . '/bad.conf';
    file_put_contents($badConfig, "REDME_SHIELD_MODE=observe\n");
    chmod($badConfig, 0666);
    $notes = static function () {
        foreach ((array) glob(sys_get_temp_dir() . '/redme-shield-*.note') as $f) {
            @unlink($f);
        }
        foreach ((array) glob(sys_get_temp_dir() . '/redme-shield-*.down') as $f) {
            @unlink($f);
        }
    };
    try {
        $cases = [
            'no seed, a directory that cannot be used' => [['stateDir' => $state], 'no_seed'],
            'a store that is not supported' => [['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789', 'storeKind' => 'apcu'], 'store_unsupported'],
            'two proxies assumed' => [['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789', 'trustProxyHops' => 2], 'hops_multi'],
            'a refused settings file' => [['stateDir' => $state, 'seed' => 'unit-test-seed-0123456789'], 'config_ignored'],
        ];
        foreach ($cases as $name => [$opts, $code]) {
            $notes();
            $lines = [];
            with_env(['REDME_SHIELD_QUIET' => null], static function () use ($opts, $code, $name, $badConfig, &$lines) {
                if ($code === 'config_ignored') {
                    Shield::configure($badConfig);
                }
                for ($i = 0; $i < 30; $i++) { // thirty requests, thirty engines (PHP-FPM)
                    $s = new Shield($opts + ['background' => 'off', 'logger' => static function ($level, $msg, $ctx) use (&$lines) {
                        $lines[] = $ctx['code'] ?? '';
                    }]);
                    T::eq(st($s->decideRequest(['path' => '/api/orders', 'clientIp' => '198.51.100.7'])), 'pass', $name);
                    $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
                    T::ok($s->stats()['storeFault'] !== '', $name);
                }
                Shield::configure(['REDME_SHIELD_MODE' => '']);
                Shield::configure($badConfig . '.none');
            });
            $count = array_count_values($lines);
            T::ok(max($count ?: [0]) <= 1, $name . ': ' . json_encode($count));
            T::eq($count[$code] ?? 0, 1, $name . ': the notice itself is given once: ' . json_encode($count));
        }
    } finally {
        $notes();
        Shield::configure(['REDME_SHIELD_MODE' => '']);
        rm_rf($dir);
    }
});

// ---- the command line never makes the state directory ------------------------------------------------------------

test('CLI doctor and tick: the state directory is looked at, never made', static function () {
    $dir = tmp_dir('cli-state');
    try {
        touch($dir . '/artisan');
        mkdir($dir . '/storage/framework', 0775, true);
        file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\n");
        chmod($dir . '/.env', 0600);
        $laravel = $dir . '/storage/framework/redme-shield';
        $custom = $dir . '/elsewhere/state';
        $out = [];
        $cli = cli_with(static function () {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
        }, $out);
        $rc = $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
        $text = implode("\n", $out);
        T::eq(file_exists($laravel), false, 'doctor did not make the Laravel state directory');
        T::ok(strpos($text, 'does not exist yet') !== false, $text);
        T::ok(strpos($text, 'QUARANTINE IS OFF') === false, 'and does not claim that quarantine is off');
        T::eq($rc, 0, $text);
        $out = [];
        T::eq($cli->run(['redme-shield', 'tick'], $dir), 0, implode("\n", $out));
        T::eq(file_exists($laravel), false, 'tick did not make it either');
        T::ok(strpos(implode("\n", $out), 'does not exist yet') !== false, implode("\n", $out));
        // Another place, named in the settings: the same.
        file_put_contents($dir . '/.env', 'REDME_SHIELD_STATE_DIR=' . $custom . "\n", FILE_APPEND);
        $out = [];
        $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
        $cli->run(['redme-shield', 'tick'], $dir);
        T::eq(file_exists($dir . '/elsewhere'), false);
        // A directory that belongs to somebody else is said to be so, and left alone.
        $foreign = is_root() ? $dir . '/foreign' : '/usr';
        if (is_root()) {
            mkdir($foreign, 0700);
            chown($foreign, 54321);
        }
        file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$foreign}\n");
        $out = [];
        $rc = $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
        $text = implode("\n", $out);
        T::eq($rc, 0, 'a healthy site is not a failed check only because another account ran it: ' . $text);
        T::ok(preg_match('/! store +State directory .* belongs to uid \d+/', $text) === 1 && strpos($text, 'this account cannot tell') !== false, $text);
        T::ok(strpos($text, 'QUARANTINE IS OFF') === false && strpos($text, 'private (0700') === false, 'neither a false alarm nor a false all-clear');
        $out = [];
        T::eq($cli->run(['redme-shield', 'tick'], $dir), 1);
        T::ok(preg_match('/belongs to uid \d+/', implode("\n", $out)) === 1, implode("\n", $out));
        // When the web server has said that it cannot use the directory, it is a failure after all (the marker carries the web user's id).
        if (is_root()) {
            $marker = Shield::downMarkers($foreign, '54321')[0];
            file_put_contents($marker, json_encode(['at' => time(), 'logged' => time(), 'why' => 'the state directory belongs to another user']));
            chown($marker, 54321);
            $out = [];
            $rc = $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
            $text = implode("\n", $out);
            T::eq($rc, 1, $text);
            T::ok(strpos($text, 'the web server could not use it') !== false && strpos($text, 'QUARANTINE IS OFF for the web server') !== false, $text);
            unlink($marker);
        }
        // A directory behind a place this user may not enter is not reported as missing either.
        if (!is_root()) {
            mkdir($dir . '/locked', 0700);
            chmod($dir . '/locked', 0000);
            file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$dir}/locked/state\n");
            $out = [];
            $rc = $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
            $text = implode("\n", $out);
            $outTick = [];
            $rcTick = cli_with(static function () {
                return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
            }, $outTick)->run(['redme-shield', 'tick'], $dir);
            chmod($dir . '/locked', 0700);
            T::eq($rc, 0, $text);
            T::ok(strpos($text, 'cannot enter') !== false && strpos($text, 'does not exist yet') === false, $text);
            T::eq($rcTick, 1, implode("\n", $outTick));
            T::ok(strpos(implode("\n", $outTick), 'cannot enter') !== false);
        }
        // A directory the engine would refuse because others can enter it.
        $loose = $dir . '/loose';
        mkdir($loose, 0777);
        chmod($loose, 0777);
        file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$loose}\n");
        $out = [];
        T::eq($cli->run(['redme-shield', 'doctor', '--offline'], $dir), 1);
        T::ok(strpos(implode("\n", $out), 'can be accessed by other users') !== false);
        // One that is ours and private is probed, and found good.
        $mine = $dir . '/mine';
        mkdir($mine, 0700);
        file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$mine}\n");
        $out = [];
        T::eq($cli->run(['redme-shield', 'doctor', '--offline'], $dir), 0, implode("\n", $out));
        T::ok(strpos(implode("\n", $out), 'private (0700, owned by this user)') !== false);
    } finally {
        rm_rf($dir);
    }
});

test('the engine of a web request still makes its state directory; one built for the command line does not', static function () {
    $dir = tmp_dir('mk');
    try {
        $s = new Shield(['stateDir' => $dir . '/web', 'seed' => 'unit-test-seed-0123456789', 'background' => 'off']);
        $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
        T::eq(is_dir($dir . '/web'), true);
        T::eq(substr(sprintf('%o', fileperms($dir . '/web')), -4), '0700');
        $c = new Shield(['stateDir' => $dir . '/cli', 'stateCreate' => false, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'logger' => static function () {
        }]);
        $c->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
        T::eq(file_exists($dir . '/cli'), false);
        T::eq(FileStore::inspect($dir . '/cli')['state'], 'missing');
        T::eq(FileStore::inspect($dir . '/web')['state'], 'ok');
    } finally {
        foreach (Shield::downMarkers($dir . '/cli') as $m) {
            @unlink($m);
        }
        rm_rf($dir);
    }
});

// ---- WordPress: an address WordPress redirects is not a decoy ----------------------------------------------------

test('WordPress: the decoy waits behind every other template_redirect handler, so a redirect has already ended the request', static function () {
    $had = $GLOBALS['wp_filter'] ?? null;
    unset($GLOBALS['wp_filter']);
    try {
        $m = new ReflectionMethod(Runtime::class, 'deferToWordPress');
        if (PHP_VERSION_ID < 80100) {
            $m->setAccessible(true); // no effect since 8.1, deprecated since 8.5
        }
        $wp = paired(['version' => 'v1', 'dynamic_decoys' => ['/old-name/' => 'env']], ['preset' => 'wordpress', 'deferRoutedDecoys' => true]);
        $wp->decideRequest(['path' => '/old-name/', 'clientIp' => '203.0.113.80']);
        T::eq($wp->hasDeferred(), true);
        $m->invoke(null, $wp, []);
        $hooks = $GLOBALS['wp_filter']['template_redirect'] ?? [];
        T::eq(array_keys($hooks), [PHP_INT_MAX], 'one handler, after all others (WordPress itself uses 10 and 1000)');
        T::eq(Runtime::LAST, PHP_INT_MAX);
    } finally {
        unset($GLOBALS['wp_filter']);
        if ($had !== null) {
            $GLOBALS['wp_filter'] = $had;
        }
    }
});

// ---- checks that the safeguards are wired in --------------------------------------------------------------------

test('a settings file inside the document root is refused where the engine is started, and the engine then ignores it', static function () {
    $dir = tmp_dir('wire');
    try {
        mkdir($dir . '/public', 0700);
        $inside = $dir . '/public/redme-shield.config.php';
        $outside = $dir . '/redme-shield.config.php';
        foreach ([$inside, $outside] as $f) {
            file_put_contents($f, "REDME_SHIELD_MODE=\"observe\"\n");
            chmod($f, 0600);
        }
        T::eq(Runtime::loadConfig($inside, $dir . '/public'), true, 'refused');
        T::eq(Shield::fromEnv(['store' => new MemoryStore(), 'background' => 'off', 'logger' => static function () {
        }])->mode, 'enforce', 'its settings were not applied');
        T::eq(Runtime::loadConfig($outside, $dir . '/public'), false, 'one outside the root is read');
        T::eq(Shield::fromEnv(['store' => new MemoryStore(), 'background' => 'off'])->mode, 'observe');
    } finally {
        Shield::configure(['REDME_SHIELD_MODE' => '']);
        Shield::configure($dir . '/.none');
        rm_rf($dir);
    }
});

test('the session is written and unlocked before background work (not on the command line)', static function () {
    if (PHP_SAPI !== 'cli' || !function_exists('session_start') || headers_sent()) {
        return;
    }
    $dir = tmp_dir('sess');
    $old = [ini_get('session.save_path'), ini_get('session.use_cookies'), ini_get('session.cache_limiter')];
    try {
        ini_set('session.save_path', $dir);
        ini_set('session.use_cookies', '0');
        ini_set('session.cache_limiter', '');
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        T::ok(@session_start(), 'a session is open');
        T::eq(Shield::releaseSession('cli'), false, 'the command line leaves it alone');
        T::eq(session_status(), PHP_SESSION_ACTIVE);
        T::eq(Shield::releaseSession('fpm-fcgi'), true);
        T::eq(session_status(), PHP_SESSION_NONE, 'closed, so the next request of the visitor does not wait');
        T::eq(Shield::releaseSession('fpm-fcgi'), false, 'nothing to close');
    } finally {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_write_close();
        }
        ini_set('session.save_path', (string) $old[0]);
        ini_set('session.use_cookies', (string) $old[1]);
        ini_set('session.cache_limiter', (string) $old[2]);
        rm_rf($dir);
    }
});

test('class files that depend on something outside the package return quietly when requested directly', static function () {
    $php = dirname(__DIR__);
    $checked = 0;
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($php . '/src', FilesystemIterator::SKIP_DOTS)) as $f) {
        $code = (string) file_get_contents((string) $f);
        if (preg_match('/^(?:final )?(class|interface) \w+ (?:implements|extends) (\w+)/m', $code, $m) !== 1) {
            continue;
        }
        $checked++;
        T::ok(preg_match('/^if \(!(?:class|interface)_exists\(' . $m[2] . '::class\)\) \{\s*return;\s*\}$/m', $code) === 1, substr((string) $f, strlen($php) + 1) . ' has its direct-request guard');
        if (DIRECTORY_SEPARATOR === '/' && function_exists('proc_open')) {
            $p = proc_open([PHP_BINARY, '-d', 'display_errors=1', '-d', 'error_reporting=-1', (string) $f], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes);
            if (is_resource($p)) {
                fclose($pipes[0]);
                $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
                $rc = proc_close($p);
                T::eq([$rc, $out], [0, ''], substr((string) $f, strlen($php) + 1) . ' printed something when run on its own');
            }
        }
    }
    T::ok($checked >= 4, 'the guarded files were found');
});

test('the test runner fails when the run ends early', static function () {
    if (DIRECTORY_SEPARATOR !== '/' || !function_exists('proc_open')) {
        return;
    }
    $dir = tmp_dir('runner');
    try {
        mkdir($dir . '/tests');
        copy(__DIR__ . '/run.php', $dir . '/tests/run.php');
        copy(__DIR__ . '/harness.php', $dir . '/tests/harness.php');
        copy(__DIR__ . '/count_hmac.php', $dir . '/tests/count_hmac.php');
        file_put_contents($dir . '/autoload.php', "<?php\n");
        file_put_contents($dir . '/tests/test_exit.php', "<?php\ntest('a test that ends the run', static function () { exit(0); });\n");
        $p = proc_open([PHP_BINARY, $dir . '/tests/run.php'], [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, null, ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'TMPDIR' => $dir]);
        fclose($pipes[0]);
        $out = stream_get_contents($pipes[1]) . stream_get_contents($pipes[2]);
        $rc = proc_close($p);
        T::ok($rc !== 0, 'exit code ' . $rc . ': ' . $out);
        T::ok(strpos($out, 'ended before') !== false, $out);
    } finally {
        rm_rf($dir);
    }
});

// ---- the first words of the command line: version, help, no command, something that is not a command -------------------

function entry_vectors(): array
{
    $v = json_decode((string) file_get_contents(repo_file('tests/cli_vectors.json')), true);
    T::ok(is_array($v) && count($v['entry']) > 20, 'the shared vectors');
    return $v['entry'];
}

function check_entry(array $c, int $rc, string $out, string $err): void
{
    $label = json_encode($c['args']);
    if ($c['result'] === 'version') {
        T::eq([$rc, $out, $err], [0, 'redme-shield (php) ' . Shield::SDK_VERSION, ''], $label);
    } elseif ($c['result'] === 'help') {
        T::eq($rc, 0, $label);
        T::eq(strpos($out, 'Redme Shield CLI v' . Shield::SDK_VERSION . ' (PHP) — open-source AI hacking shield' . "\n"), 0, $label);
        T::eq($err, '', $label);
    } else {
        T::eq([$rc, $out, $err], [2, '', $c['msg'] . ' Run `vendor/bin/redme-shield --help`.'], $label);
    }
}

test('CLI: version, help, no command, an unknown command or option: nothing is written and nothing is called', static function () {
    $dir = tmp_dir('entry');
    try {
        $calls = [];
        $trap = static function () use (&$calls) {
            $calls[] = 'called';
            throw new RuntimeException('must not be called');
        };
        foreach (entry_vectors() as $c) {
            $out = [];
            $err = [];
            $cli = new Cli(static function ($l) use (&$out) {
                $out[] = $l;
            }, $trap, $trap, static function ($l) use (&$err) {
                $err[] = $l;
            });
            $rc = $cli->run(array_merge(['redme-shield'], $c['args']), $dir);
            check_entry($c, $rc, implode("\n", $out), implode("\n", $err));
            T::eq(array_values(array_diff((array) scandir($dir), ['.', '..'])), [], json_encode($c['args']) . ': nothing is written');
        }
        T::eq($calls, []);
    } finally {
        rm_rf($dir);
    }
});

test('CLI: the same in a real process in which every network function, name lookup and child process is switched off and recorded: none is reached', static function () {
    if (!function_exists('proc_open')) {
        return;
    }
    $root = tmp_dir('entry-real');
    $work = $root . '/work';
    mkdir($work);
    $trace = $root . '/trace.log';
    $hook = $root . '/hook.php';
    // PHP 7: a call to a function that is switched off raises a warning, and the hook writes down every such warning. PHP 8: it is a fatal error.
    file_put_contents($hook, '<?php set_error_handler(static function ($n, $s) { if (strpos($s, "disabled") !== false) { file_put_contents(getenv("RMS_TRACE"), $s . "\n", FILE_APPEND); } return false; });');
    $off = 'curl_init,curl_exec,curl_multi_exec,fsockopen,pfsockopen,stream_socket_client,proc_open,popen,shell_exec,exec,passthru,system,mail,dns_get_record,gethostbyname,gethostbynamel';
    $run = static function (array $args) use ($work, $trace, $hook, $off): array {
        $cmd = array_merge([PHP_BINARY, '-d', 'disable_functions=' . $off, '-d', 'allow_url_fopen=0', '-d', 'auto_prepend_file=' . $hook, '-d', 'display_errors=0'], $args);
        $p = proc_open($cmd, [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $work, ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'RMS_TRACE' => $trace]);
        if (!is_resource($p)) {
            throw new RuntimeException('cannot start php');
        }
        fclose($pipes[0]);
        $out = (string) stream_get_contents($pipes[1]);
        $err = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        return [proc_close($p), rtrim($out, "\n"), rtrim($err, "\n")];
    };
    try {
        foreach (entry_vectors() as $c) {
            [$rc, $out, $err] = $run(array_merge([repo_file('php/bin/redme-shield')], $c['args']));
            check_entry($c, $rc, $out, $err);
            T::eq(array_values(array_diff((array) scandir($work), ['.', '..'])), [], json_encode($c['args']) . ': nothing is written');
            T::ok(!file_exists($trace), json_encode($c['args']) . ': no network function, lookup or child process was reached');
        }
        // Control: the switch works. PHP 7 warns about a call to a function that is switched off (written down by the
        // hook); PHP 8 ends with a fatal error (exit code 255).
        file_put_contents($root . '/control.php', '<?php exec("true");');
        [$rc] = $run([$root . '/control.php']);
        T::ok($rc === 255 || (file_exists($trace) && strpos((string) file_get_contents($trace), 'exec') !== false), 'a call to a function that is switched off is seen');
    } finally {
        rm_rf($root);
    }
});

test('the version is the same everywhere it is written', static function () {
    $root = dirname(__DIR__, 2);
    $change = (string) file_get_contents($root . '/CHANGELOG.md');
    T::eq(preg_match('/^## (\d+\.\d+\.\d+)\b/m', $change, $m), 1);
    T::eq(Shield::SDK_VERSION, $m[1], 'the engine and the top of the changelog');
    T::ok(strpos((string) file_get_contents(dirname(__DIR__) . '/wordpress/redme-shield.php'), ' * Version: ' . Shield::SDK_VERSION . "\n") !== false, 'the plugin header');
    if (is_file($root . '/ruby/lib/redme_shield/version.rb')) {
        T::ok(strpos((string) file_get_contents($root . '/ruby/lib/redme_shield/version.rb'), "SDK_VERSION = '" . Shield::SDK_VERSION . "'") !== false, 'the Ruby engine');
    }
});

test('packaged PHP files do nothing when a web server runs them directly', static function () {
    $php = dirname(__DIR__);
    foreach (['tests/run.php', 'tests/harness.php', 'tests/test_engine.php', 'tests/test_vectors.php', 'tests/test_hardening.php', 'tools/sync-spec.php', 'bin/redme-shield'] as $f) {
        T::ok(preg_match('/\A(?:#![^\n]*\n)?<\?php\n(?:\/\/[^\n]*\n)*if \(PHP_SAPI !== \'cli\' && PHP_SAPI !== \'phpdbg\'\) \{\n    http_response_code\(404\);\n    exit;/', (string) file_get_contents($php . '/' . $f)) === 1, "{$f} starts with the command-line guard");
    }
    foreach (['prepend.php', 'autoload.php', 'wordpress/redme-shield.php'] as $f) {
        T::ok(strpos((string) file_get_contents($php . '/' . $f), 'PHP_VERSION_ID < 70400') !== false, "{$f} steps aside on an old PHP");
    }
    // Every other file only defines one class (or returns data): nothing runs at file level.
    foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($php . '/src', FilesystemIterator::SKIP_DOTS)) as $f) {
        $code = (string) file_get_contents((string) $f);
        $body = preg_replace('/^(?:final |abstract )?(?:class|interface) .*\z/ms', '', $code);
        $body = preg_replace('#/\*.*?\*/|//[^\n]*#s', '', (string) $body);
        $body = preg_replace('/^(?:<\?php|namespace [^;]+;|use [^;]+;)\s*$/m', '', (string) $body);
        $body = preg_replace('/^if \(!(?:class_exists|interface_exists|function_exists)\([^)]*\)\) \{\s*return(?: \[\])?;\s*\}\s*$/m', '', (string) $body);
        $body = trim((string) preg_replace('/^return \[.*\];\s*\z/ms', '', trim((string) $body)));
        T::eq($body, '', substr((string) $f, strlen($php) + 1) . ' has code at file level');
    }
});

// ---- quarantine by network, path exemptions, reports, crawler lookups and the state store ------------------------------

use RedmeShield\Store\StoreInterface;

/** A memory store that notes the key of every write. */
function keyed_store(): StoreInterface
{
    return new class implements StoreInterface {
        public $inner;
        public $keys = [];

        public function __construct()
        {
            $this->inner = new MemoryStore();
        }

        public function get(string $key)
        {
            return $this->inner->get($key);
        }

        public function set(string $key, $value, int $ttlS = 0): void
        {
            $this->keys[$key] = true;
            $this->inner->set($key, $value, $ttlS);
        }

        public function delete(string $key): void
        {
            $this->inner->delete($key);
        }

        public function update(string $key, callable $fn, int $ttlS = 0)
        {
            $this->keys[$key] = true;
            return $this->inner->update($key, $fn, $ttlS);
        }

        public function gc(): array
        {
            return $this->inner->gc();
        }

        public function name(): string
        {
            return 'memory';
        }

        /** How many keys of one kind ("q", "qs", "st", "b") were written. */
        public function kind(string $kind): int
        {
            return count(array_filter(array_keys($this->keys), static function ($k) use ($kind) {
                return strncmp($k, $kind . '/', strlen($kind) + 1) === 0;
            }));
        }
    };
}

test('quarantine holds an IPv6 /64 as one visitor: any address of it is refused, and a /64 is one entry', static function () {
    $store = keyed_store();
    $s = sh(['store' => $store]);
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '2001:db8:1:2::1'])), 200);
    foreach (['2001:db8:1:2::2', '2001:db8:1:2:ffff:ffff:ffff:ffff', '2001:db8:1:2:dead:beef:0:1', '2001:0DB8:1:2:0:0:0:9'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => $ip])), 403, $ip);
        T::eq($s->blocked(['ip' => $ip]), true, $ip);
    }
    T::eq($s->blocked(['ip' => '2001:db8:1:3::1']), false, 'the next /64 is another visitor');
    T::eq(st($s->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:3::1'])), 'pass');
    T::eq($s->blocked(['ip' => '2001:db8:2:2::1']), false, 'and so is the same /64 under another /48');
    // A fresh engine on the same store (the next request) sees the same.
    T::eq(st(sh(['store' => $store])->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2:1:2:3:4'])), 403);
    // Control: IPv4 is held by address, as before.
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '198.51.100.7'])), 200);
    T::eq($s->blocked(['ip' => '198.51.100.8']), false);
    T::eq($s->blocked(['ip' => '198.51.100.7']), true);
    // 300 addresses of one /64 hit decoys one after the other (a new engine each time): one quarantine entry, one escalation counter.
    $store = keyed_store();
    for ($i = 1; $i <= 300; $i++) {
        sh(['store' => $store])->decideRequest(['path' => '/.env', 'clientIp' => sprintf('2001:db8:9:9:%x:%x:%x:%x', $i, $i * 3, $i * 7, $i * 11)]);
    }
    T::eq($store->kind('q'), 1, 'one document for the /48, not one per address');
    T::eq(count($store->inner->get('q/2001:db8:9::/48') ?? []), 1, 'with one member');
    // 70 different /64 of one /48, with quarantineWiden off: the first 64 are held, the 65th is not (a /48 document holds 64 entries).
    $s = sh(['quarantineWiden' => 'off']);
    for ($i = 1; $i <= 70; $i++) {
        $s->decideRequest(['path' => '/.env', 'clientIp' => sprintf('2001:db8:7:%x::1', $i)]);
    }
    T::eq($s->blocked(['ip' => '2001:db8:7:40::1']), true, 'the 64th /64');
    T::eq($s->blocked(['ip' => '2001:db8:7:41::1']), false, 'the 65th /64 of one /48 is not held');
    // stats() keeps the address that was seen, not the /64.
    $r = sh();
    $r->decideRequest(['path' => '/.env', 'clientIp' => '2001:db8:1:2::77']);
    T::eq($r->stats()['recent'][0]['ip'], '2001:db8:1:2::77');
});

test('quarantine: IPv6 addresses that are not one visitor per /64 (translation prefixes, Teredo, private ranges) are held by address, private ones never', static function () {
    $s = sh();
    foreach (['64:ff9b::c633:6407', '2001:0:4136:e378:8000:63bf:3fff:fdd2'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200, $ip);
        T::eq($s->blocked(['ip' => $ip]), true, $ip);
    }
    T::eq($s->blocked(['ip' => '64:ff9b::c633:6408']), false, 'NAT64: a different address is another visitor');
    T::eq($s->blocked(['ip' => '2001:0:4136:e378:8000:63bf:3fff:fdd3']), false, 'Teredo: a different address is another visitor');
    foreach (['fd12:3456:789a:1::5', 'fe80::1:2:3:4', 'fc00::1', '::1'] as $ip) {
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip])), 200, $ip);
        T::eq($s->blocked(['ip' => $ip]), false, "{$ip} is never quarantined");
    }
    // A scoped quarantine (peer + claimed client) is per /64 of the peer too.
    $q = sh();
    $quarantine = new ReflectionMethod(Shield::class, 'quarantineIp');
    if (PHP_VERSION_ID < 80100) {
        $quarantine->setAccessible(true);
    }
    T::eq($quarantine->invoke($q, '2001:db8:1:2::1', null, 'ua~abc'), true);
    T::eq($q->blocked(['ip' => '2001:db8:1:2::2', 'scope' => 'ua~abc']), true, 'same peer /64, same claim');
    T::eq($q->blocked(['ip' => '2001:db8:1:2::2', 'scope' => 'ua~other']), false, 'same peer /64, another claim');
    T::eq($q->blocked(['ip' => '2001:db8:1:3::2', 'scope' => 'ua~abc']), false, 'another /64');
    // Lifting the quarantine of one address lifts that of its /64.
    $m = new ReflectionMethod(Shield::class, 'unquarantine');
    if (PHP_VERSION_ID < 80100) {
        $m->setAccessible(true);
    }
    $u = sh();
    $u->decideRequest(['path' => '/.env', 'clientIp' => '2001:db8:1:2::1']);
    T::eq($u->blocked(['ip' => '2001:db8:1:2::99']), true);
    $m->invoke($u, '2001:db8:1:2::5');
    T::eq($u->blocked(['ip' => '2001:db8:1:2::1']), false);
    T::eq($u->blocked(['ip' => '2001:db8:1:2::99']), false);
});

test('quarantine: the 64 of a /24 are live quarantines only, in memory and in files; expired ones make room', static function () {
    $dir = tmp_dir('q64');
    try {
        foreach (['memory', 'files'] as $kind) {
            $now = 1000000.0;
            $store = $kind === 'memory' ? new MemoryStore() : new FileStore($dir . '/state');
            $mk = static function () use ($store, &$now) {
                return sh(['store' => $store, 'clock' => static function () use (&$now) {
                    return $now;
                }]);
            };
            $s = $mk();
            for ($i = 1; $i <= 65; $i++) {
                $s->decideRequest(['path' => '/.env', 'clientIp' => "198.51.100.{$i}"]);
            }
            T::eq($mk()->blocked(['ip' => '198.51.100.64']), true, "{$kind}: the 64th");
            T::eq($mk()->blocked(['ip' => '198.51.100.65']), false, "{$kind}: control: the 65th of a full /24 is not held");
            $now += 1801000; // every one of the 64 has expired
            T::eq($mk()->blocked(['ip' => '198.51.100.1']), false, "{$kind}: expired");
            T::eq(st($mk()->decideRequest(['path' => '/.env', 'clientIp' => '198.51.100.65'])), 200);
            T::eq($mk()->blocked(['ip' => '198.51.100.65']), true, "{$kind}: an address is held once what has expired no longer counts");
        }
    } finally {
        rm_rf($dir);
    }
});

// ---- a client that holds more than a /64: a /56, then a /48, is held as one -----------------------------------------------

/** One engine per request on a shared store, with a clock the test moves and the events it gave. */
function wide_engines(StoreInterface $store, float &$now, array &$events, array $opts = []): callable
{
    return static function (array $more = []) use ($store, &$now, &$events, $opts) {
        return sh($more + $opts + ['store' => $store, 'clock' => static function () use (&$now) {
            return $now;
        }, 'onEvent' => static function ($e) use (&$events) {
            $events[] = $e;
        }]);
    };
}

function wide_decoy(Shield $s, string $ip, array $headers = [])
{
    return st($s->decideRequest(['path' => '/.env', 'clientIp' => $ip, 'headers' => $headers]));
}

/** The members of the document of a /48 (names and expiry), '' for none. */
function wide_doc(StoreInterface $store, string $net48): array
{
    $d = $store->get('q/' . $net48);
    return is_array($d) ? $d : [];
}

function wide_names(array $doc, string $suffix): array
{
    return array_values(array_filter(array_map('strval', array_keys($doc)), static function ($k) use ($suffix) {
        return substr($k, -strlen($suffix)) === $suffix;
    }));
}

function private_call(Shield $s, string $method, ...$args)
{
    $m = new ReflectionMethod(Shield::class, $method);
    if (PHP_VERSION_ID < 80100) {
        $m->setAccessible(true);
    }
    return $m->invoke($s, ...$args);
}

test('quarantine: the ninth /64 of one /56 holds the whole /56 and nothing wider; another /56 and another /48 pass', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 8; $i++) {
        $ip = sprintf('2001:db8:1:20%x::1', $i);
        T::eq(wide_decoy($mk(), $ip), 200, $ip);
        T::eq($mk()->blocked(['ip' => $ip]), true, "{$ip} is refused afterwards");
    }
    $doc = wide_doc($store, '2001:db8:1::/48');
    T::eq([count(wide_names($doc, '/64')), wide_names($doc, '/56'), wide_names($doc, '/48')], [8, [], []], 'eight /64s are held as /64s');
    T::eq($mk()->blocked(['ip' => '2001:db8:1:2ff::5']), false, 'a /64 of that /56 that was never seen passes while only eight are held');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 0]);
    // The ninth takes a decoy: answered with it, and the /56 is held from now on.
    T::eq(wide_decoy($mk(), '2001:db8:1:208::1'), 200, 'the ninth /64 is answered with the decoy');
    foreach (['2001:db8:1:208::1', '2001:db8:1:2ff::5', '2001:db8:1:200::dead:beef', '2001:db8:1:280:1:2:3:4'] as $ip) {
        T::eq($mk()->blocked(['ip' => $ip]), true, "{$ip}: any address of the /56, also a /64 never seen");
        T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => $ip])), 403, $ip);
    }
    foreach (['2001:db8:1:300::1' => 'another /56 of the same /48', '2001:db8:1:1ff::1' => 'the /56 before it', '2001:db8:2:200::1' => 'the same /56 number under another /48', '2001:db8:0:200::1' => 'and under the /48 before'] as $ip => $what) {
        T::eq($mk()->blocked(['ip' => $ip]), false, $what);
        T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => $ip])), 'pass', $what);
    }
    $doc = wide_doc($store, '2001:db8:1::/48');
    T::eq([wide_names($doc, '/56'), wide_names($doc, '/48')], [['2001:db8:1:200::/56'], []], 'the /56 is one entry, written as the /64s are');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 1, '48' => 0]);
    // What is reported is the client address, never a network name.
    $quarantines = array_values(array_filter($events, static function ($e) {
        return ($e['type'] ?? '') === 'quarantine';
    }));
    T::eq(count($quarantines) >= 9 && end($quarantines)['ip'] === '2001:db8:1:208::1', true, json_encode($quarantines));
    $reported = array_values(array_filter($events, static function ($e) {
        return ($e['type'] ?? '') !== 'log';
    }));
    T::eq(strpos(json_encode($reported), '/56') === false && strpos(json_encode($reported), '/64') === false, true, 'no network name in an event: ' . json_encode($reported));
});

test('quarantine: the next fresh /64 of a /48 that holds 64 (at most 8 in each /56) holds the whole /48; another /48 passes', static function () {
    $fill = static function (callable $mk): void {
        for ($s = 1; $s <= 8; $s++) {
            for ($k = 0; $k < 8; $k++) {
                T::eq(wide_decoy($mk(), sprintf('2001:db8:5:%x::1', ($s << 8) | $k)), 200);
            }
        }
    };
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '48']);
    $fill($mk);
    $doc = wide_doc($store, '2001:db8:5::/48');
    T::eq([count(wide_names($doc, '/64')), wide_names($doc, '/56'), wide_names($doc, '/48')], [64, [], []], '8 /56s of 8 /64s: 64 entries, nothing wider yet');
    T::eq($mk()->blocked(['ip' => '2001:db8:5:900::7']), false);
    T::eq(wide_decoy($mk(), '2001:db8:5:900::1'), 200, 'the next fresh /64 is answered with the decoy');
    foreach (['2001:db8:5:900::1', '2001:db8:5:900::7', '2001:db8:5:a00::9', '2001:db8:5:ffff::1', '2001:db8:5::1'] as $ip) {
        T::eq($mk()->blocked(['ip' => $ip]), true, "{$ip}: any address of the /48");
    }
    foreach (['2001:db8:6:100::1' => 'the next /48', '2001:db8:4:ffff::1' => 'the /48 before', '2001:db9:5:100::1' => 'another /32'] as $ip => $what) {
        T::eq($mk()->blocked(['ip' => $ip]), false, $what);
    }
    $doc = wide_doc($store, '2001:db8:5::/48');
    T::eq(wide_names($doc, '/48'), ['2001:db8:5::/48'], 'one entry for the /48');
    T::eq(count(wide_names($doc, '/64')), 64, 'the /64s that were held are left to run out; none is added');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 1]);
    // A fresh /64 of a /56 that holds eight takes the /56 step first; one /56 adds at most 8 to the count of its /48.
    $store = new MemoryStore();
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '48']);
    $fill($mk);
    T::eq(wide_decoy($mk(), '2001:db8:5:108::1'), 200);
    T::eq([wide_names(wide_doc($store, '2001:db8:5::/48'), '/56'), wide_names(wide_doc($store, '2001:db8:5::/48'), '/48')], [['2001:db8:5:100::/56'], []], 'a fresh /64 of a full /56: the /56');
    T::eq($mk()->blocked(['ip' => '2001:db8:5:9ff::1']), false, 'and the rest of the /48 passes');
    // With "56" the /48 step does not happen (the 65th /64 is not held, as before); with "off" neither step does.
    $store = new MemoryStore();
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '56']);
    $fill($mk);
    T::eq(wide_decoy($mk(), '2001:db8:5:900::1'), 200);
    T::eq([$mk()->blocked(['ip' => '2001:db8:5:900::1']), $mk()->blocked(['ip' => '2001:db8:5:a00::9']), $mk()->stats()['quarantineWide']], [false, false, ['56' => 0, '48' => 0]], '"56": the 65th /64 of a /48 is not held');
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:6:20%x::1', $i));
    }
    T::eq($mk()->blocked(['ip' => '2001:db8:6:2ff::1']), true, '"56" still holds a /56 once nine of its /64s took a decoy');
    $store = new MemoryStore();
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => 'off']);
    for ($i = 0; $i < 9; $i++) {
        $ip = sprintf('2001:db8:7:20%x::1', $i);
        T::eq([wide_decoy($mk(), $ip), $mk()->blocked(['ip' => $ip])], [200, true], "off: {$ip} is held as a /64");
    }
    T::eq([$mk()->blocked(['ip' => '2001:db8:7:2ff::1']), $mk()->stats()['quarantineWide'], wide_names(wide_doc($store, '2001:db8:7::/48'), '/56')], [false, ['56' => 0, '48' => 0], []], '"off": no /56 after nine /64s');
});

test('quarantine: a wide entry runs out after its time; only a new decoy hit from inside it renews it, a refused request does not', static function () {
    $ttl = 1800000;
    $store = new MemoryStore();
    $t0 = 1000000.0;
    $now = $t0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    $inside = '2001:db8:1:2aa::1';
    T::eq($mk()->blocked(['ip' => $inside]), true);
    $now = $t0 + $ttl - 1000;
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => $inside])), 403, 'still held just before it ends');
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2bb::1'])), 403, 'also by a /64 never seen');
    $now = $t0 + $ttl + 1000;
    T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => $inside])), 'pass', 'refused requests did not renew it: the range passes again');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 0], 'and is no longer counted');
    // A new decoy hit from inside a live entry renews it. An enforcing engine refuses such a request first, so it is an
    // engine that only observes, or a direct call, that gets that far.
    $store = new MemoryStore();
    $now = $t0;
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    $now = $t0 + $ttl - 1000;
    T::eq(private_call($mk(), 'quarantineIp', $inside, null, ''), false, 'inside a live entry: not fresh');
    T::eq(wide_doc($store, '2001:db8:1::/48')['2001:db8:1:200::/56'], $now + $ttl, 'its time runs from now');
    T::eq(count(wide_names(wide_doc($store, '2001:db8:1::/48'), '/64')), 8, 'and no /64 was added under it');
    $now = $t0 + $ttl + 1000;
    T::eq($mk()->blocked(['ip' => $inside]), true, 'renewed: held past the first end');
    $now = $t0 + $ttl - 1000 + $ttl + 1000;
    T::eq($mk()->blocked(['ip' => $inside]), false, 'and over at the end of the renewed time');
    $store = new MemoryStore();
    $now = $t0;
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    $now = $t0 + $ttl - 1000;
    T::eq(wide_decoy($mk(['mode' => 'observe']), $inside), 200, 'an observing engine lets the request through to the decoy');
    $now = $t0 + $ttl + 1000;
    T::eq($mk()->blocked(['ip' => $inside]), true, 'which renewed the entry');
});

test('quarantine: inside a wide entry an allow-listed address, a protected one and a known crawler pass; a neighbour does not', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
        wide_decoy($mk(), sprintf('2001:4860:c:%x::1', $i + 1)); // a /56 that holds a known crawler address too
    }
    foreach (['2001:db8:1:2aa::9', '2001:4860:c::5'] as $ip) {
        T::eq($mk()->blocked(['ip' => $ip]), $ip === '2001:4860:c::5' ? false : true, "{$ip}: the crawler passes, the other address is held");
    }
    $allow = $mk(['allowIps' => ['2001:db8:1:2aa::9']]);
    T::eq([$allow->blocked(['ip' => '2001:db8:1:2aa::9']), st($allow->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2aa::9']))], [false, 'pass'], 'an allow-listed address inside the /56');
    T::eq([$allow->blocked(['ip' => '2001:db8:1:2aa::a']), st($allow->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2aa::a']))], [true, 403], 'control: its neighbour in the same /64');
    $protected = $mk(['isProtected' => static function ($req) {
        return $req === 'staff';
    }]);
    T::eq(st($protected->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2aa::9', 'req' => 'staff'])), 'pass', 'a caller the application protects');
    T::eq(st($protected->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2aa::9', 'req' => 'other'])), 403, 'control: one it does not');
    // A known crawler: the /56 of 2001:4860:c::/121 is held, and its address inside the /121 passes while another address of the same /64 is refused.
    T::eq([st($mk()->decideRequest(['path' => '/', 'clientIp' => '2001:4860:c::5'])), st($mk()->decideRequest(['path' => '/', 'clientIp' => '2001:4860:c::100']))], ['pass', 403], 'crawler inside the /56');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 2, '48' => 0]);
});

test('quarantine: lifting the quarantine of one address inside a /56 or /48 entry lifts that entry and no other', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '48']);
    foreach (['200', '400'] as $s56) {
        for ($i = 0; $i < 9; $i++) {
            wide_decoy($mk(), sprintf('2001:db8:1:%s::%x', dechex(hexdec($s56) + $i), 1));
        }
    }
    T::eq(wide_names(wide_doc($store, '2001:db8:1::/48'), '/56'), ['2001:db8:1:200::/56', '2001:db8:1:400::/56']);
    $u = $mk();
    private_call($u, 'unquarantine', '2001:db8:1:2aa::5');
    T::eq([$u->blocked(['ip' => '2001:db8:1:2aa::5']), $u->blocked(['ip' => '2001:db8:1:208::1']), $u->blocked(['ip' => '2001:db8:1:2ff::1'])], [false, false, false], 'the /56 is open again');
    T::eq([$mk()->blocked(['ip' => '2001:db8:1:4aa::5']), $mk()->blocked(['ip' => '2001:db8:1:400::1'])], [true, true], 'control: the other /56 is still held');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 1, '48' => 0]);
    // The /48 entry, too.
    $store = new MemoryStore();
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '48']);
    for ($s = 1; $s <= 8; $s++) {
        for ($k = 0; $k < 8; $k++) {
            wide_decoy($mk(), sprintf('2001:db8:5:%x::1', ($s << 8) | $k));
        }
    }
    wide_decoy($mk(), '2001:db8:5:900::1');
    T::eq($mk()->blocked(['ip' => '2001:db8:5:a00::1']), true);
    private_call($mk(), 'unquarantine', '2001:db8:5:b00::1');
    T::eq([$mk()->blocked(['ip' => '2001:db8:5:a00::1']), $mk()->blocked(['ip' => '2001:db8:5:900::1']), $mk()->stats()['quarantineWide']], [false, false, ['56' => 0, '48' => 0]], 'the /48 is open again');
    T::eq($mk()->blocked(['ip' => '2001:db8:5:101::1']), true, 'the /64s that were held on their own still run their time');
});

test('quarantine: wide entries are shared between requests through files, as the /64 entries are', static function () {
    $dir = tmp_dir('widefiles');
    try {
        $now = 1000000.0;
        $mk = static function () use ($dir, &$now) {
            return sh(['store' => new FileStore($dir . '/state'), 'clock' => static function () use (&$now) {
                return $now;
            }]);
        };
        for ($i = 0; $i < 9; $i++) {
            wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
        }
        T::eq([st($mk()->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:2aa::1'])), st($mk()->decideRequest(['path' => '/', 'clientIp' => '2001:db8:1:300::1']))], [403, 'pass'], 'the next request sees the /56');
        T::eq($mk()->stats()['quarantineWide'], ['56' => 1, '48' => 0], 'and counts it');
        private_call($mk(), 'unquarantine', '2001:db8:1:2aa::1');
        T::eq([$mk()->blocked(['ip' => '2001:db8:1:2bb::1']), $mk()->stats()['quarantineWide']], [false, ['56' => 0, '48' => 0]], 'lifted for the next request too');
        // One document per /48 holds it all, so a request reads no more than before.
        $files = [];
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dir . '/state', FilesystemIterator::SKIP_DOTS)) as $f) {
            if (strpos((string) $f, '/q/') !== false) {
                $files[] = (string) $f;
            }
        }
        T::eq(count($files), 1, 'one quarantine document for the /48');
    } finally {
        rm_rf($dir);
    }
});

test('quarantine: what does not quarantine today does not move the counters of a /56 or a /48', static function () {
    $store = keyed_store();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    // 200 requests a browser assembled, from 200 /64s of one /48, each on a decoy.
    for ($i = 1; $i <= 200; $i++) {
        T::eq(wide_decoy($mk(), sprintf('2001:db8:9:%x::1', $i), ['sec-fetch-site' => 'cross-site']), 200);
    }
    T::eq($store->kind('q'), 0, 'nothing was written for the /48');
    foreach (['2001:db8:9:100::1', '2001:db8:9:1::1', '2001:db8:9:c8::1', '2001:db8:9:ffff::1'] as $ip) {
        T::eq($mk()->blocked(['ip' => $ip]), false, "{$ip}: the /48 and every /56 are open");
    }
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 0]);
    // Control: the same hits without the marker of a browser take eight /64s into the count and the ninth holds the /56.
    for ($i = 1; $i <= 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:9:%x::1', $i));
    }
    T::eq([$mk()->blocked(['ip' => '2001:db8:9:ff::1']), $mk()->blocked(['ip' => '2001:db8:9:100::1'])], [true, false], 'control');
    // A 404 burst under `burst: quarantine`: a browser's requests do not count, the others do.
    $store2 = keyed_store();
    $mk2 = wide_engines($store2, $now, $events);
    for ($i = 1; $i <= 12; $i++) {
        for ($n = 0; $n < 12; $n++) {
            $mk2(['burst' => 'quarantine', 'burstThreshold' => 10])->noteResponse(404, ['ip' => sprintf('2001:db8:a:%x::1', $i)], '/x', 'GET', '', '', '', ['sec-fetch-site' => 'cross-site']);
        }
    }
    T::eq([$store2->kind('q'), $mk2()->blocked(['ip' => '2001:db8:a:5::1'])], [0, false], 'browser-assembled 404s quarantine nobody');
    for ($i = 1; $i <= 12; $i++) {
        for ($n = 0; $n < 12; $n++) {
            $mk2(['burst' => 'quarantine', 'burstThreshold' => 10])->noteResponse(404, ['ip' => sprintf('2001:db8:a:%x::1', $i)], '/x');
        }
    }
    T::eq([$mk2()->blocked(['ip' => '2001:db8:a:5::1']), $mk2()->blocked(['ip' => '2001:db8:a:ff::1']), $mk2()->stats()['quarantineWide']], [true, true, ['56' => 1, '48' => 0]], 'control: the same count without the marker quarantines, and the ninth /64 holds the /56');
    // Allow-listed addresses and known crawlers: nothing is held for them, so nothing is counted.
    $store3 = keyed_store();
    $mk3 = wide_engines($store3, $now, $events);
    $allowed = [];
    for ($i = 1; $i <= 12; $i++) {
        $allowed[] = sprintf('2001:db8:b:%x::1', $i);
    }
    foreach ($allowed as $ip) {
        T::eq(wide_decoy($mk3(['allowIps' => $allowed]), $ip), 'pass', 'an allow-listed address gets no decoy');
    }
    for ($i = 1; $i <= 12; $i++) {
        T::eq(wide_decoy($mk3(), sprintf('2001:67c:4e8:%x::1', $i)), 'pass', 'a known crawler gets no decoy'); // inside a published crawler range
    }
    T::eq($store3->kind('q'), 0, 'neither allow-listed addresses nor crawlers were held');
    T::eq($mk3()->stats()['quarantineWide'], ['56' => 0, '48' => 0]);
});

test('quarantine: a lookup reads the one document of the /48 of the address, and nothing more, with or without a wide entry held', static function () {
    $inner = new MemoryStore();
    $reads = [];
    $store = new class($inner, $reads) implements StoreInterface {
        private $inner;
        public $reads;

        public function __construct($inner, &$reads)
        {
            $this->inner = $inner;
            $this->reads = &$reads;
        }

        public function get(string $key)
        {
            $this->reads[] = $key;
            return $this->inner->get($key);
        }

        public function set(string $key, $value, int $ttlS = 0): void
        {
            $this->inner->set($key, $value, $ttlS);
        }

        public function delete(string $key): void
        {
            $this->inner->delete($key);
        }

        public function update(string $key, callable $fn, int $ttlS = 0)
        {
            return $this->inner->update($key, $fn, $ttlS);
        }

        public function gc(): array
        {
            return $this->inner->gc();
        }

        public function name(): string
        {
            return 'memory';
        }
    };
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    $lookup = static function (string $ip) use ($mk, &$reads) {
        $s = $mk();
        $reads = [];
        $s->blocked(['ip' => $ip]);
        return $reads;
    };
    T::eq($lookup('2001:db8:1:2aa::1'), ['q/2001:db8:1::/48'], 'a /48 that holds nothing: one read');
    for ($i = 0; $i < 3; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    T::eq($lookup('2001:db8:1:2aa::1'), ['q/2001:db8:1::/48'], 'a /48 that holds three /64s and no wide entry: one read');
    T::eq(array_keys($inner->get('q/2001:db8:1::/48')), ['2001:db8:1:200::/64', '2001:db8:1:201::/64', '2001:db8:1:202::/64'], 'and no mark of a wide entry in its document');
    for ($i = 3; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    T::eq($lookup('2001:db8:1:3aa::1'), ['q/2001:db8:1::/48'], 'a /48 that holds a /56, an address outside it: still one read');
    T::eq($lookup('2001:db8:1:2aa::1'), $lookup('2001:db8:1:208::1'), 'an address inside it reads what an address held as a /64 does (the crawler table is looked at for a hit)');
    T::eq($lookup('198.51.100.7'), ['q/198.51.100.'], 'IPv4: one read');
    // The setting switches the steps off, not the reading of what is held: a /56 that an engine with another setting
    // made runs out by itself.
    T::eq($mk(['quarantineWiden' => 'off'])->blocked(['ip' => '2001:db8:1:2aa::1']), true, 'held until it ends, also by an engine that widens no more');
});

test('quarantine: the entries of a /56 or a /48 are not counted towards the 64 /64s of a /48, and the /64s that ran out are not counted either', static function () {
    $ttl = 1800000;
    $store = new MemoryStore();
    $t0 = 1000000.0;
    $now = $t0;
    $events = [];
    $mk = wide_engines($store, $now, $events, ['quarantineWiden' => '48']);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    // The /56 is renewed late, so that the /64s it was made of have run out when the entry is still there.
    $now = $t0 + $ttl - 1000;
    T::eq(private_call($mk(), 'quarantineIp', '2001:db8:1:2aa::1', null, ''), false);
    $now = $t0 + $ttl + 1000;
    T::eq($mk()->blocked(['ip' => '2001:db8:1:2aa::1']), true, 'the /56 is still held');
    // 63 /64s in 8 other /56s (at most 8 each) are held as /64s: the /56 entry is not the 64th.
    $held = 0;
    for ($s = 3; $held < 63; $s++) {
        for ($k = 0; $k < 8 && $held < 63; $k++, $held++) {
            T::eq(wide_decoy($mk(), sprintf('2001:db8:1:%x::1', ($s << 8) | $k)), 200);
        }
    }
    $doc = wide_doc($store, '2001:db8:1::/48');
    T::eq([count(wide_names($doc, '/64')), wide_names($doc, '/56'), wide_names($doc, '/48')], [63, ['2001:db8:1:200::/56'], []], 'no /48 entry yet: ' . json_encode(array_keys($doc)));
    T::eq(wide_decoy($mk(), '2001:db8:1:b00::1'), 200);
    T::eq([count(wide_names(wide_doc($store, '2001:db8:1::/48'), '/64')), wide_names(wide_doc($store, '2001:db8:1::/48'), '/48')], [64, []], 'the 64th is a /64 of its own');
    T::eq(wide_decoy($mk(), '2001:db8:1:c00::1'), 200);
    T::eq(wide_names(wide_doc($store, '2001:db8:1::/48'), '/48'), ['2001:db8:1::/48'], 'the 65th holds the /48');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 1, '48' => 1]);
});

test('quarantine: a scoped quarantine (peer and claimed client) is never widened', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    for ($i = 0; $i < 12; $i++) {
        T::eq(private_call($mk(), 'quarantineIp', sprintf('2001:db8:1:20%x::1', $i), null, 'ua~abc'), true);
    }
    T::eq([wide_doc($store, '2001:db8:1::/48'), $mk()->stats()['quarantineWide']], [[], ['56' => 0, '48' => 0]], 'no entry of the address itself, none wider');
    T::eq([$mk()->blocked(['ip' => '2001:db8:1:2ff::1', 'scope' => 'ua~abc']), $mk()->blocked(['ip' => '2001:db8:1:2ff::1'])], [false, false], 'a peer /64 that was not quarantined passes, with or without the claim');
    T::eq($mk()->blocked(['ip' => '2001:db8:1:205::2', 'scope' => 'ua~abc']), true, 'a quarantined peer /64 with the same claim is held');
});

test('quarantine: escalation counts strikes per /64, whatever a /56 or a /48 holds', static function () {
    $store = keyed_store();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events, ['quarantineEscalate' => true]);
    for ($i = 0; $i < 10; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    T::eq($mk()->blocked(['ip' => '2001:db8:1:2ff::1']), true, 'the /56 is held');
    $strikes = array_values(array_filter(array_keys($store->keys), static function ($k) {
        return strncmp($k, 'st/', 3) === 0;
    }));
    sort($strikes);
    T::eq(count($strikes), 9, 'one counter for each /64 that took a decoy (the tenth was refused before it got that far): ' . json_encode($strikes));
    foreach ($strikes as $k) {
        T::eq(substr($k, -3), '/64', $k);
    }
    T::eq($mk()->stats()['quarantineWide'], ['56' => 1, '48' => 0]);
});

test('quarantineWiden: 56 is the default, "48" and "off" come from an option or the environment, anything else is the default and is said once', static function () {
    $run = static function (array $opts) {
        $store = new MemoryStore();
        $now = 1000000.0;
        $codes = [];
        $mk = static function () use ($store, &$now, &$codes, $opts) {
            return sh($opts + ['store' => $store, 'clock' => static function () use (&$now) {
                return $now;
            }, 'onEvent' => static function ($e) use (&$codes) {
                if (($e['type'] ?? '') === 'log') {
                    $codes[] = $e['code'];
                }
            }]);
        };
        for ($i = 0; $i < 9; $i++) {
            wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
        }
        $by56 = $mk()->blocked(['ip' => '2001:db8:1:2ff::1']);
        for ($s = 1; $s <= 8; $s++) {
            for ($k = 0; $k < 8; $k++) {
                wide_decoy($mk(), sprintf('2001:db8:5:%x::1', ($s << 8) | $k));
            }
        }
        wide_decoy($mk(), '2001:db8:5:900::1');
        return [$by56, $mk()->blocked(['ip' => '2001:db8:5:a00::1']), array_values(array_unique(array_filter($codes, static function ($c) {
            return $c === 'bad_quarantine_widen';
        })))];
    };
    T::eq($run([]), [true, false, []], 'default');
    T::eq($run(['quarantineWiden' => '48']), [true, true, []], '48');
    T::eq($run(['quarantineWiden' => '56']), [true, false, []], '56');
    T::eq($run(['quarantineWiden' => 56]), [true, false, []], '56 as a number');
    T::eq($run(['quarantineWiden' => 'off']), [false, false, []], 'off');
    T::eq($run(['quarantineWiden' => ' OFF ']), [false, false, []], 'off in capitals');
    T::eq($run(['quarantineWiden' => '64']), [true, false, ['bad_quarantine_widen']], 'an unknown value is the default, and said');
    foreach (['56' => [true, false, []], 'off' => [false, false, []], '48' => [true, true, []], 'wide' => [true, false, ['bad_quarantine_widen']]] as $value => $want) {
        with_env(['REDME_SHIELD_QUARANTINE_WIDEN' => $value], static function () use ($run, $value, $want) {
            T::eq($run([]), $want, "REDME_SHIELD_QUARANTINE_WIDEN={$value}");
        });
    }
    with_env(['REDME_SHIELD_QUARANTINE_WIDEN' => 'off'], static function () use ($run) {
        T::eq($run(['quarantineWiden' => '56']), [true, false, []], 'an option wins over the environment');
    });
});

test('quarantine: one decoy hit from each of 65 /56s of one /48 leaves the rest of that /48 alone, unless quarantineWiden is 48', static function () {
    $run = static function (array $opts) {
        $store = new MemoryStore();
        $now = 1000000.0;
        $events = [];
        $mk = wide_engines($store, $now, $events, $opts);
        for ($s = 0; $s < 65; $s++) {
            T::eq(wide_decoy($mk(), sprintf('2001:db8:7:%x::1', ($s << 8) | 1)), 200);
        }
        return [$mk()->blocked(['ip' => '2001:db8:7:c809::5']), $mk()->blocked(['ip' => '2001:db8:7:301::7'])];
    };
    T::eq($run([]), [false, true], 'default: an address of the /48 that took no decoy passes, a /64 that did is held');
    T::eq($run(['quarantineWiden' => '56']), [false, true], '56');
    T::eq($run(['quarantineWiden' => '48']), [true, true], '48: the whole /48 is held');
});

test('quarantine: a wide entry is said in the log once a minute, in plain words and without an address', static function () {
    // (The log lines are read from the engine's log events: the test run silences the log itself.)
    $store = new MemoryStore();
    $now = 1000000.0;
    $logs = [];
    $mk = static function () use ($store, &$now, &$logs) {
        return sh(['quarantineWiden' => '48', 'store' => $store, 'clock' => static function () use (&$now) {
            return $now;
        }, 'onEvent' => static function ($e) use (&$logs) {
            if (($e['type'] ?? '') === 'log') {
                $logs[] = [$e['level'], $e['code'], $e['message']];
            }
        }]);
    };
    $widened = static function () use (&$logs) {
        return array_values(array_filter($logs, static function ($l) {
            return $l[1] === 'quarantine_widened';
        }));
    };
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:20%x::1', $i));
    }
    $w = $widened();
    T::eq(count($w), 1, json_encode($logs));
    T::eq($w[0][0], 'warn');
    T::ok(strpos($w[0][2], '/56') !== false && strpos($w[0][2], '2001') === false && strpos($w[0][2], 'db8') === false, $w[0][2]);
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:40%x::1', $i)); // another /56 in the same minute
    }
    T::eq(count($widened()), 1, 'once a minute');
    $now += 61000;
    for ($i = 0; $i < 9; $i++) {
        wide_decoy($mk(), sprintf('2001:db8:1:60%x::1', $i));
    }
    $w = $widened();
    T::eq(count($w), 2, 'and again a minute later');
    // The /48 step has its own words.
    for ($s = 1; $s <= 8; $s++) {
        for ($k = 0; $k < 8; $k++) {
            wide_decoy($mk(), sprintf('2001:db8:5:%x::1', ($s << 8) | $k));
        }
    }
    $now += 61000;
    wide_decoy($mk(), '2001:db8:5:900::1');
    $w = $widened();
    T::eq(count($w), 3);
    T::ok(strpos($w[2][2], '/48') !== false && strpos($w[2][2], '2001') === false, $w[2][2]);
});

test('quarantine: addresses that are not told apart by /64 get no wider entry, and IPv4 keeps its cap of 64', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events);
    // Teredo and NAT64 addresses are held by address; a dozen in one /56-looking range stay single entries.
    for ($i = 1; $i <= 12; $i++) {
        wide_decoy($mk(), sprintf('64:ff9b::c633:%x', 0x6400 + $i));
    }
    T::eq([$mk()->blocked(['ip' => '64:ff9b::c633:6401']), $mk()->blocked(['ip' => '64:ff9b::c633:6499'])], [true, false]);
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 0]);
    for ($i = 1; $i <= 80; $i++) {
        wide_decoy($mk(), "198.51.100.{$i}");
    }
    T::eq([$mk()->blocked(['ip' => '198.51.100.64']), $mk()->blocked(['ip' => '198.51.100.65'])], [true, false], 'the 65th address of an IPv4 /24 is not held, as before');
    T::eq($mk()->stats()['quarantineWide'], ['56' => 0, '48' => 0]);
});

// ---- a declared proxy is never quarantined --------------------------------------------------------------------------------

test('quarantine: an address inside the ranges of trustedProxies is never quarantined, whatever it did; others and scoped quarantines are as before', static function () {
    $store = new MemoryStore();
    $now = 1000000.0;
    $events = [];
    $mk = wide_engines($store, $now, $events, ['trustedProxies' => ['203.0.113.0/24', '2001:db8:77::/48']]);
    $codes = static function () use (&$events) {
        return array_values(array_filter(array_map(static function ($e) {
            return ($e['type'] ?? '') === 'log' ? $e['code'] : null;
        }, $events)));
    };
    // A decoy is answered as always, and nobody is quarantined for it.
    T::eq(wide_decoy($mk(), '203.0.113.9'), 200, 'the decoy answer is as before');
    T::eq([$mk()->blocked(['ip' => '203.0.113.9']), st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.9'])), st($mk()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10']))], [false, 'pass', 'pass'], 'a declared proxy, and its neighbour');
    T::eq(wide_decoy($mk(), '2001:db8:77:5::1'), 200);
    T::eq([$mk()->blocked(['ip' => '2001:db8:77:5::1']), $mk()->blocked(['ip' => '2001:db8:77:5::2'])], [false, false], 'also a range of IPv6');
    T::eq(array_count_values($codes())['proxy_not_quarantined'] ?? 0, 1, 'said once: ' . json_encode($codes()));
    $said = array_values(array_filter($events, static function ($e) {
        return ($e['code'] ?? '') === 'proxy_not_quarantined';
    }));
    T::eq([$said[0]['level'], strpos($said[0]['message'], '203.0.113') === false], ['warn', true], 'a warning, without the address');
    // The canary a decoy handed out, used from a declared proxy: refused as always, and nobody is quarantined.
    $d = wide_decoy_response($mk(), '198.51.100.20');
    preg_match(TOKEN_RX, $d->body, $m);
    T::eq(st($mk()->decideRequest(['path' => '/api', 'clientIp' => '203.0.113.9', 'headers' => ['authorization' => "Bearer {$m[0]}"]])), 403, 'the canary is refused as before');
    T::eq($mk()->blocked(['ip' => '203.0.113.9']), false, 'but the proxy is not quarantined for it');
    // Controls: an address outside the ranges is quarantined as before, by a decoy, a canary and a burst of 404s.
    T::eq([$mk()->blocked(['ip' => '198.51.100.20']), wide_decoy($mk(), '198.51.100.21'), $mk()->blocked(['ip' => '198.51.100.21'])], [true, 200, true], 'a decoy');
    T::eq(wide_decoy($mk(), '2001:db8:78:5::1'), 200);
    T::eq($mk()->blocked(['ip' => '2001:db8:78:5::2']), true, 'IPv6 outside the range');
    T::eq(st($mk()->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.22', 'headers' => ['authorization' => "Bearer {$m[0]}"]])), 403);
    T::eq($mk()->blocked(['ip' => '198.51.100.22']), true, 'a canary');
    for ($n = 0; $n < 12; $n++) {
        $mk(['burst' => 'quarantine', 'burstThreshold' => 10])->noteResponse(404, ['ip' => '203.0.113.9'], '/x');
        $mk(['burst' => 'quarantine', 'burstThreshold' => 10])->noteResponse(404, ['ip' => '198.51.100.23'], '/x');
    }
    T::eq([$mk()->blocked(['ip' => '203.0.113.9']), $mk()->blocked(['ip' => '198.51.100.23'])], [false, true], 'a burst of 404s: not for the proxy, as before for the other');
    // A scoped quarantine (the peer is the proxy, the claimed client is named) is untouched.
    T::eq(private_call($mk(), 'quarantineIp', '203.0.113.9', null, 'ua~abc'), true);
    T::eq([$mk()->blocked(['ip' => '203.0.113.9', 'scope' => 'ua~abc']), $mk()->blocked(['ip' => '203.0.113.9', 'scope' => 'ua~other']), $mk()->blocked(['ip' => '203.0.113.9'])], [true, false, false], 'scoped');
    T::eq(private_call($mk(), 'quarantineIp', '203.0.113.9', null, '198.51.100.77'), true);
    T::eq($mk()->blocked(['ip' => '203.0.113.9', 'scope' => '198.51.100.77']), true, 'scoped by a forwarded client');
    // Without declared ranges nothing changes: the same address is quarantined. The keywords "private" and "loopback" are
    // not ranges (private addresses are never quarantined anyway).
    foreach ([[], ['private'], ['loopback']] as $declared) {
        $store = new MemoryStore();
        $mk = wide_engines($store, $now, $events, $declared ? ['trustedProxies' => $declared] : []);
        T::eq([wide_decoy($mk(), '203.0.113.9'), $mk()->blocked(['ip' => '203.0.113.9'])], [200, true], 'no declared range: ' . json_encode($declared));
    }
});

function wide_decoy_response(Shield $s, string $ip)
{
    return $s->decideRequest(['path' => '/.env', 'clientIp' => $ip]);
}

test('allowPaths: a path too long to be looked at whole, or with a control character or a dotted parameter segment, is not exempt', static function () {
    $s = sh(['allowPaths' => ['/health']]);
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.70'])), 200);
    T::eq($s->blocked(['ip' => '203.0.113.70']), true, 'the address is quarantined');
    $ask = static function (string $path) use ($s) {
        return st($s->decideRequest(['path' => $path, 'clientIp' => '203.0.113.70']));
    };
    $forms = [
        'too long, dots behind the cut' => '/health/' . str_repeat('a', 2100) . '/../..',
        'too long, plain' => '/health/' . str_repeat('a', Shield::MAX_PATH),
        'percent-encoded NUL' => '/health/a%00b', '%1F' => '/health/a%1F', '%1f' => '/health/a%1f', '%7F' => '/health/a%7F', '%7f' => '/health/a%7f', '%0a' => '/health/a%0a',
        'raw NUL' => "/health/a\x00b", 'raw 0x01' => "/health/a\x01", 'raw 0x1f' => "/health/\x1fa", 'raw DEL' => "/health/a\x7f",
        'dotted parameter segment' => '/health/..;/x', 'single dot with parameter' => '/health/.;x/y', 'encoded dots with parameter' => '/health/%2e%2e;/x', 'end of path' => '/health/..;', 'long parameter' => '/health/..;a=b;c=d/x',
    ];
    foreach ($forms as $what => $path) {
        T::eq($ask($path), 403, "not exempt: {$what}");
    }
    // Controls: a path of the allowed prefix that is nothing of the kind stays exempt, for a quarantined address too.
    foreach (['/health', '/health/ok', '/health/a;b', '/health/a;b/c', '/health/' . str_repeat('a', 1000), '/health/v1.2/ok', '/health/.well-known/x', '/health/a.b'] as $path) {
        T::eq($ask($path), 'pass', "exempt: " . substr($path, 0, 40));
    }
});

test('canary budget: once it is spent, a value counts only when it holds a complete look-alike, not when it holds the bare prefix', static function () {
    $s = sh();
    $p = $s->prefix();
    $fake = static function (int $n) use ($p) {
        $out = [];
        for ($i = 0; $i < $n; $i++) {
            $out[] = $p . '_' . str_repeat(dechex($i), 32);
        }
        return implode(' ', $out);
    };
    $ask = static function (Shield $e, string $ip, array $h, string $path = '/api/billing') {
        return st($e->decideRequest(['path' => $path, 'clientIp' => $ip, 'headers' => $h]));
    };
    $bare = 'Bearer ' . str_repeat('x', 8) . $p . str_repeat('y', 40);
    // Eight look-alikes in a cookie, then the bare prefix in a credential header: nothing to quarantine.
    T::eq($ask($s, '198.51.100.51', ['cookie' => $fake(8), 'authorization' => $bare]), 'pass');
    T::eq($s->blocked(['ip' => '198.51.100.51']), false, 'not quarantined');
    // The same behind a path that holds the bare prefix.
    T::eq($ask($s, '198.51.100.52', ['cookie' => $fake(8)], '/docs/' . $p . 'ument/' . str_repeat('a', 40)), 'pass');
    T::eq($s->blocked(['ip' => '198.51.100.52']), false);
    // Controls: a complete look-alike, or a real canary, after the spent budget still counts, as before.
    T::eq($ask($s, '198.51.100.53', ['cookie' => $fake(8), 'authorization' => 'Bearer ' . $fake(1)]), 403, 'a complete look-alike behind the spent budget');
    T::eq($s->blocked(['ip' => '198.51.100.53']), true);
    T::eq($ask($s, '198.51.100.54', ['cookie' => $fake(8), 'authorization' => 'Bearer ' . str_repeat('y', 30) . $s->mintCanary('203.0.113.9')]), 403, 'a real canary');
    T::eq($s->blocked(['ip' => '198.51.100.54']), true);
    // Also in the form that is sent with a percent-encoded underscore.
    T::eq($ask($s, '198.51.100.55', ['cookie' => $fake(8), 'authorization' => 'Bearer ' . str_replace('_', '%5F', $fake(1))]), 403);
    T::eq($s->blocked(['ip' => '198.51.100.55']), true);
    // The value during whose scan the budget runs out still counts as stuffed.
    T::eq($ask($s, '198.51.100.56', ['authorization' => 'Bearer ' . $fake(8)]), 403);
    T::eq($s->blocked(['ip' => '198.51.100.56']), true);
});

test('burst: quarantine: answers to requests a browser assembled are reported but never move an address towards a quarantine', static function () {
    $browser = ['sec-fetch-site' => 'cross-site'];
    $answer = static function (Shield $s, string $ip, int $n, array $headers) {
        for ($i = 0; $i < $n; $i++) {
            $s->noteResponse(404, ['ip' => $ip, 'scope' => ''], '/missing-' . $i, 'GET', '', '', '', $headers);
        }
    };
    $s = sh(['burst' => 'quarantine']);
    $answer($s, '203.0.113.80', 120, $browser);
    T::eq($s->blocked(['ip' => '203.0.113.80']), false, '120 answers to browser requests: not quarantined');
    T::eq($s->stats()['bursts'], 1, 'but reported');
    $answer($s, '203.0.113.81', 119, []);
    T::eq($s->blocked(['ip' => '203.0.113.81']), false, 'control: 119 without browser headers');
    $answer($s, '203.0.113.81', 1, []);
    T::eq($s->blocked(['ip' => '203.0.113.81']), true, 'the 120th quarantines, as before');
    // Browser requests do not count towards the 120 of the others, and do not stop them from counting.
    $answer($s, '203.0.113.82', 500, $browser);
    $answer($s, '203.0.113.82', 119, []);
    T::eq($s->blocked(['ip' => '203.0.113.82']), false, '500 browser requests and 119 others');
    $answer($s, '203.0.113.82', 1, []);
    T::eq($s->blocked(['ip' => '203.0.113.82']), true, 'the 120th request of the others');
    // The origin header and the page-load header count as a browser's too; a plain Origin-less client does not.
    $s2 = sh(['burst' => 'quarantine']);
    $answer($s2, '203.0.113.83', 200, ['origin' => 'https://forum.example']);
    T::eq($s2->blocked(['ip' => '203.0.113.83']), false);
    $answer($s2, '203.0.113.84', 200, ['user-agent' => 'curl/8']);
    T::eq($s2->blocked(['ip' => '203.0.113.84']), true, 'a client with headers that are no browser marker is counted');
    // Through handle() and finish(): the request headers reach the count.
    $s3 = sh(['burst' => 'quarantine']);
    for ($i = 0; $i < 130; $i++) {
        [$d, $ctx] = $s3->handle(['REQUEST_URI' => '/nothing-' . $i, 'REMOTE_ADDR' => '203.0.113.85', 'HTTP_SEC_FETCH_SITE' => 'cross-site']);
        $s3->finish($ctx, 404);
    }
    T::eq($s3->blocked(['ip' => '203.0.113.85']), false, 'handle(): browser requests');
    for ($i = 0; $i < 130; $i++) {
        [$d, $ctx] = $s3->handle(['REQUEST_URI' => '/nothing-' . $i, 'REMOTE_ADDR' => '203.0.113.86']);
        $s3->finish($ctx, 404);
    }
    T::eq($s3->blocked(['ip' => '203.0.113.86']), true, 'handle(): control without browser headers');
    // The default (observe) is unchanged: reported, never quarantined.
    $o = sh();
    $answer($o, '203.0.113.87', 300, []);
    T::eq($o->blocked(['ip' => '203.0.113.87']), false);
    T::eq($o->stats()['bursts'], 1);
});

test('clientIpHeader: a value of the header that is one of the declared proxies is not the client', static function () {
    $ranges = ['private', '203.0.113.0/24']; // a private load balancer, then the edge
    $s = sh(['clientIpHeader' => 'x-forwarded-for', 'trustedProxies' => $ranges]);
    $absent = sh(['trustedProxies' => $ranges]);
    $peer = '10.0.0.5';
    T::eq($s->resolveClient($peer, ['x-forwarded-for' => '198.51.100.9, 203.0.113.7'])['ip'], '198.51.100.9', 'the right-most value that is not a declared proxy');
    T::eq($s->resolveClient($peer, ['x-forwarded-for' => '198.51.100.9, 192.0.2.44, 203.0.113.7, 203.0.113.8'])['ip'], '192.0.2.44', 'more than one proxy value at the end');
    // A second visitor through the same edge is not refused after the first hit a decoy.
    T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '198.51.100.9'])), 200);
    T::eq($s->blocked(['ip' => '198.51.100.9']), true, 'the visitor');
    $second = $s->resolveClient($peer, ['x-forwarded-for' => '198.51.100.10, 203.0.113.7']);
    T::eq($second['ip'], '198.51.100.10');
    T::eq($s->blocked(['ip' => $second['ip']]), false, 'another visitor behind the same edge');
    T::eq($s->blocked(['ip' => '203.0.113.7']), false, 'the edge itself');
    // End to end through handle(): the edge is never the address that is quarantined.
    $e = sh(['clientIpHeader' => 'x-forwarded-for', 'trustedProxies' => $ranges]);
    [$d, $ctx] = $e->handle(['REQUEST_URI' => '/.env', 'REMOTE_ADDR' => $peer, 'HTTP_X_FORWARDED_FOR' => '198.51.100.9, 203.0.113.7']);
    T::eq($d->status, 200);
    T::eq($e->blocked(['ip' => '203.0.113.7']), false);
    [$d2] = $e->handle(['REQUEST_URI' => '/', 'REMOTE_ADDR' => $peer, 'HTTP_X_FORWARDED_FOR' => '198.51.100.10, 203.0.113.7']);
    T::eq($d2 === null ? 'pass' : $d2->status, 'pass', 'a second visitor through the same edge');
    // Only proxies, or an entry that cannot be read: resolved as if the header were absent.
    foreach (['203.0.113.7, 203.0.113.8', '198.51.100.9, not-an-address, 203.0.113.7'] as $h) {
        T::eq($s->resolveClient($peer, ['x-forwarded-for' => $h]), $absent->resolveClient($peer, ['x-forwarded-for' => $h]), $h);
    }
    // Controls: the last value when it is not a proxy; and without declared ranges the last value is used, as before.
    T::eq($s->resolveClient($peer, ['x-forwarded-for' => '203.0.113.7, 198.51.100.9'])['ip'], '198.51.100.9');
    T::eq(sh(['clientIpHeader' => 'x-forwarded-for'])->resolveClient($peer, ['x-forwarded-for' => '198.51.100.9, 203.0.113.7'])['ip'], '203.0.113.7');
    $cf = sh(['clientIpHeader' => 'cf-connecting-ip', 'trustedProxies' => $ranges]);
    T::eq($cf->resolveClient($peer, ['x-forwarded-for' => '198.51.100.9, 203.0.113.7', 'cf-connecting-ip' => '198.51.100.77'])['ip'], '198.51.100.77', 'a header that holds one address is used as before');
});

test('rules answer: only a signed document or a signed "not modified" confirms the rules; a 200 that is no JSON object confirms nothing', static function () {
    $now = 1800000000000.0;
    $clock = static function () use (&$now) {
        return $now;
    };
    $srv = rule_server();
    $srv->doc = ['version' => 'v4', 'ip' => ['45.1.2.3']];
    $raw = null;
    $signRaw = false;
    $transport = static function ($method, $url, $headers, $body) use ($srv, &$raw, &$signRaw) {
        if ($raw !== null && (string) parse_url($url, PHP_URL_PATH) === '/v1/lists') {
            $h = [];
            if ($signRaw) {
                $h['x-shield-resp-sig'] = hash_hmac('sha256', "resp\n{$headers['x-shield-nonce']}\n200\n" . hash('sha256', $raw), $srv->secret);
            }
            return ['status' => 200, 'headers' => $h, 'body' => $raw, 'error' => ''];
        }
        return ($srv->transport)($method, $url, $headers, $body);
    };
    $mk = static function (array $extra = []) use ($srv, $clock, $transport) {
        return ($srv->make)($extra + ['clock' => $clock, 'transport' => $transport]);
    };
    $age = static function (Shield $e) {
        return $e->stats()['cloud']['listsAgeS'];
    };
    T::eq($mk()->refreshNow(), true);
    // Control: a signed "not modified" confirms.
    $now += 50000;
    $srv->notModified = true;
    $e = $mk();
    T::eq($e->refreshNow(), true);
    T::eq($age($e), 0, 'signed 304');
    // The same engine, the next call is an unsigned 304: the earlier signature is not carried over.
    $now += 20000;
    $srv->sign304 = false;
    T::eq($e->refreshNow(), true);
    T::eq($age($mk()), 20, 'an unsigned 304 after a signed one confirms nothing');
    $srv->sign304 = true;
    // Answers that are no JSON object, signed or not, with the rules required to be signed or not.
    foreach (['null', '0', 'false', '""', '"x"', '[]', '[1,2]', '1.5', 'true', ' null'] as $body) {
        foreach ([[true, true], [false, true], [true, false], [false, false]] as [$signed, $require]) {
            $now += 10000;
            $srv->notModified = false;
            $raw = $body;
            $signRaw = $signed;
            $before = $age($mk());
            $e = $mk(['requireSignedLists' => $require]);
            T::eq($e->refreshNow(), false, "{$body} signed=" . json_encode($signed) . ' required=' . json_encode($require));
            T::ok(is_string($e->lastError) && $e->lastError !== '', 'an error is recorded');
            T::eq($age($mk()), $before, "{$body}: the rules keep their age");
            T::eq(st($mk()->decideRequest(['path' => '/', 'clientIp' => '45.1.2.3'])), 403, "{$body}: the rules in use stay");
        }
    }
    // Control: a JSON object (also an empty one, with leading space) is a document.
    $raw = ' {"version":"v5","ip":["45.1.2.3"]}';
    $signRaw = true;
    $now += 10000;
    T::eq($mk()->refreshNow(), true);
    T::eq($age($mk()), 0);
    $raw = '{}';
    T::eq($mk()->refreshNow(), true, 'an empty object is a document');
});

test('reports to the rule server: a flood of decoy reports leaves room for the report of a quarantine', static function () {
    $kinds = static function (stdClass $srv) {
        $out = [];
        foreach ($srv->events as $e) {
            $out[] = (string) ($e['kind'] ?? '');
        }
        return $out;
    };
    $run = static function (bool $withCanary) use ($kinds) {
        $now = 1800000000000.0;
        $srv = rule_server();
        $s = ($srv->make)(['clock' => static function () use (&$now) {
            return $now;
        }]);
        for ($i = 1; $i <= 40; $i++) {
            $s->decideRequest(['path' => '/.env', 'clientIp' => "198.51.100.{$i}"]);
            $s->finish();
        }
        if ($withCanary) {
            $s->decideRequest(['path' => '/api/billing', 'clientIp' => '203.0.113.99', 'headers' => ['authorization' => 'Bearer ' . $s->mintCanary('203.0.113.9')]]);
            $s->finish();
        }
        T::eq(st(($srv->make)()->decideRequest(['path' => '/', 'clientIp' => '203.0.113.99'])), $withCanary ? 403 : 'pass');
        for ($i = 0; $i < 6; $i++) { // ten reports go out with each tick
            $now += 11000;
            ($srv->make)(['clock' => static function () use (&$now) {
                return $now;
            }])->tick();
        }
        return $kinds($srv);
    };
    $with = $run(true);
    T::ok(count(array_keys($with, 'canary_trip', true)) === 1, 'the canary trip is sent: ' . json_encode($with));
    $decoys = count(array_keys($with, 'decoy_hit', true));
    T::ok($decoys > 0 && $decoys <= 15, "{$decoys} of the 40 decoy reports are sent, and the rest are dropped (the last 5 of 20 are kept back)");
    // Control: without the canary the same flood sends the same number of decoy reports.
    $without = $run(false);
    T::eq(count(array_keys($without, 'decoy_hit', true)), $decoys);
    T::eq(count(array_keys($without, 'canary_trip', true)), 0);
});

test('the path in local events and in stats().recent holds no control character', static function () {
    $events = [];
    $s = sh(['onEvent' => static function ($e) use (&$events) {
        $events[] = $e;
    }]);
    $tok = $s->mintCanary('203.0.113.9');
    $n = 0;
    foreach (["/api/a\x00b", "/api/\x1fx", "/api/z\x7f", "/api/\x1b[31mred", "/api/a\r\nb"] as $path) {
        T::eq(st($s->decideRequest(['path' => $path, 'clientIp' => '198.51.100.' . (++$n), 'headers' => ['authorization' => "Bearer {$tok}"]])), 403);
    }
    $s->decideRequest(['path' => '/api/plain/path', 'clientIp' => '198.51.100.99', 'headers' => ['authorization' => "Bearer {$tok}"]]);
    $paths = array_merge(array_column($events, 'path'), array_column($s->stats()['recent'], 'path'));
    T::ok(count($paths) >= 12, 'events and rows were produced: ' . count($paths));
    foreach ($paths as $p) {
        T::eq(preg_match('/[\x00-\x1f\x7f]/', (string) $p), 0, 'no control character in ' . json_encode($p));
    }
    T::ok(in_array('/api/a?b', $paths, true) && in_array('/api/z?', $paths, true), 'each such byte is a question mark');
    T::ok(in_array('/api/plain/path', $paths, true), 'control: an ordinary path is shown as it was');
});

test('crawler DNS: at most 2 lookups run at once per installation and one per client network; a worker with no slot leaves the address queued', static function () {
    $store = new MemoryStore();
    $now = 1800000000000.0;
    $make = null;
    $looked = [];
    $inner = null; // what to do from inside the first lookup
    $resolver = [
        'reverse' => static function (string $addr) use (&$looked, &$inner) {
            $looked[] = $addr;
            if ($inner !== null) {
                $f = $inner;
                $inner = null;
                $f($addr);
            }
            return [];
        },
        'resolve' => static function () {
            return [];
        },
    ];
    $make = static function () use ($store, &$resolver, &$now) {
        return new Shield(['store' => $store, 'seed' => 'unit-test-seed-0123456789', 'background' => 'off', 'crawlerDns' => true, 'crawlerDnsResolver' => $resolver, 'clock' => static function () use (&$now) {
            return $now;
        }]);
    };
    $queue = static function (array $ips) use ($store) {
        $store->set('meta/dnsq', $ips, 600);
    };
    // One client network: while one address of a /24 is being looked up, another worker looks up nothing of that /24.
    $queue(['203.0.113.10', '203.0.113.20']);
    $seen = null;
    $inner = static function () use ($make, $queue, $store, &$looked, &$seen) {
        $before = count($looked);
        $seen = ['done' => $make()->processDnsQueue(), 'looked' => count($looked) - $before, 'queue' => $store->get('meta/dnsq')];
    };
    T::eq($make()->processDnsQueue(1), 1);
    T::eq($looked, ['203.0.113.10']);
    T::eq($seen, ['done' => 0, 'looked' => 0, 'queue' => ['203.0.113.20']], 'the second worker did not look the same /24 up, and left the address queued');
    T::eq($store->get('dns/slots'), null, 'the slot was given back');
    T::eq($make()->processDnsQueue(), 1, 'afterwards it is looked up');
    T::eq($looked, ['203.0.113.10', '203.0.113.20']);
    T::eq($store->get('meta/dnsq'), null);
    // Two networks look up at once; a third has to wait (installation-wide limit).
    $looked = [];
    $queue(['198.51.100.1', '192.0.2.1', '203.0.113.50']);
    $seen = null;
    $inner = static function () use ($make, $store, &$looked, &$seen, &$resolver) {
        // 198.51.100.1 is under way. A worker for 192.0.2.1 gets the second slot; from inside that lookup a third worker gets none.
        $third = null;
        $deep = static function () use ($make, $store, &$third) {
            $store->set('meta/dnsq', ['203.0.113.50'], 600);
            $third = ['done' => $make()->processDnsQueue(), 'queue' => $store->get('meta/dnsq')];
        };
        $resolver['reverse'] = static function (string $addr) use (&$looked, $deep) {
            $looked[] = $addr;
            $deep();
            return [];
        };
        $second = $make(); // built after the resolver was changed
        $store->set('meta/dnsq', ['192.0.2.1'], 600);
        $seen = ['second' => $second->processDnsQueue(1)];
        $seen['third'] = $third;
    };
    $make()->processDnsQueue(1);
    T::eq($seen, ['second' => 1, 'third' => ['done' => 0, 'queue' => ['203.0.113.50']]], 'two at once, the third waits and stays queued');
    T::eq($looked, ['198.51.100.1', '192.0.2.1'], 'the third address was not looked up');
    T::eq($store->get('dns/slots'), null);
    // IPv6: one lookup per /48.
    $looked = [];
    $resolver['reverse'] = static function (string $addr) use (&$looked, &$inner) {
        $looked[] = $addr;
        if ($inner !== null) {
            $f = $inner;
            $inner = null;
            $f();
        }
        return [];
    };
    $queue(['2001:db8:1:1::1']);
    $v6 = null;
    $inner = static function () use ($make, $store, &$v6) {
        $out = [];
        foreach (['2001:db8:1:9::1' => 'same /48, another /64', '2001:db8:2:1::1' => 'another /48'] as $ip => $what) {
            $store->set('meta/dnsq', [$ip], 600);
            $out[$what] = $make()->processDnsQueue();
        }
        $v6 = $out;
    };
    $make()->processDnsQueue(1);
    T::eq($v6, ['same /48, another /64' => 0, 'another /48' => 1]);
    // A slot whose worker never came back is free after its lease (10 s).
    $looked = [];
    $store->set('dns/slots', ['aaaa' => [$now + 9000, '198.51.100.'], 'bbbb' => [$now + 9500, '192.0.2.']], 60);
    $queue(['203.0.113.77']);
    T::eq($make()->processDnsQueue(), 0, 'both slots are held');
    T::eq($store->get('meta/dnsq'), ['203.0.113.77']);
    $now += 9100;
    T::eq($make()->processDnsQueue(), 1, 'one lease is over');
    T::eq($looked, ['203.0.113.77']);
    // A request-path verification without a slot queues the address and answers "not known".
    $looked = [];
    $store->set('dns/slots', ['aaaa' => [$now + 9000, '198.51.100.'], 'bbbb' => [$now + 9500, '192.0.2.']], 60);
    T::eq($make()->verifyCrawler('203.0.113.88'), '', 'nothing known yet');
    T::eq($looked, []);
    T::eq($store->get('meta/dnsq'), ['203.0.113.88']);
    // Control: with a free slot it is looked up at once.
    $store->delete('dns/slots');
    T::eq($make()->verifyCrawler('203.0.113.89'), '');
    T::eq($looked, ['203.0.113.89']);
});

test('REDME_SHIELD_TRUST_PROXY=0 (false, off, no) ignores every forwarding header; any other value, or none, leaves them trusted as before', static function () {
    $forged = static function (Shield $s, string $xff) {
        return $s->resolveClient('10.0.0.5', ['x-forwarded-for' => $xff])['ip'];
    };
    foreach (['0', 'false', 'FALSE', 'off', 'Off', 'no', ' no '] as $word) {
        with_env(['REDME_SHIELD_TRUST_PROXY' => $word], static function () use ($word, $forged) {
            $s = sh();
            T::eq($s->trustProxy, false, "'{$word}'");
            T::eq($forged($s, '198.51.100.9'), '10.0.0.5', "'{$word}': the forwarded address is not used");
            T::eq($s->resolveClient('203.0.113.10', ['x-forwarded-for' => '198.51.100.9']), ['ip' => '203.0.113.10', 'scope' => '']);
            T::eq($s->stats()['clientIp']['trustProxy'], false);
        });
    }
    foreach ([null, '', '1', 'true', 'on', 'yes', 'garbage'] as $word) {
        with_env(['REDME_SHIELD_TRUST_PROXY' => $word], static function () use ($word, $forged) {
            $s = sh();
            T::eq($s->trustProxy, true, json_encode($word));
            T::eq($forged($s, '198.51.100.9'), '198.51.100.9', json_encode($word));
        });
    }
    // The option given in code wins over the environment.
    with_env(['REDME_SHIELD_TRUST_PROXY' => '0'], static function () {
        T::eq(sh(['trustProxy' => true])->trustProxy, true);
    });
    T::eq(sh(['trustProxy' => false])->trustProxy, false);
    // What it is for: a client that writes a new X-Forwarded-For on every request stays quarantined.
    $hit = static function (Shield $s, int $i) {
        [$d] = $s->handle(['REQUEST_URI' => $i === 0 ? '/.env' : '/wp-login.php', 'REMOTE_ADDR' => '203.0.113.10', 'HTTP_X_FORWARDED_FOR' => '198.18.0.' . ($i + 1)]);
        return $d === null ? 'pass' : $d->status;
    };
    with_env(['REDME_SHIELD_TRUST_PROXY' => '0'], static function () use ($hit) {
        $s = sh();
        T::eq([$hit($s, 0), $hit($s, 1), $hit($s, 2)], [200, 403, 403], 'switched off: refused from the second request on');
    });
    $s = sh();
    T::eq([$hit($s, 0), $hit($s, 1), $hit($s, 2)], [200, 'pass', 'pass'], 'control: by default (nothing declared) the made-up header still gets a fresh scope each time');
});

test('CLI doctor: with no proxy declared it names REDME_SHIELD_TRUST_PROXY=0 and REDME_SHIELD_TRUST_PROXY_HOPS=1; with the switch off it says so', static function () {
    $dir = tmp_dir('doc-tp');
    try {
        $run = static function (string $env) use ($dir) {
            file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\n" . $env);
            chmod($dir . '/.env', 0600);
            $out = [];
            $cli = cli_with(static function () {
                return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
            }, $out);
            $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
            return implode("\n", $out);
        };
        $text = $run('');
        T::ok(strpos($text, 'Proxy topology not declared') !== false, $text);
        T::ok(strpos($text, 'REDME_SHIELD_TRUST_PROXY=0') !== false && strpos($text, 'REDME_SHIELD_TRUST_PROXY_HOPS=1') !== false, 'both settings are named');
        T::ok(strpos($text, 'nothing to set') === false, 'and it no longer says there is nothing to set');
        $text = $run("REDME_SHIELD_TRUST_PROXY=0\n");
        T::ok(strpos($text, 'REDME_SHIELD_TRUST_PROXY is off') !== false && strpos($text, 'Proxy topology not declared') === false, $text);
        $text = $run("REDME_SHIELD_TRUST_PROXY=off\nREDME_SHIELD_TRUST_PROXY_HOPS=1\n");
        T::ok(strpos($text, 'have no effect') !== false, 'a switch that is off and a topology that is declared together: said');
        $text = $run("REDME_SHIELD_TRUST_PROXY_HOPS=1\n");
        T::ok(strpos($text, 'Proxy topology declared') !== false && strpos($text, 'is off') === false, 'control: a declared topology is as before');
    } finally {
        rm_rf($dir);
    }
});

test('CLI doctor: the quarantine widening setting is named when it is not the default, and an unknown value is flagged', static function () {
    $dir = tmp_dir('doc-widen');
    try {
        $run = static function (string $env) use ($dir) {
            file_put_contents($dir . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\n" . $env);
            chmod($dir . '/.env', 0600);
            $out = [];
            $cli = cli_with(static function () {
                return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
            }, $out);
            $cli->run(['redme-shield', 'doctor', '--offline'], $dir);
            return implode("\n", $out);
        };
        T::ok(strpos($run(''), 'REDME_SHIELD_QUARANTINE_WIDEN') === false, 'nothing is said about the default');
        T::ok(strpos($run("REDME_SHIELD_QUARANTINE_WIDEN=56\n"), 'REDME_SHIELD_QUARANTINE_WIDEN') === false, 'nor about 56 written out');
        $text = $run("REDME_SHIELD_QUARANTINE_WIDEN=48\n");
        T::ok(strpos($text, 'REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined') !== false, $text);
        $text = $run("REDME_SHIELD_QUARANTINE_WIDEN=off\n");
        T::ok(strpos($text, 'REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own') !== false, $text);
        $text = $run("REDME_SHIELD_QUARANTINE_WIDEN=wide\n");
        T::ok(strpos($text, 'REDME_SHIELD_QUARANTINE_WIDEN=wide is not one of 48, 56 or off') !== false, $text);
    } finally {
        rm_rf($dir);
    }
});

test('a state directory inside the document root is not used, as a settings file there is not: the default directory is, and the next request finds the quarantine there', static function () {
    $dir = tmp_dir('inroot');
    try {
        mkdir($dir . '/public', 0700);
        symlink($dir . '/public', $dir . '/link');
        $seed = 'unit-test-seed-0123456789';
        $default = FileStore::defaultDir($seed);
        $codes = [];
        $forget = static function () use ($default) { // a notice is given once a day: start each case without yesterday's note
            foreach ((array) glob(sys_get_temp_dir() . '/redme-shield-*.note') as $f) {
                @unlink($f);
            }
            rm_rf($default);
        };
        $mk = static function (string $state, string $root, bool $fresh = true) use (&$codes, $forget, $seed) {
            if ($fresh) {
                $forget();
            }
            return new Shield(['stateDir' => $state, 'documentRoot' => $root, 'seed' => $seed, 'background' => 'off', 'onEvent' => static function ($e) use (&$codes) {
                if (($e['type'] ?? '') === 'log') {
                    $codes[] = $e['code'];
                }
            }]);
        };
        foreach (['direct' => $dir . '/public/state', 'deeper, not made yet' => $dir . '/public/a/b/state', 'through a link' => $dir . '/link/state', 'the root itself' => $dir . '/public'] as $what => $state) {
            $codes = [];
            $s = $mk($state, $dir . '/public');
            T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200, $what);
            $stats = $s->stats();
            T::eq([$stats['store'], $stats['storeFault']], ['file', ''], "{$what}: the default directory is used");
            T::ok(in_array('state_dir_moved', $codes, true) && !in_array('state_dir_in_root', $codes, true), "{$what}: said: " . json_encode($codes));
            T::eq(file_exists($dir . '/public/state') || file_exists($dir . '/public/a'), false, "{$what}: nothing was made inside the root");
            T::eq(is_dir($default), true, "{$what}: the default directory was made");
            T::eq(fileperms($default) & 0777, 0700, "{$what}: with the mode the default directory always has");
            // The next request (a new engine) is refused, and what it reads is in the default directory.
            T::eq(st($mk($state, $dir . '/public', false)->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 403, "{$what}: quarantine is kept between requests");
            T::eq(is_array((new FileStore($default))->get('q/203.0.113.')), true, "{$what}: the entry is in the default directory");
        }
        // The directory that was set is neither read nor written.
        $forget();
        $old = $dir . '/public/state';
        (new Shield(['stateDir' => $old, 'seed' => $seed, 'background' => 'off']))->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.50']); // no root known: it is used
        $listing = static function (string $d): array {
            $out = [];
            foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS)) as $f) {
                $out[(string) $f] = filemtime((string) $f) . ':' . filesize((string) $f);
            }
            ksort($out);
            return $out;
        };
        $before = $listing($old);
        T::ok(count($before) > 0, 'control: the engine that was not told the root wrote there');
        $codes = [];
        $moved = $mk($old, $dir . '/public', false);
        T::eq($moved->blocked(['ip' => '203.0.113.50']), false, 'what the old directory holds is not read');
        $moved->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.51']);
        T::eq($listing($old), $before, 'and nothing is written to it');
        T::eq($mk($old, $dir . '/public', false)->blocked(['ip' => '203.0.113.51']), true, 'the new quarantine is in the default directory');
        // Where the default directory cannot be used either, it is as before: memory, a warning, quarantine not kept.
        $forget();
        file_put_contents($default, 'in the way');
        $codes = [];
        $s = $mk($dir . '/public/state', $dir . '/public', false);
        T::eq(st($s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10'])), 200);
        $stats = $s->stats();
        T::eq($stats['store'], 'memory');
        T::ok(strpos((string) $stats['storeFault'], 'document root') !== false, json_encode($stats['storeFault']));
        T::ok(in_array('state_dir_in_root', $codes, true) && !in_array('state_dir_moved', $codes, true), json_encode($codes));
        T::eq(st($mk($dir . '/public/state', $dir . '/public', false)->decideRequest(['path' => '/', 'clientIp' => '203.0.113.10'])), 'pass', 'quarantine is not kept');
        @unlink($default);
        // The same where the default directory lies inside the root as well (a web root that holds the temporary directory).
        $forget();
        $codes = [];
        $s = $mk(sys_get_temp_dir() . '/redme-set-state', sys_get_temp_dir(), false);
        $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
        T::eq([$s->stats()['store'], in_array('state_dir_in_root', $codes, true), in_array('state_dir_moved', $codes, true), is_dir($default)], ['memory', true, false, false], 'no way out of the root: memory, as before');
        // Controls: outside the root (also one whose name starts like it), and an engine that was not told the root.
        foreach (['outside' => [$dir . '/state', $dir . '/public'], 'a sibling with the same start' => [$dir . '/public-state', $dir . '/public'], 'no root known' => [$dir . '/public/state2', '']] as $what => [$state, $root]) {
            $codes = [];
            $s = $mk($state, $root);
            $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10']);
            T::eq($s->stats()['store'], 'file', $what);
            T::ok(!in_array('state_dir_in_root', $codes, true) && !in_array('state_dir_moved', $codes, true), $what);
            T::eq(is_dir($default), false, "{$what}: the default directory is not touched");
            T::eq($mk($state, $root, false)->blocked(['ip' => '203.0.113.10']), true, "{$what}: kept for the next request");
        }
    } finally {
        rm_rf($dir);
    }
});

test('CLI doctor: a state directory inside the web root is moved to the default one and says so, the root is taken from the project when the command line has none, and it says when it cannot tell', static function () {
    $dir = tmp_dir('doc-root');
    $had = $_SERVER['DOCUMENT_ROOT'] ?? null;
    try {
        $run = static function (string $project, string $state, ?string $docroot = null) use ($dir) {
            $d = $dir . '/' . $project;
            @mkdir($d, 0700, true);
            file_put_contents($d . '/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$state}\n");
            chmod($d . '/.env', 0600);
            $_SERVER['DOCUMENT_ROOT'] = $docroot ?? '';
            $out = [];
            $cli = cli_with(static function () {
                return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
            }, $out);
            $rc = $cli->run(['redme-shield', 'doctor', '--offline'], $d);
            return [$rc, implode("\n", $out)];
        };
        $default = FileStore::defaultDir(str_repeat('d', 64));
        // Laravel layout: public/ is the web root.
        mkdir($dir . '/app/public', 0700, true);
        touch($dir . '/app/artisan');
        [$rc, $text] = $run('app', $dir . '/app/public/state');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'lies inside the web root') !== false && strpos($text, $dir . '/app/public/state') !== false && strpos($text, $default) !== false && strpos($text, 'reads nothing from') !== false, 'both directories are named: ' . $text);
        T::ok(strpos($text, 'REDME_SHIELD_STATE_DIR to a directory outside the web root') !== false && strpos($text, 'QUARANTINE IS OFF') === false, $text);
        T::ok(strpos($text, "State directory {$default} does not exist yet") !== false, 'what follows looks at the directory the engine uses: ' . $text);
        [$rc, $text] = $run('app', $dir . '/app/storage/framework/redme-shield');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'lies inside the web root') === false && strpos($text, 'Could not tell') === false, 'control: outside it, and the layout is known: ' . $text);
        // Where the default directory cannot be used either, it is a failure, as it was.
        file_put_contents($default, 'in the way');
        [$rc, $text] = $run('app', $dir . '/app/public/state');
        @unlink($default);
        T::eq($rc, 1, $text);
        T::ok(strpos($text, 'lies inside the web root') !== false && strpos($text, 'cannot be used either') !== false && strpos($text, 'QUARANTINE IS OFF') !== false, $text);
        // Plain PHP with a public_html folder; the old check looked for "public/" only.
        mkdir($dir . '/plain/public_html', 0700, true);
        [$rc, $text] = $run('plain', $dir . '/plain/public_html/state');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'lies inside the web root') !== false, $text);
        // The web server's own DOCUMENT_ROOT, when there is one, is used (also through a link).
        mkdir($dir . '/site/www', 0700, true);
        symlink($dir . '/site/www', $dir . '/site/current');
        [$rc, $text] = $run('site', $dir . '/site/current/data/state', $dir . '/site/www');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'DOCUMENT_ROOT') !== false && strpos($text, 'lies inside the web root') !== false, $text);
        // A project that does not show where its web root is: it says it cannot tell (and is not a failure).
        [$rc, $text] = $run('mystery', $dir . '/mystery/state');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'Could not tell whether the state directory lies inside the web root') !== false, $text);
        // WordPress: the project folder is the web root.
        mkdir($dir . '/wp', 0700, true);
        touch($dir . '/wp/wp-config.php');
        [$rc, $text] = $run('wp', $dir . '/wp/wp-content/redme-state');
        T::eq($rc, 0, $text);
        T::ok(strpos($text, 'lies inside the web root') !== false, $text);
        [$rc, $text] = $run('wp', $dir . '/wp-state');
        T::ok(strpos($text, 'lies inside the web root') === false, 'control: a sibling of the WordPress folder: ' . $text);
    } finally {
        if ($had === null) {
            unset($_SERVER['DOCUMENT_ROOT']);
        } else {
            $_SERVER['DOCUMENT_ROOT'] = $had;
        }
        rm_rf($dir);
    }
});

test('without ext-posix a marker that says the store failed cannot be checked for its owner: the engine follows it, and says so once a day', static function () {
    if (!function_exists('proc_open')) {
        return;
    }
    $root = tmp_dir('noposix');
    try {
        $script = $root . '/child.php';
        file_put_contents($script, '<?php
require ' . var_export(dirname(__DIR__) . '/autoload.php', true) . ';
$dir = $argv[1];
$plant = $argv[2] === "plant";
$marker = RedmeShield\Shield::downMarkers($dir)[0];
if ($plant) {
    file_put_contents($marker, json_encode(["at" => time(), "logged" => time(), "why" => "planted"]));
}
$codes = [];
$s = new RedmeShield\Shield(["stateDir" => $dir, "seed" => "unit-test-seed-0123456789", "background" => "off", "onEvent" => function ($e) use (&$codes) { if (($e["type"] ?? "") === "log") { $codes[] = $e["code"]; } }]);
$s->decideRequest(["path" => "/.env", "clientIp" => "203.0.113.10"]);
$st = $s->stats();
echo json_encode(["posix" => function_exists("posix_geteuid"), "store" => $st["store"], "fault" => $st["storeFault"], "codes" => $codes]);
');
        $child = static function (string $dir, string $plant, bool $noPosix) use ($script, $root) {
            $args = [PHP_BINARY, '-d', 'display_errors=0'];
            if ($noPosix) {
                $args[] = '-d';
                $args[] = 'disable_functions=posix_geteuid,posix_getpwuid,posix_getuid';
            }
            $p = proc_open(array_merge($args, [$script, $dir, $plant]), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $root, ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'TMPDIR' => sys_get_temp_dir(), 'REDME_SHIELD_QUIET' => '1']);
            if (!is_resource($p)) {
                throw new RuntimeException('cannot start php');
            }
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]);
            $err = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($p);
            $doc = json_decode($out, true);
            T::ok(is_array($doc), 'the child answered: ' . $out . $err);
            return $doc;
        };
        $note = static function () {
            foreach ((array) glob(sys_get_temp_dir() . '/redme-shield-*.note') as $f) {
                @unlink($f);
            }
        };
        // Without ext-posix: the marker is followed and that is said.
        $note();
        $r = $child($root . '/s1', 'plant', true);
        T::eq($r['posix'], false, 'the child really has no posix');
        T::eq($r['store'], 'memory', 'the marker is followed');
        T::ok(in_array('store_marker_unchecked', $r['codes'], true), json_encode($r));
        // Said once a day, not once per request.
        $r = $child($root . '/s1', 'plant', true);
        T::eq($r['store'], 'memory');
        T::ok(!in_array('store_marker_unchecked', $r['codes'], true), 'the second request in the same day says nothing: ' . json_encode($r));
        // Control: no marker, no posix: files are used and nothing is said.
        $note();
        $r = $child($root . '/s2', 'none', true);
        T::eq([$r['store'], $r['codes']], ['file', []]);
        // Control: with ext-posix the marker is ours and followed as before, without that notice.
        if (function_exists('posix_geteuid')) {
            $note();
            $r = $child($root . '/s3', 'plant', false);
            T::eq($r['posix'], true);
            T::eq($r['store'], 'memory');
            T::ok(!in_array('store_marker_unchecked', $r['codes'], true), json_encode($r));
        }
    } finally {
        rm_rf($root);
    }
});

test('CLI doctor: without ext-posix it warns that the owner of the state directory and of the failure marker cannot be checked', static function () {
    if (!function_exists('proc_open')) {
        return;
    }
    $root = tmp_dir('doc-noposix');
    try {
        mkdir($root . '/site', 0700);
        file_put_contents($root . '/site/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$root}/state\n");
        chmod($root . '/site/.env', 0600);
        $doctor = static function (bool $noPosix) use ($root) {
            $args = [PHP_BINARY, '-d', 'display_errors=0'];
            if ($noPosix) {
                $args = array_merge($args, ['-d', 'disable_functions=posix_geteuid,posix_getpwuid,posix_getuid']);
            }
            $p = proc_open(array_merge($args, [repo_file('php/bin/redme-shield'), 'doctor', '--offline']), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $root . '/site', ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'TMPDIR' => sys_get_temp_dir()]);
            if (!is_resource($p)) {
                throw new RuntimeException('cannot start php');
            }
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]) . (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            return [proc_close($p), $out];
        };
        [$rc, $out] = $doctor(true);
        T::ok(preg_match('/! store +ext-posix is not loaded/', $out) === 1, $out);
        T::eq($rc, 0, 'a warning, not a failure: ' . $out);
        if (function_exists('posix_geteuid')) {
            [, $out] = $doctor(false);
            T::ok(strpos($out, 'ext-posix is not loaded') === false, 'control: with it, no such line: ' . $out);
        }
    } finally {
        rm_rf($root);
    }
});

test('a store that is full gives up expired and spent entries and reporting state before a quarantine that has not expired', static function () {
    $dir = tmp_dir('fullq');
    try {
        $live = (time() + 3600) * 1000;
        $spent = (time() - 5) * 1000;
        $liveLeft = static function (FileStore $fs) {
            $n = 0;
            for ($i = 0; $i < 60; $i++) {
                $n += $fs->get("q/11.0.{$i}.") !== null ? 1 : 0;
            }
            return $n;
        };
        // 60 quarantines that run out first by the file's own time, 150 documents with nothing live in them that are kept
        // for a day, and some other state: over the cap by 14, with no reporting state to give up.
        $a = new FileStore($dir . '/a', 256);
        for ($i = 0; $i < 60; $i++) {
            $a->set("q/11.0.{$i}.", ["11.0.{$i}.5" => $live], 3600);
        }
        for ($i = 0; $i < 150; $i++) {
            $a->set("q/12.0.{$i}.", ["12.0.{$i}.5" => $spent, "12.0.{$i}.6" => $spent], 86400);
        }
        for ($i = 0; $i < 60; $i++) {
            $a->set("st/13.0.{$i}.1", 2, 86400);
        }
        $gc = $a->gc();
        T::ok($gc['kept'] <= 256, "the cap holds ({$gc['kept']} kept)");
        T::eq($liveLeft($a), 60, 'every quarantine that has not expired is still there');
        $spentLeft = 0;
        for ($i = 0; $i < 150; $i++) {
            $spentLeft += $a->get("q/12.0.{$i}.") !== null ? 1 : 0;
        }
        T::ok($spentLeft < 150, 'the documents with nothing live in them made room');
        // With reporting state as well, and a flood of it: that goes first too.
        $b = new FileStore($dir . '/b', 256);
        for ($i = 0; $i < 60; $i++) {
            $b->set("q/11.0.{$i}.", ["11.0.{$i}.5" => $live], 3600);
        }
        for ($i = 0; $i < 60; $i++) {
            $b->set("st/13.0.{$i}.1", 2, 86400);
        }
        for ($i = 0; $i < 800; $i++) {
            $b->set(($i % 2 ? 'is/' : 'b/') . $i, 1, 86400);
            if ($i % 4 === 0) {
                $b->set("q/12.0.{$i}.", ["12.0.{$i}.5" => $spent], 86400);
            }
        }
        T::ok($b->gc()['kept'] <= 256);
        T::eq($liveLeft($b), 60, 'a flood of reporting state and spent documents does not push a live quarantine out');
        T::eq($b->get('st/13.0.0.1'), 2, 'nor the other state');
        // Control: with nothing but live quarantines the cap still holds.
        $c = new FileStore($dir . '/c', 256);
        for ($i = 0; $i < 400; $i++) {
            $c->set("q/14.0.{$i}.", ["14.0.{$i}.5" => $live], 3600);
        }
        T::ok($c->gc()['kept'] <= 256, 'the cap holds when everything is live');
    } finally {
        rm_rf($dir);
    }
});

test('memory store: when a kind is full, documents with nothing live in them go before any quarantine that has not expired', static function () {
    $live = (microtime(true) + 3600) * 1000;
    $spent = (microtime(true) - 5) * 1000;
    foreach (['q', 'qs'] as $kind) {
        $m = new MemoryStore(16); // 16 entries of each kind
        for ($i = 0; $i < 10; $i++) {
            $m->set("{$kind}/live{$i}", ["198.51.100.{$i}" => $live], 3600);
        }
        for ($i = 0; $i < 6; $i++) {
            $m->set("{$kind}/spent{$i}", ["198.51.100.{$i}" => $spent], 3600);
        }
        $m->set("{$kind}/new", ['203.0.113.1' => $live], 3600);
        $left = 0;
        for ($i = 0; $i < 10; $i++) {
            $left += $m->get("{$kind}/live{$i}") !== null ? 1 : 0;
        }
        T::eq($left, 10, "{$kind}: all ten live documents are kept");
        T::ok($m->get("{$kind}/new") !== null, "{$kind}: and the new one is stored");
        T::eq($m->get("{$kind}/spent0"), null, "{$kind}: a spent document made room");
    }
    // Control: other kinds are unchanged (the oldest quarter goes).
    $o = new MemoryStore(16);
    for ($i = 0; $i < 17; $i++) {
        $o->set("is/{$i}", 1, 3600);
    }
    T::eq($o->get('is/0'), null);
    T::eq($o->get('is/16'), 1);
});

test('canonical e-mail: the cases that can be run here (ext-intl and ext-mbstring both present; ext-mbstring switched off in a child process) are pinned; the ones without ext-intl are pinned at the folding step', static function () {
    if (!function_exists('proc_open')) {
        return;
    }
    $root = tmp_dir('canon');
    try {
        $script = $root . '/child.php';
        file_put_contents($script, '<?php
require ' . var_export(dirname(__DIR__) . '/autoload.php', true) . ';
$in = ["k" => "k@example.com", "kelvin" => "\u{212A}@example.com", "dotted_i" => "\u{0130}@example.com", "umlaut" => "\u{00C4}@example.com", "ligature" => "\u{FB01}@example.com", "circled" => "\u{24D0}@example.com", "fullwidth" => "\u{FF21}\u{FF20}\u{FF45}\u{FF58}\u{FF41}\u{FF4D}\u{FF50}\u{FF4C}\u{FF45}\u{FF0E}\u{FF43}\u{FF4F}\u{FF4D}", "ascii_capital" => "K.Tag+x@GMail.com"];
$out = ["intl" => class_exists("Normalizer"), "mbstring" => function_exists("mb_strtolower") && function_exists("mb_substr"), "canon" => []];
foreach ($in as $k => $v) {
    $out["canon"][$k] = RedmeShield\Shield::canonicalEmail($v);
}
echo json_encode($out);
');
        $child = static function (array $ini) use ($script, $root) {
            $args = [PHP_BINARY, '-d', 'display_errors=0'];
            foreach ($ini as $x) {
                $args[] = '-d';
                $args[] = $x;
            }
            $p = proc_open(array_merge($args, [$script]), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $root, ['PATH' => getenv('PATH') ?: '/usr/bin:/bin']);
            if (!is_resource($p)) {
                throw new RuntimeException('cannot start php');
            }
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]);
            $err = (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            proc_close($p);
            $doc = json_decode($out, true);
            T::ok(is_array($doc), 'the child answered: ' . $out . $err);
            return $doc;
        };
        $k = 'k@example.com';
        $plain = ['k' => $k, 'fullwidth' => 'a@example.com', 'ascii_capital' => 'ktag@gmail.com'];
        $sorted = static function (array $a) {
            ksort($a);
            return $a;
        };
        $both = $child([]);
        if ($both['intl'] && $both['mbstring']) {
            // This PHP has both. Full normalisation: the Kelvin sign is k, the ligature is "fi", a circled letter is its letter, capitals outside ASCII are lower-cased.
            T::eq($sorted($both['canon']), $sorted($plain + ['kelvin' => $k, 'dotted_i' => "i\u{0307}@example.com", 'umlaut' => "\u{00E4}@example.com", 'ligature' => 'fi@example.com', 'circled' => 'a@example.com']), 'both');
            // ext-intl without ext-mbstring (the functions are switched off in the child): compatibility forms are
            // folded and ASCII capitals lower-cased; a capital outside ASCII stays as it is.
            $intlOnly = $child(['disable_functions=mb_strtolower,mb_substr']);
            T::eq([$intlOnly['intl'], $intlOnly['mbstring']], [true, false], 'the child really has no mbstring functions');
            T::eq($sorted($intlOnly['canon']), $sorted($plain + ['kelvin' => $k, 'dotted_i' => "\u{0130}@example.com", 'umlaut' => "\u{00C4}@example.com", 'ligature' => 'fi@example.com', 'circled' => 'a@example.com']), 'intl only');
        }
        // Without ext-intl (it cannot be switched off in a running PHP, and the engine has no setting for it): the text goes
        // through foldWidth() instead of NFKC. That step is pinned: full-width ASCII and look-alike stops are folded, a
        // Kelvin sign, a dotted capital I, a ligature and a circled letter are left as they are (lower-casing is then done
        // by ext-mbstring where it is there, by ASCII lower-casing where it is not).
        $fold = new ReflectionMethod(Shield::class, 'foldWidth');
        if (PHP_VERSION_ID < 80100) {
            $fold->setAccessible(true);
        }
        T::eq($fold->invoke(null, "\u{FF21}\u{FF20}\u{FF45}\u{FF58}\u{FF41}\u{FF4D}\u{FF50}\u{FF4C}\u{FF45}\u{FF0E}\u{FF43}\u{FF4F}\u{FF4D}"), 'A@example.com');
        foreach (["\u{212A}@example.com", "\u{0130}@example.com", "\u{00C4}@example.com", "\u{FB01}@example.com", "\u{24D0}@example.com"] as $left) {
            T::eq($fold->invoke(null, $left), $left, bin2hex($left) . ' is left as it is');
        }
        // What that means for a blocklist entry made from k@example.com (the hash of its canonical form, in every engine):
        // a spelling that the full normalisation reads as k and the folding does not is not matched without ext-intl.
        // Fewer people are matched, never more.
        T::eq(Shield::emailHash("\u{212A}@example.com"), Shield::emailHash($k), 'with ext-intl: the Kelvin sign is the entry');
        T::ok(hash('sha256', mb_strtolower($fold->invoke(null, "\u{212A}@example.com"), 'UTF-8')) === Shield::emailHash($k), 'without ext-intl but with ext-mbstring: lower-casing reads it as k');
        T::ok(hash('sha256', strtolower($fold->invoke(null, "\u{212A}@example.com"))) !== Shield::emailHash($k), 'without both: it is not the entry');
    } finally {
        rm_rf($root);
    }
});

test('CLI doctor: says as a warning that ext-intl, or ext-mbstring, is missing and what that means for non-ASCII e-mail addresses', static function () {
    $rows = Cli::emailExtensionRows(false, true);
    T::eq(count($rows), 1);
    T::eq($rows[0][0], 'warn');
    T::ok(strpos($rows[0][1], 'ext-intl is not loaded') !== false && strpos($rows[0][1], 'without full Unicode normalisation') !== false && strpos($rows[0][1], 'Kelvin sign') !== false && strpos($rows[0][1], 'blocking fewer people') !== false, $rows[0][1]);
    T::ok(strpos($rows[0][2], 'ext-intl') !== false);
    $rows = Cli::emailExtensionRows(true, false);
    T::eq([count($rows), $rows[0][0]], [1, 'warn']);
    T::ok(strpos($rows[0][1], 'ext-mbstring is not loaded') !== false, $rows[0][1]);
    T::eq(count(Cli::emailExtensionRows(false, false)), 2);
    T::eq(Cli::emailExtensionRows(true, true), [], 'control: nothing is said when both are there');
    // The command itself: with ext-mbstring switched off in a child process, doctor shows the row (and still succeeds).
    if (!function_exists('proc_open')) {
        return;
    }
    $root = tmp_dir('doc-intl');
    try {
        mkdir($root . '/site', 0700);
        file_put_contents($root . '/site/.env', 'REDME_SHIELD_SEED=' . str_repeat('d', 64) . "\nREDME_SHIELD_STATE_DIR={$root}/state\n");
        chmod($root . '/site/.env', 0600);
        $doctor = static function (array $ini) use ($root) {
            $args = [PHP_BINARY, '-d', 'display_errors=0'];
            foreach ($ini as $x) {
                $args[] = '-d';
                $args[] = $x;
            }
            $p = proc_open(array_merge($args, [repo_file('php/bin/redme-shield'), 'doctor', '--offline']), [['pipe', 'r'], ['pipe', 'w'], ['pipe', 'w']], $pipes, $root . '/site', ['PATH' => getenv('PATH') ?: '/usr/bin:/bin', 'TMPDIR' => sys_get_temp_dir()]);
            if (!is_resource($p)) {
                throw new RuntimeException('cannot start php');
            }
            fclose($pipes[0]);
            $out = (string) stream_get_contents($pipes[1]) . (string) stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            return [proc_close($p), $out];
        };
        if (class_exists('Normalizer') && function_exists('mb_strtolower')) {
            [, $out] = $doctor([]);
            T::ok(strpos($out, 'ext-mbstring is not loaded') === false && strpos($out, 'ext-intl is not loaded') === false, 'control: with both, no such line');
            [$rc, $out] = $doctor(['disable_functions=mb_strtolower,mb_substr']);
            T::ok(preg_match('/! extensions +ext-mbstring is not loaded/', $out) === 1, $out);
            T::eq($rc, 0, 'a warning, not a failure');
        }
    } finally {
        rm_rf($root);
    }
});

// ---- 6.4.3: planted canaries, and decoys that agree with each other ----------------------------------------------

test('init shows the plan the rule server reported: a workspace that has not paid is not called Pro', static function () {
    $tier = new ReflectionMethod(\RedmeShield\Cli::class, 'tier');
    if (PHP_VERSION_ID < 80100) {
        $tier->setAccessible(true);
    }
    foreach ([['free', 'Free (connected; Shield Pro and Shield Ultra add the paid features)'], ['pro', 'Shield Pro'], ['ultra', 'Shield Ultra'], ['enterprise', 'Shield Ultra'],
        ["starter\x07", 'starter'], ['', 'not reported by the rule server'], [null, 'not reported by the rule server'], [[], 'not reported by the rule server']] as [$raw, $want]) {
        T::eq($tier->invoke(null, $raw), $want, json_encode($raw));
    }
});

test('isDecoyCredential: a tool that submits a planted canary is quarantined and reported with the label, never with the value', static function () {
    $events = [];
    $mk = static function (array $extra = []) use (&$events) {
        return new Shield($extra + ['seed' => 'unit-test-seed-0123456789', 'store' => new MemoryStore(), 'background' => 'off', 'onEvent' => static function ($e) use (&$events) {
            if (($e['type'] ?? '') !== 'log') {
                $events[] = $e;
            }
        }]);
    };
    $s = $mk();
    $value = $s->plantCanary('crm-admin', 'key');
    $tool = ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/Login?next=/', 'REMOTE_ADDR' => '45.9.70.1', 'HTTP_HOST' => 'app.example.com', 'HTTP_USER_AGENT' => 'made-up-tool/1.0'];
    T::eq($s->isDecoyCredential('correct horse battery staple, and a few more words to be long enough', $tool), false);
    T::eq($s->blocked(['ip' => '45.9.70.1']), false);
    T::eq($s->isDecoyCredential($value, $tool), true);
    T::eq($s->blocked(['ip' => '45.9.70.1']), true);
    T::eq($s->decideRequest(['path' => '/', 'clientIp' => '45.9.70.1'])->status, 403);
    $got = array_map(static function ($e) {
        return [$e['type'], $e['ip'], $e['path'], $e['rule']];
    }, array_slice($events, 0, 2));
    T::eq($got, [['quarantine', '45.9.70.1', '/login', 'canary'], ['canary_trip', '45.9.70.1', '/login', 'planted:crm-admin']]);
    T::ok(strpos(json_encode($events) . json_encode($s->stats()), $value) === false, 'the value is in no event and no statistic');
    // the plain form of a request, and a canary taken from a decoy
    $toolHeaders = ['Host' => 'app.example.com', 'User-Agent' => 'made-up-tool/1.0'];
    T::eq($s->isDecoyCredential($value, ['clientIp' => '45.9.70.2', 'headers' => $toolHeaders, 'path' => '/api/token']), true);
    T::eq($s->blocked(['ip' => '45.9.70.2']), true);
    preg_match('/[a-z][a-z0-9]{3}_[0-9a-f]{32}/', $s->decideRequest(['path' => '/.env', 'clientIp' => '45.9.70.3'])->body, $m);
    T::eq($s->isDecoyCredential($m[0], ['clientIp' => '45.9.70.4', 'headers' => $toolHeaders, 'path' => '/login']), true);
    T::eq($s->blocked(['ip' => '45.9.70.4']), true);

    // Nobody is quarantined for a form a browser submitted, for a protected caller, or when no request is given.
    $events = [];
    $q = $mk(['allowIps' => ['45.9.71.9'], 'isProtected' => static function ($req) {
        return !empty($req['HTTP_X_SESSION']);
    }]);
    $reset = $q->plantCanary('reset-row', 'reset');
    T::eq($q->isDecoyCredential($reset), true);
    T::eq($q->isDecoyCredential($reset, null), true);
    T::eq($events, [], 'without a request nothing happens besides the answer');
    $req = static function (string $ip, array $more = []) {
        return $more + ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/login', 'REMOTE_ADDR' => $ip, 'HTTP_HOST' => 'app.example.com'];
    };
    foreach ([['HTTP_ORIGIN' => 'https://other.example'], ['HTTP_SEC_FETCH_SITE' => 'same-origin'], ['HTTP_UPGRADE_INSECURE_REQUESTS' => '1']] as $hd) {
        T::eq($q->isDecoyCredential($reset, $req('45.9.71.1', $hd)), true);
        T::eq($q->blocked(['ip' => '45.9.71.1']), false, json_encode($hd));
    }
    T::eq(array_map(static function ($e) {
        return [$e['type'], $e['rule']];
    }, $events), array_fill(0, 3, ['canary_seen', 'browser (planted:reset-row)']));
    T::eq($q->stats()['canarySeen'], 3);
    foreach ([['45.9.71.9', []], ['45.9.71.2', ['HTTP_X_SESSION' => '1']], ['10.0.0.7', []], ['127.0.0.1', []]] as [$ip, $hd]) {
        T::eq($q->isDecoyCredential($reset, $req($ip, $hd)), true);
        T::eq($q->blocked(['ip' => $ip]), false, $ip);
    }

    // Never throws; costs no keyed hash for a value without the prefix and the form; a disabled engine only answers.
    $n0 = T::$hmacs;
    foreach ([null, 7, [], '', str_repeat('x', 36), str_repeat('x', 100000), $s->prefix() . '-not-the-form-' . str_repeat('0', 40)] as $v) {
        T::eq($s->isDecoyCredential($v, $tool), false);
    }
    T::eq(T::$hmacs - $n0, 0, 'no keyed hash for a value without the prefix and the form');
    T::eq($s->isDecoyCredential($s->prefix() . '_' . str_repeat('0', 32)), false);
    T::eq(T::$hmacs - $n0, 2, 'a look-alike costs the two checks of one candidate');
    foreach ([7, 'x', [], ['headers' => 7], ['REMOTE_ADDR' => []], new stdClass()] as $bad) {
        T::ok(is_bool($s->isDecoyCredential($value, $bad)));
    }
    $off = $mk(['disabled' => true]);
    T::eq($off->isDecoyCredential($value, $req('45.9.72.2')), true);
    T::eq($mk()->blocked(['ip' => '45.9.72.2']), false);
    $observe = $mk(['mode' => 'observe']);
    T::eq($observe->isDecoyCredential($value, $req('45.9.72.3')), true);
    T::eq($observe->decideRequest(['path' => '/', 'clientIp' => '45.9.72.3']), null, 'observe: reported, nobody refused');
    T::ok($observe->stats()['observe']['wouldBlock'] >= 1);
});

test('isDecoyCredential: headers in the form the application holds them are read; without readable headers nobody is quarantined', static function () {
    $mk = static function (array $extra = [], ?array &$events = null) {
        return new Shield($extra + ['seed' => 'unit-test-seed-0123456789', 'store' => new MemoryStore(), 'background' => 'off', 'onEvent' => static function ($e) use (&$events) {
            if (($e['type'] ?? '') !== 'log') {
                $events[] = [$e['type'], $e['rule']];
            }
        }]);
    };
    $browser = ['Host' => 'app.example.com', 'Origin' => 'https://other.example', 'Sec-Fetch-Site' => 'cross-site'];
    $tool = ['Host' => 'app.example.com', 'User-Agent' => 'made-up-tool/1.0'];
    $forms = static function (array $h): array {
        $lists = [];
        foreach ($h as $k => $v) {
            $lists[$k] = [$v];
        }
        return ['names as a browser writes them' => $h, 'lower-case names' => array_change_key_case($h, CASE_LOWER), 'UPPER-CASE names' => array_change_key_case($h, CASE_UPPER),
            'a list of values per name (PSR-7)' => $lists];
    };
    foreach ($forms($browser) as $name => $headers) {
        $events = [];
        $s = $mk([], $events);
        T::eq($s->isDecoyCredential($s->plantCanary('a'), ['clientIp' => '45.9.73.1', 'headers' => $headers, 'path' => '/login']), true, $name);
        T::eq($s->blocked(['ip' => '45.9.73.1']), false, "{$name}: a form a browser submitted quarantines nobody");
        T::eq($events, [['canary_seen', 'browser (planted:a)']], $name);
    }
    foreach ($forms($tool) as $name => $headers) {
        $s = $mk();
        T::eq($s->isDecoyCredential($s->plantCanary('a'), ['clientIp' => '45.9.73.2', 'headers' => $headers, 'path' => '/login']), true, $name);
        T::eq($s->blocked(['ip' => '45.9.73.2']), true, "{$name}: a tool is quarantined");
    }
    foreach (['no headers given' => null, 'an empty array' => [], 'a number' => 7, 'text' => 'origin: x', 'an object' => new stdClass(), 'values that are no text' => ['origin' => new stdClass(), 7 => 'x']] as $name => $headers) {
        $events = [];
        $s = $mk([], $events);
        $req = ['clientIp' => '45.9.74.1', 'path' => '/login'] + ($name === 'no headers given' ? [] : ['headers' => $headers]);
        T::eq($s->isDecoyCredential($s->plantCanary('a'), $req), true, $name);
        T::eq($s->blocked(['ip' => '45.9.74.1']), false, "{$name}: nobody is quarantined");
        T::eq($events, [['canary_seen', 'body (planted:a)']], $name);
    }
    // A $_SERVER array is the request as it was received: a tool is quarantined however few headers it sent (what
    // it can send to stay under the count of headers: nothing but a length, or nothing at all).
    foreach (['only a length' => ['SERVER_PROTOCOL' => 'HTTP/1.0', 'CONTENT_LENGTH' => '25'], 'nothing at all' => []] as $name => $more) {
        $events = [];
        $s = $mk([], $events);
        T::eq($s->isDecoyCredential($s->plantCanary('a'), $more + ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/login', 'REMOTE_ADDR' => '45.9.76.1']), true, $name);
        T::eq($s->blocked(['ip' => '45.9.76.1']), true, "{$name}: quarantined");
        T::eq($events, [['quarantine', 'canary'], ['canary_trip', 'planted:a']], $name);
    }
    $s = $mk();
    T::eq($s->isDecoyCredential($s->plantCanary('a'), ['REQUEST_METHOD' => 'POST', 'REQUEST_URI' => '/login', 'REMOTE_ADDR' => '45.9.76.2', 'HTTP_ORIGIN' => 'https://other.example']), true);
    T::eq($s->blocked(['ip' => '45.9.76.2']), false, 'a form a browser submitted, through the same array');
    // The hook for protected callers is asked in the plain form too.
    $p = $mk(['isProtected' => static function ($req) {
        return is_array($req) && !empty($req['headers']['X-Session']);
    }]);
    T::eq($p->isDecoyCredential($p->plantCanary('a'), ['clientIp' => '45.9.71.3', 'headers' => $tool + ['X-Session' => '1'], 'path' => '/login']), true);
    T::eq($p->blocked(['ip' => '45.9.71.3']), false);
    T::eq($p->isDecoyCredential($p->plantCanary('a'), ['clientIp' => '45.9.71.4', 'headers' => $tool, 'path' => '/login']), true);
    T::eq($p->blocked(['ip' => '45.9.71.4']), true, 'control: a caller the hook does not protect');
});

test('plantCanary: an engine without a seed makes no value, as the command line makes none', static function () {
    foreach ([[], ['seed' => 'short']] as $opts) {
        $threw = '';
        try {
            (new Shield($opts + ['store' => new MemoryStore(), 'background' => 'off']))->plantCanary('crm-admin');
        } catch (\RuntimeException $e) {
            $threw = $e->getMessage();
        }
        T::ok(strpos($threw, 'REDME_SHIELD_SEED is not set') !== false, json_encode($opts));
    }
    $mk = static function () {
        return new Shield(['secret' => 'shs_made_up_pairing_secret_0123456789', 'store' => new MemoryStore(), 'background' => 'off']);
    };
    T::eq($mk()->isDecoyCredential($mk()->plantCanary('crm-admin')), true, 'with a pairing secret the servers of the installation share a key');
});

test('a decoy and its headers agree: If-None-Match in its forms, If-Modified-Since, only GET and HEAD', static function () {
    $s = new Shield(['seed' => 'unit-test-seed-0123456789', 'store' => new MemoryStore(), 'background' => 'off', 'mode' => 'observe']);
    foreach (['/.env', '/.git/config', '/backup.sql', '/.docker/config.json', '/wp-config.php'] as $path) {
        $d = $s->decideRequest(['path' => $path, 'clientIp' => '45.9.80.1']);
        $etag = $d->headers['ETag'];
        T::eq(hexdec(explode('-', trim($etag, '"'))[0]), strlen($d->body), 'the validator names the size of the body');
        if (strncmp($d->contentType, 'application/json', 16) === 0) {
            T::ok(json_decode($d->body) !== null, "{$path} is JSON");
        }
        $again = $s->decideRequest(['path' => $path, 'clientIp' => '45.9.80.1']);
        T::eq([$again->body, $again->headers], [$d->body, $d->headers], 'the same request again: the same answer');
        foreach ([$etag, "W/{$etag}", "\"zz\", {$etag}", "\"zz\" , W/{$etag} , \"yy\"", '*'] as $inm) {
            T::eq($d->notModified($inm), true, $inm);
            T::eq($d->notModified($inm, '', 'HEAD'), true, $inm);
            T::eq($d->notModified($inm, '', 'POST'), false, 'only GET and HEAD are conditional');
        }
        foreach (['"zz"', substr($etag, 0, -2), substr($etag, 0, -1) . '0"', '"' . str_repeat('z', 2000) . '", ' . $etag, ''] as $inm) {
            T::eq($d->notModified($inm), false, substr($inm, 0, 30));
        }
        T::eq($d->notModified('', $d->headers['Last-Modified']), true);
        T::eq($d->notModified('', 'Thu, 01 Jan 1970 00:00:00 GMT'), false);
        T::eq($d->notModified('"zz"', $d->headers['Last-Modified']), false, 'If-None-Match decides when both are sent');
    }
    // a refusal is never "not modified"
    $refusal = (new Shield(['seed' => 'unit-test-seed-0123456789', 'store' => new MemoryStore(), 'background' => 'off']));
    $refusal->decideRequest(['path' => '/.env', 'clientIp' => '45.9.80.2']);
    T::eq($refusal->decideRequest(['path' => '/', 'clientIp' => '45.9.80.2'])->notModified('*'), false);
});

test('canary: a planted canary is derived from the seed of the project and written nowhere', static function () {
    $sv = json_decode((string) file_get_contents(repo_file('tests/vectors.json')), true)['seeded'];
    $dir = tmp_dir('canary');
    try {
        file_put_contents($dir . '/.env', "REDME_SHIELD_SEED=\"{$sv['seed']}\"\n");
        $out = [];
        $err = [];
        $cli = new \RedmeShield\Cli(static function ($l) use (&$out) {
            $out[] = $l;
        }, static function () {
            throw new RuntimeException('no network expected');
        }, static function () {
        }, static function ($l) use (&$err) {
            $err[] = $l;
        });
        $run = static function (array $args) use ($cli, $dir, &$out, &$err) {
            $out = [];
            $err = [];
            return $cli->run(array_merge(['redme-shield'], $args), $dir);
        };
        $before = scandir($dir);
        foreach ($sv['planted'] as $c) {
            T::eq([$run(['canary', $c['label'], '--kind', $c['kind']]), $out], [0, [$c['value']]], "{$c['label']}/{$c['kind']}: the value alone on standard output");
            T::ok(strpos(implode("\n", $err), "planted:{$c['label']}") !== false && strpos(implode("\n", $err), $sv['seed']) === false, 'the notes name the label, never the seed');
            T::eq($run(['canary', $c['label'], '--kind', $c['kind'], '--json']), 0);
            T::eq(json_decode($out[0], true), ['label' => $c['label'], 'kind' => $c['kind'], 'value' => $c['value'], 'derived_from' => 'REDME_SHIELD_SEED', 'read_from' => '.env']);
        }
        T::eq([$run(['canary', 'crm-admin']), $out[0]], [0, $sv['planted'][0]['value']], 'an API key is the default kind');
        T::eq(scandir($dir), $before, 'nothing is written');
        foreach ([['canary'], ['canary', 'Bad'], ['canary', 'a', 'b'], ['canary', 'ok', '--kind', 'password'], ['canary', str_repeat('x', 25)]] as $bad) {
            T::eq([$run($bad), $out, strncmp($err[0], 'Usage: ', 7)], [2, [], 0], implode(' ', $bad));
        }
        file_put_contents($dir . '/.env', "REDME_SHIELD_SEED=\"short\"\n");
        T::eq([$run(['canary', 'crm-admin']), $out], [1, []], 'a short seed is no seed, and without one there is no value');
        file_put_contents($dir . '/.env', "REDME_SHIELD_SECRET=\"shs_made_up_pairing_secret_0123456789\"\n");
        T::eq($run(['canary', 'crm-admin', '--json']), 0);
        T::eq(json_decode($out[0], true)['derived_from'], 'REDME_SHIELD_SECRET', 'without a seed the engine derives the key from the pairing secret');
        T::ok(strpos(implode("\n", array_merge($out, $err)), 'shs_made_up') === false);
    } finally {
        rm_rf($dir);
    }
});

test('a flood of one kind of report never pushes the other kind out, and what is dropped is counted', static function () {
    $store = new MemoryStore();
    $sentProbes = [];
    $clock = 1700000000000.0;
    $transport = static function (string $method, string $url, array $headers, string $body) use (&$sentProbes) {
        if (strpos($url, '/v1/probes') !== false) {
            $sentProbes[] = json_decode($body, true);
        }
        return ['status' => 200, 'headers' => [], 'body' => '{}', 'error' => ''];
    };
    $s = new Shield([
        'url' => 'https://rules.invalid',
        'keyId' => 'sk_test_000000000000',
        'secret' => 'shs_php_probe_priority_secret_0123456789',
        'requireSignedLists' => false,
        'store' => $store,
        'transport' => $transport,
        'background' => false,
        'clock' => static function () use (&$clock) { return $clock; },
    ]);
    $ref = new ReflectionMethod($s, 'recordProbe');
    if (PHP_VERSION_ID < 80100) {
        $ref->setAccessible(true);
    }
    for ($i = 0; $i < 10; $i++) {
        $ref->invoke($s, 'decoy_hit', 'GET', 'app.test', '/.env', '', 200, '198.51.100.' . ($i + 1), 'curl/8');
    }
    for ($i = 0; $i < 250; $i++) {
        $ref->invoke($s, 'recon_404', 'GET', 'app.test', "/miss-{$i}", '', 404, '203.0.113.' . (($i % 200) + 1), 'curl/8');
    }
    $s->stats(); // triggers flushOut -> 260 probes capped to 256 (4 recon_404 dropped)
    T::eq($s->stats()['cloud']['droppedProbes'], 4);
    $clock += 5000.0;
    $s->tick();
    T::eq(count($sentProbes), 1);
    $decoys = array_filter($sentProbes[0]['items'], static function ($p) { return ($p['stage'] ?? '') === 'decoy_hit'; });
    T::eq(count($decoys), 10, 'all 10 decoy_hit probes must survive recon_404 flood');
    T::eq(count($sentProbes[0]['items']), 100);
    T::eq($s->stats()['cloud']['droppedProbes'], 4 + 156);
    // decoys flood the queue: unknown paths keep a quarter of the queue and of the call
    for ($i = 0; $i < 400; $i++) {
        $ref->invoke($s, 'decoy_hit', 'GET', 'app.test', '/.env', '', 200, '198.51.' . intdiv($i, 250) . '.' . ($i % 250 + 1), 'curl/8');
    }
    for ($i = 0; $i < 100; $i++) {
        $ref->invoke($s, 'recon_404', 'GET', 'app.test', '/wp-login.php', '', 404, '203.0.114.' . ($i + 1), 'curl/8');
    }
    $s->stats();
    $stages = array_count_values(array_column($store->get('cloud/out')['probes'], 'stage'));
    T::eq($stages['recon_404'], 64);
    T::eq($stages['decoy_hit'], 192);
    $clock += 5000.0;
    $s->tick();
    $stages = array_count_values(array_column($sentProbes[1]['items'], 'stage'));
    T::eq($stages['recon_404'], 25);
    T::eq($stages['decoy_hit'], 75);
});

test('FileStore live quarantine eviction is counted and emits quarantine_evicted', static function () {
    $dir = tmp_dir('qevict');
    try {
        $store = new FileStore($dir, 256);
        $events = [];
        $s = new Shield([
            'store' => $store,
            'seed' => 'unit-test-seed-0123456789',
            'onEvent' => static function ($ev) use (&$events) { $events[] = $ev; },
        ]);
        // Seed 260 live quarantine files directly via FileStore to exceed max=256 (auto-gc fires inside set())
        $expMs = (microtime(true) + 600.0) * 1000.0;
        for ($i = 0; $i < 260; $i++) {
            $ip = '198.51.' . intdiv($i, 200) . '.' . (($i % 200) + 1);
            $store->set('q/' . $ip, [$ip => $expMs], 600);
        }
        T::ok($store->takeQuarantineEvicted() > 0, 'FileStore::gc must report live quarantine evictions');
        // Now trigger via Shield::decideRequest / supd path so Shield records it and emits quarantine_evicted
        for ($i = 0; $i < 270; $i++) {
            $ip = '203.0.' . intdiv($i, 200) . '.' . (($i % 200) + 1);
            $s->decideRequest(['path' => '/.env', 'clientIp' => $ip, 'headers' => ['user-agent' => 'curl/8']]);
        }
        $st = $s->stats();
        T::ok($st['quarantine']['evictions'] > 0, 'stats().quarantine.evictions must be > 0');
        $evHits = array_values(array_filter($events, static function ($e) { return ($e['type'] ?? '') === 'quarantine_evicted'; }));
        T::eq(count($evHits), 1, 'rate-limited quarantine_evicted event emitted once');
    } finally {
        rm_rf($dir);
    }
});

test('the eviction notice stays rate-limited while the store keeps overflowing, and a tick saves what it counted', static function () {
    $dir = tmp_dir('qevict2');
    try {
        $events = [];
        $opts = ['store' => new FileStore($dir, 256), 'seed' => 'unit-test-seed-0123456789', 'onEvent' => static function ($ev) use (&$events) { $events[] = $ev; }];
        $s = new Shield($opts);
        for ($i = 0; $i < 1500; $i++) {
            $s->decideRequest(['path' => '/.env', 'clientIp' => '45.' . (10 + intdiv($i, 200)) . '.' . ($i % 200) . '.7', 'headers' => ['user-agent' => 'curl/8']]);
        }
        $n = count(array_filter($events, static function ($e) { return ($e['type'] ?? '') === 'quarantine_evicted'; }));
        T::eq($n, 1, 'one notice, however often the store is cleaned');
        $before = $s->stats()['quarantine']['evictions'];
        T::ok($before > 256, 'every eviction is counted');

        $expMs = (microtime(true) + 600.0) * 1000.0;
        $other = new FileStore($dir, 100000);
        for ($i = 0; $i < 300; $i++) {
            $other->set("q/198.18.{$i}", ["198.18.{$i}.1" => $expMs], 600);
        }
        $t = new Shield($opts);
        $t->gc();
        $after = (new Shield($opts))->stats()['quarantine']['evictions'];
        T::ok($after > $before, "a clean-up from the command line is counted for the next process ({$before} -> {$after})");
    } finally {
        rm_rf($dir);
    }
});

test('no control or direction character of a path reaches the operator, whatever else is in the path', static function () {
    $events = [];
    $s = new Shield([
        'store' => new MemoryStore(),
        'mode' => 'observe',
        'mirageMode' => 'observe',
        'onEvent' => static function ($ev) use (&$events) { $events[] = $ev; },
    ]);
    $dirty = "/app/\u{009b}31m\u{202e}\u{2066}\u{061c}\r\n/.env";
    $s->decideRequest(['path' => $dirty, 'clientIp' => '198.51.100.10', 'headers' => ['user-agent' => 'curl/8']]);
    $st = $s->stats();
    $ev = array_values(array_filter($events, static function ($e) { return ($e['type'] ?? '') === 'decoy_hit'; }))[0] ?? null;
    T::ok($ev !== null);
    T::eq($ev['path'], '/app/?31m?????/.env');
    T::eq($st['recent'][0]['path'], '/app/?31m?????/.env');
    T::eq($st['observe']['topPaths'][0]['path'], '/app/?31m?????/.env');
    // Invalid raw UTF-8 byte falls back safely without losing the path
    $s->decideRequest(['path' => "/bad\xff\n/.env", 'clientIp' => '198.51.100.11', 'headers' => ['user-agent' => 'curl/8']]);
    $st2 = $s->stats();
    $badEv = array_values(array_filter($st2['recent'], static function ($e) { return ($e['ip'] ?? '') === '198.51.100.11'; }))[0] ?? null;
    T::eq($badEv['path'], '/bad??/.env');
    $plain = new ReflectionMethod(Shield::class, 'plainPath');
    if (PHP_VERSION_ID < 80100) {
        $plain->setAccessible(true);
    }
    foreach ([
        "/a\u{202e}b\xff" => '/a?b?', // one bad byte must not switch the rest off
        "/a\x9b31m" => '/a?31m',
        "/a\u{9b}31m\u{2028}\xed\x95" => '/a?31m???',
        "/한글 \u{1f600}" => "/한글 \u{1f600}",
        "/a\xed\xa0\x80b" => '/a???b',
    ] as $in => $want) {
        T::eq($plain->invoke(null, $in), $want, bin2hex($in));
    }
});

test('Shield::formatEcs matches shared ECS 8.11.0 vectors', static function () {
    $ecsV = json_decode((string) file_get_contents(dirname(__DIR__, 2) . '/tests/ecs_vectors.json'), true);
    foreach ($ecsV['cases'] as $c) {
        $got = Shield::formatEcs($c['event'], $c['options'] ?? []);
        $want = $c['expect'];
        $want['redme_shield'] += ['edition' => Shield::EDITION, 'sdk_version' => Shield::SDK_VERSION];
        $sorted = static function (array $a) use (&$sorted) {
            ksort($a);
            return array_map(static function ($v) use (&$sorted) { return is_array($v) ? $sorted($v) : $v; }, $a);
        };
        T::eq($sorted($got), $sorted($want), $c['name']);
    }
    T::eq(Shield::formatEcs(['type' => 5, 'path' => [], 'ip' => null, 'count' => '3'])['event']['action'], 'log');
    T::ok(json_encode(Shield::formatEcs(['type' => 'decoy_hit', 'path' => "/a\xff"])) !== false, 'one bad byte must not cost the whole log line');
});

