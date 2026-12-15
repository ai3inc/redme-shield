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
        for ($i = 0; $i < 100; $i++) {
            $fs->set("q/11.0.{$i}.", ['x' => 1], 3600); // expires sooner than the rest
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
        'MAX_PATH' => Shield::MAX_PATH, 'MAX_UA' => Shield::MAX_UA, 'MAX_QUERY' => Shield::MAX_QUERY, 'MAX_EMAIL' => Shield::MAX_EMAIL, 'MAX_XFF' => Shield::MAX_XFF,
        'MAX_RESP_BYTES' => Shield::MAX_RESP_BYTES, 'CANARY_SCAN_BYTES' => Shield::CANARY_SCAN_BYTES, 'CANARY_MAX_WINDOWS' => Shield::CANARY_MAX_WINDOWS,
        'CANARY_MAX_CHECKS' => Shield::CANARY_MAX_CHECKS, 'CANARY_MAX_HEADERS' => Shield::CANARY_MAX_HEADERS, 'CANARY_MAX_PREFIXES' => Shield::CANARY_MAX_PREFIXES,
        'CRAWLER_MIN_V4' => Crawlers::MIN_V4, 'CRAWLER_MIN_V6' => Crawlers::MIN_V6, 'CRAWLER_MAX_BYTES' => Crawlers::MAX_BYTES, 'CRAWLER_MAX_ENTRIES' => Crawlers::MAX_ENTRIES,
        'CRAWLER_DNS_CACHE' => MemoryStore::LIMITS['dns'], 'CRAWLER_DNS_FLYING' => Crawlers::DNS_QUEUE, 'CRAWLER_DNS_OK_MS' => Crawlers::DNS_OK_MS, 'CRAWLER_DNS_NO_MS' => Crawlers::DNS_NO_MS,
        'CRAWLER_DNS_ERR_MS' => Crawlers::DNS_ERR_MS, 'CRAWLER_GROW' => Crawlers::GROW, 'CRAWLER_GROW_ENTRIES' => Crawlers::GROW_ENTRIES, 'CRAWLER_GROW_V4' => Crawlers::GROW_V4,
        'CRAWLER_GROW_V6' => Crawlers::GROW_V6, 'CRAWLER_MAX_V4' => Crawlers::MAX_V4, 'CRAWLER_MAX_V6' => Crawlers::MAX_V6, 'CRAWLER_TOTAL_V4' => Crawlers::TOTAL_V4, 'CRAWLER_TOTAL_V6' => Crawlers::TOTAL_V6,
        'INVENTORY_MAX' => 600,
    ];
    foreach ($map as $name => $mine) {
        T::ok(isset($node[$name]), "{$name} is no longer a constant of the Node.js engine: update this table");
        T::eq((float) $mine, $node[$name], $name);
    }
    // A limit added to the Node.js engine must be given a counterpart here (or be listed as not applicable).
    $notHere = ['MAX_AUTH', 'MANIFEST_LIMIT', 'PACKAGE_MANIFEST_LIMIT', 'LOCK_LIMIT_BLOCKING', 'LOCK_LIMIT_YIELDING'];
    // Limits of what only the Node.js, Python and Go engines do so far (signed policy, shared quarantine, request
    // totals, the response check, follow-up pages): this engine announces none of it and is sent none of it.
    $notYet = ['CHAIN_MAX', 'DLP_HIT', 'DLP_HOLD_MS', 'DLP_MAX_RULES', 'DLP_NEED', 'DLP_NO', 'DLP_PEM_MAX', 'DLP_TOKEN_MAX', 'DLP_URI_SPAN', 'DLP_VAULT_MAX', 'DLP_VAULT_MIN_LEN', 'FLEET_MAX', 'FLEET_MAX_TTL_S', 'FLEET_PER_SUBNET', 'MAZE_CENTRAL_MAX',
        'MAZE_FIELDS_MAX', 'MAZE_SECTION_BYTES', 'MAZE_STARTS_PER_S', 'MAZE_TOKEN_LEN', 'MAZE_TOKEN_TTL_S', 'MAZE_TPL_MAX', 'MAZE_TRACK', 'MAZE_WORDS_MAX', 'POLICY_MAX_BYTES', 'POLICY_MAX_DEPTH', 'POLICY_MAX_NODES', 'POLICY_MAX_STRING', 'REFRESH_MAX_S', 'REFRESH_MIN_S', 'USAGE_EVERY_MS', 'USAGE_MAX_HOSTS'];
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
        T::eq(strpos($h, 'Redme Shield CLI v6.4.1 (PHP) — open-source AI hacking shield'), 0);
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
