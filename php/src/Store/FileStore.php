<?php

namespace RedmeShield\Store;

// A definition only: requested directly (without the autoloader) this file does nothing.
if (!interface_exists(StoreInterface::class)) {
    return;
}

/**
 * One small file per key in a private directory. The default store.
 *
 *   <dir>/<namespace>/<2 hex>/<38 hex>.json     content {"k": key, "v": value}; the file's modification time is its
 *                                               expiry, so "is this address quarantined?" is a single stat() call.
 *
 * - The directory must be a real directory owned by the PHP user with mode 0700; files are 0600. A symbolic link,
 *   another owner or a directory other users can write to is refused (the engine then runs without a store).
 * - Writes go to a temporary file and are renamed into place, so a reader never sees half a value.
 * - update() takes an advisory lock (flock, at most ~25 ms of waiting, then it proceeds without).
 * - At most $maxEntries files (10,000 unless REDME_SHIELD_STATE_MAX says otherwise; about 40 MB and 10,000 inodes
 *   on a file system with 4 KB blocks): when the count passes it, expired files are removed and, if that is not
 *   enough, a quarter of the rest: first what only serves reporting (which canary went to whom, what was already
 *   reported) and quarantine documents in which nothing is live any more, then the rest by expiry, so that a flood
 *   of probes cannot push quarantined addresses out.
 */
final class FileStore implements StoreInterface
{
    public const DEFAULT_MAX = 10000;
    private const FOREVER = 315360000; // "no expiry": ten years ahead
    /** Kinds of entry that only serve reporting, or advice (gn, gc: see Shield::signupRisk); they are given up first when the store is full. */
    private const EXPENDABLE = ['is' => true, 'sc' => true, 'cs' => true, 'b' => true, 'dns' => true, 'doctor' => true, 'gn' => true, 'gc' => true];
    /** Kinds of entry that hold quarantines (a document of address => expiry in milliseconds). */
    private const QUARANTINE = ['q' => true, 'qs' => true];

    private $dir;
    private $max;
    private $create;
    private $checked = false;
    private $evictedQuarantine = 0;

    /**
     * $create false: a directory that does not exist is not made (the command line asks for this: the directory is
     * made by the web server's first request, as the user PHP runs as).
     */
    public function __construct(string $dir, int $maxEntries = self::DEFAULT_MAX, bool $create = true)
    {
        $this->dir = rtrim($dir, '/\\');
        $this->max = max(256, $maxEntries);
        $this->create = $create;
    }

    /**
     * What a state directory looks like to this user, without creating or changing anything: ['state' => 'missing' |
     * 'hidden' (it, or a directory above it, is in a place this user cannot enter) | 'notdir' | 'foreign' (another
     * user's) | 'loose' (others can enter it) | 'ok', 'uid' => owner or null, 'mode'].
     */
    public static function inspect(string $dir): array
    {
        $dir = rtrim($dir, '/\\');
        clearstatcache(true, $dir);
        $st = $dir === '' ? false : @lstat($dir);
        if ($st === false) {
            // Not there, or behind a directory of another user that this user may not enter.
            for ($p = dirname($dir); $p !== '' && $p !== dirname($p); $p = dirname($p)) {
                clearstatcache(true, $p);
                if (@is_dir($p)) {
                    return is_executable($p) ? ['state' => 'missing', 'uid' => null, 'mode' => 0] : ['state' => 'hidden', 'uid' => (int) @fileowner($p), 'mode' => 0];
                }
            }
            return ['state' => 'missing', 'uid' => null, 'mode' => 0];
        }
        $out = ['state' => 'ok', 'uid' => (int) $st['uid'], 'mode' => $st['mode'] & 0777];
        if (($st['mode'] & 0170000) !== 0040000) {
            $out['state'] = 'notdir';
        } elseif (DIRECTORY_SEPARATOR === '/') {
            if (function_exists('posix_geteuid') && $st['uid'] !== posix_geteuid()) {
                $out['state'] = 'foreign';
            } elseif (($st['mode'] & 0077) !== 0) {
                $out['state'] = 'loose';
            }
        }
        return $out;
    }

    /**
     * A per-user, per-installation directory under the system temporary directory. With $secret (bytes derived from
     * the installation seed) the name cannot be computed by another user of the machine, who could otherwise create
     * the directory first and so keep this engine from using it.
     */
    public static function defaultDir(string $secret = ''): string
    {
        $uid = function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u' . substr(hash('sha256', (string) get_current_user()), 0, 8);
        $tag = $secret !== '' ? substr(hash_hmac('sha256', 'redme-shield/v1/state-dir|' . __DIR__, $secret), 0, 20) : substr(hash('sha256', __DIR__), 0, 12);
        return rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'redme-shield-' . $uid . '-' . $tag;
    }

    public function dir(): string
    {
        return $this->dir;
    }

    /**
     * Creates the directory when missing and refuses one that is not private to this user. One lstat() per request.
     *
     * The directory is created with its final mode (0700), so it is private from the moment it exists, and what is
     * found afterwards is looked at with lstat(): a symbolic link is never followed, and nothing is done to a
     * directory this process did not create (no chmod: a directory somebody else made first, or a link put in its
     * place, is refused, not repaired). Where the umask took owner bits from the mode of a directory this process
     * made, that one mode is put right. A directory that fails the check is not used; the engine then runs without a
     * store (Shield::storeFail() says so once).
     */
    private function ready(): void
    {
        if ($this->checked) {
            return;
        }
        if ($this->dir === '') {
            throw new \RuntimeException('no state directory');
        }
        clearstatcache(true, $this->dir);
        $st = @lstat($this->dir);
        if ($st === false) {
            if (!$this->create) {
                throw new \RuntimeException('the state directory does not exist yet');
            }
            $made = @mkdir($this->dir, 0700, true);
            if (!$made && @lstat($this->dir) === false) {
                throw new \RuntimeException('the state directory cannot be created');
            }
            clearstatcache(true, $this->dir);
            $st = @lstat($this->dir);
            if ($st === false) {
                throw new \RuntimeException('the state directory cannot be read');
            }
            if ($made && ($st['mode'] & 0170000) === 0040000 && ($st['mode'] & 0700) !== 0700) {
                @chmod($this->dir, 0700); // a directory this process just made: the umask removed owner bits from the mode
                clearstatcache(true, $this->dir);
                $st = @lstat($this->dir);
                if ($st === false) {
                    throw new \RuntimeException('the state directory cannot be read');
                }
            }
        }
        if (($st['mode'] & 0170000) !== 0040000) {
            throw new \RuntimeException('the state directory is not a directory (a symbolic link is not followed)');
        }
        if (DIRECTORY_SEPARATOR === '/') {
            if (function_exists('posix_geteuid') && $st['uid'] !== posix_geteuid()) {
                throw new \RuntimeException('the state directory belongs to another user');
            }
            if (($st['mode'] & 0077) !== 0) {
                throw new \RuntimeException('the state directory can be accessed by other users (expected mode 0700)');
            }
        }
        $this->checked = true;
    }

    /** A directory below the state directory, made private (0700) from the start; the folders on the way too. */
    private function makeDir(string $d): bool
    {
        $parent = dirname($d);
        if ($parent !== $this->dir && $parent !== $d && !@is_dir($parent) && !$this->makeDir($parent)) {
            return false;
        }
        $made = @mkdir($d, 0700);
        if ($made && (@fileperms($d) & 0700) !== 0700) {
            @chmod($d, 0700); // one this process just made: the umask removed owner bits from the mode
        }
        return $made || @is_dir($d);
    }

    private function path(string $key): string
    {
        $cut = strpos($key, '/');
        $ns = preg_replace('/[^a-z0-9]/', '', strtolower($cut === false ? 'x' : substr($key, 0, $cut))) ?: 'x';
        $h = sha1($key);
        return $this->dir . '/' . $ns . '/' . substr($h, 0, 2) . '/' . substr($h, 2) . '.json';
    }

    public function get(string $key)
    {
        $this->ready();
        $p = $this->path($key);
        clearstatcache(true, $p);
        $m = @filemtime($p);
        if ($m === false || $m <= time()) {
            return null;
        }
        $raw = @file_get_contents($p);
        if ($raw === false || $raw === '') {
            return null;
        }
        $doc = json_decode($raw, true);
        return is_array($doc) && ($doc['k'] ?? null) === $key ? ($doc['v'] ?? null) : null;
    }

    public function set(string $key, $value, int $ttlS = 0): void
    {
        $this->ready();
        $p = $this->path($key);
        $d = dirname($p);
        if (!@is_dir($d) && !$this->makeDir($d)) {
            throw new \RuntimeException('the state directory is not writable');
        }
        $json = json_encode(['k' => $key, 'v' => $value], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
        if (!is_string($json)) {
            throw new \RuntimeException('the value cannot be stored');
        }
        $tmp = $p . '.' . bin2hex(random_bytes(6)) . '.tmp';
        $h = @fopen($tmp, 'xb');
        if ($h === false) {
            throw new \RuntimeException('the state directory is not writable');
        }
        try {
            @chmod($tmp, 0600);
            if (@fwrite($h, $json) !== strlen($json)) {
                throw new \RuntimeException('short write to the state directory');
            }
        } catch (\Throwable $e) {
            fclose($h);
            @unlink($tmp);
            throw $e;
        }
        fclose($h);
        @touch($tmp, time() + ($ttlS > 0 ? $ttlS : self::FOREVER));
        clearstatcache(true, $p);
        $isNew = !@file_exists($p);
        if (!@rename($tmp, $p)) {
            @unlink($tmp);
            throw new \RuntimeException('the state directory is not writable');
        }
        if ($isNew && $this->tally(1) > $this->max) {
            $this->gc();
        }
    }

    /**
     * The number of files made since the last clean-up (a figure that only has to be about right), kept in `.n`.
     * $add is added to it, or with $set the figure is replaced, and the new figure is returned. The read and the write
     * happen under one lock: without it two processes read the same figure and one of them is lost. The lock is tried
     * at once and then every 100 to 200 µs, for about 25 ms in all (the critical section is a few small file calls, so
     * waiting this finely almost never gives up); without the lock nothing is written and 0 is returned.
     */
    private function tally(int $add, ?int $set = null): int
    {
        $h = @fopen($this->dir . '/.n', 'c+b');
        if ($h === false) {
            return 0;
        }
        try {
            $held = false;
            $until = hrtime(true) + 25000000; // nanoseconds: the wait does not follow a change of the clock
            for ($i = 0; $i < 250; $i++) {
                if (@flock($h, LOCK_EX | LOCK_NB)) {
                    $held = true;
                    break;
                }
                if (hrtime(true) >= $until) {
                    break;
                }
                usleep(mt_rand(100, 200)); // not in step with the other processes that wait
            }
            if (!$held) {
                return 0;
            }
            $n = $set !== null ? $set : (int) trim((string) stream_get_contents($h, 32)) + $add;
            @ftruncate($h, 0);
            @rewind($h);
            @fwrite($h, (string) $n);
            @fflush($h);
            @flock($h, LOCK_UN);
            return $n;
        } finally {
            fclose($h);
        }
    }

    public function delete(string $key): void
    {
        $this->ready();
        @unlink($this->path($key));
    }

    public function update(string $key, callable $fn, int $ttlS = 0)
    {
        $this->ready();
        $cut = strpos($key, '/');
        $lockFile = $this->dir . '/.lock-' . (preg_replace('/[^a-z0-9]/', '', strtolower($cut === false ? 'x' : substr($key, 0, $cut))) ?: 'x');
        $h = @fopen($lockFile, 'cb');
        $held = false;
        if ($h !== false) {
            for ($i = 0; $i < 25; $i++) {
                if (@flock($h, LOCK_EX | LOCK_NB)) {
                    $held = true;
                    break;
                }
                usleep(1000);
            }
        }
        try {
            $next = $fn($this->get($key));
            if ($next === null) {
                $this->delete($key);
            } else {
                $this->set($key, $next, $ttlS);
            }
            return $next;
        } finally {
            if ($h !== false) {
                if ($held) {
                    flock($h, LOCK_UN);
                }
                fclose($h);
            }
        }
    }

    public function gc(): array
    {
        $this->ready();
        $now = time();
        $kept = [];
        $held = [];
        $removed = 0;
        foreach ((array) @scandir($this->dir) as $ns) {
            if (!is_string($ns) || $ns === '' || $ns[0] === '.' || !@is_dir($this->dir . '/' . $ns)) {
                continue;
            }
            foreach ((array) @scandir($this->dir . '/' . $ns) as $shard) {
                $sd = $this->dir . '/' . $ns . '/' . $shard;
                if (!is_string($shard) || $shard === '' || $shard[0] === '.' || !@is_dir($sd)) {
                    continue;
                }
                foreach ((array) @scandir($sd) as $f) {
                    if (!is_string($f) || $f === '' || $f[0] === '.') {
                        continue;
                    }
                    $p = $sd . '/' . $f;
                    $m = @filemtime($p);
                    if ($m === false) {
                        continue;
                    }
                    $tmp = substr($f, -4) === '.tmp';
                    // An expired value, or a temporary file abandoned by a process that died (its time stamp is in the future).
                    if ((!$tmp && $m <= $now) || ($tmp && @filectime($p) < $now - 60)) {
                        if (@unlink($p)) {
                            $removed++;
                        }
                    } elseif (!$tmp) {
                        // Sort key: reporting state goes before everything else, then by expiry. A quarantine document
                        // is ranked again below, when the store is over its cap, by whether it holds a live address. The engine's
                        // own notes (`meta`, a handful of fixed names) go last: they hold the counters and what was already said.
                        $kept[$p] = ($ns === 'meta' ? 2 : (isset(self::EXPENDABLE[$ns]) ? 0 : 1)) * 1.0e12 + $m;
                        if (isset(self::QUARANTINE[$ns])) {
                            $held[$p] = $m;
                        }
                    }
                }
            }
        }
        $qEvicted = 0;
        if (count($kept) > $this->max) {
            // Over the cap. A quarantine document in which every address has expired counts as expired: it is given up
            // with the reporting state, before anything else. One with a live address stays in the rank it had.
            $nowMs = $now * 1000.0;
            $liveQ = [];
            foreach ($held as $p => $m) {
                $live = $this->hasLiveMember($p, $nowMs);
                if ($live) {
                    $liveQ[$p] = true;
                }
                $kept[$p] = ($live ? 1 : 0) * 1.0e12 + $m;
            }
            asort($kept);
            $drop = count($kept) - intdiv($this->max * 3, 4);
            foreach ($kept as $p => $_) {
                if ($drop-- <= 0) {
                    break;
                }
                if (@unlink($p)) {
                    $removed++;
                    if (isset($liveQ[$p])) {
                        $qEvicted++;
                    }
                    unset($kept[$p]);
                }
            }
        }
        if ($qEvicted > 0) {
            $this->evictedQuarantine += $qEvicted;
        }
        $this->tally(0, count($kept));
        clearstatcache();
        return ['kept' => count($kept), 'removed' => $removed, 'quarantineEvicted' => $qEvicted];
    }

    /** Returns and clears the count of live quarantine documents evicted by gc() since the last call. */
    public function takeQuarantineEvicted(): int
    {
        $n = $this->evictedQuarantine;
        $this->evictedQuarantine = 0;
        return $n;
    }

    /** True when a quarantine document holds an address that has not expired (its values are expiry times in milliseconds). */
    private function hasLiveMember(string $path, float $nowMs): bool
    {
        $raw = @file_get_contents($path, false, null, 0, 65536);
        $doc = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($doc) || !is_array($doc['v'] ?? null)) {
            return false;
        }
        foreach ($doc['v'] as $exp) {
            if (is_numeric($exp) && $exp > $nowMs) {
                return true;
            }
        }
        return false;
    }

    public function name(): string
    {
        return 'file';
    }
}
