<?php

namespace RedmeShield\Store;

// A definition only: requested directly (without the autoloader) this file does nothing.
if (!interface_exists(StoreInterface::class)) {
    return;
}

/**
 * Keeps everything in this process. Right for long-running PHP servers (Laravel Octane, Swoole, RoadRunner,
 * FrankenPHP worker mode, ReactPHP) and for tests; under PHP-FPM or mod_php it forgets everything at the end of each
 * request.
 *
 * Bounded, so a process that serves millions of requests does not grow: each kind of entry (the part of the key
 * before the first "/") holds at most as many entries as the same table holds in the other engines. When a kind is
 * full, expired entries go first (for the kinds that hold quarantines, a document in which every address has expired
 * counts as expired) and then the oldest quarter.
 */
final class MemoryStore implements StoreInterface
{
    /** Entries per kind (the limits of the Node.js, Python and Go engines). */
    public const LIMITS = ['q' => 4096, 'qs' => 2048, 'is' => 4096, 'st' => 4096, 'b' => 4096, 'dns' => 4096, 'sc' => 1024, 'cs' => 1024, 'gn' => 4096, 'gc' => 4096];
    /** Entries of any other kind (lists, counters, tables). */
    public const LIMIT_OTHER = 4096;

    /** @var array<string,array<string,array{0:mixed,1:float}>> kind => key => [value, expiry or 0.0] */
    private $data = [];
    private $limits;
    private $other;

    /** @param int $maxEntries a lower limit for every kind (tests); 0 = the limits above */
    public function __construct(int $maxEntries = 0)
    {
        $this->limits = self::LIMITS;
        $this->other = self::LIMIT_OTHER;
        if ($maxEntries > 0) {
            $cap = max(16, $maxEntries);
            $this->other = min($this->other, $cap);
            foreach ($this->limits as $k => $n) {
                $this->limits[$k] = min($n, $cap);
            }
        }
    }

    private static function kind(string $key): string
    {
        $cut = strpos($key, '/');
        return $cut === false ? '' : substr($key, 0, $cut);
    }

    public function get(string $key)
    {
        $kind = self::kind($key);
        if (!isset($this->data[$kind][$key])) {
            return null;
        }
        $e = $this->data[$kind][$key];
        if ($e[1] > 0 && $e[1] <= microtime(true)) {
            unset($this->data[$kind][$key]);
            return null;
        }
        return $e[0];
    }

    public function set(string $key, $value, int $ttlS = 0): void
    {
        $kind = self::kind($key);
        if (!isset($this->data[$kind][$key])) {
            $cap = $this->limits[$kind] ?? $this->other;
            if (isset($this->data[$kind]) && count($this->data[$kind]) >= $cap) {
                $now = microtime(true);
                foreach ($this->data[$kind] as $k => $e) {
                    if (($e[1] > 0 && $e[1] <= $now) || (($kind === 'q' || $kind === 'qs') && !self::hasLiveMember($e[0], $now * 1000.0))) {
                        unset($this->data[$kind][$k]);
                    }
                }
                if (count($this->data[$kind]) >= $cap) {
                    // Still full: drop the oldest quarter (insertion order).
                    $this->data[$kind] = array_slice($this->data[$kind], (int) ceil($cap / 4), null, true);
                }
            }
        } else {
            unset($this->data[$kind][$key]); // a rewritten entry counts as the newest
        }
        $this->data[$kind][$key] = [$value, $ttlS > 0 ? microtime(true) + $ttlS : 0.0];
    }

    /** A quarantine document (address => expiry in milliseconds) that holds an address which has not expired. */
    private static function hasLiveMember($doc, float $nowMs): bool
    {
        foreach (is_array($doc) ? $doc : [] as $exp) {
            if (is_numeric($exp) && $exp > $nowMs) {
                return true;
            }
        }
        return false;
    }

    public function delete(string $key): void
    {
        unset($this->data[self::kind($key)][$key]);
    }

    public function update(string $key, callable $fn, int $ttlS = 0)
    {
        $next = $fn($this->get($key));
        if ($next === null) {
            $this->delete($key);
        } else {
            $this->set($key, $next, $ttlS);
        }
        return $next;
    }

    public function gc(): array
    {
        $now = microtime(true);
        $removed = 0;
        $kept = 0;
        foreach ($this->data as $kind => $rows) {
            foreach ($rows as $k => $e) {
                if ($e[1] > 0 && $e[1] <= $now) {
                    unset($this->data[$kind][$k]);
                    $removed++;
                }
            }
            if (!$this->data[$kind]) {
                unset($this->data[$kind]);
            } else {
                $kept += count($this->data[$kind]);
            }
        }
        return ['kept' => $kept, 'removed' => $removed];
    }

    /** Number of entries held (expired ones included until they are next looked at). */
    public function count(): int
    {
        $n = 0;
        foreach ($this->data as $rows) {
            $n += count($rows);
        }
        return $n;
    }

    public function name(): string
    {
        return 'memory';
    }
}
