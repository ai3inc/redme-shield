<?php

namespace RedmeShield;

use RedmeShield\Store\StoreInterface;

/**
 * The lists a paired rule server sends (blocked addresses and ranges, e-mail hashes, domains, extra decoy paths and
 * agent signatures), kept so that one request reads as little as possible: a small `meta` document, plus one page
 * of at most 128 address ranges when an address has to be looked up. Rules broad enough to match ordinary traffic
 * are refused here, exactly as in the other engines.
 */
final class Lists
{
    private const PAGE = 128;

    /** @var array */
    public $meta;
    /** @var StoreInterface|null */
    private $store;
    private $pages = [];

    public function __construct(array $meta = [], ?StoreInterface $store = null)
    {
        $this->meta = $meta + ['gen' => '', 'version' => '', 'signed' => false, 'dd' => [], 'dp' => [], 'du' => [], 'notice' => '', 'rejected' => 0, 'first' => '', 'pages' => 0, 'eh' => 0, 'dm' => 0, 'ips' => 0];
        $this->store = $store;
    }

    public function dynamicDecoy(string $path): ?string
    {
        $v = $this->meta['dd'][$path] ?? null;
        return is_string($v) ? $v : null;
    }

    public function hasAddresses(): bool
    {
        return $this->meta['pages'] > 0;
    }

    public function has(string $ip): bool
    {
        if ($this->meta['pages'] <= 0 || $this->store === null) {
            return false;
        }
        $k16 = IpSet::key16($ip);
        if ($k16 === null) {
            return false;
        }
        $key = bin2hex($k16);
        $page = self::floorIndex($this->meta['first'], 32, $key);
        if ($page < 0) {
            return false;
        }
        if (!isset($this->pages[$page])) {
            $p = $this->store->get('lists/' . $this->meta['gen'] . '/b' . $page);
            $this->pages[$page] = is_string($p) ? $p : '';
        }
        $rows = $this->pages[$page];
        $at = self::floorIndex($rows, 64, $key);
        return $at >= 0 && strcmp($key, substr($rows, $at * 64 + 32, 32)) <= 0;
    }

    /** Index of the last $width-wide record whose first 32 characters are <= $key, or -1. */
    private static function floorIndex(string $rows, int $width, string $key): int
    {
        $a = 0;
        $b = intdiv(strlen($rows), $width) - 1;
        $at = -1;
        while ($a <= $b) {
            $m = ($a + $b) >> 1;
            if (strcmp(substr($rows, $m * $width, 32), $key) <= 0) {
                $at = $m;
                $a = $m + 1;
            } else {
                $b = $m - 1;
            }
        }
        return $at;
    }

    public function hasEmailHash(string $hash): bool
    {
        if (!$this->meta['eh'] || $this->store === null || strlen($hash) !== 64) {
            return false;
        }
        $s = $this->store->get('lists/' . $this->meta['gen'] . '/e' . substr($hash, 0, 2));
        return is_string($s) && strpos($s, "\n" . $hash . "\n") !== false;
    }

    public function hasDomain(string $domain): bool
    {
        if (!$this->meta['dm'] || $this->store === null || $domain === '') {
            return false;
        }
        $s = $this->store->get('lists/' . $this->meta['gen'] . '/d' . substr(sha1($domain), 0, 2));
        return is_string($s) && strpos($s, "\n" . $domain . "\n") !== false;
    }

    public static function ruleIsTooBroad(string $kind, $value): bool
    {
        $v = strtolower(is_string($value) ? $value : '');
        if ($kind === 'ua') {
            if (strlen($v) < 4 || strlen($v) > 128) {
                return true;
            }
            foreach (Shield::BENIGN_UAS as $u) {
                if (strpos($u, $v) !== false) {
                    return true;
                }
            }
            return false;
        }
        if ($kind === 'prefix') {
            if (strlen($v) < 4 || strlen($v) > 256 || $v[0] !== '/') {
                return true;
            }
            foreach (Shield::BENIGN_PATHS as $p) {
                if (strncmp($p, $v, strlen($v)) === 0) {
                    return true;
                }
            }
            return false;
        }
        if ($kind === 'decoy') {
            return strlen($v) < 2 || strlen($v) > 256 || $v[0] !== '/' || in_array($v, Shield::BENIGN_PATHS, true) || in_array($v . '/', Shield::BENIGN_PATHS, true);
        }
        return true;
    }

    /**
     * Validates a lists document and writes it to the store under a new generation. Returns the new meta document.
     * The previous generation's pages are removed afterwards.
     */
    public static function compile(array $doc, ?StoreInterface $store, array $prev = []): array
    {
        $set = new IpSet();
        $rejected = 0;
        $n = 0;
        foreach (self::arr($doc, 'ip') as $r) {
            if (++$n > 50000) {
                break;
            }
            $ip = Ip::clean($r);
            if ($ip !== '' && !Ip::isProtected($ip)) {
                $set->exact[$ip] = true;
            }
        }
        // Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
        $n = 0;
        foreach (self::arr($doc, 'cidr') as $r) {
            if (++$n > 10000) {
                break;
            }
            if (!$set->add($r, ['minV4' => 20, 'minV6' => 48, 'skipProtected' => true])) {
                $rejected++;
            }
        }
        $rejectedRanges = $rejected;
        $dd = [];
        if (isset($doc['dynamic_decoys']) && is_array($doc['dynamic_decoys'])) {
            foreach (array_slice($doc['dynamic_decoys'], 0, 256, true) as $k => $v) {
                $k = (string) $k;
                if ($k === '' || $k[0] !== '/') {
                    continue;
                }
                if (self::ruleIsTooBroad('decoy', $k)) {
                    $rejected++;
                    continue;
                }
                $dd[strtolower($k)] = substr(is_string($v) && $v !== '' ? $v : 'env', 0, 16);
            }
        }
        $dp = [];
        foreach (array_slice(self::arr($doc, 'dynamic_prefixes'), 0, 128) as $p) {
            if (!is_string($p) || $p === '' || $p[0] !== '/' || strlen($p) < 3) {
                continue;
            }
            if (self::ruleIsTooBroad('prefix', $p)) {
                $rejected++;
                continue;
            }
            $dp[] = strtolower($p);
        }
        $du = [];
        foreach (array_slice(self::arr($doc, 'dynamic_uas'), 0, 128) as $u) {
            if (!is_string($u) || strlen($u) < 4) {
                continue;
            }
            if (self::ruleIsTooBroad('ua', $u)) {
                $rejected++;
                continue;
            }
            $du[] = strtolower($u);
        }
        // Addresses and ranges as disjoint, sorted intervals of 16-byte keys, cut into pages.
        $ranges = $set->ranges();
        usort($ranges, static function ($x, $y) {
            return strcmp($x[0], $y[0]);
        });
        $merged = [];
        foreach ($ranges as $r) {
            $last = count($merged) - 1;
            if ($last >= 0 && strcmp($r[0], $merged[$last][1]) <= 0) {
                if (strcmp($r[1], $merged[$last][1]) > 0) {
                    $merged[$last][1] = $r[1];
                }
            } else {
                $merged[] = $r;
            }
        }
        $gen = bin2hex(random_bytes(6));
        $first = '';
        $pages = 0;
        if ($store !== null) {
            foreach (array_chunk($merged, self::PAGE) as $i => $chunk) {
                $rows = '';
                foreach ($chunk as $r) {
                    $rows .= bin2hex($r[0]) . bin2hex($r[1]);
                }
                $store->set("lists/{$gen}/b{$i}", $rows, 0);
                $first .= bin2hex($chunk[0][0]);
                $pages++;
            }
        }
        [$eh, $ehs] = self::shard(self::arr($doc, 'email_hash'), $store, $gen, 'e', static function ($x) {
            return substr($x, 0, 2);
        }, '/^[0-9a-f]{64}$/D');
        [$dm, $dms] = self::shard(self::arr($doc, 'domain'), $store, $gen, 'd', static function ($x) {
            return substr(sha1($x), 0, 2);
        }, '/^[^\n]{1,253}$/D');
        $meta = [
            'gen' => $gen,
            'version' => is_scalar($doc['version'] ?? null) ? (string) $doc['version'] : '',
            'signed' => false,
            'dd' => $dd,
            'dp' => $dp,
            'du' => $du,
            // One printable line only.
            'notice' => trim(substr((string) preg_replace('/[^\x20-\x7e]/', ' ', is_scalar($doc['server_notice'] ?? null) ? (string) $doc['server_notice'] : ''), 0, 400)),
            'rejected' => $rejected,
            'rejectedRanges' => $rejectedRanges,
            'first' => $first,
            'pages' => $pages,
            'ips' => count($merged),
            'eh' => $eh,
            'dm' => $dm,
            'ehs' => $ehs,
            'dms' => $dms,
        ];
        if ($store !== null && !empty($prev['gen']) && $prev['gen'] !== $gen) {
            self::drop($store, $prev);
        }
        return $meta;
    }

    public static function drop(StoreInterface $store, array $meta): void
    {
        $gen = (string) ($meta['gen'] ?? '');
        if ($gen === '') {
            return;
        }
        for ($i = 0; $i < (int) ($meta['pages'] ?? 0); $i++) {
            $store->delete("lists/{$gen}/b{$i}");
        }
        foreach (['e' => 'ehs', 'd' => 'dms'] as $pre => $field) {
            foreach ((array) ($meta[$field] ?? []) as $sh) {
                $store->delete("lists/{$gen}/{$pre}{$sh}");
            }
        }
    }

    private static function shard(array $items, ?StoreInterface $store, string $gen, string $pre, callable $of, string $rx): array
    {
        $by = [];
        $n = 0;
        foreach (array_slice($items, 0, 50000) as $x) {
            if (!is_scalar($x)) {
                continue;
            }
            $x = strtolower((string) $x);
            if (preg_match($rx, $x) !== 1) {
                continue;
            }
            $by[$of($x)][] = $x;
            $n++;
        }
        if ($store !== null) {
            foreach ($by as $sh => $rows) {
                $store->set("lists/{$gen}/{$pre}{$sh}", "\n" . implode("\n", $rows) . "\n", 0);
            }
        }
        return [$n, array_map('strval', array_keys($by))];
    }

    private static function arr(array $doc, string $key): array
    {
        return isset($doc[$key]) && is_array($doc[$key]) ? $doc[$key] : [];
    }
}
