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
    /** The layout of the address pages: IPv4 and IPv6 entries are kept in separate tables (b<n> and c<n>). */
    public const FMT = 2;
    public const MAIL_LIST_MAX = 50000;

    /** @var array */
    public $meta;
    /** @var StoreInterface|null */
    private $store;
    private $pages = [];
    /** @var array|null Folded copies of the benign User-Agents, and the folders and routes of BENIGN_PATHS (built once) */
    private static $uasFolded = null;
    private static $benignDirs = [];
    private static $benignBare = [];

    public function __construct(array $meta = [], ?StoreInterface $store = null)
    {
        $this->meta = $meta + ['gen' => '', 'version' => '', 'signed' => false, 'dd' => [], 'dp' => [], 'du' => [], 'notice' => '', 'rejected' => 0, 'fmt' => 0, 'first' => '', 'pages' => 0, 'first6' => '', 'pages6' => 0, 'eh' => 0, 'dm' => 0, 'ips' => 0];
        $this->store = $store;
    }

    public function dynamicDecoy(string $path): ?string
    {
        $v = $this->meta['dd'][$path] ?? null;
        return is_string($v) ? $v : null;
    }

    public function hasAddresses(): bool
    {
        return $this->meta['pages'] > 0 || $this->meta['pages6'] > 0;
    }

    /**
     * Whether an address is on the list. The two address families are looked up in tables of their own: an IPv4
     * address only matches entries that were added as IPv4, an IPv6 address only entries added as IPv6, whatever
     * range an entry spans. Pages of an older layout are not read.
     */
    public function has(string $ip): bool
    {
        if ($this->store === null || (int) $this->meta['fmt'] !== self::FMT) {
            return false;
        }
        $six = strpos($ip, ':') !== false;
        if ((int) ($six ? $this->meta['pages6'] : $this->meta['pages']) <= 0) {
            return false;
        }
        $k16 = IpSet::key16($ip);
        if ($k16 === null) {
            return false;
        }
        $key = bin2hex($k16);
        $page = self::floorIndex((string) ($six ? $this->meta['first6'] : $this->meta['first']), 32, $key);
        if ($page < 0) {
            return false;
        }
        $slot = ($six ? 'c' : 'b') . $page;
        if (!isset($this->pages[$slot])) {
            $p = $this->store->get('lists/' . $this->meta['gen'] . '/' . $slot);
            $this->pages[$slot] = is_string($p) ? $p : '';
        }
        $rows = $this->pages[$slot];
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

    private static function benign(): void
    {
        if (self::$uasFolded !== null) {
            return;
        }
        $folded = [];
        foreach (Shield::BENIGN_UAS as $u) {
            $folded[] = (string) preg_replace('/[0-9]+/', '0', $u);
        }
        $dirs = [];
        $bare = [];
        foreach (Shield::BENIGN_PATHS as $p) {
            $isDir = strlen($p) > 1 && substr($p, -1) === '/';
            if ($isDir) {
                $dirs[] = $p;
            }
            $bare[$isDir ? substr($p, 0, -1) : $p] = true;
        }
        self::$benignDirs = $dirs;
        self::$benignBare = $bare;
        self::$uasFolded = $folded;
    }

    // A path inside one of the folders nearly every application serves from must name at least four characters of
    // what follows, so that a rule cannot cover a whole folder with one or two letters.
    private static function underBenignDir(string $v): bool
    {
        foreach (self::$benignDirs as $d) {
            if (strncmp($v, $d, strlen($d)) !== 0) {
                continue;
            }
            $rest = (string) substr($v, strlen($d));
            // one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
            $cut = strpos($rest, '/');
            if ($cut !== false && $cut <= 3) {
                $rest = (string) substr($rest, $cut + 1);
            }
            $rest = rtrim($rest, '/');
            // ... and so is a common route below it (`/api/login`, `/app/settings`)
            if (strlen($rest) < 4 || isset(self::$benignBare['/' . $rest])) {
                return true;
            }
        }
        return false;
    }

    public static function ruleIsTooBroad(string $kind, $value): bool
    {
        $v = strtolower(is_string($value) ? $value : '');
        self::benign();
        if ($kind === 'ua') {
            if (strlen($v) < 4 || strlen($v) > 128) {
                return true;
            }
            foreach (Shield::BENIGN_UAS as $u) {
                if (strpos($u, $v) !== false) {
                    return true;
                }
            }
            // The same test with every run of digits folded to one: a rule that names a browser by a version number
            // (`chrome/14`) matches ordinary traffic as much as one that names the browser.
            $folded = (string) preg_replace('/[0-9]+/', '0', $v);
            foreach (self::$uasFolded as $u) {
                if (strpos($u, $folded) !== false) {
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
            return self::underBenignDir($v);
        }
        if ($kind === 'decoy') {
            if (strlen($v) < 2 || strlen($v) > 256 || $v[0] !== '/') {
                return true;
            }
            $bare = strlen($v) > 1 && substr($v, -1) === '/' ? substr($v, 0, -1) : $v;
            return in_array($v, Shield::BENIGN_PATHS, true) || isset(self::$benignBare[$bare]) || self::underBenignDir($v);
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
        $gen = bin2hex(random_bytes(6));
        $tables = self::tables($set, $store, $gen);
        [$eh, $ehs] = self::shard(self::arr($doc, 'email_hash'), $store, $gen, 'e', static function ($x) {
            return substr($x, 0, 2);
        }, '/^[0-9a-f]{64}$/D');
        [$dm, $dms] = self::shard(self::arr($doc, 'domain'), $store, $gen, 'd', static function ($x) {
            return substr(sha1($x), 0, 2);
        }, '/^[^\n]{1,253}$/D');
        $meta = [
            'gen' => $gen,
            // The version goes back to the server in a request header: anything that is not a short printable token is no version.
            'version' => is_string($doc['version'] ?? null) && preg_match(Shield::ETAG_RX, $doc['version']) === 1 ? $doc['version'] : '',
            'signed' => false,
            'dd' => $dd,
            'dp' => $dp,
            'du' => $du,
            // One printable line only.
            'notice' => trim(substr((string) preg_replace('/[^\x20-\x7e]/', ' ', is_scalar($doc['server_notice'] ?? null) ? (string) $doc['server_notice'] : ''), 0, 400)),
            'rejected' => $rejected,
            'rejectedRanges' => $rejectedRanges,
            'fmt' => self::FMT,
            'eh' => $eh,
            'dm' => $dm,
            'ehs' => $ehs,
            'dms' => $dms,
        ] + $tables;
        if ($store !== null && !empty($prev['gen']) && $prev['gen'] !== $gen) {
            self::drop($store, $prev);
        }
        return $meta;
    }

    /**
     * Writes the addresses and ranges of $set as two tables, one per address family, each a list of disjoint, sorted
     * intervals of 16-byte keys (IPv4 as ::ffff:a.b.c.d) cut into pages, and returns the fields of the meta document
     * that describe them. The tables are never merged: whatever span an IPv6 range has, it cannot stand for IPv4
     * addresses. Called by compile(); public so that the tests can feed it a set that did not pass compile()'s checks.
     */
    public static function tables(IpSet $set, ?StoreInterface $store, string $gen): array
    {
        [$first, $pages, $n4] = self::writeTable($set->ranges(4), $store, $gen, 'b');
        [$first6, $pages6, $n6] = self::writeTable($set->ranges(6), $store, $gen, 'c');
        return ['first' => $first, 'pages' => $pages, 'first6' => $first6, 'pages6' => $pages6, 'ips' => $n4 + $n6];
    }

    private static function writeTable(array $ranges, ?StoreInterface $store, string $gen, string $pre): array
    {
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
        $first = '';
        $pages = 0;
        if ($store !== null) {
            foreach (array_chunk($merged, self::PAGE) as $i => $chunk) {
                $rows = '';
                foreach ($chunk as $r) {
                    $rows .= bin2hex($r[0]) . bin2hex($r[1]);
                }
                $store->set("lists/{$gen}/{$pre}{$i}", $rows, 0);
                $first .= bin2hex($chunk[0][0]);
                $pages++;
            }
        }
        return [$first, $pages, count($merged)];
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
        for ($i = 0; $i < (int) ($meta['pages6'] ?? 0); $i++) {
            $store->delete("lists/{$gen}/c{$i}");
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

    /**
     * The names of a list of throw-away mailbox providers, kept in 16 parts so that one question reads one of them.
     * Returns how many there are, or null when the text is not the one $sha names (the first 20 hex digits of its SHA-256).
     */
    public static function keepMail(string $text, string $sha, StoreInterface $store): ?int
    {
        if (substr(hash('sha256', $text), 0, 20) !== $sha) {
            return null;
        }
        $by = [];
        foreach (str_split('0123456789abcdef') as $c) {
            $by['p' . $c] = [];
        }
        $n = 0;
        foreach (explode("\n", $text) as $line) {
            $h = strtolower(trim($line));
            if ($n < self::MAIL_LIST_MAX && strlen($h) <= 253 && preg_match('/^[a-z0-9_-]{1,63}(?:\.[a-z0-9_-]{1,63}){1,8}$/D', $h) === 1) {
                $part = 'p' . sha1($h)[0];
                if (!isset($by[$part][$h])) {
                    $by[$part][$h] = true;
                    $n++;
                }
            }
        }
        foreach ($by as $part => $rows) {
            $store->set("mail/{$part}", "\n" . implode("\n", array_map('strval', array_keys($rows))) . "\n", 0);
        }
        return $n;
    }

    public static function hasMail(string $host, StoreInterface $store): bool
    {
        $s = $store->get('mail/p' . sha1($host)[0]);
        return is_string($s) && strpos($s, "\n" . $host . "\n") !== false;
    }

    private static function arr(array $doc, string $key): array
    {
        return isset($doc[$key]) && is_array($doc[$key]) ? $doc[$key] : [];
    }
}
