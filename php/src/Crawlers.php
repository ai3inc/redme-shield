<?php

namespace RedmeShield;

/**
 * Known crawlers. Search engines, link-preview fetchers and AI crawlers are recognised by the address a request
 * comes from, never by its User-Agent. The ranges are the snapshot in data/crawlers.json: the same text, written by
 * the same generator (tools/gen_crawlers.py), that the other engines embed. Nothing here makes a network call unless
 * fetchRanges() is called.
 */
final class Crawlers
{
    public const MIN_V4 = 12;
    public const MIN_V6 = 24;
    public const MAX_BYTES = 1048576;
    public const MAX_ENTRIES = 5000;
    public const DNS_OK_MS = 86400000;
    public const DNS_NO_MS = 3600000;
    public const DNS_ERR_MS = 300000;
    public const DNS_QUEUE = 8;
    // What an update may bring in. The same numbers in every engine: tests/test_vectors.php compares each constant of
    // this class with the Node.js engine's source, so a change there that is not made here fails the tests.
    public const GROW = 3;
    public const GROW_ENTRIES = 128;
    public const GROW_V4 = 16384;
    public const GROW_V6 = 262144;
    public const MAX_V4 = 2097152;
    public const MAX_V6 = 1099511627776;
    public const TOTAL_V4 = 4194304;
    public const TOTAL_V6 = 2199023255552;

    private const V4_RESERVED = [
        ["\x00\x00\x00\x00", "\x00\xff\xff\xff"], ["\x0a\x00\x00\x00", "\x0a\xff\xff\xff"], ["\x64\x40\x00\x00", "\x64\x7f\xff\xff"],
        ["\x7f\x00\x00\x00", "\x7f\xff\xff\xff"], ["\xa9\xfe\x00\x00", "\xa9\xfe\xff\xff"], ["\xac\x10\x00\x00", "\xac\x1f\xff\xff"],
        ["\xc0\xa8\x00\x00", "\xc0\xa8\xff\xff"], ["\xe0\x00\x00\x00", "\xff\xff\xff\xff"],
    ];

    /** @var array|null */
    private static $spec = null;
    /** @var array<string,array> built tables, per process */
    private static $tables = [];

    public static function specText(): string
    {
        return (string) file_get_contents(__DIR__ . '/../data/crawlers.json');
    }

    public static function spec(): array
    {
        if (self::$spec === null) {
            $doc = json_decode(self::specText(), true);
            if (!is_array($doc) || !isset($doc['ops'], $doc['date'])) {
                $doc = ['date' => '', 'ops' => [], 'src' => [], 'dns' => [], 'rented' => [], 'sld' => [], 'sldcc' => []];
            }
            // Labels that are a registry's second level only under the country codes listed ("or" => "at bi … kr").
            $cc = [];
            foreach ((array) ($doc['sldcc'] ?? []) as $label => $codes) {
                foreach (explode(' ', (string) $codes) as $code) {
                    if ($code !== '') {
                        $cc[$label . '.' . $code] = true;
                    }
                }
            }
            $doc['sldccSet'] = $cc;
            $doc['ids'] = [];
            $doc['published'] = [];
            foreach ($doc['ops'] as $row) {
                $doc['ids'][] = $row[0];
                $doc['published'][$row[0]] = $row[1];
            }
            self::$spec = $doc;
        }
        return self::$spec;
    }

    /** Date of the built-in snapshot (YYYY-MM-DD). */
    public static function snapshot(): string
    {
        return (string) self::spec()['date'];
    }

    /** The operators in the built-in snapshot: id, number of published entries, and where the list is published. */
    public static function operators(): array
    {
        $s = self::spec();
        $out = [];
        foreach ($s['ids'] as $id) {
            $out[] = ['id' => $id, 'entries' => $s['published'][$id], 'url' => $s['src'][$id] ?? null];
        }
        return $out;
    }

    /** @return array<string,string[]> operator id => prefixes, as published */
    public static function builtinLists(): array
    {
        $out = [];
        foreach (self::spec()['ops'] as $row) {
            $out[$row[0]] = explode(' ', $row[2]);
        }
        return $out;
    }

    /** One published prefix as [isV4, lowest, highest, bits] (packed bytes), or null when malformed, not public or too broad. */
    public static function range($text): ?array
    {
        $raw = is_string($text) ? trim($text) : '';
        if ($raw === '' || strlen($raw) > 49 || strpos($raw, '%') !== false) {
            return null;
        }
        $slash = strpos($raw, '/');
        $host = $slash !== false ? substr($raw, 0, $slash) : $raw;
        $v4 = Ip::isV4($host);
        $bin = $v4 ? Ip::bin($host) : Ip::v6bin($host);
        if ($bin === null) {
            return null;
        }
        $bits = $v4 ? 32 : 128;
        if ($slash !== false) {
            $b = substr($raw, $slash + 1);
            if (preg_match('/^\d{1,3}$/D', $b) !== 1) {
                return null;
            }
            $bits = (int) $b;
        }
        if ($bits > ($v4 ? 32 : 128) || $bits < ($v4 ? self::MIN_V4 : self::MIN_V6)) {
            return null;
        }
        [$lo, $hi] = Ip::span($bin, $bits);
        if ($v4) {
            foreach (self::V4_RESERVED as $r) {
                if (strcmp($lo, $r[1]) <= 0 && strcmp($hi, $r[0]) >= 0) {
                    return null;
                }
            }
        } elseif ((ord($lo[0]) >> 5) !== 1) {
            return null; // global unicast (2000::/3) only
        }
        return [$v4, $lo, $hi, $bits];
    }

    /**
     * Disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range that starts first
     * (then the operator listed first) names the address. Stored as hex strings so it can be cached as JSON.
     */
    public static function buildTable(array $lists, array $skip = []): array
    {
        $names = [];
        $rows = [4 => [], 16 => []];
        foreach ($lists as $id => $list) {
            if (isset($skip[$id])) {
                continue;
            }
            $k = count($names);
            $names[] = (string) $id;
            foreach ($list as $c) {
                $r = self::range($c);
                if ($r !== null) {
                    $rows[$r[0] ? 4 : 16][] = [$r[1], $r[2], $k];
                }
            }
        }
        $table = ['names' => $names, 'size' => count($rows[4]) + count($rows[16])];
        foreach ([4 => 'v4', 16 => 'v6'] as $width => $name) {
            $r = $rows[$width];
            usort($r, static function ($x, $y) {
                return strcmp($x[0], $y[0]) ?: ($x[2] - $y[2]);
            });
            $lo = '';
            $hi = '';
            $op = '';
            $last = null;
            foreach ($r as $row) {
                if ($last === null || strcmp($row[0], $last) > 0) {
                    $lo .= $row[0];
                    $hi .= $row[1];
                    $op .= chr($row[2]);
                    $last = $row[1];
                } elseif (strcmp($row[1], $last) > 0) {
                    $lo .= Ip::next($last);
                    $hi .= $row[1];
                    $op .= chr($row[2]);
                    $last = $row[1];
                }
            }
            $table[$name] = ['lo' => bin2hex($lo), 'hi' => bin2hex($hi), 'op' => bin2hex($op)];
        }
        return $table;
    }

    /** The operator a canonical address belongs to in a table from buildTable(), or ''. Binary search. */
    public static function find(array $table, string $ip): string
    {
        $bin = Ip::bin($ip);
        if ($bin === null) {
            return '';
        }
        $s = $table[strlen($bin) === 4 ? 'v4' : 'v6'] ?? null;
        if (!is_array($s) || !isset($s['lo'], $s['hi'], $s['op'])) {
            return '';
        }
        $key = bin2hex($bin);
        $w = strlen($key);
        $a = 0;
        $b = intdiv(strlen($s['lo']), $w) - 1;
        $at = -1;
        while ($a <= $b) {
            $m = ($a + $b) >> 1;
            if (strcmp(substr($s['lo'], $m * $w, $w), $key) <= 0) {
                $at = $m;
                $a = $m + 1;
            } else {
                $b = $m - 1;
            }
        }
        if ($at < 0 || strcmp($key, substr($s['hi'], $at * $w, $w)) > 0) {
            return '';
        }
        return (string) ($table['names'][hexdec(substr($s['op'], $at * 2, 2))] ?? '');
    }

    /** Table for the lists in use, built once per process and (through $store) once per installation. */
    public static function table(?array $lists, array $skip, ?Store\StoreInterface $store): array
    {
        ksort($skip);
        if ($lists === null) {
            // The built-in snapshot: named by its date and the engine release, so no hashing is needed to find it.
            $tag = 'b' . self::snapshot() . '-' . Shield::SDK_VERSION . ($skip ? '-' . substr(hash('sha256', implode(',', array_keys($skip))), 0, 12) : '');
        } else {
            $tag = substr(hash('sha256', json_encode([$lists, array_keys($skip)])), 0, 24);
        }
        if (isset(self::$tables[$tag])) {
            return self::$tables[$tag];
        }
        $table = null;
        if ($store !== null) {
            try {
                $cached = $store->get('ctab/' . $tag);
                if (is_array($cached) && isset($cached['names'], $cached['v4'], $cached['v6'])) {
                    $table = $cached;
                }
            } catch (\Throwable $e) {
                $table = null;
            }
        }
        if ($table === null) {
            $table = self::buildTable($lists === null ? self::builtinLists() : $lists, $skip);
            if ($store !== null) {
                try {
                    $store->set('ctab/' . $tag, $table, 7 * 86400);
                } catch (\Throwable $e) {
                    // the table is simply rebuilt next time
                }
            }
        }
        if (count(self::$tables) >= 8) {
            self::$tables = [];
        }
        return self::$tables[$tag] = $table;
    }

    /** A list as an operator publishes it. Any entry that is malformed, not public or too broad rejects the whole list. */
    public static function checkList($list): array
    {
        if (!is_array($list) || count($list) === 0) {
            throw new \RuntimeException('empty list');
        }
        if (count($list) > self::MAX_ENTRIES) {
            throw new \RuntimeException('too many entries');
        }
        foreach ($list as $c) {
            if (self::range($c) === null) {
                throw new \RuntimeException('an entry is malformed, not public or too broad');
            }
        }
        return $list;
    }

    /** How much address space a list covers: IPv4 addresses and IPv6 /64s (a /48 is 65,536 of them). */
    public static function space(array $list): array
    {
        $v4 = 0.0;
        $v6 = 0.0;
        foreach ($list as $c) {
            $r = self::range($c);
            if ($r === null) {
                continue;
            }
            if ($r[0]) {
                $v4 += 2 ** (32 - $r[3]);
            } else {
                $v6 += 2 ** (64 - $r[3]);
            }
        }
        return [$v4, $v6];
    }

    /** Why a reverse-DNS domain cannot be used ('' when it can). $d is lower-case, without "*." and surrounding dots. */
    public static function domainFault(string $d): string
    {
        $spec = self::spec();
        $labels = explode('.', $d);
        $tld = $labels[count($labels) - 1];
        if (strlen($d) < 4 || strlen($d) > 253 || count($labels) < 2) {
            return 'not a domain name (at least two labels needed)';
        }
        foreach ($labels as $l) {
            if ($l === '' || strlen($l) > 63 || $l[0] === '-' || $l[strlen($l) - 1] === '-' || preg_match('/^[a-z0-9-]+$/D', $l) !== 1) {
                return 'not a valid domain name';
            }
        }
        if (preg_match('/^[0-9]+$/D', $tld) === 1) {
            return 'not a valid domain name';
        }
        if (count($labels) === 2 && strlen($tld) === 2 && (in_array($labels[0], $spec['sld'], true) || isset($spec['sldccSet'][$d]))) {
            return 'a public suffix, shared by unrelated sites';
        }
        foreach ($spec['rented'] as $r) {
            if ($d === $r || self::endsWith($d, '.' . $r)) {
                return "at or under {$r}, where names go to every customer or to anyone who registers one";
            }
        }
        foreach ($spec['dns'] as $row) {
            if ($row[2] === '') {
                continue;
            }
            $r = $row[0];
            if ($d === $r || self::endsWith($d, '.' . $r)) {
                return "{$r} is recognised only by the host-name form its operator documents, which is built in";
            }
        }
        $numeric = 0;
        foreach ($labels as $l) {
            $groups = 0;
            foreach (explode('-', $l) as $g) {
                if (preg_match('/^[0-9]+$/D', $g) === 1) {
                    $groups++;
                }
            }
            if ($groups >= 4 || ($groups >= 3 && strncmp($l, 'ip-', 3) === 0)) {
                return 'a name derived from an IP address';
            }
            $numeric = preg_match('/^[0-9]+$/D', $l) === 1 ? $numeric + 1 : 0;
            if ($numeric >= 4) {
                return 'a name derived from an IP address';
            }
        }
        return '';
    }

    public static function endsWith(string $s, string $tail): bool
    {
        $n = strlen($tail);
        return $n === 0 || (strlen($s) >= $n && substr_compare($s, $tail, -$n) === 0);
    }

    /** True when the first label of $host (ending at $end) starts with $pre and continues with digits, a-f and "-" only. */
    public static function labelFits(string $host, int $end, string $pre): bool
    {
        if ($end <= strlen($pre) || strncmp($host, $pre, strlen($pre)) !== 0) {
            return false;
        }
        return preg_match('/^[0-9a-f-]+$/D', substr($host, strlen($pre), $end - strlen($pre))) === 1;
    }

    /** {"prefixes":[{"ipv4Prefix":…}|{"ipv6Prefix":…}]} or one prefix per line. */
    public static function parseList(string $text): array
    {
        $out = [];
        if (strncmp(ltrim($text), '{', 1) === 0) {
            $doc = json_decode($text, true);
            if (!is_array($doc) || !isset($doc['prefixes']) || !is_array($doc['prefixes'])) {
                throw new \RuntimeException('no prefixes');
            }
            foreach (array_slice($doc['prefixes'], 0, self::MAX_ENTRIES + 1) as $item) {
                $c = is_array($item) ? ($item['ipv4Prefix'] ?? ($item['ipv6Prefix'] ?? null)) : null;
                if (!is_string($c)) {
                    throw new \RuntimeException('an entry has no prefix');
                }
                $out[] = trim($c);
            }
        } else {
            foreach (explode("\n", $text) as $line) {
                $c = trim($line);
                if ($c !== '' && $c[0] !== '#') {
                    $out[] = $c;
                }
            }
        }
        return self::checkList($out);
    }

    /**
     * Downloads the lists the operators publish (fixed https URLs, no redirects, 1 MB and $timeoutMs per list).
     * Never throws: an operator whose list could not be fetched or did not validate is named in `failed`.
     * This is the only function that contacts those hosts, and nothing calls it unless you do (it blocks: use it
     * from the CLI or a scheduled job, never while a request is waiting).
     *
     * @param callable|null $transport fn(string $method, string $url, array $headers, string $body, int $timeoutMs, int $maxBytes): array
     */
    public static function fetchRanges(int $timeoutMs = 5000, ?callable $transport = null): array
    {
        $wait = max(500, min(30000, $timeoutMs ?: 5000));
        $spec = self::spec();
        $ops = [];
        $failed = [];
        $transport = $transport ?: [Http::class, 'request'];
        foreach ($spec['ids'] as $id) {
            $url = $spec['src'][$id] ?? '';
            if ($url === '') {
                continue;
            }
            try {
                if (strncmp($url, 'https://', 8) !== 0) {
                    throw new \RuntimeException('https only');
                }
                $r = $transport('GET', $url, ['accept' => 'application/json, text/plain', 'user-agent' => 'redme-shield/' . Shield::SDK_VERSION . ' (crawler range update)'], '', $wait, self::MAX_BYTES);
                if (($r['status'] ?? 0) !== 200) {
                    throw new \RuntimeException(($r['status'] ?? 0) ? 'HTTP ' . $r['status'] : (string) ($r['error'] ?? 'network'));
                }
                $ops[$id] = self::parseList((string) $r['body']);
            } catch (\Throwable $e) {
                $failed[$id] = substr($e->getMessage(), 0, 80);
            }
        }
        return ['format' => 1, 'updated' => gmdate('Y-m-d\TH:i:s.000\Z'), 'ops' => $ops, 'failed' => $failed];
    }
}
