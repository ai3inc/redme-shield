<?php
// Redme Shield — address helpers (PHP 7.4+, zero dependencies, MIT License).

namespace RedmeShield;

/**
 * Address parsing shared by every rule. An address is always compared in one canonical spelling: dotted quad for
 * IPv4 (also when it arrived IPv4-mapped), RFC 5952 for IPv6 — the same spelling the other engines use.
 */
final class Ip
{
    private const V4_RX = '/^(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9][0-9]|[0-9])$/D';

    public static function isV4(string $s): bool
    {
        return strlen($s) <= 15 && preg_match(self::V4_RX, $s) === 1;
    }

    /** 16 packed bytes of an IPv6 literal, or null. Stricter than inet_pton alone: text only, no zone, bounded. */
    public static function v6bin(string $s): ?string
    {
        if ($s === '' || strlen($s) > 45 || strpos($s, ':') === false || preg_match('/^[0-9a-fA-F:.]+$/D', $s) !== 1) {
            return null;
        }
        $dot = strrpos($s, '.');
        if ($dot !== false) {
            // The embedded IPv4 part must itself be a strict dotted quad.
            $cut = strrpos($s, ':');
            if ($cut === false || !self::isV4(substr($s, $cut + 1))) {
                return null;
            }
        }
        $bin = @inet_pton($s);
        return is_string($bin) && strlen($bin) === 16 ? $bin : null;
    }

    /** The canonical spelling of whatever a socket, a header or a list gave us; '' when it is not an address. */
    public static function clean($raw): string
    {
        if (!is_string($raw) || $raw === '') {
            if (!is_int($raw)) {
                return '';
            }
            $raw = (string) $raw;
        }
        $s = strlen($raw) > 256 ? substr($raw, 0, 256) : $raw;
        $comma = strpos($s, ',');
        $s = trim($comma === false ? $s : substr($s, 0, $comma), " \t\n\r\0\x0B\f");
        if ($s === '') {
            return '';
        }
        if ($s[0] === '[' && ($close = strpos($s, ']')) !== false) {
            $s = substr($s, 1, $close - 1);
        } elseif (strpos($s, '.') !== false && ($c = strpos($s, ':')) !== false && $c === strrpos($s, ':')) {
            $s = substr($s, 0, $c);
        }
        $zone = strpos($s, '%');
        if ($zone !== false && $zone > 0) {
            if (strpos($s, ':') === false) {
                return ''; // a zone identifier exists only on IPv6 addresses
            }
            $s = substr($s, 0, $zone);
        }
        if (strpos($s, ':') === false) {
            return self::isV4($s) ? $s : '';
        }
        $bin = self::v6bin($s);
        if ($bin === null) {
            return '';
        }
        if (strncmp($bin, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) === 0) {
            return ord($bin[12]) . '.' . ord($bin[13]) . '.' . ord($bin[14]) . '.' . ord($bin[15]);
        }
        return self::v6text($bin);
    }

    /** RFC 5952 text of 16 packed bytes (never the dotted form). */
    public static function v6text(string $bin): string
    {
        $g = array_values(unpack('n8', $bin));
        $bestStart = -1;
        $bestLen = 0;
        $curStart = -1;
        $curLen = 0;
        for ($i = 0; $i < 8; $i++) {
            if ($g[$i] === 0) {
                if ($curStart < 0) {
                    $curStart = $i;
                    $curLen = 0;
                }
                $curLen++;
                if ($curLen > $bestLen) {
                    $bestStart = $curStart;
                    $bestLen = $curLen;
                }
            } else {
                $curStart = -1;
            }
        }
        $hex = array_map('dechex', $g);
        if ($bestLen < 2) {
            return implode(':', $hex);
        }
        return implode(':', array_slice($hex, 0, $bestStart)) . '::' . implode(':', array_slice($hex, $bestStart + $bestLen));
    }

    /** Packed bytes of a canonical address: 4 for IPv4, 16 for IPv6; null when it is neither. */
    public static function bin(string $ip): ?string
    {
        if (strpos($ip, ':') === false) {
            if (!self::isV4($ip)) {
                return null;
            }
            $p = explode('.', $ip);
            return chr((int) $p[0]) . chr((int) $p[1]) . chr((int) $p[2]) . chr((int) $p[3]);
        }
        return self::v6bin($ip);
    }

    /** Loopback, private, link-local, carrier-grade NAT, multicast and the like: never blocked, never quarantined. */
    public static function isProtected(string $ip): bool
    {
        if ($ip === '') {
            return true;
        }
        if ($ip === '127.0.0.1' || $ip === '::1' || $ip === '0.0.0.0' || $ip === '::') {
            return true;
        }
        if (strncmp($ip, '10.', 3) === 0 || strncmp($ip, '127.', 4) === 0 || strncmp($ip, '192.168.', 8) === 0 || strncmp($ip, '169.254.', 8) === 0) {
            return true;
        }
        if (preg_match('/^172\.(1[6-9]|2\d|3[01])\./', $ip) === 1) {
            return true;
        }
        if (preg_match('/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./', $ip) === 1) {
            return true;
        }
        if (strpos($ip, ':') !== false) {
            return preg_match('/^(?:f[cd]|fe[89ab]|ff)/', $ip) === 1;
        }
        return preg_match('/^(?:22[4-9]|23\d)\./', $ip) === 1;
    }

    /** Lowest and highest address of a prefix, as packed bytes. */
    public static function span(string $bin, int $bits): array
    {
        $len = strlen($bin);
        $mask = str_repeat("\xff", intdiv($bits, 8));
        if ($bits % 8) {
            $mask .= chr((0xff << (8 - $bits % 8)) & 0xff);
        }
        $mask = str_pad($mask, $len, "\0");
        return [$bin & $mask, $bin | ~$mask];
    }

    /** The address after this one (packed), wrapping at the top. */
    public static function next(string $bin): string
    {
        for ($i = strlen($bin) - 1; $i >= 0; $i--) {
            $v = ord($bin[$i]);
            if ($v !== 255) {
                $bin[$i] = chr($v + 1);
                return $bin;
            }
            $bin[$i] = "\0";
        }
        return $bin;
    }
}
