<?php
// Redme Shield — what a registration looks like (PHP 7.4+, zero dependencies, MIT License).

namespace RedmeShield;

/**
 * The text rules of Shield::signupRisk(). The same rules, in the same order, in every engine:
 * tests/signup_vectors.json is run by all five. Text is looked at as ASCII characters, one at a time and without a
 * pattern, so the work is bounded by the lengths below.
 */
final class Signup
{
    /** Characters of a name or an organisation that are looked at (an e-mail: Shield::MAX_EMAIL). */
    public const MAX_TEXT = 200;
    /** How long a sign-up is remembered, in seconds. */
    public const WINDOW_S = 86400;
    /** A time this close to now is a stamp made for this sign-up. */
    public const STAMP_S = 21600;
    /** Further away than this a number of 10 or 13 digits is not read as a time. */
    public const OLD_STAMP_S = 2592000;
    /** Counters of one mailbox that are looked at. */
    public const MAX_COUNTERS = 4;
    /**
     * Words that say what is being tested. Left out on purpose, because people and organisations are called so or
     * write so: test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also
     * somebody's initials.
     */
    private const WORDS = ['privesc' => 1];
    /** These count only with a number after them. */
    private const ROLES = ['victim' => 1, 'attacker' => 1];
    private const DIGITS = '0123456789';
    private const PAYLOAD_RX = '~\{\{[ \t]*[0-9]+[ \t]*\*[ \t]*[0-9]+[ \t]*\}\}|\$\{[ \t]*(?:jndi:|[0-9]+[ \t]*\*[ \t]*[0-9]+[ \t]*\})|<[ \t]*(?:script|iframe|svg|img|object|embed)(?:[ \t/>]|$)|(?:^|[^a-z0-9_])on(?:error|load)[ \t]*=|javascript:[a-z]|[\'\"][ \t]*(?:or|and)(?:[ \t]+[\'\"]?|[\'\"])[0-9a-z]+[\'\"]?[ \t]*=[ \t]*[\'\"]?[0-9a-z]|union[ \t]+(?:all[ \t]+)?select[ \t]+(?:null(?:,|-|$)|@@|\*[ \t]+from|[0-9]{1,2},[0-9]{1,2}(?:[^0-9]|$))|pg_sleep[ \t]*\([ \t]*[0-9]~D';
    private const LOWER = 'abcdefghijklmnopqrstuvwxyz';
    private const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';

    /**
     * The first $limit characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so that it
     * still belongs to its word, and any other character a space. '' for anything that is not a string. $cut becomes
     * the text those characters take up in $value.
     */
    public static function text($value, int $limit, string &$cut = ''): string
    {
        $cut = '';
        if (!is_string($value)) {
            return '';
        }
        $cut = substr($value, 0, $limit * 4);
        $out = '';
        for ($i = 0, $n = strlen($cut), $k = 0; $i < $n; $i++) {
            $c = ord($cut[$i]);
            if ($c >= 0x80 && $c < 0xc0) {
                continue; // belongs to the character before it
            }
            if ($k++ === $limit) {
                $cut = substr($cut, 0, $i);
                break;
            }
            $out .= $c < 0x80 ? $cut[$i] : ($c >= 0xc3 && $c <= 0xc8 ? 'z' : ' ');
        }
        return $out;
    }

    /** Every run of digits in $text, whole. @return string[] */
    public static function runs(string $text): array
    {
        $out = [];
        for ($i = 0, $n = strlen($text); $i < $n; $i++) {
            $len = strspn($text, self::DIGITS, $i);
            if ($len > 0) {
                $out[] = substr($text, $i, $len);
                $i += $len;
            }
        }
        return $out;
    }

    /**
     * True for a run of 5 to 8 digits that people write for other reasons than counting: a repeated group (88888,
     * 2525, 606606), a sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a
     * year (a student number).
     */
    public static function ordinary(string $d): bool
    {
        $n = strlen($d);
        for ($p = 1; $p <= $n >> 1; $p++) {
            if (substr($d, $p) === substr($d, 0, $n - $p)) {
                return true;
            }
        }
        $step = static function (int $i) use ($d): int {
            return (ord($d[$i]) - ord($d[$i - 1]) + 10) % 10;
        };
        $first = $step(1);
        if ($first === 1 || $first === 9) {
            $i = 2;
            while ($i < $n && $step($i) === $first) {
                $i++;
            }
            if ($i === $n) {
                return true;
            }
        }
        $month = static function (string $x): bool {
            return (int) $x >= 1 && (int) $x <= 12;
        };
        $day = static function (string $x): bool {
            return (int) $x >= 1 && (int) $x <= 31;
        };
        $year = static function (string $x): bool {
            return $x === '19' || $x === '20';
        };
        $a = substr($d, 0, 2);
        $b = substr($d, 2, 2);
        $c = substr($d, 4, 2);
        if ($n === 6) {
            return ($month($b) && ($day($c) || $day($a))) || ($month($a) && $day($b)) || ($year($a) && $month($c));
        }
        if ($n >= 7 && $year($a)) {
            return true;
        }
        return $n === 8 && $year($c) && (($month($a) && $day($b)) || ($day($a) && $month($b)));
    }

    /** Letters and digits only, lower case. */
    public static function plain(string $text): string
    {
        $out = '';
        $all = self::DIGITS . self::LOWER . self::UPPER;
        for ($i = 0, $n = strlen($text); $i < $n; $i++) {
            $len = strspn($text, $all, $i);
            if ($len > 0) {
                $out .= substr($text, $i, $len);
                $i += $len;
            }
        }
        return self::lower($out);
    }

    /** An expression that a database, a template or a page would run, in a name. It never makes `high`. */
    public static function payload(string $text): bool
    {
        return preg_match(self::PAYLOAD_RX, self::lower($text)) === 1;
    }

    /** A to Z only: the same in every engine, and whatever the locale is (strtolower() follows it before PHP 8.2). */
    private static function lower(string $text): string
    {
        return strtr($text, self::UPPER, self::LOWER);
    }

    /** $text without the characters U+0000 to U+0020 at both ends. */
    private static function trim(string $text): string
    {
        return trim($text, "\x00..\x20");
    }

    /** One person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one text. */
    public static function mailbox(string $typed): string
    {
        $typed = self::trim($typed);
        $at = (int) strrpos($typed, '@');
        return self::lower(str_replace('.', '', explode('+', substr($typed, 0, $at), 2)[0]) . substr($typed, $at));
    }

    /** The address as text for the parser. '' when it holds anything but printable ASCII. */
    public static function ip($ip): string
    {
        $s = is_string($ip) ? self::trim(substr($ip, 0, 256)) : '';
        // inet_pton() of some systems (macOS) reads an IPv6 group of more than four digits; the other engines do not.
        $head = substr($s, 0, strcspn($s, ',%]'));
        if (substr_count($head, ':') > 1 && preg_match('/[0-9a-f]{5}/i', $head) === 1) {
            return '';
        }
        return preg_match('/^[ -~]*\z/', $s) === 1 ? $s : '';
    }

    /**
     * What in $text is test wording: '' for one of the words above, the number for a role with a number. A whole word
     * counts. A word ends where the letters end, or where a new
     * one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such parts are also read together (PrivEsc).
     *
     * @return string[]
     */
    public static function wording(string $text): array
    {
        $out = [];
        $n = strlen($text);
        $letters = self::LOWER . self::UPPER;
        $is = static function (int $at, string $set) use ($text, $n): bool {
            return $at < $n && strpos($set, $text[$at]) !== false;
        };
        for ($i = 0; $i < $n;) {
            $len = strspn($text, $letters, $i);
            if ($len === 0) {
                $i++;
                continue;
            }
            $e = $i + $len;
            $cuts = [$i];
            for ($k = $i + 1; $k < $e; $k++) {
                if ($is($k, self::UPPER) && ($is($k - 1, self::LOWER) || $is($k + 1, self::LOWER))) {
                    $cuts[] = $k;
                }
            }
            $cuts[] = $e;
            $at = $is($e, self::DIGITS) ? $e : $e + 1;
            $number = $at < $n ? substr($text, $at, strspn($text, self::DIGITS, $at)) : '';
            $word = self::lower(substr($text, $i, $len));
            $hit = static function (int $from, int $to) use ($word, $i, $e, $number, &$out): void {
                $part = substr($word, $from - $i, $to - $from);
                if (isset(self::WORDS[$part])) {
                    $out[] = '';
                } elseif ($number !== '' && $to === $e && isset(self::ROLES[$part])) {
                    $out[] = $number;
                }
            };
            $hit($i, $e);
            for ($k = 0; $k + 1 < count($cuts); $k++) {
                $hit($cuts[$k], $cuts[$k + 1]);
                if ($k + 2 < count($cuts)) {
                    $hit($cuts[$k], $cuts[$k + 2]);
                }
            }
            $i = $e;
        }
        return $out;
    }
}
