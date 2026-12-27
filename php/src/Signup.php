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
    private const CONSUMER_ROOTS = [
        'gmail.com' => 1, 'googlemail.com' => 1, 'outlook.com' => 1, 'hotmail.com' => 1, 'live.com' => 1,
        'msn.com' => 1, 'naver.com' => 1, 'daum.net' => 1, 'hanmail.net' => 1, 'kakao.com' => 1, 'nate.com' => 1,
        'proton.me' => 1, 'protonmail.com' => 1, 'pm.me' => 1, 'icloud.com' => 1, 'me.com' => 1, 'mac.com' => 1,
        'yahoo.com' => 1, 'ymail.com' => 1, 'aol.com' => 1, 'gmx.com' => 1, 'gmx.net' => 1, 'gmx.de' => 1,
        'qq.com' => 1, '163.com' => 1, '126.com' => 1, 'mail.ru' => 1, 'yandex.ru' => 1, 'yandex.com' => 1,
        'mail.com' => 1, 'zohomail.com' => 1, 'fastmail.com' => 1,
    ];
    private const ORDINARY_3D = ['100' => 1, '200' => 1, '247' => 1, '300' => 1, '360' => 1, '365' => 1, '400' => 1, '500' => 1, '600' => 1, '700' => 1, '800' => 1, '900' => 1];
    private const SEQS = '0123456789012345678909876543210';
    private const DIGITS = '0123456789';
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

    /** @return string[] */
    private static function alnumWords(string $text): array
    {
        $out = [];
        $all = self::DIGITS . self::LOWER . self::UPPER;
        for ($i = 0, $n = strlen($text); $i < $n; $i++) {
            $len = strspn($text, $all, $i);
            if ($len > 0) {
                $out[] = self::lower(substr($text, $i, $len));
                $i += $len;
            }
        }
        return $out;
    }

    private static function hasDigitLetter(string $s): bool
    {
        for ($i = 0, $n = strlen($s) - 1; $i < $n; $i++) {
            if (strpos(self::DIGITS, $s[$i]) !== false && strpos(self::LOWER, $s[$i + 1]) !== false) {
                return true;
            }
        }
        return false;
    }

    private static function ordinary3(string $d): bool
    {
        if (strlen(count_chars($d, 3)) <= 2 || strpos(self::SEQS, $d) !== false || isset(self::ORDINARY_3D[$d])) {
            return true;
        }
        return strlen($d) === 4 && (strncmp($d, '19', 2) === 0 || strncmp($d, '20', 2) === 0);
    }

    private static function randomToken(string $tok): bool
    {
        if (strlen($tok) < 6 || !self::hasDigitLetter($tok)) {
            return false;
        }
        $runs = self::runs($tok);
        foreach ($runs as $r) {
            if (strlen($r) === 4 && (strncmp($r, '19', 2) === 0 || strncmp($r, '20', 2) === 0)) {
                return false;
            }
        }
        $letters = '';
        for ($i = 0, $n = strlen($tok); $i < $n; $i++) {
            if (strpos(self::LOWER, $tok[$i]) !== false) {
                $letters .= $tok[$i];
            }
        }
        $ln = strlen($letters);
        if ($ln < 2) {
            return false;
        }
        if (count($runs) >= 2) {
            return true;
        }
        $vowelsY = 0;
        $vowels = 0;
        $cons = 0;
        $maxCons = 0;
        for ($i = 0; $i < $ln; $i++) {
            $c = $letters[$i];
            if (strpos('aeiou', $c) !== false) {
                $vowels++;
                $vowelsY++;
                $cons = 0;
            } elseif ($c === 'y') {
                $vowelsY++;
                $cons = 0;
            } else {
                $cons++;
                if ($cons > $maxCons) {
                    $maxCons = $cons;
                }
            }
        }
        return ($ln >= 5 && $vowelsY === 0) || $maxCons >= 5 || ($ln >= 7 && $vowels <= 1 && $maxCons >= 4);
    }

    /** True when the mailbox base and a name/org word share a non-word random alphanumeric token. */
    public static function tokenEcho(string $base, array $fields): bool
    {
        $lp = self::plain($base);
        $lpn = strlen($lp);
        if ($lpn < 6 || self::runs($lp) === [] || strcspn($lp, self::LOWER) === $lpn) {
            return false;
        }
        foreach ($fields as $f) {
            $fws = self::alnumWords($f);
            if (in_array($lp, $fws, true)) {
                continue;
            }
            foreach ($fws as $fw) {
                $fwn = strlen($fw);
                if ($fwn < 6 || $fw === $lp || self::runs($fw) === [] || strcspn($fw, self::LOWER) === $fwn) {
                    continue;
                }
                for ($i = 0; $i <= $lpn - 6;) {
                    if (strpos($fw, substr($lp, $i, 6)) === false) {
                        $i++;
                        continue;
                    }
                    $end = $i + 6;
                    while ($end < $lpn && strpos($fw, substr($lp, $i, $end - $i + 1)) !== false) {
                        $end++;
                    }
                    $tok = substr($lp, $i, $end - $i);
                    if (self::randomToken($tok)) {
                        return true;
                    }
                    $tn = strlen($tok);
                    if ($tn >= 8 && substr($lp, -$tn) === $tok && substr($fw, -$tn) === $tok && $lpn > $tn && $fwn > $tn && self::hasDigitLetter($tok)) {
                        $lpPref = substr($lp, 0, $lpn - $tn);
                        $fwPref = substr($fw, 0, $fwn - $tn);
                        if ($lpPref !== $fwPref && strspn($lpPref, self::LOWER) === strlen($lpPref) && strspn($fwPref, self::LOWER) === strlen($fwPref)) {
                            foreach (self::runs($tok) as $r) {
                                if (strlen($r) >= 3 && !self::ordinary3($r)) {
                                    return true;
                                }
                            }
                        }
                    }
                    $i = $end - 5;
                }
                if (strpos(self::LOWER, $fw[0]) !== false) {
                    $k = strspn($fw, self::DIGITS, 1);
                    if ($k >= 4 && $k <= 6 && 1 + $k < $fwn && strspn($fw, self::LOWER, 1 + $k) === $fwn - 1 - $k) {
                        $dig = substr($fw, 1, $k);
                        $pref = substr($fw, 0, 1 + $k);
                        if (!self::ordinary3($dig) && strncmp($lp, $pref, 1 + $k) === 0) {
                            $tail = substr($lp, 1 + $k);
                            if (strlen($tail) >= 5 && self::runs($tail) !== [] && self::hasDigitLetter($tail)) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }

    private const INJECTION_RX = '~\{\{[^}]{0,120}\}\}|\$\{[^}]{0,120}\}|<%[^%]{0,120}%>|#\{[^}]{0,120}\}|(?:^|[\s\'"(\[])(?:or|and)\s+[\'"]?[0-9a-z]+[\'"]?\s*=\s*[\'"]?[0-9a-z]+[\'"]?|[\'"]\s*(?:or|and)\s+[\'"]?[0-9a-z]+[\'"]?\s*(?:=|!=|<>|<|>|like|is)\s*|\bunion\s+(?:all\s+)?select\b|\bselect\s+.{1,40}\s+from\b|\b(?:pg_sleep|waitfor\s+delay|benchmark|extractvalue|updatexml|sleep)\s*\(|[\'";]\s*--\s*$|<\s*/?\s*(?:script|iframe|svg|img|object|embed)\b|\bon(?:error|load|click|mouseover|focus)\s*=|\bjavascript\s*:~iD';

    /** True when text carries SSTI/EL, SQLi, or XSS probe syntax. */
    public static function injectionPayload(string $text): bool
    {
        return $text !== '' && preg_match(self::INJECTION_RX, $text) === 1;
    }

    /** True when the mail domain is an IP literal or a subdomain of a consumer mail provider. */
    public static function spoofedDomain(string $mail): bool
    {
        $at = strrpos($mail, '@');
        if ($at === false) {
            return false;
        }
        $dom = self::lower(rtrim(self::trim(substr($mail, $at + 1)), '.'));
        if ($dom === '') {
            return false;
        }
        if (strlen($dom) >= 2 && $dom[0] === '[' && substr($dom, -1) === ']') {
            return true;
        }
        $parts = explode('.', $dom);
        if (count($parts) < 3) {
            return false;
        }
        foreach ($parts as $p) {
            if ($p === '') {
                return false;
            }
        }
        return isset(self::CONSUMER_ROOTS[$parts[count($parts) - 2] . '.' . $parts[count($parts) - 1]]);
    }
}
