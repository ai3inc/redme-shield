<?php

namespace RedmeShield;

/**
 * Address set: exact addresses in a hash, IPv4 ranges bucketed by prefix length (at most 33 hash lookups per query
 * however many ranges are loaded), IPv6 ranges in a short list. An IPv4 address is only ever compared with entries
 * that were added as IPv4, and an IPv6 address only with entries added as IPv6.
 */
final class IpSet
{
    /** @var array<string,true> */
    public $exact = [];
    /** @var array<int,array<string,true>> prefix length => packed network => true */
    private $v4 = [];
    /** @var array<int,array{0:string,1:int}> */
    private $v6 = [];
    private $cidrCount = 0;

    public static function build($list, array $opts = []): self
    {
        $set = new self();
        if (is_array($list)) {
            $n = 0;
            foreach ($list as $item) {
                if (++$n > 4096) {
                    break;
                }
                $set->add($item, $opts);
            }
        }
        return $set;
    }

    public function size(): int
    {
        return count($this->exact) + $this->cidrCount;
    }

    public function add($spec, array $opts = []): bool
    {
        $raw = is_string($spec) || is_int($spec) ? substr(trim((string) $spec), 0, 64) : '';
        if ($raw === '') {
            return false;
        }
        $slash = strpos($raw, '/');
        $ip = Ip::clean($slash !== false ? substr($raw, 0, $slash) : $raw);
        if ($ip === '' || (!empty($opts['skipProtected']) && Ip::isProtected($ip))) {
            return false;
        }
        if ($slash === false) {
            $this->exact[$ip] = true;
            return true;
        }
        $bitsStr = substr($raw, $slash + 1);
        if (preg_match('/^\d{1,3}$/D', $bitsStr) !== 1) {
            return false;
        }
        $bits = (int) $bitsStr;
        $bin = Ip::bin($ip);
        if ($bin === null) {
            return false;
        }
        if (strlen($bin) === 4) {
            if ($bits > 32 || $bits < ($opts['minV4'] ?? 0)) {
                return false;
            }
            $this->v4[$bits][Ip::span($bin, $bits)[0]] = true;
        } else {
            if ($bits > 128 || $bits < ($opts['minV6'] ?? 0)) {
                return false;
            }
            // A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
            if (!empty($opts['skipProtected']) && (ord($bin[0]) & 0xe0) !== 0x20) {
                return false;
            }
            $this->v6[] = [Ip::span($bin, $bits)[0], $bits];
        }
        $this->cidrCount++;
        return true;
    }

    public function has(string $ip): bool
    {
        if ($ip === '') {
            return false;
        }
        if (isset($this->exact[$ip])) {
            return true;
        }
        if ($this->cidrCount === 0) {
            return false;
        }
        $bin = Ip::bin($ip);
        if ($bin === null) {
            return false;
        }
        if (strlen($bin) === 4) {
            foreach ($this->v4 as $bits => $nets) {
                if (isset($nets[Ip::span($bin, $bits)[0]])) {
                    return true;
                }
            }
            return false;
        }
        foreach ($this->v6 as $c) {
            if (Ip::span($bin, $c[1])[0] === $c[0]) {
                return true;
            }
        }
        return false;
    }

    /**
     * Every member of one family as an inclusive range of 16-byte keys (IPv4 as ::ffff:a.b.c.d), unsorted. $family 4
     * or 6; the families are kept apart so that a range of one can never stand for addresses of the other.
     */
    public function ranges(int $family): array
    {
        $out = [];
        if ($family === 4) {
            foreach ($this->exact as $ip => $_) {
                $ip = (string) $ip;
                if (strpos($ip, ':') === false) {
                    $k = self::key16($ip);
                    if ($k !== null) {
                        $out[] = [$k, $k];
                    }
                }
            }
            foreach ($this->v4 as $bits => $nets) {
                foreach ($nets as $net => $_) {
                    $s = Ip::span((string) $net, $bits);
                    $out[] = ["\0\0\0\0\0\0\0\0\0\0\xff\xff" . $s[0], "\0\0\0\0\0\0\0\0\0\0\xff\xff" . $s[1]];
                }
            }
            return $out;
        }
        foreach ($this->exact as $ip => $_) {
            $ip = (string) $ip;
            if (strpos($ip, ':') !== false) {
                $k = Ip::bin($ip);
                if ($k !== null) {
                    $out[] = [$k, $k];
                }
            }
        }
        foreach ($this->v6 as $c) {
            $out[] = Ip::span($c[0], $c[1]);
        }
        return $out;
    }

    public static function key16(string $ip): ?string
    {
        $bin = Ip::bin($ip);
        if ($bin === null) {
            return null;
        }
        return strlen($bin) === 4 ? "\0\0\0\0\0\0\0\0\0\0\xff\xff" . $bin : $bin;
    }
}
