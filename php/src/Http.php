<?php

namespace RedmeShield;

/**
 * The one place that opens an outgoing connection. Used only for the paired rule server (REDME_SHIELD_KEY_ID and
 * REDME_SHIELD_SECRET set), for `crawlers update` and for `init` pairing — never by an unpaired engine.
 * Redirects are not followed, the certificate is verified, and the answer is cut at $maxBytes.
 */
final class Http
{
    /**
     * @return array{status:int,headers:array<string,string>,body:string,error:string} status 0 = no answer
     */
    public static function request(string $method, string $url, array $headers, string $body, int $timeoutMs, int $maxBytes): array
    {
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        $local = $host === '127.0.0.1' || $host === 'localhost';
        if ($scheme !== 'https' && !($scheme === 'http' && $local)) {
            return ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'https only'];
        }
        $timeoutMs = max(200, min(30000, $timeoutMs));
        return function_exists('curl_init')
            ? self::viaCurl($method, $url, $headers, $body, $timeoutMs, $maxBytes)
            : self::viaStream($method, $url, $headers, $body, $timeoutMs, $maxBytes);
    }

    private static function viaCurl(string $method, string $url, array $headers, string $body, int $timeoutMs, int $maxBytes): array
    {
        $out = ['status' => 0, 'headers' => [], 'body' => '', 'error' => ''];
        $ch = curl_init();
        $lines = [];
        foreach ($headers as $k => $v) {
            $lines[] = $k . ': ' . $v;
        }
        $lines[] = 'Expect:';
        $tooLarge = false;
        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS | CURLPROTO_HTTP,
            CURLOPT_HEADERFUNCTION => static function ($c, $line) use (&$out) {
                $i = strpos($line, ':');
                if ($i !== false && count($out['headers']) < 64) {
                    $out['headers'][strtolower(trim(substr($line, 0, $i)))] = trim(substr($line, $i + 1));
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($c, $chunk) use (&$out, &$tooLarge, $maxBytes) {
                if (strlen($out['body']) + strlen($chunk) > $maxBytes) {
                    $tooLarge = true;
                    return 0; // aborts the transfer
                }
                $out['body'] .= $chunk;
                return strlen($chunk);
            },
        ]);
        if ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
        }
        $ok = curl_exec($ch);
        if ($tooLarge) {
            $out['error'] = 'RESPONSE_TOO_LARGE';
            $out['body'] = '';
        } elseif ($ok === false) {
            $out['error'] = substr('network: ' . curl_error($ch), 0, 80);
        } else {
            $out['status'] = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        }
        curl_close($ch);
        return $out;
    }

    private static function viaStream(string $method, string $url, array $headers, string $body, int $timeoutMs, int $maxBytes): array
    {
        $out = ['status' => 0, 'headers' => [], 'body' => '', 'error' => ''];
        if (!filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN)) {
            $out['error'] = 'no HTTP client (enable ext-curl or allow_url_fopen)';
            return $out;
        }
        $lines = '';
        foreach ($headers as $k => $v) {
            $lines .= $k . ': ' . $v . "\r\n";
        }
        $ctx = stream_context_create([
            'http' => ['method' => $method, 'header' => $lines, 'content' => $method === 'POST' ? $body : '', 'timeout' => $timeoutMs / 1000, 'follow_location' => 0, 'max_redirects' => 0, 'ignore_errors' => true, 'protocol_version' => 1.1],
            'ssl' => ['verify_peer' => true, 'verify_peer_name' => true],
        ]);
        $h = @fopen($url, 'rb', false, $ctx);
        if ($h === false) {
            $out['error'] = 'network';
            return $out;
        }
        stream_set_timeout($h, (int) ceil($timeoutMs / 1000));
        $deadline = microtime(true) + $timeoutMs / 1000;
        while (!feof($h)) {
            $chunk = fread($h, 8192);
            if ($chunk === false || microtime(true) > $deadline) {
                $out['error'] = 'network: timeout';
                fclose($h);
                return $out;
            }
            if (strlen($out['body']) + strlen($chunk) > $maxBytes) {
                $out['error'] = 'RESPONSE_TOO_LARGE';
                $out['body'] = '';
                fclose($h);
                return $out;
            }
            $out['body'] .= $chunk;
        }
        $meta = stream_get_meta_data($h);
        fclose($h);
        foreach ((array) ($meta['wrapper_data'] ?? []) as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', (string) $line, $m)) {
                $out['status'] = (int) $m[1];
            } elseif (($i = strpos((string) $line, ':')) !== false) {
                $out['headers'][strtolower(trim(substr($line, 0, $i)))] = trim(substr($line, $i + 1));
            }
        }
        return $out;
    }
}
