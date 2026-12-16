<?php
if (PHP_SAPI !== 'cli' && PHP_SAPI !== 'phpdbg') {
    http_response_code(404);
    exit; // development file: does nothing when requested through a web server
}
// A test harness without dependencies: `php tests/run.php` runs every tests/test_*.php file.
require __DIR__ . '/count_hmac.php';
require __DIR__ . '/../autoload.php';

final class T
{
    public static $tests = [];
    public static $failed = 0;
    public static $passed = 0;
    public static $asserts = 0;
    /** Keyed hashes the engine has computed so far (see count_hmac.php). */
    public static $hmacs = 0;

    public static function ok($cond, string $msg = ''): void
    {
        self::$asserts++;
        if (!$cond) {
            throw new RuntimeException('assertion failed' . ($msg !== '' ? ": {$msg}" : ''));
        }
    }

    public static function eq($got, $want, string $msg = ''): void
    {
        self::$asserts++;
        if ($got !== $want) {
            throw new RuntimeException(($msg !== '' ? "{$msg}: " : '') . 'got ' . substr(var_export($got, true), 0, 300) . ', want ' . substr(var_export($want, true), 0, 300));
        }
    }

    public static function run(): int
    {
        $only = getenv('ONLY') ?: '';
        foreach (self::$tests as [$name, $fn]) {
            if ($only !== '' && strpos($name, $only) === false) {
                continue;
            }
            try {
                $fn();
                self::$passed++;
            } catch (Throwable $e) {
                self::$failed++;
                fwrite(STDERR, "not ok - {$name}\n    " . get_class($e) . ': ' . $e->getMessage() . ' @ ' . basename($e->getFile()) . ':' . $e->getLine() . "\n");
            }
        }
        echo 'php ' . PHP_VERSION . ': ' . self::$passed . ' passed, ' . self::$failed . ' failed, ' . self::$asserts . " assertions\n";
        return self::$failed ? 1 : 0;
    }
}

function test(string $name, callable $fn): void
{
    T::$tests[] = [$name, $fn];
}

/** What a rule server signs its answers with: HMAC-SHA256(secret, "resp\n<nonce of the request>\n<status>\n<sha256 hex of the body>"). */
function resp_sig(array $requestHeaders, int $status, string $body, string $secret): string
{
    return hash_hmac('sha256', "resp\n" . ($requestHeaders['x-shield-nonce'] ?? '') . "\n{$status}\n" . hash('sha256', $body), $secret);
}

function repo_file(string $rel): string
{
    return dirname(__DIR__, 2) . '/' . $rel;
}

function tmp_dir(string $tag): string
{
    $d = sys_get_temp_dir() . '/rms-' . $tag . '-' . bin2hex(random_bytes(5));
    mkdir($d, 0700, true);
    return $d;
}

function rm_rf(string $d): void
{
    if (is_link($d) || is_file($d)) {
        @unlink($d);
        return;
    }
    foreach ((array) @scandir($d) as $f) {
        if ($f !== '.' && $f !== '..' && is_string($f)) {
            rm_rf($d . '/' . $f);
        }
    }
    @rmdir($d);
}
