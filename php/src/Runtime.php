<?php

namespace RedmeShield;

/**
 * The classic PHP entry point: one call at the very top of a request (auto_prepend_file, the first line of
 * index.php or wp-config.php, a WordPress must-use plugin). It answers probes itself and otherwise returns at once.
 *
 * Does nothing under the command line (WP-CLI, artisan, cron scripts).
 */
final class Runtime
{
    /** The hook priority that runs after every other handler of the same hook. */
    public const LAST = PHP_INT_MAX;

    private static $done = false;
    private static $answered = false;
    /** @var Shield|null */
    private static $shield = null;

    /** The engine of this request, once boot() has run (null before, and on the command line). */
    public static function shield(): ?Shield
    {
        return self::$shield;
    }

    public static function boot(array $opts = []): ?Shield
    {
        if (self::$done || PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg') {
            return self::$shield;
        }
        self::$done = true;
        try {
            $root = isset($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT']) ? rtrim($_SERVER['DOCUMENT_ROOT'], '/\\') : '';
            $script = isset($_SERVER['SCRIPT_NAME']) && is_string($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '';
            // "The running script" names a real path only when the web server mapped the URL to that very file. A
            // front controller or a router script (php -S) runs for every URL and proves nothing about the path.
            $file = isset($_SERVER['SCRIPT_FILENAME']) && is_string($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
            $mapped = $script !== '' && $file !== '' && basename($file) === basename($script) ? $script : '';
            // Settings for hosts without environment variables: the file `redme-shield init` wrote. Its path is never
            // guessed: it is the REDME_SHIELD_CONFIG constant (defined before this file is loaded) or the
            // REDME_SHIELD_CONFIG environment variable. The file is read as data, and one inside the document root
            // is refused (a place where uploads and other sites' files may end up).
            $config = $opts['config'] ?? (defined('REDME_SHIELD_CONFIG') ? constant('REDME_SHIELD_CONFIG') : (getenv('REDME_SHIELD_CONFIG') ?: ($_SERVER['REDME_SHIELD_CONFIG'] ?? null)));
            if (is_string($config) && $config !== '') {
                self::loadConfig($config, $root);
            }
            unset($opts['config']);
            $wordpress = false;
            if (!isset($opts['preset']) && Shield::env('REDME_SHIELD_PRESET') === null && (defined('ABSPATH') || defined('WPINC') || ($root !== '' && is_file($root . '/wp-includes/version.php')) || is_file(dirname((string) ($_SERVER['SCRIPT_FILENAME'] ?? '')) . '/wp-includes/version.php'))) {
                $opts['preset'] = 'wordpress';
            }
            $preset = ',' . strtolower((string) ($opts['preset'] ?? Shield::env('REDME_SHIELD_PRESET') ?? '')) . ',';
            if (strpos($preset, ',wordpress,') !== false && !isset($opts['deferRoutedDecoys'])) {
                // WordPress routes permalinks itself: a decoy rule from the rule server on such a URL waits until
                // WordPress has said whether the page exists (see deferToWordPress()).
                $opts['deferRoutedDecoys'] = true;
                $wordpress = true;
            }
            $base = $script !== '' ? rtrim(str_replace('\\', '/', dirname($script)), '/') : '';
            $shield = Shield::fromEnv($opts + ['documentRoot' => $root, 'scriptName' => $mapped, 'basePath' => $base]);
            self::$shield = $shield;
            if (self::$configRefused) {
                $shield->noteConfigRefused();
            }
            [$dec, $ctx] = $shield->handle($_SERVER);
            if ($dec !== null) {
                self::$answered = true;
                self::emit($dec, $ctx);
                $shield->finish();
                $shield->background();
                exit;
            }
            if ($wordpress && $shield->hasDeferred()) {
                self::deferToWordPress($shield, $ctx);
            }
            register_shutdown_function([self::class, 'shutdown'], $shield, $ctx, false);
            return $shield;
        } catch (\Throwable $e) {
            return null; // strict fail-open: the application runs as if the engine were not there
        }
    }

    private static $configRefused = false;

    /** Hands the settings file to the engine, unless it lies inside the document root (then it is not read). True when it was refused. */
    public static function loadConfig(string $config, string $root): bool
    {
        if (self::insideRoot($config, $root)) {
            Shield::configure([]);
            self::$configRefused = true;
            return true;
        }
        Shield::configure($config);
        return false;
    }

    /** True when $file lies inside the document root (after symbolic links are resolved). */
    public static function insideRoot(string $file, string $root): bool
    {
        if ($root === '') {
            return false;
        }
        $r = @realpath($root);
        $f = @realpath($file);
        if (!is_string($r) || $r === '') {
            return false;
        }
        if (!is_string($f)) {
            $d = @realpath(dirname($file));
            $f = is_string($d) ? $d . DIRECTORY_SEPARATOR . basename($file) : $file;
        }
        $r = rtrim($r, '/\\') . DIRECTORY_SEPARATOR;
        return strncmp($f . DIRECTORY_SEPARATOR, $r, strlen($r)) === 0;
    }

    // A decoy rule received from the rule server matched a URL that is neither a file nor a WordPress preset path.
    // Only WordPress knows whether it is a page (/shop/, /2026/hello-world/). The request went on; when WordPress has
    // resolved it and it is a 404, the rule is applied here. A page that exists is never answered with a decoy, and
    // neither is an address WordPress (or a plugin) redirects: the hook runs after every other `template_redirect`
    // handler, so a redirect has already ended the request. If WordPress never reaches this point (another handler
    // answered first), nothing happens.
    private static function deferToWordPress(Shield $shield, array $ctx): void
    {
        $cb = static function () use ($shield, $ctx): void {
            try {
                $dec = $shield->resolveDeferred(function_exists('is_404') && \is_404());
                if ($dec === null || headers_sent()) {
                    return;
                }
                self::$answered = true;
                while (ob_get_level() > 0 && @ob_end_clean()) {
                    // drop what WordPress buffered for its own 404 page
                }
                @header_remove();
                self::emit($dec, $ctx);
                $shield->finish();
            } catch (\Throwable $e) {
                return; // strict fail-open
            }
            exit;
        };
        if (function_exists('add_action')) {
            \add_action('template_redirect', $cb, self::LAST, 0);
        } else {
            // WordPress is not loaded yet (wp-config.php): hooks listed here are adopted when it starts.
            if (!isset($GLOBALS['wp_filter']) || !is_array($GLOBALS['wp_filter'])) {
                $GLOBALS['wp_filter'] = [];
            }
            $GLOBALS['wp_filter']['template_redirect'][self::LAST][] = ['function' => $cb, 'accepted_args' => 0];
        }
    }

    /** Writes a decoy or a refusal the way a web server writes a static file or a stock error page. */
    public static function emit(Decision $dec, array $ctx): void
    {
        if (headers_sent()) {
            return;
        }
        @header_remove('X-Powered-By');
        foreach ($dec->headers as $k => $v) {
            header($k . ': ' . $v);
        }
        if ($dec->notModified((string) ($ctx['inm'] ?? ''))) {
            http_response_code(304);
            return;
        }
        http_response_code($dec->status);
        header('Content-Type: ' . $dec->contentType);
        if (!filter_var(ini_get('zlib.output_compression'), FILTER_VALIDATE_BOOLEAN)) {
            header('Content-Length: ' . strlen($dec->body));
        }
        if (strtoupper((string) ($ctx['method'] ?? 'GET')) !== 'HEAD') {
            echo $dec->body;
        }
    }

    /**
     * Runs when the application is done. It first moves itself to the end of the shutdown queue, so that everything
     * the application still prints in its own shutdown functions has been printed before the response is handed over.
     */
    public static function shutdown(Shield $shield, array $ctx, bool $last): void
    {
        if (!$last) {
            register_shutdown_function([self::class, 'shutdown'], $shield, $ctx, true);
            return;
        }
        try {
            if (!self::$answered) {
                $status = http_response_code();
                $shield->finish($ctx, is_int($status) ? $status : 200);
            }
            $shield->background();
        } catch (\Throwable $e) {
            // strict fail-open
        }
    }
}
