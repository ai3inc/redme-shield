<?php

namespace RedmeShield;

use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;

/**
 * `vendor/bin/redme-shield` — init (seed + browser pairing), doctor, tick (scheduled background work), crawlers,
 * wordpress-install. It never prints a secret and never opens a listening socket.
 */
final class Cli
{
    private const DEFAULT_BASE = 'https://redme.ai';
    private const SYMLINK_NOTE = 'The settings file is a symbolic link and was left untouched. Set the values in the file it points to.';

    /** @var callable */
    private $out;
    /** @var callable */
    private $transport;
    /** @var callable */
    private $sleep;
    /** @var callable */
    private $err;

    /** The commands this CLI knows. Anything else is refused before a file is written or a connection is made. */
    private const COMMANDS = ['init', 'doctor', 'tick', 'crawlers', 'canary', 'wordpress-install'];

    public function __construct(?callable $out = null, ?callable $transport = null, ?callable $sleep = null, ?callable $err = null)
    {
        $this->err = $err ?: static function (string $line): void {
            fwrite(STDERR, $line . "\n");
        };
        $this->out = $out ?: static function (string $line): void {
            fwrite(STDOUT, $line . "\n");
        };
        $this->transport = $transport ?: [Http::class, 'request'];
        $this->sleep = $sleep ?: static function (float $seconds): void {
            usleep((int) ($seconds * 1000000));
        };
    }

    // Everything this tool prints passes through here: control characters (escape sequences, bell) never reach the
    // terminal, whether they came from a server answer, a settings file or an argument.
    private function say(string $line = ''): void
    {
        ($this->out)(self::printable($line));
    }

    public static function printable(string $text): string
    {
        $t = @preg_replace('/[\x00-\x09\x0b-\x1f\x7f]|\xc2[\x80-\x9f]/', '', $text);
        return is_string($t) ? $t : '';
    }

    public static function parseArgs(array $argv): array
    {
        $args = array_slice($argv, 1);
        $o = ['cmd' => '', 'argc' => count($args), 'help' => false, 'version' => false, 'bad' => '', 'url' => '', 'urlExplicit' => false, 'offline' => false, 'browser' => true, 'json' => false, 'app' => '', 'out' => '', 'config' => '', 'dns' => false, 'rest' => []];
        for ($i = 0; $i < count($args); $i++) {
            $a = (string) $args[$i];
            if ($i === 0 && $a !== '' && $a[0] !== '-') {
                $o['cmd'] = $a;
            } elseif ($a === '--standalone' || $a === '--offline') {
                $o['offline'] = true;
            } elseif ($a === '--no-browser') {
                $o['browser'] = false;
            } elseif ($a === '--json') {
                $o['json'] = true;
            } elseif ($a === '--dns') {
                $o['dns'] = true;
            } elseif ($a === '--app' || $a === '--url' || $a === '--out' || $a === '--config' || $a === '--kind') {
                $v = (string) ($args[$i + 1] ?? '');
                $i++;
                if ($v === '') {
                    $o['bad'] = $o['bad'] ?: 'Option ' . $a . ' needs a value.';
                } elseif ($a === '--app') {
                    $o['app'] = strtolower($v);
                } elseif ($a === '--url') {
                    $o['url'] = $v;
                    $o['urlExplicit'] = true;
                } elseif ($a === '--out') {
                    $o['out'] = $v;
                } elseif ($a === '--kind') {
                    $o['kind'] = $v;
                } else {
                    $o['config'] = $v;
                }
            } elseif ($a === '-h' || $a === '--help') {
                $o['help'] = true;
            } elseif ($a === '-v' || $a === '-V' || $a === '--version') {
                $o['version'] = true;
            } elseif ($a !== '' && $a[0] === '-') {
                $o['bad'] = $o['bad'] ?: 'Unknown option: ' . substr(self::printable($a), 0, 40) . '.';
            } elseif ($a !== '') {
                $o['rest'][] = $a;
            }
        }
        $o['help'] = $o['help'] || $o['cmd'] === 'help';
        $o['version'] = $o['version'] || $o['cmd'] === 'version';
        return $o;
    }

    /** Why the command line is not run, or an empty string when it is. */
    private static function refusal(array $o): string
    {
        if ($o['bad'] !== '') {
            return $o['bad'];
        }
        if ($o['cmd'] === '') {
            return $o['argc'] > 0 ? 'No command given: the command comes first.' : '';
        }
        return in_array($o['cmd'], self::COMMANDS, true) ? '' : 'Unknown command: ' . substr(self::printable($o['cmd']), 0, 40) . '.';
    }

    private function help(): int
    {
        $this->say('Redme Shield CLI v' . Shield::SDK_VERSION . ' (PHP) — open-source AI hacking shield');
        $this->say('');
        $this->say('Plans:');
        $this->say('  Open source   $0, free forever                       Stopping common scans');
        $this->say('  Shield Pro    $49/mo · $490/yr (2 months free)       Live services that handle customer data');
        $this->say('  Shield Ultra  $199/mo · $1,990/yr (2 months free)    Attacks that keep coming back');
        $this->say('  Latest prices: https://redme.ai');
        $this->say('');
        $this->say('  vendor/bin/redme-shield init             Write an installation seed and pair Shield Pro / Ultra in the browser');
        $this->say('  vendor/bin/redme-shield init --offline   Seed only: the open-source engine, no account, no network');
        $this->say('  vendor/bin/redme-shield doctor           Check the install, the state store, client-address settings and the cloud link');
        $this->say('  vendor/bin/redme-shield tick             Periodic work for a cron entry (rule refresh, queued reports, clean-up)');
        $this->say('  vendor/bin/redme-shield crawlers list | check <ip> [--dns] | update [--out file]');
        $this->say('  vendor/bin/redme-shield canary <label> [--kind key|bearer|session|reset]   A canary to plant in your own data');
        $this->say('  vendor/bin/redme-shield wordpress-install [path]   Install the must-use plugin into a WordPress site');
        $this->say('');
        $this->say('  --config <file>   the settings file for WordPress / plain PHP (default: one level above this directory)');
        $this->say('');
        $this->say('Cloud connection: see https://redme.ai');
        return 0;
    }

    public function run(array $argv, ?string $cwd = null): int
    {
        $cwd = $cwd ?? (string) getcwd();
        $o = self::parseArgs($argv);
        // Help and version answer first, whatever else was typed. Everything that is not a command of this tool is
        // refused here, before a file is written or a connection is made.
        if ($o['version'] && !$o['help']) {
            $this->say('redme-shield (php) ' . Shield::SDK_VERSION);
            return 0;
        }
        $why = $o['help'] ? '' : self::refusal($o);
        if ($why !== '') {
            ($this->err)(self::printable($why . ' Run `vendor/bin/redme-shield --help`.'));
            return 2;
        }
        if ($o['help'] || $o['cmd'] === '') {
            return $this->help();
        }
        try {
            switch ($o['cmd']) {
                case 'init':
                    return $this->init($o, $cwd);
                case 'doctor':
                    return $this->doctor($o, $cwd);
                case 'tick':
                    return $this->tick($o, $cwd);
                case 'crawlers':
                    return $this->crawlers($o, $cwd);
                case 'canary':
                    return $this->canary($o, $cwd);
                case 'wordpress-install':
                    return $this->wordpressInstall($o, $cwd);
                default:
                    return $this->help();
            }
        } catch (\Throwable $e) {
            $this->say('redme-shield: ' . $e->getMessage());
            return 1;
        }
    }

    private const CANARY_KINDS = ['key' => 'an API key', 'bearer' => 'a bearer token', 'session' => 'a session token', 'reset' => 'a reset token'];

    /**
     * `canary`: a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is
     * derived from the installation seed and the label, so nothing is stored, written or sent: the servers of this
     * installation recognise it because they hold the same seed. The value goes to standard output, the notes to
     * standard error.
     */
    private function canary(array $o, string $cwd): int
    {
        $label = count($o['rest']) === 1 ? (string) $o['rest'][0] : '';
        $kind = (string) ($o['kind'] ?? '') !== '' ? (string) $o['kind'] : 'key';
        if (preg_match('/^[a-z0-9][a-z0-9_.-]{0,23}$/D', $label) !== 1 || !isset(self::CANARY_KINDS[$kind])) {
            ($this->err)('Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]');
            ($this->err)('  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, "_", "." and "-".');
            return 2;
        }
        [$known] = self::readSettings($cwd, $o);
        $seed = isset($known['REDME_SHIELD_SEED']) && strlen(trim($known['REDME_SHIELD_SEED'][0])) >= 16 ? $known['REDME_SHIELD_SEED'] : null;
        // Without a seed the engine derives its canary key from the pairing secret.
        $secret = $seed === null && isset($known['REDME_SHIELD_SECRET']) && trim($known['REDME_SHIELD_SECRET'][0]) !== '' ? $known['REDME_SHIELD_SECRET'] : null;
        if ($seed === null && $secret === null) {
            ($this->err)('No REDME_SHIELD_SEED in the environment, in .env or in the settings file: without it the engine would not recognise the value on another server.');
            ($this->err)('Run `vendor/bin/redme-shield init --offline` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).');
            return 1;
        }
        $derived = $seed !== null ? 'REDME_SHIELD_SEED' : 'REDME_SHIELD_SECRET';
        $from = ($seed ?? $secret)[1];
        $from = $from === 'environment' ? 'the environment' : $from;
        $shield = new Shield(['seed' => $seed !== null ? trim($seed[0]) : '', 'secret' => $secret !== null ? trim($secret[0]) : '', 'store' => new Store\MemoryStore(), 'background' => 'off', 'logger' => static function (): void {
        }]);
        $value = $shield->plantCanary($label, $kind);
        if ($o['json']) {
            $this->say((string) json_encode(['label' => $label, 'kind' => $kind, 'value' => $value, 'derived_from' => $derived, 'read_from' => $from], JSON_UNESCAPED_SLASHES));
            return 0;
        }
        $this->say($value);
        $note = function (string $line): void {
            ($this->err)(self::printable($line));
        };
        $note('');
        $note("A canary to plant: \"{$label}\" (" . self::CANARY_KINDS[$kind] . "), derived from {$derived} ({$from}). Nothing was stored or sent.");
        $note('  • Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.');
        $note('  • Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.');
        $note("  • When it comes back you are told `planted:{$label}` (onEvent, stats()['recent'], the log). The value itself is never logged or reported.");
        $note('  • Every server must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.');
        $note('  • To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.');
        return 0;
    }

    // ---- project ----------------------------------------------------------------------------------------------------

    public static function detectProject(string $cwd): array
    {
        $has = static function (string $f) use ($cwd): bool {
            return file_exists($cwd . '/' . $f);
        };
        $composer = [];
        if (is_file($cwd . '/composer.json') && !is_link($cwd . '/composer.json') && filesize($cwd . '/composer.json') <= 524288) {
            $composer = json_decode((string) file_get_contents($cwd . '/composer.json'), true) ?: [];
        }
        $req = (array) ($composer['require'] ?? []);
        $slug = isset($composer['name']) && is_string($composer['name']) ? $composer['name'] : basename($cwd);
        if ($has('artisan') || isset($req['laravel/framework'])) {
            return ['framework' => 'laravel', 'label' => 'PHP (Laravel)', 'slug' => $slug, 'settings' => '.env'];
        }
        if ($has('wp-config.php') || $has('wp-load.php') || $has('wp-includes/version.php')) {
            return ['framework' => 'wordpress', 'label' => 'PHP (WordPress)', 'slug' => basename($cwd), 'settings' => self::defaultConfig($cwd, true)];
        }
        if (isset($req['symfony/framework-bundle']) || $has('bin/console')) {
            return ['framework' => 'symfony', 'label' => 'PHP (Symfony)', 'slug' => $slug, 'settings' => '.env'];
        }
        if (isset($req['slim/slim'])) {
            return ['framework' => 'psr15', 'label' => 'PHP (Slim, PSR-15)', 'slug' => $slug, 'settings' => '.env'];
        }
        // Plain PHP: a .env that is already there is used; otherwise a settings file outside the web root.
        return ['framework' => 'php', 'label' => 'PHP', 'slug' => $slug, 'settings' => $has('.env') ? '.env' : self::defaultConfig($cwd, false)];
    }

    /**
     * Where the settings file of a WordPress or plain PHP site goes when nothing else was said: outside the web root.
     * A project with a public/ (or similar) directory is not itself the web root, so the file stays in the project;
     * otherwise the project directory is taken to be the web root and the file goes one level above it.
     */
    public static function defaultConfig(string $cwd, bool $isWebRoot): string
    {
        if (!$isWebRoot) {
            foreach (['public', 'public_html', 'web', 'htdocs', 'www', 'html'] as $d) {
                if (is_dir($cwd . '/' . $d)) {
                    return $cwd . '/redme-shield.config.php';
                }
            }
        }
        $name = trim((string) preg_replace('/[^a-z0-9_.-]+/', '-', strtolower(basename($cwd))), '-.');
        return dirname($cwd) . '/redme-shield-' . ($name !== '' ? $name : 'site') . '.config.php';
    }

    /**
     * What doctor says when the extensions that e-mail comparison uses are missing: [level, message, fix] rows.
     * Without ext-intl an address with characters outside ASCII is compared without full Unicode normalisation;
     * without ext-mbstring capitals outside ASCII are not lower-cased. Either way fewer people are matched, never more.
     */
    public static function emailExtensionRows(bool $intl, bool $mbstring): array
    {
        $rows = [];
        if (!$intl) {
            $rows[] = ['warn', 'ext-intl is not loaded: e-mail addresses that hold characters outside ASCII are compared without full Unicode normalisation. Only full-width forms, look-alike full stops and spaces are folded, so a blocklist entry for k@example.com does not match the same address typed with a Kelvin sign (U+212A) or another compatibility form. That errs on the side of blocking fewer people. Addresses written in plain ASCII are not affected.', 'Install ext-intl (the php-intl package of your distribution).'];
        }
        if (!$mbstring) {
            $rows[] = ['warn', 'ext-mbstring is not loaded: capital letters outside ASCII in an e-mail address are not lower-cased when it is compared with a blocklist. That errs on the side of blocking fewer people. Addresses written in plain ASCII are not affected.', 'Install ext-mbstring.'];
        }
        return $rows;
    }

    /**
     * The folder(s) the web server serves for the project in $cwd, and how that is known: [list of folders, source].
     * The web server's own DOCUMENT_ROOT when this process has one; otherwise what the layout of the project says
     * (public/ for Laravel, Symfony and PSR-15 projects, the project folder for WordPress, the public/public_html/web/
     * htdocs/www/html folders of a plain PHP project, or the project folder when it holds an index.php). An empty list
     * means that it cannot be told.
     */
    public static function webRoots(string $cwd, array $project): array
    {
        $given = rtrim((string) ($_SERVER['DOCUMENT_ROOT'] ?? ''), '/\\');
        if ($given !== '') {
            return [[$given], 'DOCUMENT_ROOT'];
        }
        $fw = (string) ($project['framework'] ?? '');
        if ($fw === 'laravel' || $fw === 'symfony' || $fw === 'psr15') {
            return [[$cwd . '/public'], 'the public/ folder of the project'];
        }
        if ($fw === 'wordpress') {
            return [[$cwd], 'the WordPress folder'];
        }
        $found = [];
        foreach (['public', 'public_html', 'web', 'htdocs', 'www', 'html'] as $d) {
            if (is_dir($cwd . '/' . $d)) {
                $found[] = $cwd . '/' . $d;
            }
        }
        if ($found) {
            return [$found, 'the public folder of the project'];
        }
        return is_file($cwd . '/index.php') ? [[$cwd], 'the project folder, which holds index.php'] : [[], ''];
    }

    /** The settings file in use: --config, REDME_SHIELD_CONFIG, the path wp-config.php names, else the default place. */
    public static function configPath(string $cwd, array $o = []): string
    {
        $given = (string) ($o['config'] ?? '');
        if ($given === '') {
            $given = (string) (getenv('REDME_SHIELD_CONFIG') ?: '');
        }
        if ($given === '') {
            // Read as text, never executed: define('REDME_SHIELD_CONFIG', '/path');
            foreach ([$cwd . '/wp-config.php', dirname($cwd) . '/wp-config.php'] as $wp) {
                if (is_file($wp) && !is_link($wp) && filesize($wp) <= 1048576 && preg_match('/define\s*\(\s*[\'"]REDME_SHIELD_CONFIG[\'"]\s*,\s*[\'"]([^\'"\x00-\x1f]{1,1024})[\'"]\s*\)/', (string) file_get_contents($wp), $m) === 1) {
                    $given = $m[1];
                    break;
                }
            }
        }
        if ($given !== '') {
            return $given[0] === '/' || preg_match('/^[A-Za-z]:[\\\\\/]/', $given) === 1 ? $given : $cwd . '/' . $given;
        }
        $p = self::detectProject($cwd);
        return $p['settings'] === '.env' ? '' : $p['settings'];
    }

    public static function sanitizeSlug($raw): string
    {
        $s = strtolower(is_string($raw) && $raw !== '' ? $raw : 'web-app');
        $s = (string) preg_replace('#^[^/]+/#', '', $s);
        $s = substr(trim((string) preg_replace('/[^a-z0-9-]+/', '-', $s), '-'), 0, 38);
        return preg_match('/^[a-z0-9][a-z0-9-]{1,38}$/D', $s) === 1 && strncmp($s, 'e2e', 3) !== 0 ? $s : 'web-app';
    }

    private static function cleanVal($v): string
    {
        return trim((string) preg_replace('/[\x00-\x1f\x7f"$\\\\`\']/', '', is_scalar($v) ? (string) $v : ''));
    }

    /** True when a .gitignore next to the file lists it. */
    public static function ignored(string $path): bool
    {
        $rows = @file(dirname($path) . '/.gitignore', FILE_IGNORE_NEW_LINES);
        if (!is_array($rows)) {
            return false;
        }
        $name = basename($path);
        $pats = [$name, '/' . $name];
        if ($name === '.env') {
            $pats = array_merge($pats, ['.env*', '/.env*', '*.env', '.env.*']);
        }
        return (bool) array_intersect($pats, array_map('trim', $rows));
    }

    private const CONFIG_HEAD = "<?php exit; ?>\n# Redme Shield settings (written by `redme-shield init`). The engine reads this file as data: NAME=\"value\" lines only.\n# Keep it outside the web root and private: it holds secrets.\n";

    /**
     * Writes keys into a settings file as NAME="value" lines. Returns ['state' => 'written'|'symlink', 'notes' => []].
     *  - A new file is created with mode 0600 and given to the owner of the project directory ($projectDir, else the
     *    directory the file is in), so that running this as root does not leave a file the application cannot read.
     *  - An existing file keeps its owner, its group, its mode and every other line it held. When the owner cannot be
     *    kept by replacing the file (or the directory cannot be written), the file is rewritten in place.
     *  - A symbolic link is left alone. .gitignore is never edited.
     */
    public static function upsertSettings(string $path, array $kv, ?string $projectDir = null): array
    {
        $notes = [];
        clearstatcache(true, $path);
        if (is_link($path)) {
            return ['state' => 'symlink', 'notes' => $notes];
        }
        $st = @stat($path);
        $exists = $st !== false;
        if ($exists && ($st['mode'] & 0170000) !== 0100000) {
            throw new \RuntimeException(basename($path) . ' is not a regular file; it was left untouched.');
        }
        $clean = [];
        foreach ($kv as $k => $v) {
            if (is_string($k) && preg_match('/^[A-Z0-9_]+$/D', $k) === 1) {
                $clean[$k] = self::cleanVal($v);
            }
        }
        $old = $exists ? (string) file_get_contents($path) : '';
        $php = substr($path, -4) === '.php';
        if ($php && $exists && preg_match('/^\s*return\s*(?:array\s*\(|\[)/m', $old) === 1) {
            throw new \RuntimeException(basename($path) . ' was written by an earlier preview of this tool (a PHP array). Move it away and run init again; it was left untouched.');
        }
        $lines = $exists ? preg_split('/\r?\n/', $old) : ($php ? explode("\n", rtrim(self::CONFIG_HEAD, "\n")) : []);
        $remaining = $clean;
        foreach ($lines as $i => $ln) {
            if (preg_match('/^\s*(?:export\s+)?([A-Z0-9_]+)\s*=/', $ln, $m) === 1 && array_key_exists($m[1], $remaining)) {
                $lines[$i] = $m[1] . '="' . $remaining[$m[1]] . '"';
                unset($remaining[$m[1]]);
            }
        }
        if ($remaining) {
            if (!$php) {
                if ($lines && trim((string) end($lines)) !== '') {
                    $lines[] = '';
                }
                $lines[] = '# Redme Shield';
            } elseif ($lines && trim((string) end($lines)) === '') {
                array_pop($lines);
            }
            foreach ($remaining as $k => $v) {
                $lines[] = $k . '="' . $v . '"';
            }
        }
        $body = rtrim(implode("\n", $lines), "\n") . "\n";
        $mode = $exists ? ($st['mode'] & 0777) : 0600;
        $owner = $projectDir !== null ? @stat($projectDir) : false;
        $notes = array_merge($notes, self::writeKeeping($path, $body, $exists ? $st : null, $mode, $owner !== false ? $owner : null));
        if ($exists && ($mode & 0044) && DIRECTORY_SEPARATOR === '/') {
            $notes[] = basename($path) . ' can be read by other users on this machine (mode ' . decoct($mode) . '); its mode and owner were left as they were. Consider chmod 600 (or 640 with the web server\'s group).';
        }
        if (!$php && !self::ignored($path)) {
            $notes[] = basename($path) . ' is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).';
        }
        return ['state' => 'written', 'notes' => $notes];
    }

    /**
     * Replaces $path with $body through a temporary file in the same directory, keeping the owner and group the file
     * had ($st) or, for a new file, taking those of the directory. Rewrites an existing file in place when its owner
     * cannot be kept that way, when the rename is not possible, or when the directory cannot be written by this user;
     * in place the file is not cut first: the new content is written over the old one and a failure puts the old
     * bytes back. When the temporary file cannot be written for any other reason (no space left, a quota) the existing
     * file is left exactly as it was and an exception is thrown. Never follows a symbolic link at $path. Returns notes
     * for the operator.
     */
    public static function writeKeeping(string $path, string $body, ?array $st, int $mode, ?array $newOwner = null): array
    {
        $notes = [];
        clearstatcache(true, $path);
        if (is_link($path)) {
            throw new \RuntimeException(basename($path) . ' is a symbolic link; it was left untouched.');
        }
        $posix = DIRECTORY_SEPARATOR === '/' && function_exists('posix_geteuid');
        $own = $st ?? $newOwner;
        if ($own === null) {
            $ds = @stat(dirname($path));
            $own = $ds !== false ? $ds : null;
        }
        $done = false;
        $tmp = $path . '.tmp.' . bin2hex(random_bytes(6));
        error_clear_last();
        $h = @fopen($tmp, 'xb');
        if ($h === false) {
            // Only a directory this user may not write to (or a read-only one) is a reason to rewrite the file in
            // place; any other reason (no space left, a quota) leaves the file as it is.
            if ($st !== null && @is_writable(dirname($path))) {
                throw new \RuntimeException('cannot write ' . basename($path) . self::why());
            }
        } else {
            try {
                @chmod($tmp, 0600);
                $ok = self::writeAll($h, $body, 0);
                $ok = @fclose($h) && $ok;
                if (!$ok) {
                    throw new \RuntimeException('cannot write ' . basename($path) . self::why());
                }
                $kept = true;
                if ($posix && $own !== null && ($own['uid'] !== posix_geteuid() || $own['gid'] !== posix_getegid())) {
                    // Only root can give a file away; a member of the group can at least keep the group.
                    $kept = ($own['uid'] === posix_geteuid() || @chown($tmp, $own['uid'])) && ($own['gid'] === posix_getegid() || @chgrp($tmp, $own['gid']));
                }
                @chmod($tmp, $mode);
                if (($kept || $st === null) && @rename($tmp, $path)) {
                    $done = true;
                    if (!$kept) {
                        $notes[] = basename($path) . ' was created as the user running this command, while the project belongs to another user. If the application runs as that other user, give it the file: chown it, or run this command as that user.';
                    }
                }
            } finally {
                clearstatcache(true, $tmp);
                if (file_exists($tmp)) {
                    @unlink($tmp);
                }
            }
        }
        if (!$done && $st !== null) {
            self::rewriteInPlace($path, $body);
            $done = true;
        }
        if (!$done) {
            throw new \RuntimeException('cannot write next to ' . basename($path) . ' (is the directory writable?)');
        }
        clearstatcache(true, $path);
        return $notes;
    }

    /** Writes $s from byte $from on at the current position; false when the file system took less than it was given. */
    private static function writeAll($h, string $s, int $from): bool
    {
        $len = strlen($s);
        while ($from < $len) {
            $n = @fwrite($h, $from === 0 ? $s : substr($s, $from));
            if ($n === false || $n === 0) {
                return false;
            }
            $from += $n;
        }
        return true;
    }

    /** ': <reason>' of the last warning, for a message. */
    private static function why(): string
    {
        $e = error_get_last();
        $m = is_array($e) ? (string) preg_replace('/^.*: /s', '', (string) $e['message']) : '';
        $m = trim((string) preg_replace('/[^\x20-\x7e]/', ' ', $m));
        return $m !== '' ? ' (' . substr($m, 0, 120) . ')' : '';
    }

    /**
     * Writes $body over an existing file without cutting it first: the bytes from the first one that differs are
     * written, the length is then set, and a failure puts the old bytes back.
     */
    private static function rewriteInPlace(string $path, string $body): void
    {
        $old = @file_get_contents($path);
        $h = $old === false ? false : @fopen($path, 'r+b');
        if ($old === false || $h === false) {
            throw new \RuntimeException('cannot write ' . basename($path));
        }
        error_clear_last();
        $n = min(strlen($old), strlen($body));
        $same = 0;
        while ($same < $n && $old[$same] === $body[$same]) {
            $same++;
        }
        $ok = fseek($h, $same) === 0 && self::writeAll($h, $body, $same);
        $ok = $ok && (strlen($body) >= strlen($old) || @ftruncate($h, strlen($body)));
        $ok = $ok && @fflush($h);
        if (!$ok) {
            $why = self::why();
            if (fseek($h, $same) === 0) {
                self::writeAll($h, $old, $same); // if the old bytes cannot be put back either, there is nothing more to do
            }
            @ftruncate($h, strlen($old));
            @fflush($h);
            fclose($h);
            throw new \RuntimeException('cannot write ' . basename($path) . $why);
        }
        fclose($h);
    }

    /**
     * REDME_SHIELD_* settings from the environment, the project's .env and its settings file: name => [value, from].
     * Files are read as data. The environment wins over a file, as it does in the engine.
     */
    public static function readSettings(string $cwd, array $o = []): array
    {
        $out = [];
        $file = null;
        $config = self::configPath($cwd, $o);
        foreach (array_filter([$cwd . '/.env', $config]) as $p) {
            clearstatcache(true, $p);
            if (!is_file($p)) {
                continue;
            }
            $rel = strncmp($p, $cwd . '/', strlen($cwd) + 1) === 0 ? substr($p, strlen($cwd) + 1) : $p;
            foreach (Shield::readSettingsFile($p) as $k => $v) {
                if ((string) $v !== '' && !isset($out[$k])) {
                    $out[$k] = [(string) $v, $rel];
                    $file = $file ?? ['path' => $p, 'rel' => $rel, 'mode' => fileperms($p) & 0777];
                }
            }
        }
        foreach (getenv() as $k => $v) {
            if (strncmp((string) $k, 'REDME_SHIELD_', 13) === 0 && $v !== '' && $k !== 'REDME_SHIELD_CONFIG') {
                $out[$k] = [(string) $v, 'environment'];
            }
        }
        return [$out, $file, $config];
    }

    // ---- init -------------------------------------------------------------------------------------------------------

    private function init(array $o, string $cwd): int
    {
        $p = self::detectProject($cwd);
        $slug = self::sanitizeSlug($o['app'] !== '' ? $o['app'] : $p['slug']);
        $config = self::configPath($cwd, $o);
        $settings = $config !== '' ? $config : $cwd . '/.env';
        $shown = strncmp($settings, $cwd . '/', strlen($cwd) + 1) === 0 ? substr($settings, strlen($cwd) + 1) : $settings;
        $p['settingsPath'] = $settings;
        [$known] = self::readSettings($cwd, $o);
        $base = rtrim($o['urlExplicit'] ? $o['url'] : (($known['REDME_SHIELD_URL'][0] ?? '') ?: self::DEFAULT_BASE), '/');
        if (!$o['offline'] && !self::okBase($base)) {
            throw new \RuntimeException('The server address must be https:// (http:// only for 127.0.0.1 or localhost), without a user name or password.');
        }
        $this->say("  ✓ Detected stack : {$p['label']} (app: {$slug})");
        $this->say('  ✓ Engine         : redme-shield ' . Shield::SDK_VERSION . ' (Composer package, 0 dependencies)');

        // A per-installation seed keeps canary tokens valid on every server and after the state store is cleared.
        // Written once; an existing value is never replaced or printed.
        $notes = [];
        if (isset($known['REDME_SHIELD_SEED'])) {
            $seed = 'present';
        } else {
            try {
                $r = self::upsertSettings($settings, ['REDME_SHIELD_SEED' => bin2hex(random_bytes(32))], $cwd);
            } catch (\RuntimeException $e) {
                throw new \RuntimeException($e->getMessage() . ($config !== '' ? ". The settings file belongs outside the web root; choose a place this user can write with --config /path/redme-shield.config.php (or run this command as a user who can write to " . dirname($settings) . ')' : ''));
            }
            $seed = $r['state'] === 'symlink' ? 'symlink' : 'created';
            $notes = $r['notes'];
        }
        if ($seed === 'created') {
            $this->say("  ✓ Installation seed : REDME_SHIELD_SEED written to {$shown} — keep it secret, use the same value on every server");
        } elseif ($seed === 'symlink') {
            $this->say('  ! ' . self::SYMLINK_NOTE . ' REDME_SHIELD_SEED: 32+ random characters, the same on every server.');
        }
        foreach ($notes as $n) {
            $this->say("  ! {$n}");
        }
        if ($o['offline']) {
            $this->say('');
            $this->say('✓ Redme Shield (MIT open-source engine) is ready — offline mode, no network calls.');
            $this->say('  Connect to Redme Cloud anytime: vendor/bin/redme-shield init (plans and prices: https://redme.ai)');
            $this->mountGuide($p);
            return 0;
        }

        // The settings file is checked before the server is asked for anything, so that a key that was issued is
        // never lost to a file that cannot be written.
        clearstatcache(true, $settings);
        if (is_link($settings)) {
            $this->say('');
            $this->say('  ! ' . self::SYMLINK_NOTE . ' Pairing was not started.');
            return 1;
        }
        if (file_exists($settings) ? (!is_file($settings) || !is_writable($settings)) : !is_writable(dirname($settings))) {
            throw new \RuntimeException("{$shown} cannot be written by this user; pairing was not started.");
        }

        // Browser pairing: the CLI shows a code, you approve it in the console, the key arrives here.
        $ua = ['content-type' => 'application/json', 'user-agent' => 'redme-shield-cli/' . Shield::SDK_VERSION . ' (php)'];
        $r = ($this->transport)('POST', $base . '/api/shield/cli/start', $ua, (string) json_encode(['product' => $slug, 'stack' => 'php']), 10000, 65536);
        if (($r['status'] ?? 0) < 200 || ($r['status'] ?? 0) > 299) {
            throw new \RuntimeException('Could not start CLI pairing (' . (($r['status'] ?? 0) ? 'HTTP ' . $r['status'] : ($r['error'] ?? 'network')) . ')');
        }
        $sess = json_decode((string) $r['body'], true);
        if (!is_array($sess) || !is_string($sess['device_code'] ?? null) || !is_string($sess['poll_secret'] ?? null) || !is_string($sess['authorize_url'] ?? null)) {
            throw new \RuntimeException('Could not start CLI pairing (unexpected answer)');
        }
        // The page to approve must be on the server that was asked: an address elsewhere is neither shown nor opened.
        $authorize = self::printable((string) preg_replace('/[^\x21-\x7e]/', '', $sess['authorize_url']));
        if (strlen($authorize) > 2048 || !self::sameOrigin($base, $authorize)) {
            throw new \RuntimeException('Could not start CLI pairing (the server answered with an authorization address on another site)');
        }
        $this->say('');
        $this->say('  -> Pair with Redme Shield Pro / Ultra (approve in the browser, nothing to copy)');
        $this->say('     Verification Code : ' . preg_replace('/[^A-Za-z0-9-]/', '', (string) ($sess['user_code'] ?? '')));
        $this->say('     Authorization URL : ' . $authorize);
        if ($o['browser'] && self::openBrowser($authorize)) {
            $this->say('     Opened your browser — click "Authorize" once to finish.');
        } else {
            $this->say('     Open the URL in a browser on any device and approve the code.');
        }
        $deadline = microtime(true) + max(30, min(1800, (int) ($sess['expires_in'] ?? 600)));
        $interval = max(1.5, min(30.0, is_numeric($sess['interval'] ?? null) ? (float) $sess['interval'] : 2.0));
        $paired = null;
        while (microtime(true) < $deadline) {
            ($this->sleep)($interval);
            $pr = ($this->transport)('POST', $base . '/api/shield/cli/poll', $ua, (string) json_encode(['device_code' => $sess['device_code'], 'poll_secret' => $sess['poll_secret']]), 10000, 65536);
            if (($pr['status'] ?? 0) === 404 || ($pr['status'] ?? 0) === 410) {
                throw new \RuntimeException('CLI pairing session expired.');
            }
            $body = json_decode((string) ($pr['body'] ?? ''), true);
            if (is_array($body) && ($body['status'] ?? '') === 'approved' && !empty($body['key_id']) && !empty($body['secret'])) {
                // A key is stored only in the form keys have; anything else (control characters, quotes, a value
                // that is not a string) is refused whole rather than cleaned up.
                if (!is_string($body['key_id']) || !is_string($body['secret']) || preg_match('/^sk_[A-Za-z0-9_-]{3,96}$/D', $body['key_id']) !== 1 || preg_match('/^[A-Za-z0-9_.~+\/=-]{16,256}$/D', $body['secret']) !== 1) {
                    throw new \RuntimeException('The pairing server sent a key in an unexpected form; nothing was stored.');
                }
                $paired = $body;
                break;
            }
        }
        if ($paired === null) {
            throw new \RuntimeException('Timed out waiting for browser authorization.');
        }
        // The paired URL is accepted only when it has the origin that was asked.
        $a = parse_url($base);
        $pairedUrl = strtolower((string) $a['scheme']) . '://' . strtolower((string) $a['host']) . (isset($a['port']) ? ':' . (int) $a['port'] : '');
        $w = self::upsertSettings($settings, ['REDME_SHIELD_URL' => $pairedUrl, 'REDME_SHIELD_KEY_ID' => (string) $paired['key_id'], 'REDME_SHIELD_SECRET' => (string) $paired['secret']], $cwd);
        if ($w['state'] === 'symlink') {
            $this->say('');
            $this->say('  ! ' . self::SYMLINK_NOTE);
            $this->say("    REDME_SHIELD_URL={$pairedUrl}  REDME_SHIELD_KEY_ID=" . self::cleanVal($paired['key_id']) . '  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>');
            return 1;
        }
        foreach (array_diff($w['notes'], $notes) as $n) {
            $this->say("  ! {$n}");
        }
        $this->say('');
        $this->say('[Redme] Paired with Redme Cloud');
        $this->say('  • Active Plan : ' . self::tier($paired['brain_tier'] ?? ''));
        $this->say('  • Key ID      : ' . self::cleanVal($paired['key_id']));
        $this->say("  • Secret      : written to {$shown} (not shown)");
        $this->say("  • Live SOC    : {$pairedUrl}/app?tab=shield");
        $this->mountGuide($p);
        return 0;
    }

    private static function tier($raw): string
    {
        $t = strtolower(is_string($raw) ? $raw : '');
        if (strpos($t, 'ultra') !== false || strpos($t, 'plus') !== false || strpos($t, 'enterprise') !== false) {
            return 'Shield Ultra';
        }
        if (strpos($t, 'pro') !== false || strpos($t, 'cloud') !== false) {
            return 'Shield Pro';
        }
        // Any other plan is shown as the rule server names it: a workspace that has not paid is not called Pro.
        if ($t === 'free') {
            return 'Free (connected; Shield Pro and Shield Ultra add the paid features)';
        }
        return $t !== '' ? self::cleanVal(substr((string) $raw, 0, 40)) : 'not reported by the rule server';
    }

    /** https://host[:port][/path], or http:// for this machine only; no credentials in the address. */
    public static function okBase(string $url): bool
    {
        if (preg_match('/[\x00-\x20\x7f"\'`$\\\\<>]/', $url) === 1) {
            return false;
        }
        $u = parse_url($url);
        if (!is_array($u) || !isset($u['scheme'], $u['host']) || isset($u['user']) || isset($u['pass'])) {
            return false;
        }
        $scheme = strtolower($u['scheme']);
        $host = strtolower($u['host']);
        return $scheme === 'https' || ($scheme === 'http' && ($host === '127.0.0.1' || $host === 'localhost'));
    }

    public static function sameOrigin(string $a, string $b): bool
    {
        $x = parse_url($a);
        $y = parse_url($b);
        if (!is_array($x) || !is_array($y) || !isset($x['scheme'], $x['host'], $y['scheme'], $y['host']) || isset($y['user']) || isset($y['pass'])) {
            return false;
        }
        $port = static function (array $u): int {
            return (int) ($u['port'] ?? (strtolower($u['scheme']) === 'https' ? 443 : 80));
        };
        return strtolower($x['scheme']) === strtolower($y['scheme']) && strtolower($x['host']) === strtolower($y['host']) && $port($x) === $port($y);
    }

    private static function openBrowser(string $url): bool
    {
        if (!self::okBase($url)) {
            return false;
        }
        if (!function_exists('proc_open') || getenv('SSH_CONNECTION') || (PHP_OS_FAMILY === 'Linux' && !getenv('DISPLAY') && !getenv('WAYLAND_DISPLAY'))) {
            return false;
        }
        if (PHP_OS_FAMILY === 'Windows') {
            // The system's own copy, by full path: a program of that name in the current directory is never run.
            $root = getenv('SystemRoot') ?: 'C:\\Windows';
            $cmd = [$root . '\\System32\\rundll32.exe', 'url.dll,FileProtocolHandler', $url];
        } else {
            $cmd = PHP_OS_FAMILY === 'Darwin' ? ['/usr/bin/open', $url] : ['xdg-open', $url];
        }
        $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $proc = @proc_open($cmd, [['file', $null, 'r'], ['file', $null, 'w'], ['file', $null, 'w']], $pipes);
        return is_resource($proc);
    }

    private function mountGuide(array $p): void
    {
        $prepend = dirname(__DIR__) . '/prepend.php';
        $file = (string) ($p['settingsPath'] ?? '');
        $define = $file !== '' && substr($file, -4) === '.php' ? "define('REDME_SHIELD_CONFIG', " . var_export($file, true) . ');' : '';
        $this->say('');
        $this->say('  Mount it:');
        if ($p['framework'] === 'laravel') {
            $this->say('    Nothing to do: the service provider is discovered automatically and the middleware runs first.');
            $this->say('    (After changing .env with a cached config: php artisan config:cache)');
        } elseif ($p['framework'] === 'wordpress') {
            $this->say('    wp-config.php, right after <?php :');
            if ($define !== '') {
                $this->say('      ' . $define);
            }
            $this->say('      require ' . var_export($prepend, true) . ';');
            $this->say('    or, instead of the require line, a must-use plugin:  vendor/bin/redme-shield wordpress-install');
        } elseif ($p['framework'] === 'psr15' || $p['framework'] === 'symfony') {
            $this->say('    PSR-15: $app->add(new \\RedmeShield\\Psr15Middleware($responseFactory));   // first in the pipeline');
            $this->say("    or, at the top of public/index.php: require __DIR__ . '/../vendor/ai3inc/redme-shield/php/prepend.php';");
        } else {
            $this->say('    Top of index.php :');
            if ($define !== '') {
                $this->say('      ' . $define);
            }
            $this->say('      require ' . var_export($prepend, true) . ';');
            $this->say('    or php.ini       :  auto_prepend_file = ' . $prepend . ($file !== '' && substr($file, -4) === '.php' ? '   (with the environment variable REDME_SHIELD_CONFIG=' . $file . ')' : ''));
        }
        if ($define !== '') {
            $this->say('    The settings file must stay outside the web root; the engine ignores one that lies inside it.');
        }
        $this->say('    Check: vendor/bin/redme-shield doctor');
    }

    // ---- tick ---------------------------------------------------------------------------------------------------------

    private function engine(string $cwd, array $extra = [], array $o = []): Shield
    {
        [$known] = self::readSettings($cwd, $o);
        $cfg = [];
        foreach ($known as $k => $v) {
            $cfg[$k] = $v[0];
        }
        Shield::configure($cfg);
        $p = self::detectProject($cwd);
        if (!isset($cfg['REDME_SHIELD_STATE_DIR']) && $p['framework'] === 'laravel' && is_dir($cwd . '/storage/framework')) {
            $extra += ['stateDir' => $cwd . '/storage/framework/redme-shield'];
        }
        // The command line shares no memory with the web server: scheduled work shares state through files. The state
        // directory is made by the web server's first request, as the user PHP runs as; this command never makes it.
        return Shield::fromEnv($extra + ['storeKind' => ($cfg['REDME_SHIELD_STORE'] ?? '') === 'memory' ? 'memory' : 'file', 'background' => 'cron', 'stateCreate' => false]);
    }

    /** The state directory the web server uses for this project (the same rule as the engine's). */
    private static function stateDir(string $cwd, array $o): string
    {
        [$known] = self::readSettings($cwd, $o);
        $get = static function (string $k) use ($known): string {
            return $known[$k][0] ?? '';
        };
        $laravel = self::detectProject($cwd)['framework'] === 'laravel' && is_dir($cwd . '/storage/framework');
        return $get('REDME_SHIELD_STATE_DIR') ?: ($laravel ? $cwd . '/storage/framework/redme-shield' : self::defaultStateDir($cwd, $o));
    }

    /** The state directory of the installation when none is set (the one the engine moves to when the set one lies inside the web root). */
    private static function defaultStateDir(string $cwd, array $o): string
    {
        [$known] = self::readSettings($cwd, $o);
        $get = static function (string $k) use ($known): string {
            return $known[$k][0] ?? '';
        };
        return FileStore::defaultDir(strlen($get('REDME_SHIELD_SEED')) >= 16 ? $get('REDME_SHIELD_SEED') : $get('REDME_SHIELD_SECRET'));
    }

    /** The account this command runs as, for a message: 'uid 1000 (deploy)'. */
    private static function whoAmI(): string
    {
        if (!function_exists('posix_geteuid')) {
            return 'this user';
        }
        $uid = posix_geteuid();
        $pw = function_exists('posix_getpwuid') ? @posix_getpwuid($uid) : false;
        return 'uid ' . $uid . (is_array($pw) && isset($pw['name']) ? ' (' . $pw['name'] . ')' : '');
    }

    /** The owner of a directory, for a message: 'uid 33 (www-data)'. */
    private static function ownerOf(?int $uid): string
    {
        if ($uid === null) {
            return 'another user';
        }
        $pw = function_exists('posix_getpwuid') ? @posix_getpwuid($uid) : false;
        return 'uid ' . $uid . (is_array($pw) && isset($pw['name']) ? ' (' . $pw['name'] . ')' : '');
    }

    private function tick(array $o, string $cwd): int
    {
        [$known] = self::readSettings($cwd, $o);
        if (strtolower($known['REDME_SHIELD_STORE'][0] ?? '') !== 'memory') {
            $dir = self::stateDir($cwd, $o);
            $in = FileStore::inspect($dir);
            if ($in['state'] !== 'ok') {
                $msg = [
                    'missing' => "the state directory {$dir} does not exist yet: the web server makes it with its first request, as the user PHP runs as. This command does not make it. Nothing to do yet.",
                    'foreign' => "the state directory {$dir} belongs to " . self::ownerOf($in['uid']) . ', and this command runs as ' . self::whoAmI() . '. Run it as the user PHP runs as (for cron: that user\'s crontab).',
                    'hidden' => "the state directory {$dir} lies in a place of " . self::ownerOf($in['uid']) . ' that ' . self::whoAmI() . ' cannot enter. Run this command as the user PHP runs as (for cron: that user\'s crontab).',
                    'loose' => "the state directory {$dir} can be accessed by other users (mode " . sprintf('%04o', $in['mode']) . ', expected 0700).',
                    'notdir' => "{$dir} is not a directory.",
                ][$in['state']];
                $this->say($o['json'] ? (string) json_encode(['skipped' => $in['state'], 'dir' => $dir]) : 'tick: ' . $msg);
                return $in['state'] === 'missing' ? 0 : 1;
            }
        }
        $s = $this->engine($cwd, [], $o);
        $did = $s->tick();
        $gc = $s->store()->gc();
        if ($o['json']) {
            $this->say((string) json_encode($did + ['store' => $gc]));
        } else {
            $this->say('tick: ' . ($s->cloudEnabled ? ($did['busy'] ? 'another process holds the lease' : 'refreshed=' . ($did['refreshed'] ? 'yes' : 'no') . " probes={$did['probes']} events={$did['events']} inventory=" . ($did['sbom'] ? 'sent' : 'no')) : 'not paired (nothing to send)') . " dns={$did['dns']} store: kept={$gc['kept']} removed={$gc['removed']}");
        }
        return 0;
    }

    // ---- crawlers -----------------------------------------------------------------------------------------------------

    private function crawlers(array $o, string $cwd): int
    {
        $sub = $o['rest'][0] ?? 'list';
        if ($sub === 'list') {
            $this->say('Known crawlers (built-in snapshot of ' . Crawlers::snapshot() . '): requests from these published ranges are never refused, quarantined or deceived.');
            foreach (Crawlers::operators() as $op) {
                $this->say(sprintf('  %-16s %5d entries  %s', $op['id'], $op['entries'], $op['url'] ?? '(reverse DNS / registry)'));
            }
            $this->say('');
            $this->say('Switch off: REDME_SHIELD_CRAWLERS=off · leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,…> · newer ranges: `vendor/bin/redme-shield crawlers update`.');
            return 0;
        }
        if ($sub === 'check') {
            $ip = $o['rest'][1] ?? '';
            if (Ip::clean($ip) === '') {
                $this->say('usage: redme-shield crawlers check <ip> [--dns]');
                return 1;
            }
            $s = new Shield(['store' => new MemoryStore(), 'crawlerDns' => $o['dns'] ? true : null, 'crawlersFile' => Shield::env('REDME_SHIELD_CRAWLERS_FILE') ?? '']);
            $id = $o['dns'] ? $s->verifyCrawler($ip) : $s->crawlerOf($ip);
            $this->say(Ip::clean($ip) . ': ' . ($id !== '' ? "known crawler ({$id})" : 'not a known crawler' . ($o['dns'] ? '' : ' by published range (add --dns to try a reverse-then-forward lookup)')));
            return 0;
        }
        if ($sub === 'update') {
            $file = $o['out'] !== '' ? $o['out'] : (Shield::env('REDME_SHIELD_CRAWLERS_FILE') ?? '');
            $target = $file !== '' ? $file : $cwd . '/redme-shield-crawlers.json';
            $this->say('Downloading the published lists (the only command that contacts the operators\' hosts) …');
            $doc = Crawlers::fetchRanges(8000, $this->transport);
            $s = new Shield(['store' => new MemoryStore()]);
            $rep = $s->loadCrawlerRanges($doc, 'refreshed');
            foreach ($doc['failed'] as $id => $why) {
                $rep['kept'][$id] = $why;
            }
            $this->say('  updated: ' . (implode(', ', $rep['updated']) ?: '(none)'));
            foreach ($rep['kept'] as $id => $why) {
                $this->say("  kept the built-in list for {$id}: {$why}");
            }
            if (!$rep['updated']) {
                return 1;
            }
            $ops = [];
            foreach ($rep['updated'] as $id) {
                $ops[$id] = $doc['ops'][$id];
            }
            clearstatcache(true, $target);
            $st = is_link($target) ? null : @stat($target);
            self::writeKeeping($target, json_encode(['format' => 1, 'updated' => $doc['updated'], 'ops' => $ops], JSON_UNESCAPED_SLASHES) . "\n", $st !== false ? $st : null, $st ? ($st['mode'] & 0777) : 0644);
            $this->say("\nWrote {$target}\nPoint the engine at it: REDME_SHIELD_CRAWLERS_FILE={$target}");
            return 0;
        }
        $this->say('usage: redme-shield crawlers list | check <ip> [--dns] | update [--out file]');
        return 1;
    }

    // ---- WordPress ----------------------------------------------------------------------------------------------------

    private function wordpressInstall(array $o, string $cwd): int
    {
        $wp = rtrim($o['rest'][0] ?? $cwd, '/');
        if (!is_file($wp . '/wp-includes/version.php')) {
            throw new \RuntimeException("{$wp} is not a WordPress directory (wp-includes/version.php not found).");
        }
        $content = is_dir($wp . '/wp-content') ? $wp . '/wp-content' : null;
        if ($content === null) {
            throw new \RuntimeException('wp-content not found; set REDME_SHIELD_PATH in wp-config.php and copy php/wordpress/redme-shield.php to your mu-plugins directory by hand.');
        }
        // Nothing is written through a symbolic link: not the directories, not a file that is already there.
        $mu = $content . '/mu-plugins';
        $dest = $mu . '/redme-shield';
        $mkdir = static function (string $d): void {
            clearstatcache(true, $d);
            if (is_link($d)) {
                throw new \RuntimeException("{$d} is a symbolic link; nothing was written there. Install by hand, or replace the link with a directory.");
            }
            if (!is_dir($d) && !@mkdir($d, 0755) && !is_dir($d)) {
                throw new \RuntimeException("cannot create {$d}");
            }
        };
        $put = static function (string $from, string $to): void {
            $bytes = file_get_contents($from);
            if (!is_string($bytes)) {
                throw new \RuntimeException("cannot read {$from}");
            }
            self::writeKeeping($to, $bytes, null, 0644);
        };
        if (is_link($content)) {
            throw new \RuntimeException("{$content} is a symbolic link; nothing was written there. Run this command on the directory it points to.");
        }
        $mkdir($mu);
        $mkdir($dest);
        $engine = dirname(__DIR__);
        $files = ['autoload.php', 'prepend.php', 'data/crawlers.json', 'data/decoys.json', 'data/decoy_paths.php'];
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($engine . '/src', \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $file) {
            $rel = substr((string) $file, strlen($engine) + 1);
            if (substr($rel, -4) === '.php' && strpos($rel, 'Laravel/') === false && strpos($rel, 'Psr15') === false && basename($rel) !== 'Cli.php') {
                $files[] = $rel;
            }
        }
        sort($files);
        foreach ($files as $rel) {
            $dir = $dest;
            foreach (array_slice(explode('/', $rel), 0, -1) as $part) {
                $dir .= '/' . $part;
                $mkdir($dir);
            }
            $put($engine . '/' . $rel, $dest . '/' . $rel);
        }
        $put($engine . '/wordpress/redme-shield.php', $mu . '/redme-shield.php');
        // The engine directory holds library code only; a direct request to it must not list or run anything.
        self::writeKeeping($dest . '/index.php', "<?php\n// Silence is golden.\n", null, 0644);
        $n = count($files);
        $this->say("  ✓ Installed the must-use plugin: {$mu}/redme-shield.php (+ {$n} engine files in mu-plugins/redme-shield/)");
        $this->say('  ✓ WordPress\'s own paths (wp-login.php, wp-admin, wp-json, xmlrpc.php, wp-cron.php, wp-content, wp-includes) and existing files are never decoys.');
        $this->say("  Settings: run `redme-shield init` in {$wp}; it writes the settings file outside the web root and prints the line for wp-config.php.");
        return 0;
    }

    // ---- doctor -------------------------------------------------------------------------------------------------------

    private function doctor(array $o, string $cwd): int
    {
        $rows = [];
        $add = static function (string $level, string $area, string $msg, string $fix = '') use (&$rows): void {
            $rows[] = ['level' => $level, 'area' => $area, 'msg' => $msg, 'fix' => $fix];
        };
        [$known, $file, $config] = self::readSettings($cwd, $o);
        $get = static function (string $k) use ($known): string {
            return $known[$k][0] ?? '';
        };
        $p = self::detectProject($cwd);

        // 1. Runtime & install
        $add(PHP_VERSION_ID >= 70400 ? 'ok' : 'fail', 'runtime', 'PHP ' . PHP_VERSION . ' (' . PHP_SAPI . ', ' . (PHP_INT_SIZE * 8) . '-bit)', PHP_VERSION_ID >= 70400 ? '' : 'PHP 7.4 or newer is required.');
        $add('ok', 'install', 'Engine ' . Shield::SDK_VERSION . ' (' . $p['label'] . '); crawler snapshot ' . Crawlers::snapshot() . ', ' . count(Crawlers::operators()) . ' operators; ' . count(Shield::decoyPaths()) . ' decoy paths');
        $ext = static function (string $n): bool {
            return extension_loaded($n);
        };
        $add($ext('json') && function_exists('hash_hmac') ? 'ok' : 'fail', 'extensions', 'Required: json, hash' . ($ext('json') ? ' — present' : ' — json is missing'));
        $add('info', 'extensions', 'Optional: curl ' . ($ext('curl') ? 'yes' : 'no' . (filter_var(ini_get('allow_url_fopen'), FILTER_VALIDATE_BOOLEAN) ? ' (allow_url_fopen is used for the cloud link)' : '')) . ' · intl ' . (class_exists('\Normalizer') ? 'yes' : 'no (built-in folding for e-mail look-alikes)') . ' · mbstring ' . ($ext('mbstring') ? 'yes' : 'no') . ' · posix ' . ($ext('posix') ? 'yes' : 'no'));
        foreach (self::emailExtensionRows(class_exists('\Normalizer'), function_exists('mb_strtolower')) as $row) {
            $add($row[0], 'extensions', $row[1], $row[2]);
        }
        $opc = function_exists('opcache_get_status') ? @opcache_get_status(false) : false;
        $add('info', 'extensions', 'OPcache on the command line: ' . (is_array($opc) && !empty($opc['opcache_enabled']) ? 'on' : 'off') . '. Enable it for the web server (opcache.enable=1): without it PHP compiles the engine on every request.');

        // 2. Settings file (WordPress, plain PHP)
        if ($config !== '') {
            clearstatcache(true, $config);
            if (!is_file($config)) {
                $add($p['settings'] === '.env' ? 'info' : 'warn', 'settings', "No settings file at {$config}.", 'Run `vendor/bin/redme-shield init` (or `init --offline`), or set REDME_SHIELD_* in the environment.');
            } else {
                $fault = '';
                Shield::readSettingsFile($config, true, $fault);
                $root = (string) ($_SERVER['DOCUMENT_ROOT'] ?? '');
                $inside = ($root !== '' && Runtime::insideRoot($config, $root)) || (is_file($cwd . '/index.php') && Runtime::insideRoot($config, $cwd));
                if ($fault !== '') {
                    $add('fail', 'settings', "The engine ignores {$config}: {$fault}.", 'It must be a regular file that only its owner can write, owned by the PHP user, by root or by the owner of the engine files.');
                } elseif ($inside) {
                    $add('fail', 'settings', "{$config} appears to be inside the web root; the engine ignores a settings file there.", 'Move it one level above the web root and name it with REDME_SHIELD_CONFIG (constant in wp-config.php / index.php, or environment variable).');
                } else {
                    $add('ok', 'settings', "Settings file {$config}: read as data (never executed), not writable by other users. The web server must be told where it is: define('REDME_SHIELD_CONFIG', …) before the engine is loaded, or the REDME_SHIELD_CONFIG environment variable. A variable set in the environment wins over the same name in the file.");
                }
                if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                    $add('info', 'settings', 'doctor is running as root: whether the web server user can read the file was not checked. Run doctor as that user to be sure.');
                }
            }
        }

        // 3. State store
        $storeKind = strtolower($get('REDME_SHIELD_STORE') ?: 'auto');
        $dir = self::stateDir($cwd, $o);
        if ($storeKind === 'memory') {
            $add('warn', 'store', 'REDME_SHIELD_STORE=memory: nothing is kept between requests unless PHP runs as a long-lived server (Laravel Octane, Swoole, RoadRunner, FrankenPHP worker).');
        } else {
            if ($storeKind === 'apcu') {
                $add('warn', 'store', 'REDME_SHIELD_STORE=apcu is not supported: this engine keeps no state in a cache that other sites on the same PHP server can reach. State is kept in files instead.', 'Remove REDME_SHIELD_STORE (files in a private directory are the default).');
            } else {
                $add('info', 'store', 'State is kept in files (the default).');
            }
            if (!function_exists('posix_geteuid')) {
                $add('warn', 'store', 'ext-posix is not loaded: the owner of the state directory and of the file that notes a failed store cannot be checked. Another user of this server could leave such a file and switch quarantine off for a minute at a time; the engine says so in its log (once a day) when it follows one.', 'Install ext-posix, or run PHP under an account of its own with a temporary directory of its own.');
            }
            // Inside the web root the web server could serve what is kept there, so the engine does not use such a directory.
            [$roots, $rootFrom] = self::webRoots($cwd, $p);
            $moved = false;
            $insideRoot = '';
            foreach ($roots as $r) {
                if (Shield::insideRoot($dir, $r)) {
                    $insideRoot = $r;
                    break;
                }
            }
            if ($insideRoot !== '') {
                // Where the engine knows the web root it does not use such a directory: it keeps its state in the default
                // one of the installation instead (and reads nothing from the one that was set).
                $default = self::defaultStateDir($cwd, $o);
                $defaultInside = false;
                foreach ($roots as $r) {
                    $defaultInside = $defaultInside || Shield::insideRoot($default, $r);
                }
                if ($default !== $dir && !$defaultInside && in_array(FileStore::inspect($default)['state'], ['ok', 'missing'], true)) {
                    $add('warn', 'store', "State directory {$dir} lies inside the web root ({$insideRoot}, {$rootFrom}): the web server could serve what is kept in it. The engine does not use it where it knows the web root (the WordPress plugin, prepend.php and the Laravel service provider pass it; pass the documentRoot option from other adapters): it keeps its state in {$default} instead, and reads nothing from {$dir}.", 'Set REDME_SHIELD_STATE_DIR to a directory outside the web root (mode 0700, owned by the PHP user).');
                    $dir = $default; // what follows looks at the directory the engine really uses
                    $moved = true;
                } else {
                    $add('fail', 'store', "State directory {$dir} lies inside the web root ({$insideRoot}, {$rootFrom}): the web server could serve what is kept in it. The engine does not use it where it knows the web root (the WordPress plugin, prepend.php and the Laravel service provider pass it; pass the documentRoot option from other adapters), and the default directory {$default} cannot be used either: QUARANTINE IS OFF.", 'Set REDME_SHIELD_STATE_DIR to a directory outside the web root (mode 0700, owned by the PHP user).');
                }
            } elseif (!$roots) {
                $add('info', 'store', 'Could not tell whether the state directory lies inside the web root: this command line run has no DOCUMENT_ROOT and the project layout does not show where the web root is.', "Check that {$dir} is not under the folder the web server serves; if it is, set REDME_SHIELD_STATE_DIR to a directory outside it.");
            }
            // Looked at, never made: the directory is made by the web server's first request, as the user PHP runs as.
            $in = FileStore::inspect($dir);
            $me = self::whoAmI();
            $add('info', 'store', "This check ran as {$me}. What the web server sees is what the user PHP runs as sees: run it as that user (for example sudo -u www-data vendor/bin/redme-shield doctor) to check exactly that." . (($moved || $get('REDME_SHIELD_STATE_DIR') === '') && strpos($dir, 'storage/framework') === false ? ' The default directory name contains the user id, so another user checks another directory.' : ''));
            if ($in['state'] === 'missing') {
                $add('info', 'store', "State directory {$dir} does not exist yet: the web server makes it with its first request, as the user PHP runs as (mode 0700). This command does not make it.", 'Nothing to do. Run this check again after the first request, as the PHP user.');
            } elseif ($in['state'] === 'notdir') {
                $add('fail', 'store', "{$dir} exists and is not a directory (a symbolic link is not followed). QUARANTINE IS OFF for the web server.", 'Set REDME_SHIELD_STATE_DIR to a directory only the PHP user can access (mode 0700), outside the web root.');
            } elseif ($in['state'] === 'hidden' || $in['state'] === 'foreign') {
                // Another account than the web server's was asked to check: whether the web server can use the directory
                // is not something this account can see. That is a warning, unless the web server itself has said it cannot.
                $owner = self::ownerOf($in['uid']);
                $seen = $in['state'] === 'hidden' ? "lies in a place of {$owner} that {$me}, which runs this check, cannot enter" : "belongs to {$owner}, not to {$me}, which runs this check";
                $web = Shield::webStoreFailure($dir);
                if ($web !== null) {
                    $add('fail', 'store', "State directory {$dir} {$seen}, and the web server could not use it " . max(0, time() - $web['at']) . 's ago' . ($web['why'] !== '' ? " ({$web['why']})" : '') . '. QUARANTINE IS OFF for the web server.', 'Set REDME_SHIELD_STATE_DIR to a private directory the web server user owns (mode 0700, outside the web root).');
                } else {
                    $add('warn', 'store', "State directory {$dir} {$seen}. Whether the web server can use it depends on the user PHP runs as, and this account cannot tell. Nothing was changed.", 'Run this command as the user PHP runs as (for example sudo -u www-data vendor/bin/redme-shield doctor) to see what the web server sees.');
                }
            } elseif ($in['state'] === 'loose') {
                $add('fail', 'store', "State directory {$dir} can be accessed by other users (mode " . sprintf('%04o', $in['mode']) . '). The engine refuses it: QUARANTINE IS OFF.', "chmod 700 {$dir}");
            } else {
                try {
                    $fs = new FileStore($dir, FileStore::DEFAULT_MAX, false);
                    $probe = 'doctor/' . bin2hex(random_bytes(4));
                    $t0 = microtime(true);
                    $fs->set($probe, ['ok' => 1], 60);
                    $back = $fs->get($probe);
                    $fs->delete($probe);
                    $ms = (microtime(true) - $t0) * 1000;
                    $add(is_array($back) ? 'ok' : 'fail', 'store', sprintf('State directory %s: private (0700, owned by this user), write + read + delete in %.2f ms', $dir, $ms), is_array($back) ? '' : 'The directory is not usable; set REDME_SHIELD_STATE_DIR.');
                    if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
                        $add('warn', 'store', 'doctor is running as root, and the directory belongs to root: the web server user will not be able to use it.', 'Run doctor (and `tick`) as the web server user, e.g. sudo -u www-data vendor/bin/redme-shield doctor.');
                    }
                } catch (\Throwable $e) {
                    $add('fail', 'store', "State directory {$dir}: " . $e->getMessage() . '. QUARANTINE IS OFF: requests pass and decoys answer, but a prober is not refused on its next request.', 'Set REDME_SHIELD_STATE_DIR to a directory only the PHP user can access (mode 0700), outside the web root: e.g. mkdir -m 700 /path/outside/webroot/redme-shield-state, owned by the web server user.');
                }
            }
            // What the web server itself last reported (it notes a failure once, logs it once a day and retries after a minute).
            $last = Shield::lastStoreFailure($dir);
            if ($last !== null) {
                $ago = max(0, time() - $last['at']);
                $recent = $ago < 300;
                $add($recent ? 'fail' : 'info', 'store', ($recent ? 'QUARANTINE IS OFF for the web server: it' : 'The web server') . " could not use the state directory {$ago}s ago" . ($last['why'] !== '' ? " ({$last['why']})" : '') . '.', $recent ? 'Set REDME_SHIELD_STATE_DIR to a private directory the web server user owns (mode 0700, outside the web root). stats()[\'storeFault\'] shows the same.' : '');
            }
        }

        // 4. Secrets
        $paired = $get('REDME_SHIELD_KEY_ID') !== '' && $get('REDME_SHIELD_SECRET') !== '';
        if ($file !== null) {
            $loose = DIRECTORY_SEPARATOR === '/' && ($file['mode'] & 0007) !== 0;
            $group = DIRECTORY_SEPARATOR === '/' && ($file['mode'] & 0070) !== 0;
            $holdsSecret = isset($known['REDME_SHIELD_SECRET']) && $known['REDME_SHIELD_SECRET'][1] === $file['rel'];
            $add($loose && $holdsSecret ? 'fail' : ($loose || $group ? 'warn' : 'ok'), 'secrets', "{$file['rel']} permissions " . sprintf('%03o', $file['mode']), $loose ? "chmod 600 {$file['rel']} (or 640 with the web server's group)" : '');
            if (substr($file['path'], -4) !== '.php') {
                $ign = self::ignored($file['path']);
                $add($ign ? 'ok' : 'warn', 'secrets', $ign ? "{$file['rel']} is git-ignored" : "{$file['rel']} is not listed in .gitignore", $ign ? '' : 'Add it to .gitignore.');
                if (is_file($cwd . '/index.php') && $file['rel'] === '.env') {
                    $add('warn', 'secrets', '.env sits next to index.php: if this directory is the web root, the web server may serve the file as text.', 'Move the settings outside the web root (`vendor/bin/redme-shield init --config /path/outside/redme-shield.config.php`).');
                }
            }
        }
        $add('info', 'pairing', $paired ? "Paired (key id from {$known['REDME_SHIELD_KEY_ID'][1]}; secret present, not shown)" : 'Not paired: running as the offline open-source engine (no network calls).');
        if ($get('REDME_SHIELD_KEY_ID') !== '' && preg_match('/^sk_[a-z0-9-]{2,40}_[0-9a-f]{12}$/D', $get('REDME_SHIELD_KEY_ID')) !== 1) {
            $add('warn', 'pairing', 'REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).', 'Re-run `vendor/bin/redme-shield init`.');
        }
        $seedLen = strlen($get('REDME_SHIELD_SEED'));
        if ($seedLen >= 16) {
            $add('ok', 'seed', "Installation seed present (from {$known['REDME_SHIELD_SEED'][1]}; not shown): canaries are recognised by every server that has the same value. Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).");
        } elseif ($paired) {
            $add('info', 'seed', 'No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every server of this key).');
        } else {
            $add('warn', 'seed', $seedLen ? 'REDME_SHIELD_SEED is shorter than 16 characters and is ignored.' : 'No REDME_SHIELD_SEED: a random seed is kept in the state directory (this server only, lost when it is cleared), reading it costs one file read per request, and the name of the default state directory can be computed by other users of this machine.', 'Run `vendor/bin/redme-shield init --offline` (writes a seed) or set REDME_SHIELD_SEED to 32+ random characters, the same on every server.');
        }

        // 5. Mode & switches
        $mode = strtolower($get('REDME_SHIELD_MODE') ?: 'enforce');
        $mirage = strtolower($get('REDME_SHIELD_MIRAGE') ?: 'deceive');
        if (Shield::flag($get('REDME_SHIELD_DISABLED'))) {
            $add('warn', 'mode', 'REDME_SHIELD_DISABLED is set: every request passes through.', 'Unset it to re-enable protection.');
        } else {
            $add('info', 'mode', "mode={$mode}, mirage={$mirage}" . ($mode === 'observe' ? ' — nothing is refused; read stats()[\'observe\'] before switching to enforce.' : ''));
        }
        // Quarantine of IPv6 networks wider than a /64 (see quarantineWiden): said when it is not the default.
        $widen = strtolower($get('REDME_SHIELD_QUARANTINE_WIDEN'));
        if ($widen !== '' && $widen !== '56') {
            if ($widen === '48') {
                $add('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.');
            } elseif ($widen === 'off') {
                $add('info', 'quarantine', 'REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.');
            } else {
                $add('warn', 'quarantine', "REDME_SHIELD_QUARANTINE_WIDEN={$widen} is not one of 48, 56 or off: the engine uses the default (56).", 'Set it to 48, 56 or off, or remove it.');
            }
        }
        $add('info', 'rollback', 'One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through). PHP reads settings on every request: no restart needed (with a cached Laravel config: php artisan config:cache).');
        $add('info', 'real-paths', 'A path the application serves itself is never a decoy: an existing file under the document root, the running script' . ($p['framework'] === 'wordpress' ? ', and WordPress\'s own paths (wp-login.php, wp-admin, wp-json, xmlrpc.php, wp-cron.php, wp-content, wp-includes). A decoy rule from a paired rule server on any other URL is applied only after WordPress has answered 404 for it.' : ($p['framework'] === 'laravel' ? ', and every path with a Laravel route.' : '. Frameworks: REDME_SHIELD_PRESET=wordpress|laravel, or the realPath option.')));

        // 6. Client address trust
        $hops = $get('REDME_SHIELD_TRUST_PROXY_HOPS');
        $proxies = $get('REDME_SHIELD_TRUSTED_PROXIES');
        $hdr = $get('REDME_SHIELD_CLIENT_IP_HEADER');
        $trustOff = in_array(strtolower($get('REDME_SHIELD_TRUST_PROXY')), ['0', 'false', 'off', 'no'], true);
        if ($trustOff) {
            $add('ok', 'client-ip', 'REDME_SHIELD_TRUST_PROXY is off: forwarding headers (X-Forwarded-For and the like) are ignored and the client is the address that connected. That is right when nothing between the visitor and the web server writes the client address; behind a proxy or CDN every visitor would share the address of the proxy.');
            if ($hops !== '' || $proxies !== '' || $hdr !== '') {
                $add('warn', 'client-ip', 'REDME_SHIELD_TRUST_PROXY is off, so REDME_SHIELD_TRUST_PROXY_HOPS, REDME_SHIELD_TRUSTED_PROXIES and REDME_SHIELD_CLIENT_IP_HEADER have no effect.', 'Remove REDME_SHIELD_TRUST_PROXY if a proxy or CDN is in front of the app, or remove the other three.');
            }
        } elseif ($hops !== '' || $proxies !== '' || $hdr !== '') {
            $add('ok', 'client-ip', 'Proxy topology declared (' . implode(', ', array_filter([$hops !== '' ? "hops={$hops}" : '', $proxies !== '' ? 'trusted proxies=' . count(explode(',', $proxies)) : '', $hdr !== '' ? "header={$hdr}" : ''])) . '): forwarded addresses are trusted only from those proxies.');
            if ((int) $hops >= 2) {
                $add('warn', 'client-ip', "REDME_SHIELD_TRUST_PROXY_HOPS={$hops} assumes every request passed all {$hops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).", 'Restrict the origin to your CDN ranges, or declare them in REDME_SHIELD_TRUSTED_PROXIES instead.');
            }
            if ($hdr !== '' && $proxies === '') {
                $add('warn', 'client-ip', "REDME_SHIELD_CLIENT_IP_HEADER={$hdr} is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.", 'Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.');
            }
            if ($hops !== '' && preg_match('/^[1-9]\d?$/D', $hops) !== 1) {
                $add('fail', 'client-ip', 'REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.', 'Set it to the number of proxies in front of the app.');
            }
        } else {
            $add('warn', 'client-ip', 'Proxy topology not declared. Default in effect: REMOTE_ADDR is the client (under nginx + PHP-FPM that is the address that connected to nginx); behind a private-address peer the right-most X-Forwarded-For entry is used; and whenever that address could be a shared proxy or CDN edge, quarantine covers only the forwarded client. On a site that visitors reach directly, whoever changes the X-Forwarded-For header on every request is never held by quarantine.', 'Declare the topology for strict per-address quarantine: visitors connect to the web server directly (no proxy or CDN in front, or only a load balancer or NAT that passes packets on without writing a header) — REDME_SHIELD_TRUST_PROXY=0; one proxy or load balancer on a private address and no CDN — REDME_SHIELD_TRUST_PROXY_HOPS=1; Cloudflare — REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip.');
            if ($get('REDME_SHIELD_ALLOW_IPS') !== '') {
                $add('warn', 'client-ip', 'REDME_SHIELD_ALLOW_IPS is matched only against the socket address or an address attested by your own proxy hops — never against an address a client wrote into a header.');
            }
        }

        // 7. Cloud link, clock, rule signature
        if ($paired && !$o['offline']) {
            // The signed request goes to the address that came with the key: an address from another source (a .env in
            // the project while the key is in the environment) is not used.
            $urlFrom = $known['REDME_SHIELD_URL'][1] ?? '';
            $keyFrom = $known['REDME_SHIELD_SECRET'][1] ?? '';
            $base = rtrim($o['urlExplicit'] ? $o['url'] : ($urlFrom !== '' && $urlFrom === $keyFrom ? $get('REDME_SHIELD_URL') : self::DEFAULT_BASE), '/');
            if (!$o['urlExplicit'] && $urlFrom !== '' && $urlFrom !== $keyFrom) {
                $add('warn', 'cloud', "REDME_SHIELD_URL comes from {$urlFrom} but the key from {$keyFrom}; doctor used " . self::DEFAULT_BASE . ' for this check.', 'Keep the address and the key in the same place, or pass --url.');
            }
            if (!self::okBase($base)) {
                throw new \RuntimeException('The server address must be https:// (http:// only for 127.0.0.1 or localhost), without a user name or password.');
            }
            $ts = (string) time();
            $nonce = bin2hex(random_bytes(16));
            $sig = hash_hmac('sha256', "{$ts}\n{$nonce}\nGET\n/v1/lists\n" . hash('sha256', ''), $get('REDME_SHIELD_SECRET'));
            $t0 = microtime(true);
            $r = ($this->transport)('GET', $base . '/v1/lists', ['x-shield-key' => $get('REDME_SHIELD_KEY_ID'), 'x-shield-ts' => $ts, 'x-shield-nonce' => $nonce, 'x-shield-sig' => $sig, 'user-agent' => 'redme-shield-cli-doctor'], '', 6000, Shield::MAX_RESP_BYTES);
            $ms = (int) round((microtime(true) - $t0) * 1000);
            $st = (int) ($r['status'] ?? 0);
            $srv = isset($r['headers']['date']) ? strtotime($r['headers']['date']) : false;
            if ($srv !== false) {
                $skew = time() - $srv;
                $add(abs($skew) > 120 ? 'fail' : 'ok', 'clock', "Clock differs from the server by {$skew}s", abs($skew) > 120 ? 'Fix NTP on this host: signed requests are rejected when the clock is off.' : '');
            }
            if ($st === 200) {
                $d = json_decode((string) $r['body'], true) ?: [];
                $cnt = static function (string $k) use ($d): int {
                    return isset($d[$k]) && is_array($d[$k]) ? count($d[$k]) : 0;
                };
                $add('ok', 'cloud', "Rule server reachable in {$ms} ms (HTTP 200): {$cnt('ip')} addresses, {$cnt('cidr')} ranges, " . ($cnt('dynamic_decoys') + $cnt('dynamic_prefixes')) . " decoy rules, {$cnt('dynamic_uas')} agent signatures.");
                $rsig = (string) ($r['headers']['x-shield-resp-sig'] ?? '');
                if ($rsig === '') {
                    $add('warn', 'rule-signature', 'The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules. The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set.');
                } else {
                    $good = hash_equals(hash_hmac('sha256', "resp\n{$nonce}\n200\n" . hash('sha256', (string) $r['body']), $get('REDME_SHIELD_SECRET')), $rsig);
                    $add($good ? 'ok' : 'fail', 'rule-signature', $good ? 'Rule update carries a valid response signature.' : 'Rule update carries an INVALID response signature.');
                }
            } elseif ($st === 429) {
                $add('warn', 'cloud', 'Rule server answered 429 (rate limited). This is not an outage: local rules stay enforced and the engine waits.');
            } elseif ($st === 401 || $st === 403) {
                $add('fail', 'cloud', "Rule server rejected the credentials (HTTP {$st}).", 'Check the key pair (or the clock); re-run `vendor/bin/redme-shield init` to re-pair.');
            } elseif ($st === 0) {
                $add('warn', 'cloud', 'Rule server unreachable (' . substr((string) ($r['error'] ?? 'network'), 0, 60) . '). Local rules stay enforced.');
            } else {
                $add('warn', 'cloud', "Rule server answered HTTP {$st} in {$ms} ms. Local rules stay enforced.");
            }
            $add('info', 'background', 'Rule refresh and reports run after the response under PHP-FPM / LiteSpeed (fastcgi_finish_request). Under mod_php or any setup without it, add a cron entry, run as the web server user: * * * * * cd ' . $cwd . ' && vendor/bin/redme-shield tick');
        }

        // 8. Self-test and overhead, on an engine that reads nothing from this project and makes no network call.
        $bench = self::selfTest();
        foreach ($bench['checks'] as $c) {
            $add($c[1] ? 'ok' : 'fail', 'self-test', $c[0]);
        }
        $add('info', 'overhead', sprintf('Decision time for an ordinary request, on this machine (command line, %s): p50 %.1f µs, p99 %.1f µs over %d requests (in-memory state; the file store adds a few file-system calls).', is_array($opc) && !empty($opc['opcache_enabled']) ? 'OPcache on' : 'OPcache off', $bench['p50Us'], $bench['p99Us'], $bench['n']));

        if ($o['json']) {
            $this->say((string) json_encode(['sdk' => 'php/' . Shield::SDK_VERSION, 'rows' => $rows], JSON_UNESCAPED_SLASHES));
        } else {
            $mark = ['ok' => '✓', 'warn' => '!', 'fail' => '✗', 'info' => '·'];
            $this->say('Redme Shield doctor (PHP ' . Shield::SDK_VERSION . ')');
            foreach ($rows as $r) {
                $this->say(sprintf('  %s %-14s %s', $mark[$r['level']], $r['area'], $r['msg']));
                if ($r['fix'] !== '') {
                    $this->say('      -> ' . $r['fix']);
                }
            }
        }
        foreach ($rows as $r) {
            if ($r['level'] === 'fail') {
                return 1;
            }
        }
        return 0;
    }

    /** Functional self-test and timing on a throw-away engine (memory store, no settings from the project, no network). */
    public static function selfTest(int $n = 20000): array
    {
        $s = new Shield(['store' => new MemoryStore(), 'seed' => bin2hex(random_bytes(16)), 'background' => 'off', 'logger' => static function (): void {
        }]);
        $ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
        $server = [];
        for ($i = 0; $i < 512; $i++) {
            $server[] = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => "/api/orders?id={$i}", 'REMOTE_ADDR' => '198.51.' . ($i >> 8) . '.' . ($i & 255), 'HTTP_HOST' => 'app.example.com', 'HTTP_USER_AGENT' => $ua, 'HTTP_COOKIE' => 'sid=abc', 'HTTP_ACCEPT' => 'text/html'];
        }
        for ($i = 0; $i < 2000; $i++) {
            $s->handle($server[$i & 511]);
        }
        $t = [];
        for ($i = 0; $i < $n; $i++) {
            $t0 = hrtime(true);
            $s->handle($server[$i & 511]);
            $t[] = (hrtime(true) - $t0) / 1000;
        }
        sort($t);
        $checks = [];
        $d = $s->decideRequest(['path' => '/.env', 'clientIp' => '203.0.113.10', 'host' => 'app.example.com']);
        $checks[] = ['decoy path answers with a canary', $d !== null && $d->status === 200 && preg_match('/[a-z][a-z0-9]{3}_[0-9a-f]{32}/', $d->body) === 1];
        $checks[] = ['ordinary request passes', $s->decideRequest(['path' => '/api/orders', 'clientIp' => '198.51.100.7']) === null];
        $r = $s->decideRequest(['path' => '/api/orders', 'clientIp' => '203.0.113.10']);
        $checks[] = ['prober is refused afterwards', $r !== null && $r->status === 403];
        $forged = substr($s->mintCanary('198.51.100.8', 'env'), 0, -4) . '0000';
        $checks[] = ['forged canary is ignored', $s->decideRequest(['path' => '/api', 'clientIp' => '198.51.100.8', 'headers' => ['authorization' => "Bearer {$forged}"]]) === null];
        $g = new Shield(['store' => new MemoryStore(), 'seed' => 'doctor-self-test-seed-000', 'background' => 'off', 'preset' => 'wordpress', 'extraDecoys' => ['/wp-login.php' => 'env'], 'logger' => static function (): void {
        }]);
        $checks[] = ['a real application path is never a decoy (WordPress login with a decoy rule on it passes)', $g->decideRequest(['path' => '/wp-login.php', 'clientIp' => '203.0.113.11']) === null && $g->blocked(['ip' => '203.0.113.11']) === false];
        $googlebot = '66.249.66.1';
        $checks[] = ['a known crawler address is let through', $s->decideRequest(['path' => '/.env', 'clientIp' => $googlebot]) === null];
        return ['n' => $n, 'p50Us' => $t[$n >> 1], 'p99Us' => $t[(int) floor($n * 0.99)], 'checks' => $checks];
    }
}
