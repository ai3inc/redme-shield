<?php
// Redme Shield — open-source AI hacking shield (PHP 7.4+, zero dependencies, MIT License).
// Security & Responsible Disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
//
// The same engine as the Node.js, Python and Go ones (same decoys, canaries, quarantine, client-address rules and
// known-crawler table; the shared vectors in tests/ run against all of them). What differs is where state lives:
// PHP forgets everything between requests, so quarantine and the paired lists are kept in a store (small files in a
// private directory; see src/Store).
//
//   composer require ai3inc/redme-shield && vendor/bin/redme-shield init
//
//   require __DIR__ . '/vendor/ai3inc/redme-shield/php/prepend.php';   // plain PHP, WordPress (wp-config.php)
//
// Connect Redme Shield Pro / Ultra (https://redme.ai/app?tab=shield):
//
//   REDME_SHIELD_URL=https://redme.ai
//   REDME_SHIELD_KEY_ID=sk_...
//   REDME_SHIELD_SECRET=shs_...

namespace RedmeShield;

use RedmeShield\Store\FileStore;
use RedmeShield\Store\MemoryStore;
use RedmeShield\Store\StoreInterface;

// One class in one file on purpose: PHP loads the engine anew for every request, and each extra file costs time.
final class Shield
{
    /** Wire-compatible family tag sent in payloads. */
    public const VERSION = '6-oss';
    /** Which engine this is: 'oss' (MIT open-source package). */
    public const EDITION = 'oss';
    /** The exact release, reported in the User-Agent so a paired console can flag outdated installs. */
    public const SDK_VERSION = '7.4.1';

    // A planted canary: a value the operator stores where no honest client reads it (a made-up admin row, an unused
    // entry of a secret store). It is a canary followed by its own name in hex, so every server that shares the seed
    // can say which one came back, without a table (the name is not readable in it).
    public const PLANTED_KINDS = ['key' => 'k', 'bearer' => 'b', 'session' => 's', 'reset' => 'r'];
    private const PLANTED_LABEL_RX = '/^[a-z0-9][a-z0-9_.-]{0,23}$/D';
    public const LEGACY_KINDS = ['git' => 'git_config', 'aws' => 'aws_credentials', 'backup' => 'env', 'actuator' => 'actuator_env'];
    public const NOTICE_PREFIX = ['env' => '# ', 'aws_credentials' => '# ', 'php' => '// ', 'sql' => '-- '];
    // Default User-Agent strings of public scanning tools. Observed and reported by default; refusing is opt-in.
    // Paths nobody who uses an application asks for, besides the exact ones in the table above: a copy of a secret file under
    // another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata address.
    // A request a browser assembled is left to the application (an image link on any page can make a browser ask), and so are the
    // pages of a file browser or a code host, which show such files on purpose, and a published template (.env.example).
    private const NEVER_SHOWN_RX = '~^/_next/data/[^/]+/(?:[^/.][^/]*/)*[^/.][^/]*\.json$|^/(?:[^/]+/){0,3}(?:api/contents|files|edit|tree|lab|view|notebooks|raw|download|dav|webdav|vscode-remote-resource)/|^/[^/]+/[^/]+/(?:-/)?(?:raw|blob|src|browse|edit|tree|commits?)/|/-/(?:raw|blob|blame|edit|tree|commits?)/|/repos/[^/]+/[^/]+/(?:raw|media|contents|archive)/|/(?:contents|repository/files)/|/v[0-9]+/objects?/|/\.env\.(?:example|sample|dist|template)(?:;[^/]*|(?:%20|[ \t])*)$|/\.env[a-z0-9_.-]*\.(?:[cm]?[jt]s|html?|md)(?:;[^/]*|(?:%20|[ \t])*)$~D';
    private const NEVER_FILES = [
        ['env', '~/\.env(?:[0-9]+|[._-][a-z0-9_.-]*)?\~?(?:;[^/]*|(?:%20|[ \t])*)$|^/\.env/+$~D'],
        ['git_config', '~/\.git/?$|/\.git/(?:config|index|logs|commit_editmsg|orig_head|description|hooks)(?:/|$)|^/\.git/(?:head|objects|packed-refs|fetch_head|refs)(?:/|$)~D'],
        ['ssh', '~/\.ssh/|/id_(?:rsa|dsa|ecdsa|ed25519)$~D'],
        ['aws_credentials', '~/\.aws/~D'],
        ['kube', '~/\.kube/~D'],
        ['docker', '~/\.docker/~D'],
        ['svn', '~/\.(?:svn|hg)/~D'],
        ['npmrc', '~/\.npmrc$~D'],
        ['htpasswd', '~/\.htpasswd$~D'],
        ['php', '~/wp-config\.php(?:[._-](?:bak|backup|old|orig|save|swp|txt|new|tmp|copy|dist|[0-9]+))?\~?$~D'],
        ['sql', '~^/(?:(?:backups?|sql|db|database|dumps?|old|tmp|www|public|admin|data|\.\.)/)?(?:backup|database|db|dump)\.sql(?:\.(?:gz|zip|bz2|xz|tgz|tar|7z|rar|old|bak))?$~D'],
        ['sftp', '~/(?:\.vscode/sftp|sftp-config)\.json$~D'],
        ['env', '~/\.(?:pgpass|netrc|git-credentials|bash_history)$|/\.gnupg/~D'],
        // key files of cloud and AI tools
        ['env', '~/\.config/gcloud/|/application_default_credentials\.json$|/\.composer/auth\.json$|/\.(?:s3cfg|boto)$|/\.env[0-9]{1,2}$|/\.claude/\.credentials\.json$|/\.codex/auth\.json$|^/(?:gcp|gcloud|google|aws|azure|firebase|vertex(?:-?ai)?|gemini|openai|anthropic)[-_](?:cloud[-_])?(?:credentials?|service[-_]?account|adminsdk)(?:[-_]key)?\.json$~D'],
    ];
    private const NEVER_ANYWHERE_RX = '~^/etc/(?:passwd|shadow)-?$|^/proc/(?:self/|[0-9]+/(?:environ|cmdline|maps)$)|^/(?:c:/)?(?:windows/)?(?:win|boot)\.ini$|^/run/secrets/|(?:169\.254\.169\.254|metadata\.google\.internal)/(?:latest|computemetadata|metadata|opc|openstack)(?:/|$)~D';
    // An expression that breaks out of a query, or that a template or a logger would run. Whole ones only: a search for `credit union select 10,000` is ordinary.
    private const NEVER_PAYLOAD_RX = '~(?:\'|%27)(?:%20|\+|[ \t])*(?:or|and)(?:%20|\+|[ \t])*(?:\'|%27)[0-9]+(?:\'|%27)(?:%20|\+|[ \t])*(?:=|%3d)(?:%20|\+|[ \t])*(?:\'|%27)[0-9]+(?:$|/|(?:%20|\+|[ \t]){0,4}(?:--|#|%23))|(?:\'|%27)(?:%20|\+|[ \t])*(?:or|and)(?:%20|\+|[ \t])+[0-9]+(?:%20|\+|[ \t])*(?:=|%3d)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:--|#|%23)|(?:[0-9]|(?:\'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}union(?:%20|\+|[ \t])+(?:all(?:%20|\+|[ \t])+)?select(?:%20|\+|[ \t])+(?:null(?:(?:,|%2c)|-)|@@|[0-9]{1,2}(?:,|%2c)[0-9]{1,2}(?:[^0-9]|$)|(?:group_concat|concat|version|database|load_file)(?:\(|%28))|(?:;|%3b|(?:\'|%27)|(?:\)|%29)|\|\||%7c%7c)(?:%20|\+|[ \t])*(?:(?:select|and|or)(?:%20|\+|[ \t])+)?pg_sleep(?:%20|\+|[ \t])*(?:\(|%28)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\)|%29)(?:%20|\+|[ \t])*(?:--|#|%23)|(?:;|%3b|(?:[0-9]|(?:\'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}(?:and|or)(?:%20|\+|[ \t]){1,4})benchmark(?:%20|\+|[ \t])*(?:\(|%28)(?:%20|\+|[ \t])*[0-9]{6,}(?:%20|\+|[ \t])*(?:,|%2c)(?:%20|\+|[ \t])*(?:md5|sha1|sha2|encode|rand|now|user|version)(?:\(|%28)|(?:;|%3b|(?:[0-9]|(?:\'|%27)|(?:\)|%29))(?:%20|\+|[ \t]){1,4}(?:and|or)(?:%20|\+|[ \t]){1,4})(?:extractvalue|updatexml)(?:%20|\+|[ \t])*(?:\(|%28)[a-z0-9@ ]{0,20}(?:,|%2c)(?:%20|\+|[ \t])*(?:group_)?concat(?:\(|%28)|(?:;|%3b|(?:\'|%27)|(?:\)|%29))(?:%20|\+|[ \t])*waitfor(?:%20|\+|[ \t])+delay(?:%20|\+|[ \t])+(?:\'|%27)(?:[0-9:.]|%3a)+(?:\'|%27)(?:%20|\+|[ \t])*(?:--|#|%23)|(?:\{\{|%7b%7b)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\*|%2a)(?:%20|\+|[ \t])*[0-9]+(?:%20|\+|[ \t])*(?:\}\}|%7d%7d)|(?:\$|%24)(?:\{|%7b)(?:%20|\+|[ \t])*jndi(?::|%3a)(?:ldaps?|rmi|dns|iiop|corba|nds|nis|https?)(?::|%3a)~D';
    // A path without one of these characters, or one of these words, holds none of them.
    private const NEVER_SIGN_RX = '~[ \t\'%+({]~';
    private const NEVER_WORD_RX = '~\'|%27|union|pg_sleep|benchmark|extractvalue|updatexml|waitfor|\{\{|%7b%7b|jndi~';
    // `..` twice in a row on the way to a file of the system: wrong wherever in the application it starts.
    private const NEVER_TWICE_RX = '~(?:\.\.(?:[/\\\\]|%2f|%5c)){2}~D';
    private const NEVER_SYSTEM_RX = '~(?:[/\\\\]|%2f|%5c)(?:etc(?:[/\\\\]|%2f|%5c)(?:passwd|shadow)-?$|proc(?:[/\\\\]|%2f|%5c)self(?:[/\\\\]|%2f|%5c)|(?:win|boot)\.ini$)~D';
    // What a path that leads above the web root is after. Without one of these it is a wrong link (`/../img/a.png`), which some
    // HTTP clients send as it stands.
    private const NEVER_CLIMB_RX = '~\.\.(?:\\\\|%2f|%5c)|/etc/(?:passwd|shadow|group|hosts|hostname|issue|crontab)-?$|/etc/(?:nginx|apache2|ssh|mysql)/|/proc/(?:self/|(?:version|cpuinfo|[0-9]+/(?:environ|cmdline|maps))$)|/run/secrets/|(?:win|boot)\.ini$~D';
    // Link previews and search engines fetch whatever address somebody posted.
    private const NEVER_PREVIEW_RX = '~facebookexternalhit|slackbot|slack-imgproxy|kakaotalk-scrap|telegrambot|twitterbot|discordbot|linkedinbot|whatsapp|googlebot|bingbot|yeti/|naverbot|daum|applebot~i';
    public const SCANNER_UA_RX = '/feroxbuster|gobuster|wpscan|whatweb|fuzz faster u fool|nikto|sqlmap|nuclei|dirbuster|wfuzz|masscan|zgrab|nmap scripting engine|\(\) \{ :;/i';
    public const HEADLESS_UA_RX = '/headlesschrome|playwright|puppeteer|selenium|phantomjs|chromedp|cypress|webdriver/i';
    public const SENSITIVE_QKEY_RX = '/(?:^(?:code|state|nonce|sig|signature|auth|authorization|jwt|sid|session|key|apikey|api_key|pwd|passwd)$|token|secret|password|apikey|api_key)/i';
    public const SUBADDRESS_HOSTS = ['outlook.com', 'hotmail.com', 'live.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'fastmail.com', 'yahoo.com', 'naver.com', 'kakao.com', 'daum.net'];

    // Input bounds (identical in every engine).
    public const MAX_PATH = 2048;
    public const MAX_UA = 512;
    public const MAX_AUTH = 4096;
    public const MAX_QUERY = 4096;
    public const MAX_EMAIL = 320;
    public const MAIL_LIST_RETRY_MS = 600000;
    public const MAX_XFF = 1024;
    public const MAX_RESP_BYTES = 4194304;
    public const CANARY_SCAN_BYTES = 65536;
    public const CANARY_MAX_WINDOWS = 32;
    public const CANARY_MAX_CHECKS = 8;
    public const CANARY_MAX_HEADERS = 64;
    public const DNS_SLOTS = 2; // crawler lookups that run at once for one installation
    public const DNS_LEASE_MS = 10000; // how long a lookup slot is held when its worker does not give it back
    public const EVENT_RESERVE = 5; // of the 20 automatic-report tokens: kept for a canary trip
    public const QUARANTINE_WIDE_56_AFTER = 8; // quarantined /64s of one /56 after which the whole /56 is quarantined
    public const QUARANTINE_PER_SUBNET = 64; // quarantined entries of one IPv4 /24 or IPv6 /48 after which the next is not told apart (or, with `quarantineWiden` 48, the /48 is quarantined)
    public const CANARY_MAX_PREFIXES = 256; // places per request where the canary prefix stands without a canary after it
    public const CREDENTIAL_HEADER_RX = '/auth|key|token|secret|passw|credential/';
    // Stands for the nonce when a request was filled with look-alike tokens.
    public const CANARY_STUFFED = '000000000000';
    // A path with a `.` or `..` segment (also with a `;` parameter after it), a doubled slash, a backslash, an encoded
    // slash or dot, or a control character, raw or encoded (lower-cased path).
    public const UNSETTLED_PATH_RX = '#/\.{1,2}(?:;[^/]*)?(?:/|$)|//|\\\\|%2f|%5c|%2e|%(?:[01][0-9a-f]|7f)|[\x00-\x1f\x7f]#D';
    // The version of a rules document goes back to the rule server in a request header.
    public const ETAG_RX = '/^[\x21-\x7e]{1,128}$/D';
    public const CDN_MARKER_HEADERS = ['cf-ray', 'cf-connecting-ip', 'cdn-loop', 'x-amz-cf-id', 'x-vercel-id', 'fastly-client-ip', 'true-client-ip', 'x-azure-fdid', 'x-akamai-edgescape'];

    // Server-pushed rules are refused when they are generic enough to match ordinary traffic.
    public const BENIGN_UAS = [
        'mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36 edg/131.0.0.0',
        'mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/605.1.15 (khtml, like gecko) version/18.1 safari/605.1.15',
        'mozilla/5.0 (x11; linux x86_64; rv:133.0) gecko/20100101 firefox/133.0',
        'mozilla/5.0 (iphone; cpu iphone os 18_1 like mac os x) applewebkit/605.1.15 (khtml, like gecko) version/18.1 mobile/15e148 safari/604.1',
        'mozilla/5.0 (linux; android 14; sm-s928n) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 mobile safari/537.36 samsungbrowser/27.0',
        'mozilla/5.0 (compatible; googlebot/2.1; +http://www.google.com/bot.html)',
        'mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)',
        'mozilla/5.0 (compatible; yeti/1.1; +https://naver.me/spd)',
        'stripe/1.0 (+https://stripe.com/docs/webhooks)',
        'mozilla/5.0+(compatible; uptimerobot/2.0; http://www.uptimerobot.com/)',
        'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)',
        'slackbot-linkexpanding 1.0 (+https://api.slack.com/robots)',
        'kube-probe/1.31', 'elb-healthchecker/2.0', 'googlehc/1.0',
    ];
    public const BENIGN_PATHS = [
        '/', '/index.html', '/favicon.ico', '/robots.txt', '/sitemap.xml', '/manifest.json', '/api/', '/static/', '/assets/',
        '/_next/', '/public/', '/images/', '/css/', '/js/', '/health', '/healthz', '/login', '/logout', '/signup', '/auth/',
        '/oauth/', '/webhook', '/webhooks/', '/graphql', '/.well-known/', '/admin/', '/app/', '/docs/', '/v1/', '/v2/',
        // routes most applications have
        '/home', '/about', '/contact', '/pricing', '/blog/', '/search', '/products/', '/product/', '/cart', '/checkout',
        '/orders/', '/account/', '/accounts/', '/profile', '/settings', '/dashboard', '/users/', '/user/', '/register',
        '/password/', '/media/', '/uploads/', '/files/', '/download/', '/img/', '/fonts/', '/dist/', '/build/', '/v3/',
    ];

    /**
     * Paths an application of that kind really serves. A decoy rule (built in, configured or received from a paired
     * rule server) never applies to them: answering a site's own login page with a decoy would lock its users out.
     * This is in addition to the check that a path which exists as a file under the document root is never a decoy.
     */
    public const PRESETS = [
        'wordpress' => ['/wp-login.php', '/wp-admin', '/wp-json', '/xmlrpc.php', '/wp-cron.php', '/wp-content/', '/wp-includes/', '/wp-comments-post.php', '/wp-signup.php', '/wp-activate.php', '/wp-trackback.php', '/wp-links-opml.php', '/wp-mail.php', '/wp-sitemap', '/index.php', '/feed', '/comments/feed', '/robots.txt', '/favicon.ico'],
        'laravel' => ['/index.php', '/up', '/storage/', '/build/', '/livewire/', '/sanctum/', '/broadcasting/', '/robots.txt', '/favicon.ico'],
    ];

    private const FORBIDDEN_HEADERS = ['Cache-Control' => 'private, no-store'];
    /** Member of a /48 document that says some /56 or the /48 itself is held as one (its value: when the last of them ends). */
    private const WIDE_MARK = 'wide';

    /** @var array<string,string>|null */
    private static $decoyPaths = null;
    /** @var array|null */
    private static $decoyKinds = null;

    public $base;
    public $keyId;
    public $disabled;
    public $cloudEnabled;
    public $mode;
    public $mirageMode;
    public $trustProxy;
    public $trustProxyHops;
    public $clientIpHeader;
    public $refreshMs;
    public $timeoutMs;
    public $quarantineTtlMs;
    public $listsMaxStaleMs;
    /** True unless the operator switched it off: a rules document without a valid response signature is refused as a whole (see refreshNow). */
    public $requireSignedLists;
    public $lastError = null;

    private $sec;
    private $ck = null;
    private $pfx = null;
    private $seeded;
    private $trustedProxies = null;
    private $trustPrivatePeers;
    private $tpHasRanges;
    private $explicitProxy;
    private $pathWords;
    private $extraDecoys = [];
    private $allowPaths = [];
    private $allowIps;
    private $isProtected;
    private $onEvent;
    private $quiet;
    private $logger;
    private $testDigest = null;
    private $bypassDigest = null;
    private $forbidden = null;
    private $blockResponse = [];
    private $decoyNotice;
    private $scannerUa;
    private $headlessUa;
    /** @var bool */
    private $neverPaths;
    private $burst;
    private $burstThreshold;
    private $uaScope;
    private $escalate;
    /** '56' (a /56 is quarantined once enough of its /64s are; the default), '48' (a /48 as well) or 'off'. */
    private $widen = '56';
    private $maskIps;
    private $sbomEnabled;
    private $realPath;
    private $realPrefixes = [];
    private $documentRoot = '';
    private $scriptName = '';
    private $basePath = '';
    private $background;
    private $deferRouted = false;
    private $transport;
    private $clock;
    /** Per-process figures (not persisted): requests seen and passed by this instance. */
    private $c = ['requests' => 0, 'passed' => 0];

    public function __construct(array $opts = [])
    {
        self::snapshotEnv(); // the environment as it is now (a long-running server may have changed it)
        $this->clock = isset($opts['clock']) && is_callable($opts['clock']) ? $opts['clock'] : null;
        $this->onEvent = isset($opts['onEvent']) && is_callable($opts['onEvent']) ? $opts['onEvent'] : null;
        $this->logger = isset($opts['logger']) && is_callable($opts['logger']) ? $opts['logger'] : null;
        $this->quiet = self::flag(self::env('REDME_SHIELD_QUIET'));
        $this->base = rtrim((string) ($opts['url'] ?? 'https://redme.ai'), '/');
        $this->keyId = trim((string) ($opts['keyId'] ?? ''));
        $this->sec = trim((string) ($opts['secret'] ?? ''));
        // Emergency switch: REDME_SHIELD_DISABLED=1 turns the middleware into a pass-through (no rules, no network).
        $this->disabled = ($opts['disabled'] ?? null) === true || self::flag(self::env('REDME_SHIELD_DISABLED'));
        $this->cloudEnabled = $this->base !== '' && $this->keyId !== '' && $this->sec !== '' && !$this->disabled;

        // Canary key. With REDME_SHIELD_SEED (or a pairing secret) every worker and every server of the installation
        // derives the same key. Without either, a random seed is created once and kept in the file store, so that a
        // canary handed out by one request is still recognised by the next. The seed is never logged or reported.
        $seed = trim((string) ($opts['seed'] ?? self::env('REDME_SHIELD_SEED') ?? ''));
        $this->seeded = strlen($seed) >= 16;
        $seedIgnored = $seed !== '' && !$this->seeded;
        $keyBase = $this->seeded ? $seed : $this->sec;
        if ($keyBase !== '') {
            $this->ck = hash_hmac('sha256', 'redme-shield/v1/canary', $keyBase, true);
        }
        $this->documentRoot = rtrim((string) ($opts['documentRoot'] ?? ''), '/\\');
        $this->storeOpts = [$opts['store'] ?? null, $opts['storeKind'] ?? null, $opts['stateDir'] ?? null, $opts['stateMax'] ?? null, $keyBase, ($opts['stateCreate'] ?? true) !== false];
        $this->initStore();

        $this->mode = ($opts['mode'] ?? null) === 'observe' ? 'observe' : 'enforce';
        $this->mirageMode = in_array($opts['mirageMode'] ?? null, ['off', 'observe', 'deceive'], true) ? $opts['mirageMode'] : 'deceive';
        // REDME_SHIELD_TRUST_PROXY=0 (also false, off, no): no forwarding header is trusted. For an origin that no HTTP proxy
        // writes a header for, which is reached directly or through a load balancer that only passes packets on.
        $trustOff = in_array(strtolower(trim((string) (self::env('REDME_SHIELD_TRUST_PROXY') ?? ''))), ['0', 'false', 'off', 'no'], true);
        $this->trustProxy = ($opts['trustProxy'] ?? !$trustOff) !== false;
        $hopsRaw = $opts['trustProxyHops'] ?? self::env('REDME_SHIELD_TRUST_PROXY_HOPS');
        $this->trustProxyHops = max(1, min(16, (int) floor(is_numeric($hopsRaw) ? (float) $hopsRaw : 1))) ?: 1;
        $proxies = $opts['trustedProxies'] ?? self::envList(self::env('REDME_SHIELD_TRUSTED_PROXIES'));
        if (is_array($proxies) && count($proxies) > 0) {
            $this->trustedProxies = IpSet::build(array_values(array_filter($proxies, static function ($p) {
                return $p !== 'private' && $p !== 'loopback';
            })));
        }
        $this->trustPrivatePeers = $this->trustedProxies === null || in_array('private', (array) $proxies, true) || in_array('loopback', (array) $proxies, true);
        $this->tpHasRanges = $this->trustedProxies !== null && $this->trustedProxies->size() > 0;
        $this->pathWords = strtolower(trim((string) ($opts['telemetryPaths'] ?? self::env('REDME_SHIELD_TELEMETRY_PATHS') ?? ''))) !== 'shape';
        $this->clientIpHeader = substr(strtolower(trim((string) ($opts['clientIpHeader'] ?? self::env('REDME_SHIELD_CLIENT_IP_HEADER') ?? ''))), 0, 64);
        // "Explicit" = the operator told us the proxy topology. Only then is a forwarded address trusted outright.
        $this->explicitProxy = $this->trustedProxies !== null || $this->clientIpHeader !== '' || ($hopsRaw !== null && trim((string) $hopsRaw) !== '');
        $this->refreshMs = max(10000, (int) ($opts['refreshMs'] ?? 30000) ?: 30000);
        $this->timeoutMs = max(200, min(5000, (int) ($opts['timeoutMs'] ?? 1500) ?: 1500));
        $this->quarantineTtlMs = max(10000, min(86400000, (int) ($opts['quarantineTtlMs'] ?? 1800000) ?: 1800000));
        $stale = $opts['listsMaxStaleMs'] ?? self::env('REDME_SHIELD_LISTS_MAX_STALE_MS');
        $this->listsMaxStaleMs = $stale === null || $stale === '' ? 86400000 : max(0, is_numeric($stale) ? (int) $stale : 0);
        // Rules documents must be signed unless the operator switched that off (requireSignedLists: false, or
        // REDME_SHIELD_REQUIRE_SIGNED_LISTS set to off, 0, false or no).
        $this->requireSignedLists = ($opts['requireSignedLists'] ?? null) !== false && !in_array(strtolower(trim((string) (self::env('REDME_SHIELD_REQUIRE_SIGNED_LISTS') ?? ''))), ['off', '0', 'false', 'no'], true);
        foreach ((array) ($opts['extraDecoys'] ?? []) as $k => $v) {
            $k = (string) $k;
            if ($k !== '' && $k[0] === '/') {
                $this->extraDecoys[strtolower($k)] = (string) $v;
            }
        }
        foreach ((array) ($opts['allowPaths'] ?? self::envList(self::env('REDME_SHIELD_ALLOW_PATHS'))) as $p) {
            if (is_string($p) && $p !== '' && $p[0] === '/' && count($this->allowPaths) < 64) {
                $this->allowPaths[] = strtolower($p);
            }
        }
        $allow = $opts['allowIps'] ?? self::envList(self::env('REDME_SHIELD_ALLOW_IPS'));
        $this->allowIps = is_array($allow) && $allow ? IpSet::build($allow) : null;
        $this->isProtected = isset($opts['isProtected']) && is_callable($opts['isProtected']) ? $opts['isProtected'] : null;
        $tt = (string) ($opts['testToken'] ?? self::env('REDME_SHIELD_TEST_TOKEN') ?? '');
        $this->testDigest = strlen($tt) >= 16 ? hash('sha256', $tt, true) : null;
        $bt = trim((string) ($opts['bypassToken'] ?? self::env('REDME_SHIELD_BYPASS_TOKEN') ?? ''));
        $this->bypassDigest = strlen($bt) >= 16 ? hash('sha256', $bt, true) : null;
        $rawSbom = strtolower(trim((string) (self::env('REDME_SHIELD_SBOM') ?? '1')));
        $this->sbomEnabled = !in_array($rawSbom, ['0', 'false', 'off', 'no'], true);

        $this->blockResponse = isset($opts['blockResponse']) && is_array($opts['blockResponse']) ? $opts['blockResponse'] : [];
        $this->decoyNotice = trim(substr((string) preg_replace('/[^\x20-\x7e]/', ' ', (string) ($opts['decoyNotice'] ?? self::env('REDME_SHIELD_DECOY_NOTICE') ?? '')), 0, 200));
        $pick = static function ($v, string $env, array $allowed, string $dflt): string {
            $x = strtolower(trim((string) ($v ?? self::env($env) ?? '')));
            return in_array($x, $allowed, true) ? $x : $dflt;
        };
        $this->scannerUa = $pick($opts['scannerUa'] ?? null, 'REDME_SHIELD_SCANNER_UA', ['off', 'observe', 'block'], 'observe');
        $this->headlessUa = $pick($opts['headlessUa'] ?? null, 'REDME_SHIELD_HEADLESS_UA', ['off', 'observe', 'block'], 'observe');
        $this->neverPaths = $pick($opts['neverPaths'] ?? null, 'REDME_SHIELD_NEVER_PATHS', ['off', 'on'], 'on') === 'on';
        $this->burst = $pick($opts['burst'] ?? null, 'REDME_SHIELD_BURST', ['off', 'observe', 'quarantine'], 'observe');
        $this->burstThreshold = max(10, min(100000, (int) ($opts['burstThreshold'] ?? 0) ?: 120));
        $this->uaScope = $pick($opts['quarantineScope'] ?? null, 'REDME_SHIELD_QUARANTINE_SCOPE', ['ip', 'ip+ua'], 'ip') === 'ip+ua';
        $this->escalate = ($opts['quarantineEscalate'] ?? null) === true || self::flag(self::env('REDME_SHIELD_QUARANTINE_ESCALATE'));
        $widenRaw = strtolower(trim((string) ($opts['quarantineWiden'] ?? self::env('REDME_SHIELD_QUARANTINE_WIDEN') ?? '')));
        $this->widen = in_array($widenRaw, ['48', '56', 'off'], true) ? $widenRaw : '56';
        $this->maskIps = ($opts['maskIps'] ?? null) === true || self::flag(self::env('REDME_SHIELD_MASK_IPS'));

        // Paths the application really serves (see PRESETS and isRealPath()).
        $this->realPath = isset($opts['realPath']) && is_callable($opts['realPath']) ? $opts['realPath'] : null;
        $preset = strtolower(trim((string) ($opts['preset'] ?? self::env('REDME_SHIELD_PRESET') ?? '')));
        foreach (array_filter(array_map('trim', explode(',', $preset))) as $name) {
            foreach (self::PRESETS[$name] ?? [] as $p) {
                $this->realPrefixes[] = $p;
            }
        }
        $this->scriptName = strtolower((string) ($opts['scriptName'] ?? ''));
        $base = strtolower(rtrim((string) ($opts['basePath'] ?? ''), '/'));
        $this->basePath = $base !== '' && $base[0] === '/' ? $base : '';
        // Front-controller applications without a router hook (WordPress): see resolveDeferred().
        $this->deferRouted = ($opts['deferRoutedDecoys'] ?? null) === true;
        $bg = strtolower(trim((string) ($opts['background'] ?? self::env('REDME_SHIELD_BACKGROUND') ?? 'auto')));
        $this->background = in_array($bg, ['auto', 'cron', 'off'], true) ? $bg : 'auto';
        $this->transport = isset($opts['transport']) && is_callable($opts['transport']) ? $opts['transport'] : [Http::class, 'request'];

        if (isset($opts['mode']) && $opts['mode'] !== 'observe' && $opts['mode'] !== 'enforce') {
            $this->log('warn', 'bad_mode', 'Unknown mode "' . substr((string) $opts['mode'], 0, 20) . '" (expected "observe" or "enforce"); running in enforce mode.');
        }
        if ($widenRaw !== '' && $this->widen !== $widenRaw) {
            $this->log('warn', 'bad_quarantine_widen', 'Unknown quarantineWiden "' . substr((string) preg_replace('/[^\x20-\x7e]/', ' ', $widenRaw), 0, 20) . '" (expected "48", "56" or "off"); using "56".');
        }
        // Settings that are only safe when the origin cannot be reached except through the declared proxy.
        if ($this->clientIpHeader !== '' && !$this->tpHasRanges) {
            $this->log('warn', 'header_no_ranges', "clientIpHeader={$this->clientIpHeader} is set without proxy ranges in trustedProxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in trustedProxies.");
        }
        if ($this->explicitProxy && $this->trustedProxies === null && $this->trustProxyHops >= 2) {
            $this->log('warn', 'hops_multi', "trustProxyHops={$this->trustProxyHops} assumes every request passed all {$this->trustProxyHops} proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in trustedProxies instead.");
        }
        $this->initCrawlers($opts);
        if ($this->storeUnsupported !== '') {
            $this->log('warn', 'store_unsupported', 'REDME_SHIELD_STORE=' . $this->storeUnsupported . ' is not supported: this engine keeps no state in a cache that other sites on the same PHP server can reach. State is kept in files in a private directory instead. Remove REDME_SHIELD_STORE (files are the default).');
        }
        if (self::$configFault !== '') {
            $this->log('warn', 'config_ignored', 'The settings file was ignored: ' . self::$configFault . '. The engine runs with the settings of the environment and its defaults. Run `redme-shield doctor`.');
        }
        try {
            $unknown = self::unknownSettings();
        } catch (\Throwable $e) {
            $unknown = []; // a notice never keeps an application from starting
        }
        if ($unknown) {
            $this->log('warn', 'setting_unknown', implode(', ', $unknown) . (count($unknown) > 1 ? ' are' : ' is') . ' set, but this engine has no such setting, so it does nothing. Check the spelling, and which edition and version the setting belongs to.');
        }
        if ($seedIgnored) {
            $this->log('warn', 'seed_short', 'REDME_SHIELD_SEED is shorter than 16 characters and was ignored.');
        }
        if ($this->disabled && self::onceADay('disabled')) {
            // A disabled engine keeps no state, so this is noted in a marker file and said once a day, not per request.
            $this->log('warn', 'disabled', 'REDME_SHIELD_DISABLED is set: every request passes through untouched.');
        }
    }

    public static function fromEnv(array $overrides = []): self
    {
        self::snapshotEnv();
        $envMode = strtolower(trim((string) (self::env('REDME_SHIELD_MODE') ?? '')));
        $envMirage = strtolower(trim((string) (self::env('REDME_SHIELD_MIRAGE') ?? '')));
        $o = [
            'url' => self::env('REDME_SHIELD_URL') ?: 'https://redme.ai',
            'keyId' => self::env('REDME_SHIELD_KEY_ID') ?? '',
            'secret' => self::env('REDME_SHIELD_SECRET') ?? '',
        ];
        if ($envMode !== '') {
            $o['mode'] = $envMode;
        }
        if ($envMirage !== '') {
            $o['mirageMode'] = $envMirage;
        }
        return new self($overrides + $o);
    }

    /** Values handed in with Shield::configure(): used for every name the environment does not set. */
    private static $config = [];
    /** Why the last settings file was not used ('' when it was, or when none was given). */
    private static $configFault = '';

    /**
     * For hosts where environment variables cannot be set (shared hosting, WordPress): gives the engine its
     * REDME_SHIELD_* settings from an array, or from the settings file `redme-shield init` writes.
     *
     * The file is read as data, never executed: only lines of the form REDME_SHIELD_NAME="value" are taken. It is
     * used only when it is a regular file that nobody but its owner can write, owned by the PHP user, by root or by
     * the owner of the engine's own files; anything else is ignored (the engine then runs with its defaults).
     *
     * A variable set in the environment always wins over the same name given here.
     *
     * @param array|string $source
     */
    public static function configure($source): int
    {
        $pairs = [];
        if (is_array($source)) {
            $pairs = $source;
        } elseif (is_string($source) && $source !== '') {
            $pairs = self::readSettingsFile($source, true, self::$configFault);
        }
        $n = 0;
        foreach ($pairs as $k => $v) {
            if (is_string($k) && preg_match('/^REDME_SHIELD_[A-Z0-9_]+$/D', $k) === 1 && is_scalar($v)) {
                self::$config[$k] = (string) $v;
                $n++;
            }
        }
        return $n;
    }

    /** Called by the adapter when the settings file it was given lies inside the document root and was not read. */
    public function noteConfigRefused(): void
    {
        self::$configFault = 'it lies inside the document root';
        $this->log('warn', 'config_ignored', 'The settings file was ignored: it lies inside the document root. Move it outside (one level above the web root) and point REDME_SHIELD_CONFIG at it. Run `redme-shield doctor`.');
    }

    /** Why the settings file given to configure() was ignored, or ''. */
    public static function configFault(): string
    {
        return self::$configFault;
    }

    /**
     * REDME_SHIELD_* lines of a settings file, as name => value. With $strict, a file somebody else could have
     * written is refused; $fault then says why. Nothing in the file is ever executed.
     */
    public static function readSettingsFile(string $path, bool $strict = false, ?string &$fault = null): array
    {
        $fault = '';
        clearstatcache(true, $path);
        $st = @stat($path);
        if ($st === false || ($st['mode'] & 0170000) !== 0100000) {
            $fault = 'not a readable regular file';
            return [];
        }
        if ($st['size'] > 1048576) {
            $fault = 'larger than 1 MB';
            return [];
        }
        if ($strict && DIRECTORY_SEPARATOR === '/') {
            if (($st['mode'] & 0022) !== 0) {
                $fault = 'writable by other users (mode ' . decoct($st['mode'] & 0777) . ')';
                return [];
            }
            $me = function_exists('posix_geteuid') ? posix_geteuid() : @getmyuid();
            if ($st['uid'] !== 0 && $st['uid'] !== $me && $st['uid'] !== @fileowner(__FILE__)) {
                $fault = 'owned by another user';
                return [];
            }
        }
        $text = @file_get_contents($path);
        if (!is_string($text)) {
            $fault = 'not a readable regular file';
            return [];
        }
        $pairs = [];
        foreach (explode("\n", $text) as $ln) {
            if (strpos($ln, 'REDME_SHIELD_') === false || preg_match('/^\s*(?:export\s+)?(REDME_SHIELD_[A-Z0-9_]+)\s*=\s*(.*?)\s*$/', $ln, $m) !== 1) {
                continue;
            }
            $v = $m[2];
            if (strlen($v) >= 2 && ($v[0] === '"' || $v[0] === "'") && substr($v, -1) === $v[0]) {
                $v = substr($v, 1, -1);
            }
            $pairs[$m[1]] = $v;
        }
        if (!$pairs && preg_match('/^\s*return\s*(?:array\s*\(|\[)/m', $text) === 1) {
            $fault = 'written in the format of an earlier preview (a PHP array); run `redme-shield init` again to rewrite it';
        }
        return $pairs;
    }

    /** A REDME_SHIELD_* name that is none of these does nothing: said once, so that nobody relies on a misspelt setting, or on one of
     * another edition. The names of all engines are here (one .env often serves several), the same in each (tests/test_settings.mjs).
     */
    private const SETTINGS = 'ALLOW_IPS ALLOW_PATHS BACKGROUND BURST BYPASS_TOKEN CACHE CLIENT_IP_HEADER CONFIG CRAWLERS CRAWLERS_EXCLUDE ' .
        'CRAWLERS_FILE CRAWLER_CIDRS CRAWLER_DNS CRAWLER_DOMAINS DECOY_NOTICE DISABLED HEADLESS_UA KEY_ID LISTS_MAX_STALE_MS ' .
        'MASK_IPS MIRAGE MODE NEVER_PATHS PATH POLICY PRESET QUARANTINE_ESCALATE QUARANTINE_SCOPE QUARANTINE_WIDEN QUIET ' .
        'REQUIRE_SIGNED_LISTS SBOM SCANNER_UA SECRET SEED STATE_DIR STATE_MAX STORE TELEMETRY_PATHS TEST_TOKEN TRUSTED_PROXIES ' .
        'TRUST_PROXY TRUST_PROXY_HOPS URL USAGE';

    /** @return string[] */
    private static function unknownSettings(): array
    {
        if (self::$envSeen === null) {
            self::snapshotEnv();
        }
        $out = [];
        foreach (self::$envSeen as $k => $v) {
            if (preg_match('/\A[A-Za-z0-9_]{14,53}\z/', $k) && strpos(' ' . self::SETTINGS . ' ', ' ' . substr($k, 13) . ' ') === false
                && !in_array(strtolower(trim($v)), ['', 'off', '0', 'false', 'no'], true)) {
                $out[] = $k;
            }
        }
        sort($out);
        return array_slice($out, 0, 10);
    }

    /** @var array<string,string>|null REDME_SHIELD_* values found in the environment, collected in one pass */
    private static $envSeen = null;

    private static function snapshotEnv(): void
    {
        $seen = [];
        foreach ([$_SERVER, $_ENV, getenv()] as $src) {
            foreach ($src as $k => $v) {
                if (is_string($k) && isset($k[13]) && $k[0] === 'R' && strncmp($k, 'REDME_SHIELD_', 13) === 0 && is_string($v) && $v !== '') {
                    $seen[$k] = $v;
                }
            }
        }
        self::$envSeen = $seen;
    }

    /** Only REDME_SHIELD_* names are ever read. null when unset or empty. */
    public static function env(string $name): ?string
    {
        if (strncmp($name, 'REDME_SHIELD_', 13) !== 0) {
            return null;
        }
        if (self::$envSeen === null) {
            self::snapshotEnv();
        }
        if (isset(self::$envSeen[$name])) {
            return self::$envSeen[$name]; // the environment wins over a settings file
        }
        return isset(self::$config[$name]) && self::$config[$name] !== '' ? self::$config[$name] : null;
    }

    public static function flag($v): bool
    {
        return in_array(strtolower(trim((string) $v)), ['1', 'true', 'on', 'yes'], true);
    }

    public static function envList($v): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) $v)), static function ($x) {
            return $x !== '';
        }));
    }

    public function nowMs(): float
    {
        return $this->clock ? (float) ($this->clock)() : microtime(true) * 1000.0;
    }

    private function forbidden(): Decision
    {
        if ($this->forbidden === null) {
            $br = $this->blockResponse;
            $st = $br['status'] ?? null;
            $this->forbidden = new Decision(
                is_int($st) && $st >= 400 && $st <= 599 ? $st : 403,
                substr((string) (($br['contentType'] ?? '') ?: 'text/plain; charset=utf-8'), 0, 120),
                substr((string) ($br['body'] ?? 'Forbidden'), 0, 65536),
                self::FORBIDDEN_HEADERS
            );
        }
        return $this->forbidden;
    }

    // ---- e-mail -----------------------------------------------------------------------------------------------------

    /**
     * One spelling per mailbox, so that a blocklist entry matches however the address was typed: Unicode NFKC,
     * look-alike full stops, no white space, lower case; dots around the host removed; `+tag` dropped where the
     * provider ignores it; Gmail's dots dropped and googlemail.com read as gmail.com.
     */
    public static function canonicalEmail($address): string
    {
        $typed = is_scalar($address) ? (string) $address : '';
        $typed = self::cut($typed, self::MAX_EMAIL * 4);
        if (class_exists('\Normalizer', false) || class_exists('\Normalizer')) {
            $n = \Normalizer::normalize($typed, \Normalizer::FORM_KC);
            $text = is_string($n) ? $n : $typed;
        } else {
            $text = self::foldWidth($typed);
        }
        $ws = '[\s\x{00a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]';
        $t = @preg_replace('/^' . $ws . '+|' . $ws . '+$/u', '', $text);
        $text = self::cut(is_string($t) ? $t : trim($text), self::MAX_EMAIL);
        $t = @preg_replace(['/[\x{3002}\x{2027}\x{00b7}\x{30fb}\x{0701}\x{0702}]/u', '/' . $ws . '/u'], ['.', ''], $text);
        $text = is_string($t) ? $t : (string) preg_replace('/\s/', '', $text);
        $text = function_exists('mb_strtolower') ? mb_strtolower($text, 'UTF-8') : strtolower($text);
        $split = strrpos($text, '@');
        if ($split === false) {
            return $text;
        }
        $mailbox = substr($text, 0, $split);
        $host = trim(substr($text, $split + 1), '.');
        $gmail = $host === 'gmail.com' || $host === 'googlemail.com';
        $tag = strpos($mailbox, '+');
        if ($tag !== false && ($gmail || in_array($host, self::SUBADDRESS_HOSTS, true))) {
            $mailbox = substr($mailbox, 0, $tag);
        }
        if ($gmail) {
            $mailbox = str_replace('.', '', $mailbox);
            $host = 'gmail.com';
        }
        return $mailbox . '@' . $host;
    }

    /** SHA-256 of the canonical spelling, as lower-case hex: the form in which addresses appear in a blocklist. */
    public static function emailHash($address): string
    {
        return hash('sha256', self::canonicalEmail($address));
    }

    /** First $n characters (not bytes) of a UTF-8 string. */
    private static function cut(string $s, int $n): string
    {
        if (strlen($s) <= $n) {
            return $s;
        }
        if (function_exists('mb_substr')) {
            return mb_substr($s, 0, $n, 'UTF-8');
        }
        return preg_match('/^.{0,' . $n . '}/us', $s, $m) === 1 ? $m[0] : substr($s, 0, $n);
    }

    /** Without ext-intl: the compatibility forms that matter in an address (full-width ASCII, small and half-width stops, spaces). */
    private static function foldWidth(string $s): string
    {
        $out = @preg_replace_callback('/[\x{ff01}-\x{ff5e}\x{fe52}\x{fe6b}\x{2024}\x{ff61}\x{00a0}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}]/u', static function ($m) {
            $c = $m[0];
            if ($c === "\u{fe52}" || $c === "\u{2024}") {
                return '.';
            }
            if ($c === "\u{fe6b}") {
                return '@';
            }
            if ($c === "\u{ff61}") {
                return "\u{3002}";
            }
            if (strlen($c) === 3 && $c[0] === "\xef") {
                $cp = ((ord($c[0]) & 0x0f) << 12) | ((ord($c[1]) & 0x3f) << 6) | (ord($c[2]) & 0x3f);
                return chr($cp - 0xfee0);
            }
            return ' ';
        }, $s);
        return is_string($out) ? $out : $s;
    }

    public static function ruleIsTooBroad(string $kind, $value): bool
    {
        return Lists::ruleIsTooBroad($kind, $value);
    }

    /**
     * What a path looks like, without what it says. Segments that read like a dictionary word of a URL scheme are
     * kept; anything else (tokens, ids, e-mail addresses, file names, non-ASCII text) is replaced with `~<length>`.
     */
    public static function shapePath($path, bool $words = true): string
    {
        $p = is_string($path) && $path !== '' ? $path : '/';
        $segs = explode('/', self::cut($p, 512));
        $out = [];
        foreach ($segs as $k => $seg) {
            if ($k >= 12) {
                break;
            }
            if ($seg === '') {
                $out[] = '';
                continue;
            }
            $digits = preg_match_all('/[0-9]/', $seg);
            // Length as the other engines count it (UTF-16 code units).
            $len = strlen($seg);
            if (preg_match('/[\x80-\xff]/', $seg) === 1) {
                $len = (int) preg_match_all('/./us', $seg) + (int) preg_match_all('/[\x{10000}-\x{10ffff}]/u', $seg);
            }
            $out[] = $words && $digits <= 3 && preg_match('/^\.?[a-z][a-z0-9._-]{0,23}$/D', $seg) === 1 ? $seg : '~' . $len;
        }
        $s = substr(implode('/', $out), 0, 180);
        return $s !== '' ? $s : '/';
    }

    // ---- canaries ---------------------------------------------------------------------------------------------------

    private function ck(): string
    {
        if ($this->ck === null) {
            $seed = $this->sget('seed/auto');
            if (!is_string($seed) || strlen($seed) < 32) {
                $seed = bin2hex(random_bytes(32));
                $this->sset('seed/auto', $seed, 0);
                if (!$this->disabled) {
                    $this->log('warn', 'no_seed', 'REDME_SHIELD_SEED is not set: a random seed was created and kept in the state directory, so canary tokens are recognised by this server only, and only until that store is cleared. Run `vendor/bin/redme-shield init` (it writes a seed) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same on every server.');
                }
            }
            $this->ck = hash_hmac('sha256', 'redme-shield/v1/canary', $seed, true);
        }
        return $this->ck;
    }

    private function h(string $label): string
    {
        return hash_hmac('sha256', $label, $this->ck());
    }

    /** The installation's 4-character canary prefix. */
    public function prefix(): string
    {
        if ($this->pfx === null) {
            $b = hash_hmac('sha256', 'prefix', $this->ck(), true);
            $az = 'abcdefghijklmnopqrstuvwxyz';
            $an = 'abcdefghijklmnopqrstuvwxyz0123456789';
            $this->pfx = $az[ord($b[0]) % 26] . $an[ord($b[1]) % 36] . $an[ord($b[2]) % 36] . $an[ord($b[3]) % 36];
        }
        return $this->pfx;
    }

    // A canary is `<prefix>_<nonce><mac>`: prefix and MAC key come from the seed, the nonce from the requester and
    // the path (each requester gets its own stable value, and the token says nothing about when it was issued).
    private function token(string $ip, string $path): string
    {
        $nonce = substr($this->h("n|{$ip}|{$path}"), 0, 12);
        if ($ip !== '') {
            $this->sset('is/' . $nonce, $ip, 7 * 86400);
        }
        return $this->prefix() . '_' . $nonce . substr($this->h("m|{$nonce}"), 0, 20);
    }

    public function mintCanary($ip, $kind = 'env'): string
    {
        return $this->token(Ip::clean($ip), substr(strtolower((string) ($kind ?: 'env')), 0, 64));
    }

    /**
     * A canary to plant in your own data: `<prefix>_<nonce><mac><kind and label, masked, in hex>` (an API key gets
     * `sk_` in front). The kind is `key`, `bearer`, `session` or `reset`. The value is derived from the seed and the
     * label alone, so the same label gives the same value on every server and after a restart, and nothing has to be
     * stored for it to be recognised. Throws \InvalidArgumentException on a label that is not 1 to 24 characters of
     * a-z, 0-9, `_`, `.`, `-`, and \RuntimeException on an engine without a seed.
     */
    public function plantCanary($label, $kind = 'key'): string
    {
        $name = is_string($label) ? $label : '';
        $k = is_string($kind) ? (self::PLANTED_KINDS[$kind] ?? '') : '';
        if (preg_match(self::PLANTED_LABEL_RX, $name) !== 1) {
            throw new \InvalidArgumentException('plantCanary: the label must be 1 to 24 characters of a-z, 0-9, "_", "." and "-", starting with a letter or a digit');
        }
        if ($k === '') {
            throw new \InvalidArgumentException('plantCanary: the kind must be one of key, bearer, session, reset');
        }
        if (!$this->seeded && $this->sec === '') {
            // Without a seed (or a pairing secret) the key belongs to this server alone: no other server would know the value.
            throw new \RuntimeException('plantCanary: REDME_SHIELD_SEED is not set, so a planted canary would not be recognised by another server. Set the seed first (`vendor/bin/redme-shield init --offline` writes one).');
        }
        $plain = $k . $name;
        $nonce = substr($this->h("pn|{$plain}"), 0, 12);
        // The name is not readable in the value: it is mixed with bytes only this installation can derive.
        $pad = (string) hex2bin($this->h("px|{$nonce}"));
        return ($k === 'k' ? 'sk_' : '') . $this->prefix() . '_' . $nonce . substr($this->h("mp|{$nonce}"), 0, 20) . bin2hex($plain ^ substr($pad, 0, strlen($plain)));
    }

    /** The label of a planted canary, read from what follows it. '' when that is not the name it was made with. */
    private function plantedLabel(string $nonce, string $rest): string
    {
        if (preg_match('/^(?:[0-9a-f]{2}){2,25}/', $rest, $m) !== 1) {
            return '';
        }
        $raw = (string) hex2bin($m[0]);
        $text = $raw ^ substr((string) hex2bin($this->h("px|{$nonce}")), 0, strlen($raw));
        if (strpos('kbsr', $text[0]) === false || preg_match(self::PLANTED_LABEL_RX, substr($text, 1)) !== 1) {
            return '';
        }
        return hash_equals(substr($this->h("pn|{$text}"), 0, 12), $nonce) ? substr($text, 1) : '';
    }

    // Searched for by position: every `<prefix>_` occurrence (up to the budget, within the first CANARY_SCAN_BYTES)
    // is checked. Returns the nonce of a valid token, or ''. The nonce of a planted canary (see plantCanary) is
    // followed by `t` and, when the label is intact, the label. With $prefixes (a request's budget for places where only
    // the prefix stands) a candidate in the form of a canary costs $budget (each costs keyed hashes) and any other place
    // costs $prefixes (each costs a comparison); without it every place costs $budget.
    private function canaryIn(string $text, int &$budget, ?int &$prefixes = null): string
    {
        $t = strlen($text) > self::CANARY_SCAN_BYTES ? substr($text, 0, self::CANARY_SCAN_BYTES) : $text;
        $pu = $this->prefix() . '_';
        $i = strpos($t, $pu);
        while ($i !== false && $budget > 0) {
            $body = substr($t, $i + 5, 32);
            $shaped = strlen($body) === 32 && preg_match('/^[0-9a-f]{32}$/D', $body) === 1;
            if ($shaped || $prefixes === null) {
                $budget--;
            } elseif (--$prefixes <= 0) {
                break;
            }
            if ($shaped) {
                $nonce = substr($body, 0, 12);
                if (hash_equals(substr($this->h("m|{$nonce}"), 0, 20), substr($body, 12))) {
                    return $nonce;
                }
                if (hash_equals(substr($this->h("mp|{$nonce}"), 0, 20), substr($body, 12))) {
                    return $nonce . 't' . $this->plantedLabel($nonce, substr($t, $i + 37, 50));
                }
            }
            $i = strpos($t, $pu, $i + 5);
        }
        return '';
    }

    public function verifyCanary($text): bool
    {
        $budget = self::CANARY_MAX_WINDOWS;
        return $this->canaryIn((string) $text, $budget) !== '';
    }

    /**
     * True when the request was assembled by a web browser: it carries a marker in the form a browser writes it
     * (Sec-Fetch-Site with one of its four values, Origin as `null` or scheme://host, or Upgrade-Insecure-Requests: 1).
     * A page can make a browser put a value into any header, so a canary or a decoy path in a browser request does not
     * prove who wanted it. Requests from tools carry none of these headers. The first value counts when a header is
     * repeated. `$pageLoad` is false where a page load cannot be the cause: a page cannot make a browser load a page
     * with a credential header of its own choosing (other than Basic, through the address).
     */
    private static function sentByBrowser(array $headers, bool $pageLoad = true): bool
    {
        $ws = " \t\n\r\0\x0B\f";
        $first = static function ($v): string {
            if (is_array($v)) {
                $v = reset($v);
            }
            return is_string($v) ? $v : '';
        };
        $sfs = $first($headers['sec-fetch-site'] ?? null);
        if ($sfs !== '' && in_array(strtolower(trim($sfs, $ws)), ['cross-site', 'same-origin', 'same-site', 'none'], true)) {
            return true;
        }
        $origin = $first($headers['origin'] ?? null);
        if ($origin !== '' && strlen($origin) <= 300 && preg_match('~^(?:null|[a-z][a-z0-9+.-]{0,31}://[^\s/]{1,255})$~Di', trim($origin, $ws)) === 1) {
            return true;
        }
        // Sent by browsers with a page load, also to plain-http sites, where Sec-Fetch-Site is left out.
        return $pageLoad && trim($first($headers['upgrade-insecure-requests'] ?? null), $ws) === '1';
    }

    /**
     * A program that opens what it was sent and has none of the headers above: a mail program, the preview a chat application
     * makes on the phone, the browser inside an app, a browser from before Sec-Fetch-Site. Somebody else's message or page
     * chose the address, so the request proves as little as a browser's. Not taken for one: a tool that goes by its own name,
     * a robot that calls from servers, and a desktop Chrome or Firefox of today without Accept-Language, which the real ones
     * always send. Of the ones that only have a browser's name, the request must also ask for what a browser asks for when it
     * shows a page or an image: scanners take such names from a list. (A desktop Chrome or Firefox that loads a page has the
     * headers above, so without them only an image counts.) Only the first 512 characters of each header are read.
     */
    private static function readerProgram(array $headers): bool
    {
        $first = static function ($v): string {
            if (is_array($v)) {
                $v = reset($v);
            }
            return is_string($v) ? $v : '';
        };
        $ua = strtolower(substr($first($headers['user-agent'] ?? null), 0, 512));
        if ($ua === '') {
            return false;
        }
        foreach (self::READER_WORDS as $w) {
            if (strpos($ua, $w) !== false) {
                return true;
            }
        }
        if (strncmp($ua, 'mozilla/', 8) !== 0 || (strpos($ua, 'applewebkit/') === false && strpos($ua, 'gecko/') === false && strpos($ua, 'trident/') === false)) {
            return false;
        }
        $accept = strtolower(substr($first($headers['accept'] ?? null), 0, 512));
        if (strpos($accept, 'text/html') === false && strpos($accept, 'image/') === false) {
            return false;
        }
        $msie = strpos($ua, 'compatible; msie ') !== false && strpos($ua, 'trident/7.') !== false;
        foreach (self::NOT_READER_WORDS as $w) {
            if (strpos($ua, $w) !== false && !($msie && $w === 'compatible;')) {
                return false;
            }
        }
        if (strpos($ua, 'mobile') !== false || strpos($ua, 'android') !== false) {
            return true;
        }
        foreach (['chrome/', 'firefox/'] as $name) {
            $i = strpos($ua, $name);
            if ($i !== false && strpos($accept, 'text/html') !== false) {
                return false;
            }
            if ($i !== false && preg_match('/\G[0-9]{1,3}/', $ua, $m, 0, $i + strlen($name)) === 1 && (int) $m[0] >= 90) {
                return $first($headers['accept-language'] ?? null) !== '';
            }
        }
        return true;
    }

    /** The request may have been made for somebody who did not choose its address: reported, and nobody is quarantined. */
    private static function chosenByOthers(array $headers): bool
    {
        return self::sentByBrowser($headers) || self::readerProgram($headers);
    }

    private const READER_WORDS = ['ms-office', 'msoffice', 'microsoft office', 'microsoft outlook', 'thunderbird/', 'facebot twitterbot', 'whatsapp/', 'microsoft teams', 'viber', 'cfnetwork/', 'dalvik/', 'okhttp/', '(dart:io)'];
    private const NOT_READER_WORDS = ['bot/', 'bot;', 'bot)', 'bot ', 'crawl', 'spider', 'compatible;', 'headless', 'phantomjs', 'webdriver', 'python', 'curl/', 'zgrab', 'scan'];

    // Where a replayed canary can arrive, and what it proves. Returns null or [nonce, where]:
    //   'credential' — a header a client fills on purpose (Authorization, X-Api-Key, …). Only this quarantines.
    //   'url' | 'referer' | 'header' | 'browser' — a page on another site can make a visitor's browser send those,
    //                  so the caller may be a victim: the request is refused and reported, nobody is quarantined.
    //   'cookie'     — reported and nothing else: a cookie can be planted in a visitor's browser.
    private function findCanary(array $headers, string $query, string $path): ?array
    {
        $pfx = $this->prefix();
        // One budget for the whole request: a request stuffed with look-alike tokens costs a fixed number of checks.
        $budget = self::CANARY_MAX_CHECKS;
        $prefixes = self::CANARY_MAX_PREFIXES;
        $look = function (string $v) use ($pfx, &$budget, &$prefixes): string {
            if (strpos($v, $pfx) === false) {
                return '';
            }
            if (strlen($v) > self::CANARY_SCAN_BYTES) {
                $v = substr($v, 0, self::CANARY_SCAN_BYTES);
            }
            // A value that comes after the budget was spent counts only when it holds a complete look-alike (the
            // prefix, `_` and a body in the form of a canary): a value that merely contains the four characters does not.
            if ($budget <= 0 || $prefixes <= 0) {
                $pu = preg_quote($pfx . '_', '/');
                $whole = preg_match('/' . $pu . '[0-9a-f]{32}/', $v) === 1 || (strpos($v, '%5') !== false && preg_match('/' . $pu . '[0-9a-f]{32}/', str_ireplace('%5f', '_', $v)) === 1);
                return $whole ? self::CANARY_STUFFED : '';
            }
            $hit = $this->canaryIn($v, $budget, $prefixes);
            if ($hit === '' && $budget > 0 && strpos($v, '%5') !== false) {
                $hit = $this->canaryIn(str_ireplace('%5f', '_', $v), $budget, $prefixes);
            }
            // The budget ran out during this value: the request holds eight values in the exact form of this
            // installation's canaries that are none, or its canary prefix hundreds of times. Nothing ordinary looks like
            // that. It counts as a canary, so that filling a request with look-alikes does not hide a real one behind them.
            if ($hit === '' && ($budget <= 0 || $prefixes <= 0)) {
                $hit = self::CANARY_STUFFED;
            }
            return $hit;
        };
        $weak = null;
        $cookie = null;
        $n = 0;
        foreach ($headers as $k => $v) {
            $k = (string) $k;
            // Past the first headers only those that hold a credential are still looked at, so that a real canary
            // cannot be pushed out of sight with a row of other headers. The two budgets above bound the work either way.
            if (++$n > self::CANARY_MAX_HEADERS && preg_match(self::CREDENTIAL_HEADER_RX, $k) !== 1) {
                continue;
            }
            if (!is_string($v)) {
                if (!is_array($v)) {
                    continue;
                }
                $v = implode(', ', array_filter($v, 'is_string'));
            }
            if (strlen($v) < 37) {
                continue;
            }
            $hit = $look($v);
            // An Authorization header can come as several credentials: several lines, or one line divided by commas.
            $parts = ($k === 'authorization' || $k === 'proxy-authorization') && strlen($v) <= 2048 ? array_map('trim', explode(',', $v, 9)) : null;
            if ($hit === '' && $parts !== null) {
                foreach (array_slice($parts, 0, 8) as $part) {
                    if (strncasecmp($part, 'basic ', 6) !== 0) {
                        continue;
                    }
                    $dec = base64_decode(trim(substr($part, 6)), false);
                    if (is_string($dec) && $dec !== '') {
                        $hit = $look($dec);
                    }
                    if ($hit !== '') {
                        break;
                    }
                }
            }
            if ($hit === '') {
                continue;
            }
            if (preg_match(self::CREDENTIAL_HEADER_RX, $k) === 1 && $k !== 'cookie' && $k !== 'set-cookie') {
                // Upgrade-Insecure-Requests counts for a Basic credential only (see sentByBrowser): a header that
                // holds anything besides Basic credentials was not written by a page load.
                $basic = $parts !== null && count($parts) <= 8;
                foreach ($parts ?? [] as $part) {
                    $basic = $basic && strncasecmp($part, 'basic ', 6) === 0;
                }
                return [$hit, self::sentByBrowser($headers, $basic) || ($basic && self::readerProgram($headers)) ? 'browser' : 'credential'];
            }
            if ($k === 'cookie') {
                $cookie = [$hit, 'cookie'];
            } elseif ($weak === null) {
                $weak = [$hit, $k === 'referer' ? 'referer' : 'header'];
            }
        }
        if ($weak !== null) {
            return $weak;
        }
        $hit = $query !== '' ? $look($query) : '';
        if ($hit === '' && $path !== '') {
            $hit = $look($path);
        }
        if ($hit !== '') {
            return [$hit, 'url'];
        }
        return $cookie;
    }

    // ---- quarantine ---------------------------------------------------------------------------------------------------

    /** The 16 packed bytes of an IPv6 address in global unicast space (2000::/3, except Teredo 2001:0::/32); null for any other address. */
    private static function globalBin(string $ip): ?string
    {
        if (strpos($ip, ':') === false) {
            return null;
        }
        $bin = Ip::bin($ip);
        if ($bin === null || strlen($bin) !== 16 || (ord($bin[0]) & 0xe0) !== 0x20 || strncmp($bin, "\x20\x01\x00\x00", 4) === 0) {
            return null;
        }
        return $bin;
    }

    /**
     * The name an address is held under: its /64 (the network address and `/64`) for an IPv6 address in global unicast
     * space (2000::/3, except Teredo 2001:0::/32), because whoever holds one address of a /64 can use any other; the
     * address itself for everything else (IPv4, NAT64, Teredo, other IPv6).
     */
    private static function netKey(string $ip): string
    {
        $bin = self::globalBin($ip);
        return $bin === null ? $ip : Ip::v6text(substr($bin, 0, 8) . str_repeat("\0", 8)) . '/64';
    }

    /**
     * The two wider names a client of global unicast IPv6 space can be held under, [its /56, its /48], written the way
     * the /64 name is (`2001:db8:1:200::/56`, `2001:db8:1::/48`); null for any other address. They are members of the
     * same document as the /64 names of that /48 (see qSlot), so looking for them costs no further read.
     */
    private static function wideNames(string $ip): ?array
    {
        $bin = self::globalBin($ip);
        return $bin === null ? null : [Ip::v6text(substr($bin, 0, 7) . str_repeat("\0", 9)) . '/56', Ip::v6text(substr($bin, 0, 6) . str_repeat("\0", 10)) . '/48'];
    }

    /**
     * [store key of the document, name inside it] for an address: one document per IPv4 /24 (at most 64 addresses of a
     * /24 are held) and one per /48 for the /64s of global unicast IPv6 (at most 64 /64s of a /48 are held, and a
     * /56 or the /48 itself once enough of them are; see quarantineIp); any other IPv6 address has a document of its own.
     */
    private static function qSlot(string $ip): array
    {
        if (strpos($ip, ':') === false) {
            return ['q/' . substr($ip, 0, (int) strrpos($ip, '.') + 1), $ip];
        }
        $net = self::netKey($ip);
        if ($net === $ip) {
            return ['q/' . $ip, $ip];
        }
        $bin = (string) Ip::bin($ip);
        return ['q/' . Ip::v6text(substr($bin, 0, 6) . str_repeat("\0", 10)) . '/48', $net];
    }

    /** The name a scope (a forwarded client, or a User-Agent digest) is held under inside the document of its peer. */
    private static function scopeKey(string $scope): string
    {
        return strncmp($scope, 'ua~', 3) === 0 ? $scope : self::netKey($scope);
    }

    // `scope` narrows the quarantine to one forwarded client behind a shared address (CDN edge, corporate proxy)
    // whenever the proxy topology was not declared, so one probe can never lock out everyone behind that address.
    //
    // An unscoped quarantine of an address in global unicast IPv6 space is kept under its /64. A client that holds more
    // than a /64 can move to the next one, so once 8 /64s of one /56 are held, that /56 is held as one (a /56 entry in
    // the document of its /48), and once 64 /64s of one /48 are held, the /48 is held as one. The /64s that were held
    // run out by themselves; only live entries are counted, and the entries of the wider names are not counted at all.
    private function quarantineIp($rawIp, ?float $ttlMs = null, string $rawScope = ''): bool
    {
        $ip = Ip::clean($rawIp);
        if (Ip::isProtected($ip) || ($this->allowIps !== null && $this->allowIps->has($ip))) {
            return false;
        }
        if ($this->crw['on'] && $this->crawlerOfInternal($ip, false) !== '') {
            return false; // last line of defence: a known crawler is never quarantined
        }
        $scope = $rawScope !== '' ? (strncmp($rawScope, 'ua~', 3) === 0 ? $rawScope : Ip::clean($rawScope)) : '';
        if (($scope === '' || $scope === $ip) && $this->tpHasRanges && $this->trustedProxies->has($ip)) {
            // The header that should name the visitor named only the declared proxies, so the address stands for
            // everything that proxy forwards: quarantining it would refuse all of that in the same form.
            $this->log('warn', 'proxy_not_quarantined', 'The client address resolved for a request is one of the proxies declared in trustedProxies, so no quarantine was set (it would refuse everything that proxy forwards). Check the header your proxy sets for the visitor address (clientIpHeader, or X-Forwarded-For with trustProxyHops).');
            return false;
        }
        $ttl = max(1000, min(86400000, (float) ($ttlMs ?: $this->quarantineTtlMs)));
        if ($this->escalate) {
            // Optional: first offence 2 minutes, second 10 minutes, then the full duration.
            $n = (int) $this->sget('st/' . self::netKey($ip));
            $this->sset('st/' . self::netKey($ip), $n + 1, 86400);
            $ttl = min($ttl, $n === 0 ? 120000 : ($n === 1 ? 600000 : $ttl));
        }
        $now = $this->nowMs();
        $fresh = false;
        if ($scope !== '' && $scope !== $ip) {
            $skey = 'qs/' . self::netKey($ip);
            $member = self::scopeKey($scope);
            $doc = $this->supd($skey, static function ($cur) use ($member, $now, $ttl, &$fresh) {
                $cur = self::prune(is_array($cur) ? $cur : [], $now, 64);
                $fresh = !isset($cur[$member]);
                $cur[$member] = $now + $ttl;
                return $cur;
            }, 86400);
            $this->qMemo[$skey] = is_array($doc) ? $doc : [];
            return $fresh;
        }
        [$key, $member] = self::qSlot($ip);
        $names = self::wideNames($ip);
        $widen = $names === null ? 'off' : $this->widen;
        $prefix = $names === null ? '' : substr((string) Ip::bin($ip), 0, 7); // the /56 of the address, to count its /64s
        $capped = false;
        $held = ''; // the wider name this call stored or renewed an entry under, if any
        $made = false; // …and whether that entry is new
        $doc = $this->supd($key, static function ($cur) use ($member, $names, $widen, $prefix, $now, $ttl, &$fresh, &$capped, &$held, &$made) {
            $capped = false;
            $held = '';
            $made = false;
            // What has expired is dropped before the count is made: the 64 are live quarantines only.
            $cur = self::prune(is_array($cur) ? $cur : [], $now, 0);
            if ($names !== null && isset($cur[self::WIDE_MARK])) {
                // The client is held through a wider entry already: it runs on from now, and no /64 is added under it.
                foreach ([$names[1], $names[0]] as $wide) {
                    if (isset($cur[$wide])) {
                        $cur[$wide] = $now + $ttl;
                        $cur[self::WIDE_MARK] = max((float) $cur[self::WIDE_MARK], $now + $ttl);
                        $fresh = false;
                        $held = $wide;
                        return $cur;
                    }
                }
            }
            $fresh = !isset($cur[$member]);
            if (!$fresh) {
                $cur[$member] = $now + $ttl;
                return $cur;
            }
            $n64 = 0;
            $n56 = 0;
            if ($names !== null) {
                foreach ($cur as $name => $_) {
                    if (substr((string) $name, -3) === '/64') {
                        $n64++;
                        $bin = Ip::v6bin(substr((string) $name, 0, -3));
                        if ($bin !== null && strncmp($bin, $prefix, 7) === 0) {
                            $n56++;
                        }
                    }
                }
            } else {
                $n64 = count($cur);
            }
            if ($widen !== 'off' && $n56 >= self::QUARANTINE_WIDE_56_AFTER) {
                $cur[$names[0]] = $now + $ttl;
                $cur[self::WIDE_MARK] = max((float) ($cur[self::WIDE_MARK] ?? 0), $now + $ttl);
                $held = $names[0];
                $made = true;
                return $cur;
            }
            if ($widen === '48' && $n64 >= self::QUARANTINE_PER_SUBNET) {
                $cur[$names[1]] = $now + $ttl;
                $cur[self::WIDE_MARK] = max((float) ($cur[self::WIDE_MARK] ?? 0), $now + $ttl);
                $held = $names[1];
                $made = true;
                return $cur;
            }
            if ($n64 >= self::QUARANTINE_PER_SUBNET) {
                $capped = true;
                return $cur;
            }
            $cur[$member] = $now + $ttl;
            return $cur;
        }, 86400);
        $this->qMemo[$key] = is_array($doc) ? $doc : [];
        if ($held !== '') {
            $this->noteWide($held, $now + $ttl);
            if ($made) {
                $this->log('warn', 'quarantine_widened', substr($held, -3) === '/56'
                    ? 'A whole IPv6 /56 network is now quarantined: ' . self::QUARANTINE_WIDE_56_AFTER . ' of its /64 networks were quarantined, so one client holding more than a /64 was at work. REDME_SHIELD_QUARANTINE_WIDEN=off keeps quarantine to /64 networks.'
                    : 'A whole IPv6 /48 network is now quarantined: ' . self::QUARANTINE_PER_SUBNET . ' of its /64 networks were quarantined, so one client holding more than a /64 was at work. REDME_SHIELD_QUARANTINE_WIDEN is 48; 56, the default, stops at /56 networks.', 60000);
            }
        }
        return $fresh && !$capped;
    }

    /**
     * Notes a wide entry (a /56 or a /48 held as one) in a small index that stats() reads, because the entries
     * themselves sit inside the documents of their /48 and nothing lists those. The index only has to be about right.
     */
    private function noteWide(string $name, float $expires, bool $lift = false): void
    {
        $now = $this->nowMs();
        $this->supd('meta/wide', static function ($cur) use ($name, $expires, $now, $lift) {
            $cur = self::prune(is_array($cur) ? $cur : [], $now, 4096);
            if ($lift) {
                unset($cur[$name]);
                return $cur ?: null;
            }
            $cur[$name] = $expires;
            return $cur;
        }, 86400);
    }

    /** Drops expired entries; with $cap, also the oldest quarter when the document is full. */
    private static function prune(array $doc, float $now, int $cap): array
    {
        foreach ($doc as $k => $exp) {
            if (!is_numeric($exp) || $exp <= $now) {
                unset($doc[$k]);
            }
        }
        if ($cap > 0 && count($doc) >= $cap) {
            $doc = array_slice($doc, (int) ceil($cap / 4), null, true);
        }
        return $doc;
    }

    private function qDoc(string $key): array
    {
        if (!array_key_exists($key, $this->qMemo)) {
            $d = $this->sget($key);
            $this->qMemo[$key] = is_array($d) ? $d : [];
        }
        return $this->qMemo[$key];
    }

    private function qHit(string $key, string $member): bool
    {
        $exp = $this->qDoc($key)[$member] ?? null;
        return is_numeric($exp) && $exp > $this->nowMs();
    }

    /** True when a document of a /48 still holds a /56 or the /48 itself as one entry (the names end in /56 and /48; those of a /64 in /64). */
    private static function holdsWide(array $doc): bool
    {
        foreach ($doc as $name => $_) {
            $end = substr((string) $name, -3);
            if ($end === '/56' || $end === '/48') {
                return true;
            }
        }
        return false;
    }

    /** True when the /56 or the /48 of an address is held as one: a lookup in the document of its /48, which is already read. */
    private function qWideHit(string $key, string $ip): bool
    {
        $doc = $this->qDoc($key);
        if (!isset($doc[self::WIDE_MARK])) {
            return false; // no /56 or /48 is held as one in this /48 (most requests end here, with nothing computed)
        }
        $names = self::wideNames($ip);
        if ($names === null) {
            return false;
        }
        $now = $this->nowMs();
        foreach ($names as $wide) {
            $exp = $doc[$wide] ?? null;
            if (is_numeric($exp) && $exp > $now) {
                return true;
            }
        }
        return false;
    }

    // Lifts the quarantine of an address, which is that of its /64 where an IPv6 address is held by its /64, and that of
    // the /56 and the /48 it belongs to where those are held as one.
    private function unquarantine(string $ip): void
    {
        [$key, $member] = self::qSlot($ip);
        $names = self::wideNames($ip);
        $lift = [];
        foreach ($names === null ? [$member] : [$member, $names[0], $names[1]] as $name) {
            if (isset($this->qDoc($key)[$name])) {
                $lift[] = $name;
            }
        }
        if ($lift) {
            $doc = $this->supd($key, static function ($cur) use ($lift) {
                if (is_array($cur)) {
                    foreach ($lift as $name) {
                        unset($cur[$name]);
                    }
                    if (!self::holdsWide($cur)) {
                        unset($cur[self::WIDE_MARK]);
                    }
                }
                return $cur ?: null;
            }, 86400);
            $this->qMemo[$key] = is_array($doc) ? $doc : [];
            foreach ($lift as $name) {
                if ($name !== $member) {
                    $this->noteWide($name, 0.0, true);
                }
            }
        }
        $skey = 'qs/' . self::netKey($ip);
        $this->sdel($skey);
        $this->qMemo[$skey] = [];
    }

    // Why (if at all) this address would be refused, regardless of mode: 'quarantine' | 'blocklist' | ''.
    private function ipRule(string $cip, string $scope): string
    {
        $lists = $this->lists();
        if ($cip === '' || Ip::isProtected($cip)) {
            return $lists !== null && $scope !== '' && !Ip::isProtected($scope) && $lists->has($scope) ? 'blocklist' : '';
        }
        [$qkey, $qmember] = self::qSlot($cip);
        if ($this->qHit($qkey, $qmember) || $this->qWideHit($qkey, $cip)) {
            return 'quarantine';
        }
        if ($scope !== '' && $this->qHit('qs/' . self::netKey($cip), self::scopeKey($scope))) {
            return 'quarantine';
        }
        if ($lists === null) {
            return '';
        }
        if ($lists->has($cip)) {
            return 'blocklist';
        }
        if ($scope !== '' && !Ip::isProtected($scope) && $lists->has($scope)) {
            return 'blocklist';
        }
        return '';
    }

    /** For the application: is this address (or e-mail address) quarantined or on the paired blocklist? */
    public function blocked(array $who = []): bool
    {
        if ($this->disabled) {
            return false;
        }
        try {
            if (count($this->qMemo) > 256) {
                $this->qMemo = [];
            }
            $cip = Ip::clean($who['ip'] ?? '');
            $hit = false;
            if ($cip !== '' && !($this->allowIps !== null && $this->allowIps->has($cip))) {
                $scope = (string) ($who['scope'] ?? '');
                $rule = $this->ipRule($cip, $scope !== '' ? (strncmp($scope, 'ua~', 3) === 0 ? $scope : Ip::clean($scope)) : '');
                if ($rule !== '') {
                    $crawler = $this->crw['on'] && $this->mode === 'enforce' ? $this->crawlerOfInternal($cip, true) : '';
                    if ($crawler !== '') {
                        $this->crawlerPass($crawler, $rule, $cip, '');
                    } else {
                        $hit = true;
                    }
                }
            }
            $email = $who['email'] ?? '';
            $lists = $this->lists();
            if (!$hit && $lists !== null && is_string($email) && $email !== '' && strlen($email) <= self::MAX_EMAIL * 4 * 4) {
                if ($lists->hasEmailHash(self::emailHash($email))) {
                    $hit = true;
                } else {
                    $canon = self::canonicalEmail($email);
                    $at = strrpos($canon, '@');
                    $parts = array_slice(explode('.', $at === false ? '' : substr($canon, $at + 1)), -8);
                    for ($i = 0; $i < count($parts) - 1; $i++) {
                        if ($lists->hasDomain(implode('.', array_slice($parts, $i)))) {
                            $hit = true;
                            break;
                        }
                    }
                }
            }
            $this->flush();
            return $this->mode === 'enforce' ? $hit : false;
        } catch (\Throwable $e) {
            return false; // fail open
        }
    }

    // ---- decoys -------------------------------------------------------------------------------------------------------

    /** Request path => decoy kind, for the built-in decoys (data/decoys.json, shared with the other engines). */
    public static function decoyPaths(): array
    {
        if (self::$decoyPaths === null) {
            $map = include __DIR__ . '/../data/decoy_paths.php';
            self::$decoyPaths = is_array($map) ? $map : [];
        }
        return self::$decoyPaths;
    }

    /** @var array|null */
    private static $decoySpec = null;

    /** The decoy table (data/decoys.json, shared with the other engines): `kinds`, `paths` and `world`. */
    private static function decoySpec(): array
    {
        if (self::$decoySpec === null) {
            $doc = json_decode((string) file_get_contents(__DIR__ . '/../data/decoys.json'), true);
            self::$decoySpec = is_array($doc) ? $doc + ['kinds' => [], 'world' => []] : ['kinds' => [], 'world' => []];
        }
        return self::$decoySpec;
    }

    private static function decoyKinds(): array
    {
        if (self::$decoyKinds === null) {
            $kinds = self::decoySpec()['kinds'];
            self::$decoyKinds = is_array($kinds) ? $kinds : [];
        }
        return self::$decoyKinds;
    }

    /** @var array|null */
    private $world = null;

    /**
     * The made-up facts every decoy of this installation agrees on: the name of the database host, its user and
     * database, where the repository lives, who deploys, the branch, and the moment the repository was cloned. They
     * are derived from the seed, so a client that reads several decoys finds the same server behind all of them, on
     * every server and after a restart.
     */
    private function decoyWorld(): array
    {
        if ($this->world === null) {
            $w = ['words' => []];
            foreach (self::decoySpec()['world'] as $i => $list) {
                $w['words'][] = $list[hexdec(substr($this->h("w|{$i}"), 0, 2)) % count($list)];
            }
            $w['t0'] = 1700000000 + (hexdec(substr($this->h('w|t'), 0, 6)) % 34560000);
            $w['commit'] = substr($this->h('h|#git'), 0, 40);
            $this->world = $w;
        }
        return $this->world;
    }

    private function renderDecoy(string $kind, string $ip, string $path): Decision
    {
        $kinds = self::decoyKinds();
        $k = isset($kinds[$kind]) ? $kind : (self::LEGACY_KINDS[$kind] ?? 'env');
        [$contentType, $variants] = $kinds[$k];
        $w = $this->decoyWorld();
        // One form per kind, and one secret per kind and requester: a copy of a file (`/.env.bak` beside `/.env`) reads
        // like the file, and the password of the database is the same wherever a decoy names it.
        $body = $variants[hexdec(substr($this->h("tpl|{$k}"), 0, 2)) % count($variants)];
        // The files of a clone carry its date; any other file was changed later, at a time that is its own.
        $at = strncmp($k, 'git_', 4) === 0 ? $w['t0'] : $w['t0'] + 3600 + (hexdec(substr($this->h("lm|{$path}"), 0, 6)) % 7772400);
        foreach (['{T2}' => "#{$k}2", '{T}' => "#{$k}", '{P}' => '#db', '{G}' => '#git'] as $mark => $slot) {
            if (strpos($body, $mark) !== false) {
                $body = str_replace($mark, $this->token($ip, $slot), $body);
            }
        }
        if (strpos($body, '{') !== false) {
            if (strpos($body, '{B}') !== false) {
                $body = str_replace('{B}', base64_encode($w['words'][5] . ':' . $this->token($ip, "#{$k}")), $body);
            }
            $marks = ['{H}' => $w['commit'], '{TS}' => (string) $w['t0'], '{DT}' => gmdate('Y-m-d H:i:s', $at)];
            foreach ($w['words'] as $i => $word) {
                $marks["{W{$i}}"] = $word;
            }
            foreach ($marks as $mark => $value) {
                if (strpos($body, $mark) !== false) {
                    $body = str_replace($mark, $value, $body);
                }
            }
            // Last, so that nothing in the operator's notice is taken for a placeholder.
            if (strpos($body, '{N}') !== false) {
                $body = str_replace('{N}', $this->decoyNotice !== '' && isset(self::NOTICE_PREFIX[$k]) ? self::NOTICE_PREFIX[$k] . $this->decoyNotice . "\n" : '', $body);
            }
        }
        // Served the way a static file is: a validator made from the body and a modification date (the same on every
        // request and on every server that shares the seed). `private` keeps shared caches and CDNs from storing it.
        return new Decision(200, $contentType, $body, [
            'ETag' => '"' . dechex(strlen($body)) . '-' . substr($this->h("e|{$body}"), 0, 16) . '"',
            'Last-Modified' => gmdate('D, d M Y H:i:s', $at) . ' GMT',
            'Cache-Control' => 'private, no-cache',
            'X-Robots-Tag' => 'noindex, nofollow',
        ]);
    }

    /**
     * True when the application itself serves this path, so no decoy rule may apply to it:
     *  - it is covered by a preset (REDME_SHIELD_PRESET=wordpress / laravel),
     *  - the `realPath` hook says so (framework adapters ask the router),
     *  - it is the script the web server is running, or an existing file under the document root.
     * A hook that throws counts as "real": on doubt, a visitor is never answered with a decoy.
     */
    public function isRealPath(string $pl, string $rawPath = ''): bool
    {
        if ($this->realPrefixes) {
            // An application installed in a sub-directory (/blog/wp-login.php) is recognised there too.
            $bl = strlen($this->basePath);
            $inner = $bl > 0 && strncmp($pl, $this->basePath . '/', $bl + 1) === 0 ? substr($pl, $bl) : '';
            foreach ($this->realPrefixes as $p) {
                if (strncmp($pl, $p, strlen($p)) === 0 || ($inner !== '' && strncmp($inner, $p, strlen($p)) === 0)) {
                    return true;
                }
            }
        }
        if ($this->realPath !== null) {
            try {
                if (($this->realPath)($rawPath !== '' ? $rawPath : $pl) === true) {
                    return true;
                }
            } catch (\Throwable $e) {
                $this->log('warn', 'real_path_hook', 'The realPath hook threw an exception; the path was treated as one the application serves (no decoy).');
                return true;
            }
        }
        if ($this->scriptName !== '' && $pl === $this->scriptName) {
            return true;
        }
        if ($this->documentRoot !== '') {
            $rel = $rawPath !== '' ? $rawPath : $pl;
            if (strlen($rel) <= 1024 && strpos($rel, "\0") === false && strpos($rel, '..') === false) {
                $file = $this->documentRoot . '/' . ltrim($rel, '/');
                if (@is_file($file)) {
                    return true;
                }
            }
        }
        return false;
    }

    // ---- client address -------------------------------------------------------------------------------------------------

    /**
     * Trust boundary for the client address. Returns ['ip' => …, 'scope' => …]:
     *   ip    — the address rules are applied to;
     *   scope — set when `ip` may be a shared intermediary (undeclared proxy/CDN); quarantine then covers only
     *           that forwarded client, and nobody else behind the shared address.
     * $headers: lower-case names.
     */
    public function resolveClient($peerRaw, array $headers = [], $frameworkIp = ''): array
    {
        $peer = Ip::clean($peerRaw);
        if (!$this->trustProxy) {
            return ['ip' => $peer, 'scope' => ''];
        }
        $peerTrusted = ($this->trustedProxies !== null && $this->trustedProxies->has($peer)) || ($this->trustPrivatePeers && ($peer === '' || Ip::isProtected($peer)));
        $xffRaw = $headers['x-forwarded-for'] ?? '';
        if (is_array($xffRaw)) {
            $xffRaw = implode(',', array_filter($xffRaw, 'is_string'));
        }
        $xffRaw = is_string($xffRaw) ? $xffRaw : '';
        if (strlen($xffRaw) > self::MAX_XFF) {
            $xffRaw = substr($xffRaw, -self::MAX_XFF);
        }
        // When the header holds several values (a second header line, or a proxy that appends), the last one is the
        // one the nearest proxy wrote; anything before it came with the request.
        $hdrRaw = $this->clientIpHeader !== '' ? ($headers[$this->clientIpHeader] ?? '') : '';
        if (is_array($hdrRaw)) {
            $hdrRaw = implode(',', array_filter($hdrRaw, 'is_string'));
        }
        $hdrRaw = is_string($hdrRaw) ? $hdrRaw : '';
        if (strlen($hdrRaw) > self::MAX_XFF) {
            $hdrRaw = substr($hdrRaw, -self::MAX_XFF);
        }
        $hdrCut = $hdrRaw !== '' ? strrpos($hdrRaw, ',') : false;
        $hdrIp = $hdrRaw !== '' ? Ip::clean($hdrCut === false ? $hdrRaw : substr($hdrRaw, $hdrCut + 1)) : '';
        if ($hdrIp !== '' && $this->tpHasRanges && $this->trustedProxies->has($hdrIp)) {
            // The last value is one of the operator's own proxies (the header is one every proxy appends to, such as
            // X-Forwarded-For named as the client-address header): the client is the right-most value that is not.
            $hdrIp = $this->clientBeyondProxies($hdrRaw);
            if (!self::$proxyValueSaid) {
                self::$proxyValueSaid = true;
                $this->log('warn', 'header_proxy_value', "{$this->clientIpHeader} ends with an address inside trustedProxies, so the client is taken to be the right-most value in it that is not. If this is X-Forwarded-For, set REDME_SHIELD_CLIENT_IP_HEADER to a header that holds the client address alone (cf-connecting-ip, x-real-ip), or declare the proxies with trustProxyHops / trustedProxies and leave the header unset.");
            }
        }

        if (!$peerTrusted) {
            // Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
            $claimed = $hdrIp;
            if ($claimed === '' && $xffRaw !== '') {
                $i = strrpos($xffRaw, ',');
                $claimed = Ip::clean($i === false ? $xffRaw : substr($xffRaw, $i + 1));
            }
            if ($claimed === '' && $frameworkIp) {
                $claimed = Ip::clean($frameworkIp);
            }
            if ($claimed !== '' && $claimed !== $peer) {
                $this->noteProxy($peer, $claimed);
                // Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
                if (!$this->explicitProxy) {
                    return ['ip' => $peer, 'scope' => $claimed];
                }
            }
            return ['ip' => $peer, 'scope' => ''];
        }
        if ($hdrIp !== '') {
            // With proxy ranges declared, the client header counts only when the hop that handed it to our own
            // (private) infrastructure is inside those ranges. Without ranges, the header is taken from any trusted
            // peer: that is only safe when the proxy overwrites it and the app is reachable through that proxy alone.
            if (!$this->tpHasRanges) {
                return ['ip' => $hdrIp, 'scope' => ''];
            }
            $edge = $peer !== '' && !Ip::isProtected($peer) ? $peer : '';
            for ($rest = $xffRaw, $n = 0; $edge === '' && $rest !== '' && $n < 16; $n++) {
                $i = strrpos($rest, ',');
                $c = Ip::clean($i === false ? $rest : substr($rest, $i + 1));
                $rest = $i === false ? '' : substr($rest, 0, $i);
                if ($c !== '' && !Ip::isProtected($c)) {
                    $edge = $c;
                }
            }
            if ($edge !== '' && $this->trustedProxies->has($edge)) {
                return ['ip' => $hdrIp, 'scope' => ''];
            }
            $this->log('warn', 'header_untrusted_hop', "A request carried {$this->clientIpHeader} but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from trustedProxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.");
        }
        if ($xffRaw === '') {
            $f = $frameworkIp ? Ip::clean($frameworkIp) : '';
            return ['ip' => $f !== '' ? $f : $peer, 'scope' => ''];
        }
        if (!$this->explicitProxy) {
            // Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us;
            // it is the address rules apply to, even when it is private. If another entry precedes it, the right-most
            // address may itself be a CDN edge, so the preceding entry narrows the scope.
            $ip = '';
            $scope = '';
            for ($rest = $xffRaw, $n = 0; $rest !== '' && $n < 32; $n++) {
                $i = strrpos($rest, ',');
                $c = Ip::clean($i === false ? $rest : substr($rest, $i + 1));
                $rest = $i === false ? '' : substr($rest, 0, $i);
                if ($c === '') {
                    continue;
                }
                if ($ip === '') {
                    $ip = $c;
                } else {
                    if ($c !== $ip) {
                        $scope = $c;
                    }
                    break;
                }
            }
            if ($ip === '') {
                return ['ip' => $peer, 'scope' => ''];
            }
            if ($scope !== '') {
                $this->obsChain = true;
                $this->log('info', 'xff_chain', 'X-Forwarded-For shows more than one hop. Until trustedProxies / trustProxyHops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, declare trustedProxies: ["private"]. Run `vendor/bin/redme-shield doctor` for the exact setting.');
                return ['ip' => $ip, 'scope' => $scope];
            }
            $this->observeSingleHop($ip, $headers);
            return ['ip' => $ip, 'scope' => ''];
        }
        $parts = [];
        foreach (explode(',', $xffRaw) as $p) {
            $c = Ip::clean($p);
            if ($c !== '') {
                $parts[] = $c;
            }
        }
        if (!$parts) {
            return ['ip' => $peer, 'scope' => ''];
        }
        if ($this->trustedProxies !== null) {
            $i = count($parts) - 1;
            $hops = 1;
            while ($i > 0 && $hops < 16 && ($this->trustedProxies->has($parts[$i]) || ($this->trustPrivatePeers && Ip::isProtected($parts[$i])))) {
                $i--;
                $hops++;
            }
            return $this->checkResolved($parts[$i]);
        }
        $idx = count($parts) - $this->trustProxyHops;
        if ($idx < 0) {
            $this->log('warn', 'xff_short', "X-Forwarded-For carries fewer entries than trustProxyHops={$this->trustProxyHops}; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.");
            return ['ip' => $peer, 'scope' => ''];
        }
        return $this->checkResolved($parts[$idx]);
    }

    /** @var bool the notice that the client-address header held a declared proxy was given by this process */
    private static $proxyValueSaid = false;

    /** The right-most address in a client-address header that is not inside trustedProxies; '' when there is none or a value is no address. */
    private function clientBeyondProxies(string $raw): string
    {
        for ($rest = $raw, $n = 0; $rest !== '' && $n < 17; $n++) {
            $i = strrpos($rest, ',');
            $c = Ip::clean($i === false ? $rest : substr($rest, $i + 1));
            $rest = $i === false ? '' : substr($rest, 0, $i);
            if ($c === '') {
                return '';
            }
            if (!$this->trustedProxies->has($c)) {
                return $c;
            }
        }
        return '';
    }

    private function checkResolved(string $ip): array
    {
        if (Ip::isProtected($ip)) {
            $this->log('warn', 'client_private', 'The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. trustProxyHops is probably too high, or trustedProxies lists an address that is not a proxy.');
        }
        return ['ip' => $ip, 'scope' => ''];
    }

    // ---- the decision ---------------------------------------------------------------------------------------------------

    private function isTest(array $headers): bool
    {
        if ($this->testDigest === null) {
            return false;
        }
        $got = $headers['x-redme-shield-test'] ?? null;
        if (!is_string($got) || $got === '' || strlen($got) > 256) {
            return false;
        }
        return hash_equals($this->testDigest, hash('sha256', $got, true));
    }

    public static function mintHeadlessBypass(string $secret, ?int $nowSec = null): string
    {
        $s = trim($secret);
        if (strlen($s) < 16) {
            throw new \InvalidArgumentException('bypassToken must be at least 16 characters');
        }
        $ts = (string) ($nowSec ?? time());
        $key = hash('sha256', $s, true);
        $mac = hash_hmac('sha256', 'shield-bypass:' . $ts, $key);
        return 'v1.' . $ts . '.' . $mac;
    }

    private function isBypass(array $headers): bool
    {
        if ($this->bypassDigest === null) {
            return false;
        }
        $got = $headers['x-redme-shield-bypass'] ?? null;
        if (!is_string($got)) {
            return false;
        }
        $got = trim($got);
        if (strlen($got) < 16 || strlen($got) > 256) {
            return false;
        }
        if (strncmp($got, 'v1.', 3) === 0) {
            $parts = explode('.', $got);
            if (count($parts) !== 3 || !preg_match('/^\d{9,12}$/', $parts[1]) || !preg_match('/^[0-9a-f]{64}$/', $parts[2])) {
                return false;
            }
            if (abs(time() - (int) $parts[1]) > 300) {
                return false;
            }
            $want = hash_hmac('sha256', 'shield-bypass:' . $parts[1], $this->bypassDigest);
            return hash_equals($want, $parts[2]);
        }
        return hash_equals($this->bypassDigest, hash('sha256', $got, true));
    }

    // Decides whether a matched rule may act. Protected or allow-listed callers are never blocked or deceived:
    // the hit is counted and reported instead.
    private function mayAct(string $rule, string $ip, string $pl, $req, bool $test): bool
    {
        if ($test) {
            return true;
        }
        // Only the address established by the trust boundary can be allow-listed, never a forwarded claim.
        if ($ip !== '' && $this->allowIps !== null && $this->allowIps->has($ip)) {
            $this->bump('c', 'allowlisted');
            return false;
        }
        // A known crawler (by address — a forwarded claim or a User-Agent never counts) is let through and reported.
        if ($this->crw['on'] && $ip !== '') {
            $crawler = $this->crawlerOfInternal($ip, true);
            if ($crawler !== '') {
                $this->crawlerPass($crawler, $rule, $ip, $pl);
                return false;
            }
        }
        if ($this->isProtected !== null && $req !== null) {
            try {
                $prot = ($this->isProtected)($req) === true;
            } catch (\Throwable $e) {
                // A failing hook protects the caller — and says so, because a hook that always throws would
                // silently switch enforcement off.
                $prot = true;
                $this->log('warn', 'hook_error', 'isProtected threw an exception; the caller was treated as protected (not blocked). Fix the hook: while it throws, matched rules do not act.');
            }
            if ($prot) {
                $this->bump('c', 'protectedHits');
                $this->notify(['type' => 'protected_hit', 'rule' => $rule, 'ip' => $ip, 'path' => self::plainPath(substr($pl, 0, 120))]);
                // A protected caller is a real user: only the shape of the path leaves the process.
                $this->autoEvent('protected_hit', $ip, ['rule' => $rule, 'path' => self::shapePath($pl, false)]);
                return false;
            }
        }
        return true;
    }

    private function count(string $rule, string $pl, array $headers, bool $test, bool $enforced): void
    {
        if ($test) {
            return;
        }
        if ($enforced) {
            $this->bump('byRule', $rule);
            return;
        }
        $this->bump('c', 'wouldBlock');
        $this->bump('would', $rule);
        // Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
        if (!empty($headers['cookie']) || !empty($headers['authorization'])) {
            $this->bump('c', 'likelyLegit');
        }
        if ($rule === 'quarantine') {
            return;
        }
        $this->bump('top', self::plainPath(substr($pl, 0, 80)));
    }

    /**
     * The verdict for one request: null (let it through) or a Decision (answer with it and stop).
     * Keys: method, path (decoded), query, host, clientIp, clientScope, headers (lower-case names), req (handed to the
     * isProtected hook). Never throws.
     */
    /**
     * What a canary that came back leads to (see findCanary for the places). Returns true when the request is one to
     * refuse: the canary stood in a credential header, a URL or another header, and the caller is not exempt.
     */
    private function canaryUsed(array $canary, string $ip, string $qScope, string $pl, string $ua, $req, bool $test): bool
    {
        if ($canary[1] === 'cookie') {
            if (!$test && $this->mayAct('canary', $ip, $pl, $req, $test)) {
                $this->bump('cv', 'canarySeen');
                $this->seen('canary_seen', $ip, $pl, 'cookie');
            }
            return false;
        }
        if (!$this->mayAct('canary', $ip, $pl, $req, $test)) {
            return false;
        }
        if ($test) {
            return true;
        }
        // A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
        $nonce = substr($canary[0], 0, 12);
        $planted = substr($canary[0], 12, 1) === 't' ? 'planted:' . (strlen($canary[0]) > 13 ? substr($canary[0], 13) : '?') : '';
        if ($canary[1] === 'credential') {
            if ($this->quarantineIp($ip, min($this->quarantineTtlMs * 2, 86400000), $qScope)) {
                $this->seen('quarantine', $ip, $pl, 'canary');
            }
            $issued = $planted === '' ? $this->sget('is/' . $nonce) : null;
            $this->seen('canary_trip', $ip, $pl, $planted !== '' ? $planted : (is_string($issued) && $issued !== '' ? 'issued to ' . ($this->maskIps ? 'a requester' : $issued) : 'canary'));
            // `kind: "planted"`: the canary is one the operator planted (its label is in the local event only).
            $this->autoEvent('canary_trip', $ip, ['path' => self::shapePath($pl, $this->pathWords), 'ua' => substr($ua, 0, 160)] + ($planted !== '' ? ['kind' => 'planted'] : []));
        } else {
            // Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
            $this->bump('cv', 'canarySeen');
            $this->seen('canary_seen', $ip, $pl, $planted !== '' ? "{$canary[1]} ({$planted})" : $canary[1]);
        }
        return true;
    }

    /**
     * The headers of a request as the engine reads them (lower-case name, one text per name), from a name => text
     * array or a name => list of texts array (PSR-7 `getHeaders()`, Laravel `headers->all()`), in any letter case.
     * null when it is not an array: "could not be read" is not "has no headers".
     */
    private static function plainHeaders($raw): ?array
    {
        if (!is_array($raw)) {
            return null;
        }
        $out = [];
        $n = 0;
        foreach ($raw as $k => $v) {
            if (++$n > 256) {
                break;
            }
            if (is_array($v)) {
                $v = implode(', ', array_filter($v, 'is_string'));
            }
            if (!is_string($k) || !(is_string($v) || is_int($v))) {
                continue;
            }
            $name = strtolower($k);
            $out[$name] = isset($out[$name]) ? $out[$name] . ', ' . $v : (string) $v;
        }
        return $out;
    }

    /**
     * For the one place the engine cannot look into: a request body. Call it where your application has just refused
     * a credential (a login, a token check): `if ($shield->isDecoyCredential($_POST['password'], $_SERVER)) { ... }`.
     * It answers whether the value holds a canary of this installation (one from a decoy, or one you planted). With
     * the request as second argument, the caller is treated as if the value had arrived in a credential header: a
     * tool's address is quarantined and reported; a request a browser assembled is reported only, because a page on
     * another site can make a visitor's browser submit a form. In the plain form (`['clientIp' => ...]`) nobody is
     * quarantined unless headers were handed in and could be read: without them (none given, an empty set, a form
     * this engine cannot read) the use is reported and that is all. Without a request nothing happens besides the answer.
     * Never throws. `$request` is a `$_SERVER`-style array (pass it as it is), a PSR-7 server request, or
     * `['clientIp' => ..., 'headers' => [...], 'path' => ...]` with headers as name => text or name => list of texts.
     */
    public function isDecoyCredential($value, $request = null): bool
    {
        try {
            if (!is_string($value) || strlen($value) < 37) {
                return false;
            }
            $budget = self::CANARY_MAX_CHECKS;
            $prefixes = self::CANARY_MAX_PREFIXES;
            $hit = $this->canaryIn(strlen($value) > self::MAX_AUTH ? substr($value, 0, self::MAX_AUTH) : $value, $budget, $prefixes);
            if ($hit === '') {
                return false;
            }
            if ($request === null || $this->disabled) {
                return true;
            }
            try {
                $hookReq = $request;
                $received = true; // a $_SERVER array or a PSR-7 request is the request as it was received
                if (is_object($request) && method_exists($request, 'getHeaders') && method_exists($request, 'getServerParams')) {
                    // A PSR-7 server request.
                    $server = $request->getServerParams();
                    $read = self::plainHeaders($request->getHeaders());
                    $who = $this->resolveClient(is_array($server) ? ($server['REMOTE_ADDR'] ?? '') : '', $read ?? []);
                    $raw = method_exists($request, 'getUri') ? (string) $request->getUri()->getPath() : '/';
                } elseif (!is_array($request)) {
                    return true;
                } elseif (isset($request['clientIp']) || array_key_exists('headers', $request)) {
                    $received = false; // the plain form is what the application put together
                    $read = self::plainHeaders($request['headers'] ?? null);
                    $who = ['ip' => $request['clientIp'] ?? '', 'scope' => $request['clientScope'] ?? ''];
                    $raw = (string) ($request['path'] ?? '/');
                    $hookReq = $request['req'] ?? $request;
                } else {
                    $read = self::headersFromServer($request);
                    $who = $this->resolveClient($request['REMOTE_ADDR'] ?? '', $read);
                    $raw = (string) ($request['REQUEST_URI'] ?? '/');
                }
                $headers = $read ?? [];
                $ip = Ip::clean($who['ip']);
                if ($ip === '') {
                    return true;
                }
                $scope = $who['scope'] ? Ip::clean($who['scope']) : '';
                $qIdx = strpos($raw, '?');
                $pl = strtolower(substr($qIdx !== false ? substr($raw, 0, $qIdx) : $raw, 0, self::MAX_PATH));
                $pl = $pl !== '' ? $pl : '/';
                $ua = isset($headers['user-agent']) ? substr($headers['user-agent'], 0, self::MAX_UA) : '';
                $qScope = $scope !== '' ? $scope : ($this->uaScope && $ua !== '' ? 'ua~' . substr($this->h("ua|{$ua}"), 0, 10) : '');
                $test = $this->testDigest !== null && $this->isTest($headers);
                // 'body': in the plain form the headers were not handed in (or could not be read), so nothing says who
                // sent the request. A request as it was received and without a browser's markers was sent by a tool,
                // however few headers it carries.
                $where = !$headers && !$received ? 'body' : (self::sentByBrowser($headers) ? 'browser' : 'credential');
                if ($this->canaryUsed([$hit, $where], $ip, $qScope, $pl, $ua, $hookReq, $test)) {
                    $this->count('canary', $pl, $headers, $test, $this->mode === 'enforce');
                }
                $this->flush();
            } catch (\Throwable $e) {
                $this->lastError = substr($e->getMessage(), 0, 120);
            }
            return true;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /**
     * For your own sign-up handler: does this registration look like a script that is testing the application?
     *
     *     $risk = $shield->signupRisk(['email' => $email, 'name' => $name, 'org' => $org, 'ip' => $ip]);
     *     if ($risk['level'] === 'high') { ... }   // ask for more before the account can do anything
     *
     * It is advice and nothing else: nobody is blocked, nothing is logged, reported or sent, and the request path never
     * calls it. Use `high` to ask for more (a confirmed address, a phone number, a person who looks) and `review` as a
     * note for yourself; refuse a sign-up only if you decide to. Call it once for every sign-up, after you have
     * validated the input and before the account is made, with the address of the client as your application knows it
     * (not a raw X-Forwarded-For).
     *
     * Reasons: `timestamped_mailbox` (the mailbox holds the current Unix time; `high` on its own),
     * `timestamped_mailbox_old` (a time of the last or next 30 days), `counter_echo` (a number of the mailbox stands
     * again in the name or the organisation), `counter_shared` (another mailbox used that number within 24 hours),
     * `test_wording` (a word of security testing, "PrivEsc", or "Victim" with a number), `address_burst` (at least two
     * other mailboxes from the same IPv4 /24 or IPv6 /64 within 24 hours).
     * `injection_payload` (an expression such as {{7*7}} in a name) and `disposable_mailbox` (see isDisposable) are notes:
     * `review`, never part of `high`.
     * Two reasons of different families (the
     * mailbox, the wording, the network) make `high`, one family makes `review`; `counter_shared` with nothing but
     * `address_burst` stays `review`. On a shared network one more reason is enough, so `high` also meets ordinary
     * people: do not refuse anybody on it alone.
     *
     * PHP forgets everything at the end of a request, so what it compares is kept in the engine's store, as keyed
     * hashes only, and counts for 24 hours. In files there is no limit of its own: an entry that has expired stays on
     * the disk until the store is cleaned up (over REDME_SHIELD_STATE_MAX, or by `tick`). Without REDME_SHIELD_SEED or a
     * pairing secret the key of the hashes is in the same store. Never throws: what cannot be read counts as absent.
     *
     * @param array $signup email, name, org, ip; a `now` in it is not read
     * @param int|float|null $now a Unix time in seconds, for tests
     * @return array{level:string,reasons:string[]}
     */
    public function signupRisk($signup, $now = null): array
    {
        try {
            if ($this->disabled || !is_array($signup)) {
                return ['level' => 'none', 'reasons' => []];
            }
            $now = (is_int($now) || is_float($now)) && is_finite((float) $now) ? (float) $now : $this->nowMs() / 1000.0;
            return $this->signupJudge($signup['email'] ?? '', [Signup::text($signup['name'] ?? '', Signup::MAX_TEXT), Signup::text($signup['org'] ?? '', Signup::MAX_TEXT)], Ip::clean(Signup::ip($signup['ip'] ?? '')), (int) floor($now));
        } catch (\Throwable $e) {
            return ['level' => 'none', 'reasons' => []];
        }
    }

    /**
     * Is this the address of a throw-away mailbox? The names come from the rule server, so without a paired workspace,
     * and until the first rule update, the answer is false. Advice for your own code: nothing is blocked. Never throws.
     */
    public function isDisposable($email): bool
    {
        try {
            if ($this->disabled || !$this->cloudEnabled || $this->store === null || !is_string($email) || $email === '' || strlen((string) preg_replace('/[\x80-\xBF]+/', '', $email)) > self::MAX_EMAIL * 4 || (int) ($this->mail()['n'] ?? 0) <= 0) {
                return false;
            }
            $canon = self::canonicalEmail($email);
            $at = strrpos($canon, '@');
            $parts = $at === false ? [] : array_slice(explode('.', substr($canon, $at + 1)), -8);
            for ($i = 0; $i < count($parts) - 1; $i++) {
                if (Lists::hasMail(implode('.', array_slice($parts, $i)), $this->store)) {
                    return true;
                }
            }
        } catch (\Throwable $e) {
            // not an address, or the store cannot be read
        }
        return false;
    }

    /** What is kept about the list of throw-away mailbox providers: `sha` and `n` of the one in use, `want` the one the rules document names, `next` when to try again. */
    private function mail(): array
    {
        $m = $this->sget('mail/meta');
        return is_array($m) ? $m : [];
    }

    /** Fetches the list when the rules document names another one. A failure changes nothing else: the list in use stays, and the next attempt is made after ten minutes. */
    private function refreshMailList(string $want): void
    {
        try {
            $m = $this->mail();
            $want = $want !== '' ? $want : (string) ($m['want'] ?? '');
            if ($want === '' || $this->store === null || $want === ($m['sha'] ?? '') || ($want === ($m['want'] ?? '') && $this->nowMs() < (float) ($m['next'] ?? 0))) {
                return;
            }
            $m = ['want' => $want, 'next' => $this->nowMs() + self::MAIL_LIST_RETRY_MS] + $m;
            $this->sset('mail/meta', $m, 0);
            $doc = $this->signedCall('GET', '/v1/lists/disposable_domains.txt', '', '', false, true);
            $n = Lists::keepMail((string) ($doc['text'] ?? ''), $want, $this->store);
            if ($n !== null) {
                $this->sset('mail/meta', ['sha' => $want, 'want' => $want, 'n' => $n, 'next' => 0], 0);
            }
        } catch (\Throwable $e) {
            // tried again later
        }
    }

    private function signupJudge($email, array $fields, string $ip, int $now): array
    {
        $typed = '';
        $mail = Signup::text($email, self::MAX_EMAIL, $typed);
        $local = substr($mail, 0, (int) strrpos($mail, '@'));
        $base = explode('+', $local, 2)[0];
        $fresh = false;
        $box = []; // the numbers behind the reasons of the mailbox
        $counters = [];
        foreach (Signup::runs($local) as $run) {
            $len = strlen($run);
            if ($len === 10 || $len === 13) {
                $away = abs($now - (int) substr($run, 0, 10));
                $fresh = $fresh || $away <= Signup::STAMP_S;
                if ($away <= Signup::OLD_STAMP_S) {
                    $box[] = $run;
                }
            } elseif ($len >= 5 && $len <= 8 && count($counters) < Signup::MAX_COUNTERS && !in_array($run, $counters, true) && !Signup::ordinary($run)) {
                $counters[] = $run;
            }
        }
        $old = $box !== [] && !$fresh;
        // A name that is simply the mailbox's own name (a nickname, or a form that fills it in) repeats nothing.
        $own = [Signup::plain($local), Signup::plain($base)];
        $echo = false;
        foreach ($fields as $f) {
            if (!in_array(Signup::plain($f), $own, true)) {
                foreach (Signup::runs($f) as $run) {
                    if (in_array($run, $counters, true)) {
                        $echo = true;
                        $box[] = $run;
                    }
                }
            }
        }
        $shared = false;
        $burst = false;
        if ($local !== '') {
            $me = substr($this->h('su|m|' . Signup::mailbox($typed)), 0, 24);
            foreach ($counters as $c) {
                if ($this->signupOthers('gc/' . substr($this->h("su|c|{$c}"), 0, 24), $me, $now, 2) >= 1) {
                    $shared = true;
                    $box[] = $c;
                }
            }
            if (!Ip::isProtected($ip)) {
                $bin = (string) Ip::bin($ip);
                $net = bin2hex(substr($bin, 0, strlen($bin) === 4 ? 3 : 8));
                $burst = $this->signupOthers('gn/' . substr($this->h("su|n|{$net}"), 0, 24), $me, $now, 3) >= 2;
            }
        }
        $words = array_merge(Signup::wording($fields[0]), Signup::wording($fields[1]), Signup::wording($local));
        $wording = $words !== [];
        $payload = Signup::payload($fields[0]) || Signup::payload($fields[1]) || Signup::payload($local);
        $reasons = array_keys(array_filter(['timestamped_mailbox' => $fresh, 'timestamped_mailbox_old' => $old, 'counter_echo' => $echo, 'counter_shared' => $shared, 'test_wording' => $wording, 'address_burst' => $burst, 'injection_payload' => $payload, 'disposable_mailbox' => $this->isDisposable($email)]));
        // Two families make high. Not a shared number and a burst alone: the same few people are behind both. And not a
        // role and the mailbox when both reasons are the same number ("victim" and its own number, repeated).
        $two = $wording && $box !== [] && count(array_unique(array_merge($words, $box))) > 1;
        $high = $fresh || $two || ($burst && ($wording || $old || $echo));
        return ['level' => $high ? 'high' : ($reasons ? 'review' : 'none'), 'reasons' => $reasons];
    }

    /**
     * Notes that the mailbox $me was seen under $key, and returns how many other mailboxes were within the window
     * (counted up to $keep, the number of latest mailboxes that are kept).
     */
    private function signupOthers(string $key, string $me, int $now, int $keep): int
    {
        $n = 0;
        $this->supd($key, static function ($seen) use ($me, $now, $keep, &$n) {
            $out = [[$me, $now]];
            $n = 0;
            foreach (is_array($seen) ? $seen : [] as $e) {
                if (is_array($e) && ($e[0] ?? $me) !== $me && abs($now - (int) ($e[1] ?? 0)) < Signup::WINDOW_S) {
                    $n++;
                    if (count($out) < $keep) {
                        $out[] = $e;
                    }
                }
            }
            return $out;
        }, Signup::WINDOW_S);
        return $n;
    }

    public function decideRequest(array $r = []): ?Decision
    {
        if ($this->disabled) {
            return null;
        }
        if ($this->begun) {
            $this->begun = false;
        } else {
            $this->begin();
        }
        $this->c['requests']++;
        try {
            $dec = $this->decide(
                (string) ($r['method'] ?? 'GET'),
                is_string($r['path'] ?? null) && $r['path'] !== '' ? $r['path'] : '/',
                (string) ($r['query'] ?? ''),
                (string) ($r['host'] ?? ''),
                $r['clientIp'] ?? '',
                $r['clientScope'] ?? '',
                isset($r['headers']) && is_array($r['headers']) ? $r['headers'] : [],
                $r['req'] ?? null
            );
        } catch (\Throwable $e) {
            $dec = null; // strict fail-open
            $this->lastError = substr($e->getMessage(), 0, 120);
        }
        try {
            $this->flush();
        } catch (\Throwable $e) {
            // counters are best effort
        }
        return $dec;
    }

    private function decide(string $method, string $path, string $query, string $host, $clientIp, $clientScope, array $headers, $req): ?Decision
    {
        $raw = strlen($path) > self::MAX_PATH ? substr($path, 0, self::MAX_PATH) : $path;
        $pl = strtolower($raw);
        // A path with a `..` or `.` segment, a doubled slash, a control character or more than MAX_PATH bytes is never
        // exempt: what the application (or a server behind it) makes of such a path need not lie under the exempt prefix.
        if ($this->allowPaths && strlen($path) <= self::MAX_PATH && preg_match(self::UNSETTLED_PATH_RX, $pl) !== 1) {
            foreach ($this->allowPaths as $ap) {
                if (strncmp($pl, $ap, strlen($ap)) === 0) {
                    $this->c['passed']++;
                    return null;
                }
            }
        }
        $ua = $headers['user-agent'] ?? '';
        $ua = is_string($ua) ? $ua : '';
        if (strlen($ua) > self::MAX_UA) {
            $ua = substr($ua, 0, self::MAX_UA);
        }
        $ip = Ip::clean($clientIp);
        $scope = $clientScope ? Ip::clean($clientScope) : '';
        $test = $this->testDigest !== null && $this->isTest($headers);
        if ($test) {
            $this->bump('c', 'tests');
        }
        $enforce = $this->mode === 'enforce';

        // 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
        $q = strlen($query) > 65536 ? substr($query, 0, 65536) : $query;
        $qScope = $scope !== '' ? $scope : ($this->uaScope && $ua !== '' ? 'ua~' . substr($this->h("ua|{$ua}"), 0, 10) : '');
        $canary = $this->findCanary($headers, $q, $pl);
        if ($canary !== null && $this->canaryUsed($canary, $ip, $qScope, $pl, $ua, $req, $test)) {
            $this->count('canary', $pl, $headers, $test, $enforce);
            if ($enforce) {
                if (!$test) {
                    $this->bump('c', 'blocked');
                }
                return $this->forbidden();
            }
        }

        // 2. Local quarantine and the paired blocklist.
        $ipRule = $this->ipRule($ip, $qScope);
        if ($ipRule !== '' && $this->mayAct($ipRule, $ip, $pl, $req, $test)) {
            $this->count($ipRule, $pl, $headers, $test, $enforce);
            if ($enforce) {
                if (!$test) {
                    $this->bump('c', 'blocked');
                    $this->seen('refused', $ip, $pl, $ipRule);
                }
                return $this->forbidden();
            }
        }

        // 3. Paired User-Agent signatures.
        $lists = $this->lists();
        $uas = $lists !== null ? $lists->meta['du'] : [];
        if ($uas && $ua !== '') {
            $uaL = strtolower($ua);
            foreach ($uas as $sig) {
                if (is_string($sig) && $sig !== '' && strpos($uaL, $sig) !== false) {
                    if ($this->mayAct('ua', $ip, $pl, $req, $test)) {
                        if (!$test) {
                            $this->recordProbe('ua_block', $method, $host, $pl, $q, 403, $ip, $ua);
                        }
                        $this->count('ua', $pl, $headers, $test, $enforce);
                        if ($enforce) {
                            if (!$test) {
                                $this->bump('c', 'blocked');
                            }
                            return $this->forbidden();
                        }
                    }
                    break;
                }
            }
        }

        // 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
        if ($this->scannerUa !== 'off' && $ua !== '' && preg_match(self::SCANNER_UA_RX, $ua, $m) === 1) {
            if (!$test && $this->mayAct('ua', $ip, $pl, $req, $test)) {
                $this->bump('cv', 'scannerUa');
                $this->seen('scanner_req', $ip, $pl, strtolower($m[0]));
                if ($this->scannerUa === 'block' && $enforce) {
                    $this->bump('c', 'blocked');
                    $this->bump('byRule', 'ua');
                    return $this->forbidden();
                }
            }
        }

        // 3c. Explicit headless browser / automation User-Agents: observed by default; refused when `headlessUa: 'block'`.
        if ($this->headlessUa !== 'off' && $ua !== '' && preg_match(self::HEADLESS_UA_RX, $ua, $hm) === 1) {
            if (!$test) {
                if ($this->bypassDigest !== null && $this->isBypass($headers)) {
                    $this->bump('c', 'allowlisted');
                } elseif ($this->mayAct('ua', $ip, $pl, $req, $test)) {
                    $this->bump('cv', 'headlessUa');
                    $this->seen('headless_ua', $ip, $pl, strtolower($hm[0]));
                    if ($this->headlessUa === 'block' && $enforce) {
                        $this->bump('c', 'blocked');
                        $this->bump('byRule', 'ua');
                        return $this->forbidden();
                    }
                }
            }
        }

        // 4. Mirage decoys.
        if ($this->mirageMode !== 'off') {
            $kind = $this->extraDecoys[$pl] ?? null;
            $builtin = self::decoyPaths()[$pl] ?? null;
            $fromServer = false;
            if ($kind === null && $lists !== null) {
                $kind = $lists->dynamicDecoy($pl);
                $fromServer = $kind !== null && $builtin === null;
            }
            if ($kind === null) {
                $kind = $builtin;
            }
            $exactDecoy = $kind !== null;
            if ($kind === null && $lists !== null) {
                foreach ($lists->meta['dp'] as $pref) {
                    if (is_string($pref) && $pref !== '' && strncmp($pl, $pref, strlen($pref)) === 0) {
                        $kind = 'env';
                        $fromServer = true;
                        break;
                    }
                }
            }
            if ($kind === null && $this->neverPaths) {
                $kind = self::neverPath($pl);
                // An upload names a file of the sender's own.
                if ($kind !== null && (!in_array(strtoupper($method), ['', 'GET', 'HEAD', 'POST'], true) || preg_match(self::NEVER_PREVIEW_RX, $ua) === 1 || self::chosenByOthers($headers))) {
                    $kind = null;
                }
                $fromServer = $fromServer || $kind !== null;     // (the application's own routing is asked first here too)
            }
            if ($kind !== null && $this->isRealPath($pl, $raw)) {
                // The application serves this path itself: no decoy, no quarantine. Counted, and said once.
                $this->bump('c', 'realPath');
                $this->log('info', 'real_path', 'A decoy rule matched ' . substr(self::shapePath($pl), 0, 80) . ', a path this application serves itself, and was not applied. A path that exists (a file under the document root, a route, a preset path) is never answered with a decoy.');
                $kind = null;
            }
            if ($kind !== null && $fromServer && $this->deferRouted && !$test) {
                // A rule received from the rule server names a URL that only the application's own routing can judge
                // (a WordPress permalink is neither a file nor a preset path). The request goes on; the adapter asks
                // again through resolveDeferred() once the application knows whether the URL exists.
                $this->deferred = [$kind, $ip, $qScope, $pl, $method, $host, $q, $ua, $headers, $req, $exactDecoy];
                $kind = null;
            }
            if ($kind !== null && $this->mayAct('decoy', $ip, $pl, $req, $test)) {
                $dec = $this->actDecoy($kind, $ip, $qScope, $pl, $method, $host, $q, $ua, $headers, $test, $exactDecoy);
                if ($dec !== null) {
                    return $dec;
                }
            }
        }
        $this->c['passed']++;
        return null;
    }

    /** True when the `..` of a path lead above the web root. A `..` that stays inside it can come from a client that joins URLs badly. */
    private static function climbsOut(string $pl): bool
    {
        if (strpos($pl, '..') === false) {
            return false;
        }
        $depth = 0;
        foreach (explode('/', str_replace(['\\', '%2f', '%5c'], '/', $pl)) as $s) {
            if ($s === '..') {
                if (--$depth < 0) {
                    return true;
                }
            } elseif ($s !== '' && $s !== '.') {
                $depth++;
            }
        }
        return false;
    }

    private static function neverPath(string $pl): ?string
    {
        if (preg_match(self::NEVER_SIGN_RX, $pl) === 1 && preg_match(self::NEVER_WORD_RX, $pl) === 1 && preg_match(self::NEVER_PAYLOAD_RX, $pl) === 1
            && preg_match(self::NEVER_SHOWN_RX, $pl) !== 1) {
            return 'env';
        }
        if (preg_match(self::NEVER_ANYWHERE_RX, $pl) === 1 || (preg_match(self::NEVER_CLIMB_RX, $pl) === 1 && self::climbsOut($pl))
            || (preg_match(self::NEVER_TWICE_RX, $pl) === 1 && preg_match(self::NEVER_SYSTEM_RX, $pl) === 1 && preg_match(self::NEVER_SHOWN_RX, $pl) !== 1)) {
            return 'env';
        }
        foreach (self::NEVER_FILES as $f) {
            if (preg_match($f[1], $pl) === 1) {
                return preg_match(self::NEVER_SHOWN_RX, $pl) === 1 ? null : $f[0];
            }
        }
        return null;
    }

    private function actDecoy(string $kind, string $ip, string $qScope, string $pl, string $method, string $host, string $q, string $ua, array $headers, bool $test, bool $exactDecoy): ?Decision
    {
        $deceive = $this->mirageMode === 'deceive';
        if (!$test) {
            // A request a browser assembled does not prove who wanted the file: a page on another site, or a post on
            // this one, can make a visitor's browser ask for any path (an image link is enough). Such a request gets
            // the decoy and is reported, and nobody is quarantined for it.
            $viaBrowser = self::chosenByOthers($headers);
            $this->seen('decoy_hit', $ip, $pl, $viaBrowser ? "{$kind} (browser)" : $kind);
            if ($viaBrowser) {
                $this->bump('cv', 'decoyBrowser');
            } elseif ($this->quarantineIp($ip, $this->quarantineTtlMs, $qScope)) {
                $this->seen('quarantine', $ip, $pl, 'decoy');
            }
            // The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of
            // the path is whatever the caller asked for, so it is shaped like every other reported path.
            $this->autoEvent('decoy_hit', $ip, ['path' => $exactDecoy ? substr($pl, 0, 120) : self::shapePath($pl, $this->pathWords), 'kind' => $kind, 'ua' => substr($ua, 0, 160)] + ($viaBrowser ? ['narrow' => true, 'browser' => true] : []));
            $this->recordProbe('decoy_hit', $method, $host, $pl, $q, 200, $ip, $ua);
        }
        $this->count('decoy', $pl, $headers, $test, $deceive);
        if (!$deceive) {
            return null;
        }
        if (!$test) {
            $this->bump('c', 'deceived');
        }
        return $this->renderDecoy($kind, $ip, $pl);
    }

    /** True when a rule from the rule server matched a URL that only the application's routing can judge. */
    public function hasDeferred(): bool
    {
        return $this->deferred !== null;
    }

    /**
     * The second half of a deferred decoy rule (see `deferRoutedDecoys`). Call it once the application knows whether
     * the URL exists: with false the rule is dropped (it is a page of the site); with true it is applied now and the
     * decoy is returned. Never throws.
     */
    public function resolveDeferred(bool $notFound): ?Decision
    {
        $d = $this->deferred;
        $this->deferred = null;
        if ($d === null || $this->disabled) {
            return null;
        }
        $dec = null;
        try {
            [$kind, $ip, $qScope, $pl, $method, $host, $q, $ua, $headers, $req, $exactDecoy] = $d;
            if (!$notFound) {
                $this->bump('c', 'realPath');
            } elseif ($this->mayAct('decoy', $ip, $pl, $req, false)) {
                $dec = $this->actDecoy($kind, $ip, $qScope, $pl, $method, $host, $q, $ua, $headers, false, $exactDecoy);
            }
            $this->flush();
        } catch (\Throwable $e) {
            $dec = null; // strict fail-open
        }
        return $dec;
    }

    /**
     * Tell the engine how the application answered a request it let through (call it once the status is known).
     * 404 and 401 answers are counted per address (`burst`), and a 404 is reported to a paired rule server.
     */
    public function noteResponse(int $status, array $who, string $path, string $method = 'GET', string $host = '', string $query = '', string $ua = '', array $headers = []): void
    {
        if ($this->disabled || ($status !== 404 && $status !== 401)) {
            return;
        }
        try {
            $ip = (string) ($who['ip'] ?? '');
            $this->noteStatus($status, $ip, (string) ($who['scope'] ?? ''), $path, $headers);
            if ($status === 404 && $this->cloudEnabled) {
                $this->recordProbe('recon_404', $method, $host, $path, $query, 404, $ip, $ua);
            }
            $this->flush();
        } catch (\Throwable $e) {
            // fail open
        }
    }

    // 404 / 401 answers per address (per /64 for global unicast IPv6). Default: observe and report. Quarantine is opt-in
    // (`burst: 'quarantine'`), because a shared address or a page with broken asset links can produce the same pattern.
    // A request a browser assembled is counted and reported, but never moves an address towards a quarantine: a page on
    // another site can make a visitor's browser ask for any address.
    private function noteStatus(int $status, string $ip, string $scope, string $path, array $headers = []): void
    {
        if ($ip === '' || $this->burst === 'off' || Ip::isProtected($ip)) {
            return;
        }
        $now = $this->nowMs();
        $threshold = $this->burstThreshold;
        $viaBrowser = $headers !== [] && self::chosenByOthers($headers);
        $tell = false;
        $quarantine = false;
        $this->supd('b/' . self::netKey($ip), static function ($b) use ($now, $threshold, $viaBrowser, &$tell, &$quarantine) {
            if (!is_array($b) || !is_numeric($b['t'] ?? null) || !is_int($b['n'] ?? null) || $now - $b['t'] > 60000) {
                $b = ['t' => $now, 'n' => 0, 'm' => 0, 'told' => false, 'quar' => false];
            }
            $b['m'] = is_int($b['m'] ?? null) ? $b['m'] : 0; // answers to requests no browser assembled
            if (++$b['n'] >= $threshold && empty($b['told'])) {
                $b['told'] = true;
                $tell = true;
            }
            if (!$viaBrowser && ++$b['m'] >= $threshold && empty($b['quar'])) {
                $b['quar'] = true;
                $quarantine = true;
            }
            return $b;
        }, 120);
        if (!$tell && !$quarantine) {
            return;
        }
        $crawler = $this->crw['on'] ? $this->crawlerOfInternal($ip, true) : '';
        if ($crawler !== '') {
            $this->crawlerPass($crawler, 'burst', $ip, $path);
            return;
        }
        if ($tell) {
            $this->bump('cv', 'bursts');
            $this->seen('burst', $ip, $path, 'burst');
        }
        if ($quarantine && $this->burst === 'quarantine' && $this->mode === 'enforce' && !($this->allowIps !== null && $this->allowIps->has($ip))) {
            if ($this->quarantineIp($ip, $this->quarantineTtlMs, $scope)) {
                $this->seen('quarantine', $ip, $path, 'burst');
            }
        }
    }

    /**
     * One call for a classic PHP request: reads the request from $server (as $_SERVER), resolves the client address
     * and decides. Returns [Decision|null, context]; hand the context to finish() when the response status is known.
     */
    public function handle(array $server): array
    {
        $ctx = ['who' => ['ip' => '', 'scope' => ''], 'path' => '/', 'method' => 'GET', 'host' => '', 'query' => '', 'ua' => '', 'inm' => '', 'headers' => []];
        if ($this->disabled) {
            return [null, $ctx];
        }
        try {
            $this->begin();
            $this->begun = true;
            $rawUrl = (string) ($server['REQUEST_URI'] ?? '/');
            $qIdx = strpos($rawUrl, '?');
            $pathname = $qIdx !== false ? substr($rawUrl, 0, $qIdx) : $rawUrl;
            if ($pathname === '' || $pathname[0] !== '/') {
                // absolute-form request target (http://host/path)
                $sch = strpos($pathname, '://');
                if ($sch !== false && $sch > 0) {
                    $sl = strpos($pathname, '/', $sch + 3);
                    $pathname = $sl !== false ? substr($pathname, $sl) : '/';
                }
            }
            $pathname = self::decodePath($pathname);
            $headers = self::headersFromServer($server);
            $ctx['path'] = $pathname;
            $ctx['query'] = $qIdx !== false ? substr($rawUrl, $qIdx + 1) : '';
            $ctx['method'] = (string) ($server['REQUEST_METHOD'] ?? 'GET');
            $ctx['host'] = (string) ($headers['host'] ?? '');
            $ctx['ua'] = (string) ($headers['user-agent'] ?? '');
            $ctx['inm'] = (string) ($headers['if-none-match'] ?? '');
            $ctx['ims'] = (string) ($headers['if-modified-since'] ?? '');
            $ctx['headers'] = $headers;
            $ctx['who'] = $this->resolveClient($server['REMOTE_ADDR'] ?? '', $headers);
            $dec = $this->decideRequest(['method' => $ctx['method'], 'path' => $pathname, 'query' => $ctx['query'], 'host' => $ctx['host'], 'clientIp' => $ctx['who']['ip'], 'clientScope' => $ctx['who']['scope'], 'headers' => $headers, 'req' => $server]);
            return [$dec, $ctx];
        } catch (\Throwable $e) {
            return [null, $ctx]; // strict fail-open
        }
    }

    /** The same view of the path as the other engines: /%2eenv is /.env; a malformed escape leaves the path as it came. */
    public static function decodePath(string $pathname): string
    {
        if (strpos($pathname, '%') === false) {
            return $pathname;
        }
        $p = strlen($pathname) > self::MAX_PATH ? substr($pathname, 0, self::MAX_PATH) : $pathname;
        if (preg_match('/%(?![0-9a-fA-F]{2})/', $p) === 1) {
            return $pathname;
        }
        $d = rawurldecode($p);
        return preg_match('//u', $d) === 1 ? $d : $pathname;
    }

    /** Lower-case header names from a $_SERVER-style array. */
    public static function headersFromServer(array $server): array
    {
        $h = [];
        foreach ($server as $k => $v) {
            if (!is_string($k) || !is_string($v)) {
                continue;
            }
            if (strncmp($k, 'HTTP_', 5) === 0) {
                $h[strtolower(strtr(substr($k, 5), '_', '-'))] = $v;
            } elseif ($k === 'CONTENT_TYPE' || $k === 'CONTENT_LENGTH') {
                $h[strtolower(strtr($k, '_', '-'))] = $v;
            }
        }
        if (!isset($h['authorization'])) {
            // Apache hands the Authorization header over in other places unless told otherwise.
            $a = $server['REDIRECT_HTTP_AUTHORIZATION'] ?? null;
            if (is_string($a) && $a !== '') {
                $h['authorization'] = $a;
            } elseif (isset($server['PHP_AUTH_USER']) && is_string($server['PHP_AUTH_USER'])) {
                $h['authorization'] = 'Basic ' . base64_encode($server['PHP_AUTH_USER'] . ':' . (string) ($server['PHP_AUTH_PW'] ?? ''));
            }
        }
        return $h;
    }

    // ==== state that outlives the request =====================================================================
    // Everything that has to survive the request: the store itself (with strict fail-open), one-time warnings,
    // counters, the ring of recent detections and the budgets that keep reporting bounded.
    //
    // A request that matches no rule reads at most two small documents (the quarantine entries of its address) and
    // writes nothing. Counters and events are collected in memory and written once, at the end of a request that
    // matched a rule.
    //

    /** @var StoreInterface */
    private $store;
    private $storeOpts = [null, null, null, null, '', true];
    /** The store the engine is set up to use ('file', 'memory' or the name of a store object handed in). */
    private $storeWanted = 'file';
    /** Why that store is not in use right now ('' when it is). While set, quarantine is not kept between requests. */
    private $storeFault = '';
    private $storeRetryAt = 0;
    /** A REDME_SHIELD_STORE value that is not supported ("apcu"); the engine uses files instead and says so once. */
    private $storeUnsupported = '';
    private $qMemo = [];
    private $delta = [];
    private $evq = [];
    private $warned = null;
    private $obsChain = false;
    private $deferred = null;
    private $begun = false;

    /** How long a store that failed is left alone before it is tried again. */
    private const STORE_RETRY_S = 60;

    // Where state is kept. Files in a private directory (`auto` and `file`), or `memory` for long-running servers.
    // There is no store in shared memory: a cache shared by every PHP-FPM pool of one master process can be listed,
    // emptied and written to by the other sites on that master. `apcu` is therefore not supported; asking for it gives
    // files and a warning.
    private function initStore(): void
    {
        [$s, $kindOpt, $dirOpt, $maxOpt, $secret, $create] = $this->storeOpts;
        $this->storeFault = '';
        if ($s instanceof StoreInterface) {
            $this->store = $s;
            $this->storeWanted = $s->name();
            return;
        }
        $kind = strtolower(trim((string) ($kindOpt ?? self::env('REDME_SHIELD_STORE') ?? 'auto')));
        if ($this->disabled || $kind === 'memory') {
            $this->store = new MemoryStore();
            $this->storeWanted = 'memory';
            return;
        }
        $dir = (string) ($dirOpt ?? self::env('REDME_SHIELD_STATE_DIR') ?? '');
        $this->storeUnsupported = $kind === 'apcu' ? 'apcu' : '';
        $this->storeWanted = 'file';
        if ($dir === '') {
            $dir = FileStore::defaultDir($secret);
        }
        // A state directory inside the document root can be read through the web server: it holds the installation seed
        // and recent addresses under names that never change. It is not used, as a settings file there is not; the
        // default directory of the installation (outside the document root, in the system's temporary directory) is
        // used instead, and the files in the directory that was asked for are neither read nor written. Where the
        // default cannot be used either, the engine runs on memory and says that quarantine is not kept.
        $moved = false;
        if ($this->documentRoot !== '' && self::insideRoot($dir, $this->documentRoot)) {
            $default = FileStore::defaultDir($secret);
            if ($default !== $dir && !self::insideRoot($default, $this->documentRoot) && in_array(FileStore::inspect($default)['state'], ['ok', 'missing'], true)) {
                $dir = $default;
                $moved = true;
            } else {
                $this->store = new MemoryStore();
                $this->storeFault = 'the state directory lies inside the document root';
                $this->storeRetryAt = time() + self::STORE_RETRY_S;
                $this->log('warn', 'state_dir_in_root', 'The state directory lies inside the document root, so the web server could serve what is kept in it. It was not used: quarantine is NOT kept between requests. Set REDME_SHIELD_STATE_DIR to a directory outside the web root (mode 0700, owned by the PHP user) and run `redme-shield doctor`.');
                return;
            }
        }
        $max = (int) ($maxOpt ?? self::env('REDME_SHIELD_STATE_MAX') ?? 0);
        $this->store = new FileStore($dir, $max > 0 ? $max : FileStore::DEFAULT_MAX, $create);
        // A directory that could not be used a moment ago is not tried again on every request.
        $mark = self::downMarkers($dir)[0] ?? '';
        if ($mark !== '') {
            clearstatcache(true, $mark);
            $st = @lstat($mark);
            if ($st !== false && ($st['mode'] & 0170000) === 0100000 && $st['mtime'] > time() - self::STORE_RETRY_S && $st['mtime'] <= time() + 5 && self::mine($st['uid'])) {
                $this->store = new MemoryStore();
                $this->storeFault = 'the state directory could not be used less than a minute ago; not tried again yet';
                $this->storeRetryAt = $st['mtime'] + self::STORE_RETRY_S;
                if (!function_exists('posix_geteuid')) {
                    // Without ext-posix nobody can tell whose file the marker is: any user of this server who can write to the
                    // temporary directory could have made it. It is followed (the store was reported down), but not silently.
                    $this->log('warn', 'store_marker_unchecked', 'The state store is switched off for a minute because a marker file says it failed. Its owner cannot be checked (ext-posix is not loaded): it may be this engine\'s own note, or a file another user of this server left. Quarantine is not kept between requests while it lasts. Install ext-posix, and run `redme-shield doctor`.');
                }
            }
        }
        if ($moved) {
            // Said through the once-a-day notices, which are kept in the store: the first read also shows whether the
            // default directory can be used after all (a failing store is replaced by memory, and says so).
            $this->warnedDoc();
            if ($this->storeFault === '') {
                $this->log('warn', 'state_dir_moved', 'The state directory that was set lies inside the document root, so the web server could serve what is kept in it. It was not used (and nothing in it is read): the default state directory of this installation, outside the web root, is used instead. Set REDME_SHIELD_STATE_DIR to a directory outside the web root (mode 0700, owned by the PHP user) and run `redme-shield doctor`.');
            } else {
                $this->log('warn', 'state_dir_in_root', 'The state directory lies inside the document root, so the web server could serve what is kept in it. It was not used, and the default directory cannot be used either: quarantine is NOT kept between requests. Set REDME_SHIELD_STATE_DIR to a directory outside the web root (mode 0700, owned by the PHP user) and run `redme-shield doctor`.');
            }
        }
    }

    /**
     * True when $file lies inside the document root $root, after symbolic links are resolved. A path that does not
     * exist yet is judged by the nearest folder above it that does.
     */
    public static function insideRoot(string $file, string $root): bool
    {
        $r = $root === '' ? false : @realpath($root);
        if (!is_string($r) || $r === '' || $file === '') {
            return false;
        }
        $rest = [];
        $p = $file;
        for ($n = 0; $n < 64; $n++) {
            $real = @realpath($p);
            if (is_string($real)) {
                $f = $rest ? rtrim($real, '/\\') . DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, array_reverse($rest)) : $real;
                $r = rtrim($r, '/\\') . DIRECTORY_SEPARATOR;
                return strncmp($f . DIRECTORY_SEPARATOR, $r, strlen($r)) === 0;
            }
            $up = dirname($p);
            if ($up === $p || $up === '') {
                return false;
            }
            array_push($rest, basename($p));
            $p = $up;
        }
        return false;
    }

    private static function mine(int $uid): bool
    {
        return !function_exists('posix_geteuid') || $uid === posix_geteuid();
    }

    /**
     * Where a failing store is noted, so that the failure is logged once a day and not once per request: a small file
     * in the first temporary directory this process can write to. Candidates, in order.
     */
    public static function downMarkers(string $dir, ?string $asUid = null): array
    {
        $uid = $asUid ?? (function_exists('posix_geteuid') ? (string) posix_geteuid() : 'u');
        $name = 'redme-shield-' . substr(hash('sha256', $dir . '|' . $uid . '|' . __DIR__), 0, 20) . '.down';
        $out = [];
        foreach ([sys_get_temp_dir(), (string) ini_get('upload_tmp_dir'), (string) ini_get('session.save_path')] as $d) {
            $semi = strrpos($d, ';'); // session.save_path may be "N;/path"
            $d = rtrim($semi === false ? $d : substr($d, $semi + 1), '/\\');
            if ($d !== '' && !in_array($d . DIRECTORY_SEPARATOR . $name, $out, true)) {
                $out[] = $d . DIRECTORY_SEPARATOR . $name;
            }
        }
        return $out;
    }

    /** True at most once a day per installation and subject; false when no marker file can be written at all. */
    private static function onceADay(string $what): bool
    {
        foreach (self::downMarkers('note|' . $what) as $m) {
            $m = substr($m, 0, -5) . '.note';
            clearstatcache(true, $m);
            $st = @lstat($m);
            if ($st !== false) {
                if (($st['mode'] & 0170000) !== 0100000 || !self::mine($st['uid']) || time() - $st['mtime'] < 86400) {
                    return false;
                }
                @touch($m);
                return true;
            }
            $h = @fopen($m, 'xb');
            if ($h !== false) {
                @chmod($m, 0600);
                @fclose($h);
                return true;
            }
        }
        return false;
    }

    /**
     * A failure that the web server noted for this directory, found from another account: the marker names carry the
     * user id of the process that wrote them, so every marker file in the temporary directories is tried with its own
     * owner's id. ['at' => unix time, 'why' => text, 'uid' => the writer], or null. For doctor.
     */
    public static function webStoreFailure(string $dir): ?array
    {
        foreach (self::downMarkers($dir) as $own) {
            $folder = dirname($own);
            foreach ((array) @glob($folder . '/redme-shield-*.down') as $file) {
                clearstatcache(true, $file);
                $st = @lstat($file);
                if ($st === false || ($st['mode'] & 0170000) !== 0100000 || $st['size'] > 4096 || $st['mtime'] < time() - 300) {
                    continue;
                }
                if (basename((string) $file) !== basename(self::downMarkers($dir, (string) $st['uid'])[0])) {
                    continue;
                }
                $doc = json_decode((string) @file_get_contents($file), true);
                return ['at' => (int) $st['mtime'], 'why' => is_array($doc) && is_string($doc['why'] ?? null) ? substr((string) preg_replace('/[^\x20-\x7e]/', ' ', $doc['why']), 0, 160) : '', 'uid' => (int) $st['uid']];
            }
        }
        return null;
    }

    /** What a failing store last noted: ['at' => unix time, 'why' => text], or null. For doctor. */
    public static function lastStoreFailure(string $dir): ?array
    {
        foreach (self::downMarkers($dir) as $m) {
            clearstatcache(true, $m);
            $st = @lstat($m);
            if ($st !== false && ($st['mode'] & 0170000) === 0100000 && $st['size'] <= 4096) {
                $doc = json_decode((string) @file_get_contents($m), true);
                return ['at' => (int) $st['mtime'], 'why' => is_array($doc) && is_string($doc['why'] ?? null) ? substr((string) preg_replace('/[^\x20-\x7e]/', ' ', $doc['why']), 0, 160) : ''];
            }
        }
        return null;
    }

    /** @var array<string,true> notices already given by this process where no marker file could say so */
    private static $saidHere = [];

    // Notes the failure and says whether it should be logged now (at most once a day per installation). A marker
    // file that is not ours (another user may have put one where this name is expected) is never written through; the
    // next place is tried. When no place can be used, the failure is said once per process instead of not at all:
    // whoever can occupy the marker names must not be able to silence it.
    private function noteStoreFailure(string $why): bool
    {
        if (!($this->store instanceof FileStore)) {
            return true;
        }
        $now = time();
        foreach (self::downMarkers($this->store->dir()) as $m) {
            clearstatcache(true, $m);
            $st = @lstat($m);
            if ($st !== false) {
                if (($st['mode'] & 0170000) !== 0100000 || !self::mine($st['uid']) || $st['size'] > 4096) {
                    continue; // not our file: never written through
                }
                $doc = json_decode((string) @file_get_contents($m), true);
                $logged = is_array($doc) && is_numeric($doc['logged'] ?? null) ? (int) $doc['logged'] : 0;
                $say = $now - $logged >= 86400;
                @file_put_contents($m, json_encode(['at' => $now, 'logged' => $say ? $now : $logged, 'why' => $why]));
                return $say;
            }
            $h = @fopen($m, 'xb');
            if ($h !== false) {
                @chmod($m, 0600);
                @fwrite($h, (string) json_encode(['at' => $now, 'logged' => $now, 'why' => $why]));
                @fclose($h);
                return true;
            }
        }
        $once = 'store|' . $this->store->dir();
        if (isset(self::$saidHere[$once])) {
            return false;
        }
        self::$saidHere[$once] = true;
        return true;
    }

    public function store(): StoreInterface
    {
        return $this->store;
    }

    // Start of a request. A PHP-FPM process serves one request with one engine, so there is nothing to reset; a
    // long-running server (Octane, RoadRunner, Swoole) keeps one engine for millions of requests, and what the last
    // request looked up must neither be reused nor pile up.
    private function begin(): void
    {
        if ($this->qMemo) {
            $this->qMemo = [];
        }
        if ($this->listsLoaded) {
            $this->listsLoaded = false;
            $this->listsMemo = null;
        }
        $this->warned = null;
        $this->cloudDoc = null;
        $this->deferred = null;
        if ($this->crw['lists'] !== false) {
            $this->crw['lists'] = false;
            $this->crw['table'] = null;
            $this->crw['source'] = 'builtin';
            $this->crw['updated'] = null;
        }
        if ($this->storeFault !== '' && time() >= $this->storeRetryAt) {
            $this->initStore();
        }
    }

    // A store that fails is replaced by memory: requests pass, decoys still answer, and only what needs shared state
    // (quarantine across requests) is lost until the store works again. The failure is logged once a day, shown by
    // stats() and doctor, and the store is tried again after a minute.
    private function storeFail(\Throwable $e): void
    {
        $why = substr((string) preg_replace('/[^\x20-\x7e]/', ' ', $e->getMessage()), 0, 100);
        $say = false;
        try {
            $say = $this->noteStoreFailure($why);
        } catch (\Throwable $ignored) {
            $say = false;
        }
        $this->store = new MemoryStore();
        $this->storeFault = $why !== '' ? $why : 'the state store failed';
        $this->storeRetryAt = time() + self::STORE_RETRY_S;
        $this->lastError = 'store: ' . $why;
        if ($say && !$this->quiet) {
            $msg = '[redme-shield] The state store cannot be used (' . $why . '). Requests are not affected and decoys still answer, but quarantine is NOT kept between requests. Set REDME_SHIELD_STATE_DIR to a directory only the PHP user can access (mode 0700, outside the web root) and run `redme-shield doctor`. This is logged once a day.';
            try {
                if ($this->logger) {
                    ($this->logger)('warn', $msg, ['code' => 'state_store']);
                } else {
                    error_log($msg);
                }
            } catch (\Throwable $ignored) {
                // a logger must never break the host app
            }
        }
        $this->notify(['type' => 'log', 'level' => 'warn', 'code' => 'state_store', 'message' => $this->lastError]);
    }

    private function sget(string $key)
    {
        try {
            return $this->store->get($key);
        } catch (\Throwable $e) {
            $this->storeFail($e);
            return null;
        }
    }

    private function sset(string $key, $value, int $ttlS): void
    {
        try {
            $this->store->set($key, $value, $ttlS);
        } catch (\Throwable $e) {
            $this->storeFail($e);
            return;
        }
        $this->noteStoreEvictions();
    }

    private function noteStoreEvictions(): void
    {
        if (!($this->store instanceof FileStore)) {
            return;
        }
        $ev = $this->store->takeQuarantineEvicted();
        if ($ev <= 0) {
            return;
        }
        $this->bump('c', 'quarantineEvictions', $ev);
        if ($this->log('warn', 'quarantine_evicted', "Quarantine store reached its capacity; {$ev} live quarantine entries were evicted to keep disk usage bounded.", 300000)) {
            $this->notify(['type' => 'quarantine_evicted', 'count' => $ev, 'table' => 'store']);
        }
    }

    private function sdel(string $key): void
    {
        try {
            $this->store->delete($key);
        } catch (\Throwable $e) {
            $this->storeFail($e);
        }
    }

    private function supd(string $key, callable $fn, int $ttlS)
    {
        try {
            $res = $this->store->update($key, $fn, $ttlS);
        } catch (\Throwable $e) {
            $this->storeFail($e);
            try {
                return $this->store->update($key, $fn, $ttlS);
            } catch (\Throwable $again) {
                return null;
            }
        }
        $this->noteStoreEvictions();
        return $res;
    }

    private function notify(array $evt): void
    {
        if ($this->onEvent === null) {
            return;
        }
        try {
            ($this->onEvent)($evt);
        } catch (\Throwable $e) {
            // callbacks must never break the host app
        }
    }

    private function warnedDoc(): array
    {
        if ($this->warned === null) {
            $w = $this->sget('meta/warned');
            $this->warned = is_array($w) ? $w : [];
        }
        return $this->warned;
    }

    // One-time notices. The other engines say each once per process; a PHP process may live for one request only, so
    // here each is said once a day per installation (or, with $everyMs, once in that time). Returns true when the notice
    // was given now.
    private function log(string $level, string $code, string $msg, int $everyMs = 86400000): bool
    {
        $now = $this->nowMs();
        $w = $this->warnedDoc();
        if (isset($w[$code]) && is_numeric($w[$code]) && $now - $w[$code] < $everyMs) {
            return false;
        }
        $this->warned[$code] = $now;
        $down = $this->storeFault !== '';
        if (!$down) {
            $this->supd('meta/warned', static function ($cur) use ($code, $now) {
                $cur = is_array($cur) ? $cur : [];
                foreach ($cur as $k => $at) {
                    if (!is_numeric($at) || $now - $at >= 86400000) {
                        unset($cur[$k]);
                    }
                }
                $cur[$code] = $now;
                return array_slice($cur, -64, null, true);
            }, 86400);
            $down = $this->storeFault !== '';
        }
        // While the state store is down there is nowhere to remember that this was said: a marker file does it (at
        // most once a day). Where no marker can be written either the notice is not given; `redme-shield doctor` and
        // stats() show what is wrong.
        if ($down && !self::onceADay('log|' . $code)) {
            return false;
        }
        $this->notify(['type' => 'log', 'level' => $level, 'code' => $code, 'message' => $msg]);
        if ($this->quiet) {
            return true;
        }
        try {
            if ($this->logger) {
                ($this->logger)($level, "[redme-shield] {$msg}", ['code' => $code]);
            } else {
                error_log("[redme-shield] {$msg}");
            }
        } catch (\Throwable $e) {
            // a logger must never break the host app
        }
        return true;
    }

    private function unwarn(array $codes): void
    {
        $this->warnedDoc();
        $had = false;
        foreach ($codes as $c) {
            if (isset($this->warned[$c])) {
                unset($this->warned[$c]);
                $had = true;
            }
        }
        if ($had) {
            $this->supd('meta/warned', static function ($cur) use ($codes) {
                $cur = is_array($cur) ? $cur : [];
                foreach ($codes as $c) {
                    unset($cur[$c]);
                }
                return $cur ?: null;
            }, 86400);
        }
    }

    private function bump(string $group, string $key, int $n = 1): void
    {
        $this->delta[$group][$key] = ($this->delta[$group][$key] ?? 0) + $n;
    }

    // What happened, for the operator: bounded callbacks, a ring of recent detections and one summary line a minute.
    private function seen(string $type, string $ip, string $path, string $rule, string $crawler = ''): void
    {
        if ($type === 'scanner_req') {
            // Every request is counted; it is reported once per address per 10 minutes, so a scan cannot use up the
            // event budget that decoy hits, quarantines and bursts need.
            $this->bump('min', 'scannerReq');
            if ($this->sget('sc/' . $ip) !== null) {
                return;
            }
            $this->sset('sc/' . $ip, 1, 600);
            $type = 'scanner_ua';
        }
        $this->evq[] = [$type, $ip, $path, $rule, $crawler];
    }

    /** Writes the counters and events of this request (if any) and gives the notifications that are within budget. */
    private function flush(): void
    {
        $this->flushOut();
        if (!$this->delta && !$this->evq) {
            return;
        }
        $delta = $this->delta;
        $evq = $this->evq;
        $this->delta = [];
        $this->evq = [];
        $now = $this->nowMs();
        $mask = $this->maskIps;
        $watching = $this->mode === 'observe';
        $notes = [];
        $summary = null;
        $this->supd('meta/stats', static function ($d) use ($delta, $evq, $now, $mask, $watching, &$notes, &$summary) {
            $notes = [];
            $summary = null;
            $d = is_array($d) ? $d : [];
            $d += ['c' => [], 'byRule' => [], 'would' => [], 'top' => [], 'cv' => [], 'crwRule' => [], 'crwBy' => [], 'recent' => [], 'started' => $now, 'vis' => []];
            $v = $d['vis'] + ['tokens' => 30, 'refill' => $now, 'suppressed' => 0, 'bC' => [10, $now], 'bQ' => [10, $now], 'bR' => [10, $now], 'min' => [], 'minStart' => 0, 'quarantined' => []];
            foreach (['c', 'byRule', 'would', 'cv', 'crwRule', 'crwBy', 'min'] as $g) {
                foreach ($delta[$g] ?? [] as $k => $n) {
                    if ($g === 'min') {
                        $v['min'][$k] = ($v['min'][$k] ?? 0) + $n;
                    } elseif (isset($d[$g][$k]) || count($d[$g]) < 64) {
                        $d[$g][$k] = ($d[$g][$k] ?? 0) + $n;
                    }
                }
            }
            foreach ($delta['top'] ?? [] as $k => $n) {
                if (isset($d['top'][$k])) {
                    $d['top'][$k] += $n;
                } elseif (count($d['top']) < 64) {
                    $d['top'][$k] = $n;
                }
            }
            $take = static function (array &$b, float $cap, float $per) use ($now): bool {
                $b[0] = min($cap, $b[0] + (($now - $b[1]) / $per));
                $b[1] = $now;
                if ($b[0] < 1) {
                    return false;
                }
                $b[0] -= 1;
                return true;
            };
            foreach ($evq as $e) {
                [$type, $ip, $path, $rule, $crawler] = $e;
                $shown = $mask ? self::maskIp($ip) : $ip;
                $shownPath = self::plainPath(substr($path, 0, 120));
                $row = ['at' => gmdate('Y-m-d\TH:i:s', (int) ($now / 1000)) . sprintf('.%03dZ', (int) fmod($now, 1000)), 'type' => $type, 'ip' => $shown, 'path' => $shownPath, 'rule' => $rule];
                $evt = ['type' => $type, 'ip' => $shown, 'path' => $shownPath, 'rule' => $rule];
                if ($crawler !== '') {
                    // Crawler reports have a budget of their own, so they cannot use up the budget of other detections.
                    if (!$take($v['bR'], 10, 6000)) {
                        $v['suppressed']++;
                        continue;
                    }
                    $d['recent'][] = $row + ['crawler' => $crawler];
                    $notes[] = $evt + ['crawler' => $crawler];
                    continue;
                }
                if ($type !== 'refused') {
                    $d['recent'][] = $row;
                    // `canary_trip` and `quarantine` each have a small budget of their own, so a flood of cheaper
                    // events cannot keep them from the operator.
                    $ok = $type === 'canary_trip' ? $take($v['bC'], 10, 6000) : ($type === 'quarantine' ? $take($v['bQ'], 10, 6000) : null);
                    if ($ok === null) {
                        $main = [$v['tokens'], $v['refill']];
                        $ok = $take($main, 30, 2000);
                        $v['tokens'] = $main[0];
                        $v['refill'] = $main[1];
                    }
                    if ($ok) {
                        $notes[] = $evt;
                    } else {
                        $v['suppressed']++;
                    }
                }
                $slot = ['quarantine' => 'qn', 'decoy_hit' => 'decoy', 'canary_trip' => 'canary', 'canary_seen' => 'seen', 'scanner_ua' => 'scanner', 'burst' => 'burst'][$type] ?? 'refused';
                $v['min'][$slot] = ($v['min'][$slot] ?? 0) + 1;
                if ($type === 'quarantine' && count($v['quarantined']) < 5) {
                    $v['quarantined'][] = $shown;
                }
            }
            if (count($d['recent']) > 20) {
                $d['recent'] = array_slice($d['recent'], -20);
            }
            $m = $v['min'];
            if (array_sum($m) > 0) {
                if (!$v['minStart']) {
                    $v['minStart'] = $now;
                } elseif ($now - $v['minStart'] >= 60000) {
                    $summary = self::summaryLine($m, $v['quarantined'], $watching);
                    $v['min'] = [];
                    $v['quarantined'] = [];
                    $v['minStart'] = 0;
                }
            }
            $d['vis'] = $v;
            return $d;
        }, 0);
        foreach ($notes as $n) {
            $this->notify($n);
        }
        if ($summary !== null && !$this->quiet) {
            try {
                if ($this->logger) {
                    ($this->logger)('info', $summary, ['code' => 'summary']);
                } else {
                    error_log($summary);
                }
            } catch (\Throwable $e) {
                // never break the host app
            }
        }
    }

    /**
     * A path as it is handed to callbacks and shown by stats(). What must not reach a terminal or a log viewer from a
     * request becomes `?`: C0 and C1 control characters, line and paragraph separators, the marks that turn the
     * reading direction, and every byte that is not UTF-8 (one of those must not switch the rest of this off).
     */
    private static function plainPath(string $path): string
    {
        if (!preg_match('/[^\x20-\x7e]/', $path)) {
            return $path;
        }
        if (!preg_match('//u', $path)) {
            $path = (string) preg_replace('/(?:[\x00-\x7f]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})(*SKIP)(*FAIL)|./s', '?', $path);
        }
        return (string) preg_replace('/[\x{00}-\x{1f}\x{7f}-\x{9f}\x{061c}\x{200e}\x{200f}\x{2028}-\x{202e}\x{2066}-\x{2069}]/u', '?', $path);
    }

    /** An address as it is shown when maskIps is on: the last group of an IPv4 address and the end of an IPv6 address left out. */
    private static function maskIp(string $ip): string
    {
        if ($ip === '') {
            return '';
        }
        return strpos($ip, ':') === false ? (string) preg_replace('/\.\d+$/', '.x', $ip) : implode(':', array_slice(explode(':', $ip), 0, 3)) . '::x';
    }

    private static function summaryLine(array $m, array $quarantined, bool $watching): string
    {
        $g = static function (string $k) use ($m): int {
            return (int) ($m[$k] ?? 0);
        };
        $parts = [];
        if ($g('qn')) {
            $parts[] = $g('qn') . ' address(es) ' . ($watching ? 'would have been quarantined' : 'quarantined') . ' (' . implode(', ', $quarantined) . ($g('qn') > count($quarantined) ? ', …' : '') . ')';
        }
        if ($g('decoy')) {
            $parts[] = $g('decoy') . ' decoy hit(s)';
        }
        if ($g('canary')) {
            $parts[] = $g('canary') . ' canary replay(s)';
        }
        if ($g('seen')) {
            $parts[] = $g('seen') . ' request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)';
        }
        if ($g('scannerReq')) {
            $parts[] = $g('scannerReq') . ' request(s) with a scanner User-Agent (' . $g('scanner') . ' address(es) first seen this minute)';
        }
        if ($g('burst')) {
            $parts[] = $g('burst') . ' address(es) with a 404/401 burst';
        }
        if ($g('refused')) {
            $parts[] = $g('refused') . ' request(s) refused';
        }
        if ($g('crawler')) {
            $parts[] = $g('crawler') . ' request(s) from known crawler addresses matched a rule and were let through';
        }
        return '[redme-shield] last minute: ' . implode(', ', $parts) . ($watching ? ' (observe mode: nothing was refused)' : '') . '.';
    }

    /** A snapshot for dashboards, `redme-shield doctor`, and the observe -> enforce decision. */
    public function stats(): array
    {
        try {
            $this->flush();
        } catch (\Throwable $e) {
            // best effort
        }
        $d = $this->sget('meta/stats');
        $d = is_array($d) ? $d : [];
        $c = (array) ($d['c'] ?? []);
        $n = static function (array $a, string $k): int {
            return is_numeric($a[$k] ?? null) ? (int) $a[$k] : 0;
        };
        $rules = static function (array $a) use ($n): array {
            return ['canary' => $n($a, 'canary'), 'quarantine' => $n($a, 'quarantine'), 'blocklist' => $n($a, 'blocklist'), 'ua' => $n($a, 'ua'), 'decoy' => $n($a, 'decoy')];
        };
        $top = array_filter((array) ($d['top'] ?? []), 'is_numeric');
        arsort($top);
        $topPaths = [];
        foreach (array_slice($top, 0, 10, true) as $p => $k) {
            $topPaths[] = ['path' => self::plainPath((string) $p), 'n' => is_numeric($k) ? (int) $k : 0];
        }
        $now = $this->nowMs();
        $cv = (array) ($d['cv'] ?? []);
        $would = $n($c, 'wouldBlock');
        return [
            'sdk' => 'php/' . self::SDK_VERSION,
            'mode' => $this->mode,
            'mirageMode' => $this->mirageMode,
            'disabled' => $this->disabled,
            'store' => $this->store->name(),
            // '' while the store that was asked for works. Otherwise the reason: quarantine is then not kept between requests.
            'storeWanted' => $this->storeWanted,
            'storeFault' => $this->storeFault,
            'uptimeS' => isset($d['started']) && is_numeric($d['started']) ? (int) round(($now - $d['started']) / 1000) : 0,
            // These two are figures of this PHP process only (a request that matches no rule writes nothing).
            'requests' => $this->c['requests'],
            'passed' => $this->c['passed'],
            'blocked' => $n($c, 'blocked'),
            'deceived' => $n($c, 'deceived'),
            'byRule' => $rules((array) ($d['byRule'] ?? [])),
            'observe' => [
                'wouldBlock' => $would,
                'byRule' => $rules((array) ($d['would'] ?? [])),
                'topPaths' => $topPaths,
                'likelyLegit' => $n($c, 'likelyLegit'),
                'likelyLegitPct' => $would ? round($n($c, 'likelyLegit') / $would * 100, 1) : 0,
            ],
            'recent' => array_values(array_filter((array) ($d['recent'] ?? []), 'is_array')),
            'scannerUa' => $n($cv, 'scannerUa'),
            'headlessUa' => $n($cv, 'headlessUa'),
            'canarySeen' => $n($cv, 'canarySeen'),
            'decoyBrowser' => $n($cv, 'decoyBrowser'), // decoys given to a request a browser sent (nobody was quarantined for it)
            'bursts' => $n($cv, 'bursts'),
            'suppressedEvents' => is_array($d['vis'] ?? null) && is_numeric($d['vis']['suppressed'] ?? null) ? (int) $d['vis']['suppressed'] : 0,
            'canary' => ['seeded' => $this->seeded || $this->sec !== ''],
            'protectedHits' => $n($c, 'protectedHits'),
            'allowlisted' => $n($c, 'allowlisted'),
            'testRequests' => $n($c, 'tests'),
            'realPathSkipped' => $n($c, 'realPath'),
            'quarantine' => ['ttlMs' => $this->quarantineTtlMs, 'evictions' => $n($c, 'quarantineEvictions')],
            // Entries that hold a whole /56 or /48 (see quarantineIp), as far as the index kept for it knows.
            'quarantineWide' => $this->wideStats(),
            'crawlers' => $this->crawlerStats($d),
            'clientIp' => ['explicit' => $this->explicitProxy, 'trustProxy' => $this->trustProxy, 'hops' => $this->trustProxyHops, 'trustedProxies' => $this->trustedProxies ? $this->trustedProxies->size() : 0, 'header' => $this->clientIpHeader !== '' ? $this->clientIpHeader : null],
            'cloud' => $this->cloudStats($n($c, 'droppedEvents'), $n($c, 'droppedProbes')),
            // `rules_rejected` is a note, counted in cloud.rejectedRules.
            'warnings' => array_values(array_diff(array_map('strval', array_keys($this->warnedDoc())), ['rules_rejected'])),
        ];
    }

    /** The number of live entries that hold a whole /56 and a whole /48: ['56' => n, '48' => n]. */
    private function wideStats(): array
    {
        $out = ['56' => 0, '48' => 0];
        $idx = $this->sget('meta/wide');
        $now = $this->nowMs();
        foreach (is_array($idx) ? $idx : [] as $name => $exp) {
            if (is_numeric($exp) && $exp > $now) {
                $cut = substr((string) $name, -3);
                if ($cut === '/56') {
                    $out['56']++;
                } elseif ($cut === '/48') {
                    $out['48']++;
                }
            }
        }
        return $out;
    }

    // Advice only, never applied automatically. PHP has no memory between requests, so these two look at a sample of
    // requests (every request when the store is in-process memory) and keep a few numbers in the store.
    private function sampleRate(): int
    {
        return $this->store instanceof MemoryStore ? 1 : 128;
    }

    private function noteProxy(string $peer, string $claimed): void
    {
        $rate = $this->sampleRate();
        if ($rate > 1 && mt_rand(1, $rate) !== 1) {
            return;
        }
        if (isset($this->warnedDoc()['untrusted_proxy'])) {
            return;
        }
        $warn = false;
        $this->supd('meta/proxyseen', static function ($cur) use ($peer, $claimed, &$warn) {
            $cur = is_array($cur) ? $cur : [];
            if (!isset($cur[$peer]) && count($cur) >= 64) {
                $cur = [];
            }
            $seen = (array) ($cur[$peer] ?? []);
            if (!in_array($claimed, $seen, true)) {
                $seen[] = $claimed;
            }
            if (count($seen) >= 3) {
                $warn = true;
                return null;
            }
            $cur[$peer] = $seen;
            return $cur;
        }, 3600);
        if ($warn) {
            $shownPeer = $this->maskIps ? self::maskIp($peer) : $peer;
            $this->log('warn', 'untrusted_proxy', "Requests from {$shownPeer} carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with trustedProxies / REDME_SHIELD_TRUSTED_PROXIES, plus clientIpHeader if your CDN sets one.");
        }
    }

    // Given only when nothing suggests a CDN or a second proxy: no multi-hop request, no CDN marker header, at least
    // 20 different client addresses, over 10 minutes.
    private function observeSingleHop(string $ip, array $headers): void
    {
        $rate = $this->sampleRate();
        if ($rate > 1 && mt_rand(1, $rate) !== 1) {
            return;
        }
        $w = $this->warnedDoc();
        if (isset($w['proxy_hint']) || isset($w['cdn_hint']) || isset($w['xff_chain'])) {
            return;
        }
        $cdn = false;
        foreach (self::CDN_MARKER_HEADERS as $hname) {
            if (isset($headers[$hname])) {
                $cdn = true;
                break;
            }
        }
        $now = $this->nowMs();
        $need = max(4, intdiv(512, $rate));
        $verdict = '';
        $this->supd('meta/obs', static function ($o) use ($ip, $cdn, $now, $need, &$verdict) {
            $o = is_array($o) ? $o : [];
            $o += ['first' => $now, 'n' => 0, 'distinct' => [], 'cdn' => false];
            $o['n']++;
            if (count($o['distinct']) < 20 && !Ip::isProtected($ip) && !in_array($ip, $o['distinct'], true)) {
                $o['distinct'][] = $ip;
            }
            $o['cdn'] = $o['cdn'] || $cdn;
            if ($o['n'] >= $need && $o['n'] % max(1, intdiv($need, 2)) === 0) {
                if ($o['cdn']) {
                    $verdict = 'cdn';
                } elseif (count($o['distinct']) >= 20 && $now - $o['first'] >= 600000) {
                    $verdict = 'single';
                }
            }
            return $o;
        }, 86400);
        if ($verdict === 'cdn') {
            $this->log('info', 'cdn_hint', 'Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set trustProxyHops=1 here. For strict per-address quarantine declare the CDN ranges in trustedProxies (plus "private" if a load balancer sits in between) together with clientIpHeader, and let only the CDN reach the origin.');
        } elseif ($verdict === 'single') {
            $this->log('info', 'proxy_hint', 'Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 (or trustProxyHops: 1) for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare trustedProxies + clientIpHeader instead.');
        }
    }

    // ==== known crawlers ======================================================================================
    // Known crawlers, as seen by one Shield instance: which operators are in use, the optional ranges of your own,
    // opt-in list updates and opt-in DNS verification.
    //
    // A request from a known crawler address is never refused, quarantined or answered with a decoy: the rule that
    // matched is reported (`crawler_pass`) and the request goes on to the application. The table is consulted only when
    // a rule is about to act on a request, never for a request that passes.
    //

    /** @var array */
    private $crw;

    private function initCrawlers(array $opts): void
    {
        $off = in_array(strtolower(trim((string) ($opts['knownCrawlers'] ?? self::env('REDME_SHIELD_CRAWLERS') ?? ''))), ['off', '0', 'false', 'no'], true);
        $ids = static function ($v): array {
            $out = [];
            foreach (is_array($v) ? $v : [] as $x) {
                $x = strtolower(trim((string) $x));
                if ($x !== '' && count($out) < 64) {
                    $out[] = $x;
                }
            }
            return $out;
        };
        $cidrs = $opts['allowCrawlerCidrs'] ?? self::envList(self::env('REDME_SHIELD_CRAWLER_CIDRS'));
        $custom = is_array($cidrs) && $cidrs ? IpSet::build($cidrs) : null;
        $k = [
            'on' => !$off && !$this->disabled,
            'skip' => array_fill_keys($ids($opts['excludeCrawlers'] ?? self::envList(self::env('REDME_SHIELD_CRAWLERS_EXCLUDE'))), true),
            'custom' => $custom !== null && $custom->size() ? $custom : null,
            'lists' => false, // false = not looked up yet; null = the built-in snapshot
            'table' => null,
            'source' => 'builtin',
            'updated' => null,
            'dns' => null,
            'file' => trim((string) ($opts['crawlersFile'] ?? self::env('REDME_SHIELD_CRAWLERS_FILE') ?? '')),
        ];
        $this->crw = $k;
        if (!$k['on']) {
            return;
        }
        // DNS verification is opt-in: crawlerDns: true / REDME_SHIELD_CRAWLER_DNS=on, or naming a domain of your own.
        $domains = $ids($opts['allowCrawlerDomains'] ?? self::envList(self::env('REDME_SHIELD_CRAWLER_DOMAINS')));
        $want = $opts['crawlerDns'] ?? (self::flag(self::env('REDME_SHIELD_CRAWLER_DNS')) ? true : null);
        if ($want !== true && !$domains) {
            return; // the usual case: no DNS rules to prepare
        }
        $suffixes = []; // suffix => [[id, pre], …]: a name under the suffix (and, with `pre`, of that form) is operator `id`
        $addRule = static function (string $sfx, string $id, string $pre) use (&$suffixes): void {
            foreach ($suffixes[$sfx] ?? [] as $r) {
                if ($r[0] === $id && $r[1] === $pre) {
                    return;
                }
            }
            $suffixes[$sfx][] = [$id, $pre];
        };
        foreach (Crawlers::spec()['dns'] as $row) {
            if (!isset($k['skip'][$row[1]])) {
                $addRule($row[0], $row[1], $row[2]);
            }
        }
        $refused = [];
        $named = 0;
        foreach ($domains as $raw) {
            $d = rtrim($raw, '.');
            if (strncmp($d, '*.', 2) === 0) {
                $d = substr($d, 2);
            }
            $d = ltrim($d, '.');
            $why = Crawlers::domainFault($d);
            if ($why !== '') {
                $refused[] = '"' . substr($raw, 0, 60) . '" (' . $why . ')';
            } else {
                $named++;
                if (!isset($suffixes[$d])) {
                    $addRule($d, $d, '');
                }
            }
        }
        if ($want === true || ($want === null && $named > 0)) {
            $r = $opts['crawlerDnsResolver'] ?? null;
            $this->crw['dns'] = [
                'suffixes' => $suffixes,
                'refused' => array_slice($refused, 0, 8),
                'timeoutMs' => max(50, min(2000, (int) ($opts['crawlerDnsTimeoutMs'] ?? 0) ?: 300)),
                'resolver' => is_array($r) && is_callable($r['reverse'] ?? null) && is_callable($r['resolve'] ?? null) ? $r : null,
            ];
        }
        if ($refused) {
            $this->log('warn', 'crawler_domain_refused', 'Configuration error in allowCrawlerDomains: ignored ' . implode('; ', $refused) . '. No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.');
        }
    }

    /** The lists in use: null for the built-in snapshot, else operator id => prefixes. Looked up once per request, and only when needed. */
    private function crawlerLists(): ?array
    {
        if ($this->crw['lists'] !== false) {
            return $this->crw['lists'];
        }
        $this->crw['lists'] = null;
        $kept = $this->sget('crw/lists');
        $file = $this->crw['file'];
        if ($file !== '') {
            clearstatcache(true, $file);
            $st = @stat($file);
            $sig = $st !== false ? 'file:' . $file . ':' . $st['mtime'] . ':' . $st['size'] : 'file:' . $file . ':missing';
            if (is_array($kept) && ($kept['sig'] ?? '') === $sig) {
                if (!empty($kept['lists'])) {
                    $this->useCrawlerLists($kept);
                }
                return $this->crw['lists'];
            }
            try {
                if ($st === false || !is_file($file) || $st['size'] > 2 * Crawlers::MAX_BYTES) {
                    throw new \RuntimeException('not a regular file under 2 MB');
                }
                $rep = $this->loadCrawlerRanges(json_decode((string) file_get_contents($file), true), 'file', $sig);
                if (!$rep['updated']) {
                    throw new \RuntimeException((string) (array_values($rep['kept'])[0] ?? 'no operator list in it'));
                }
                if ($rep['kept']) {
                    $ids = array_keys($rep['kept']);
                    $this->log('warn', 'crawlers_file_partial', 'Crawler ranges file: the built-in list was kept for ' . implode(', ', array_slice($ids, 0, 8)) . ' (' . substr((string) $rep['kept'][$ids[0]], 0, 80) . ').');
                }
            } catch (\Throwable $e) {
                // Remember the verdict for this version of the file, so it is not parsed again on every request.
                $this->sset('crw/lists', ['sig' => $sig, 'lists' => null], 0);
                $this->log('warn', 'crawlers_file', 'The crawler ranges file could not be used (' . substr($e->getMessage(), 0, 80) . '); the built-in snapshot of ' . Crawlers::snapshot() . ' stays in effect.');
            }
            return $this->crw['lists'];
        }
        if (is_array($kept) && !empty($kept['lists']) && strncmp((string) ($kept['sig'] ?? ''), 'file:', 5) !== 0) {
            $this->useCrawlerLists($kept);
        }
        return $this->crw['lists'];
    }

    private function useCrawlerLists(array $kept): void
    {
        $this->crw['lists'] = $kept['lists'];
        $this->crw['source'] = (string) ($kept['source'] ?? 'loaded');
        $this->crw['updated'] = $kept['updated'] ?? null;
        $this->crw['table'] = null;
    }

    // Which known crawler (if any) an address belongs to: '' or an operator id. Published ranges and
    // allowCrawlerCidrs are a table lookup. With DNS verification on, an address outside every range is known only
    // once its lookup has finished: the lookup is queued here and runs after the response (or from the scheduled
    // `redme-shield tick`), and until it has answered the address is not a crawler.
    private function crawlerOfInternal(string $ip, bool $start): string
    {
        $k = &$this->crw;
        if (!$k['on'] || $ip === '') {
            return '';
        }
        if ($k['custom'] !== null && $k['custom']->has($ip)) {
            return 'custom';
        }
        if ($k['table'] === null) {
            $k['table'] = Crawlers::table($this->crawlerLists(), $k['skip'], $this->store);
        }
        $id = Crawlers::find($k['table'], $ip);
        if ($id !== '' || $k['dns'] === null || Ip::isProtected($ip)) {
            return $id;
        }
        $known = $this->sget('dns/' . $ip);
        if (is_array($known) && ($known['until'] ?? 0) > $this->nowMs()) {
            return (string) ($known['id'] ?? '');
        }
        if ($start) {
            $this->crawlerDnsQueue($ip);
        }
        return '';
    }

    /** '' or the id of the known crawler this address belongs to, from what is known right now (no waiting). */
    public function crawlerOf($ip): string
    {
        try {
            return $this->crawlerOfInternal(Ip::clean($ip), true);
        } catch (\Throwable $e) {
            return '';
        }
    }

    /**
     * Like crawlerOf(), but when DNS verification is on and the address is not known yet, the lookup is done now.
     * It blocks for as long as the resolver takes: for the CLI, tests and scheduled jobs, not for a waiting request.
     */
    public function verifyCrawler($ip): string
    {
        $cip = Ip::clean($ip);
        $id = $this->crawlerOfInternal($cip, false);
        if ($id !== '' || $this->crw['dns'] === null || $cip === '' || Ip::isProtected($cip)) {
            return $id;
        }
        $known = $this->sget('dns/' . $cip);
        if (is_array($known) && ($known['until'] ?? 0) > $this->nowMs()) {
            return (string) ($known['id'] ?? '');
        }
        $id = $this->crawlerDnsRun($cip);
        if ($id === null) {
            $this->crawlerDnsQueue($cip); // no slot free: it stays queued for a worker that has one
            $id = '';
        }
        $this->flush();
        return $id;
    }

    private function crawlerPass(string $id, string $rule, string $ip, string $pl): void
    {
        $this->bump('c', 'crwPassed');
        $this->bump('crwRule', $rule);
        $this->bump('crwBy', $id);
        $this->bump('min', 'crawler');
        // Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
        // reported each time (within the event budget): a crawler has no reason to send one.
        if ($rule !== 'canary') {
            $key = 'cs/' . $ip . '|' . $rule;
            if ($this->sget($key) !== null) {
                return;
            }
            $this->sset($key, 1, 600);
        }
        $this->seen('crawler_pass', $ip, $pl, $rule, $id);
    }

    // host name -> operator id when the name lies under an accepted suffix and, where the rule names a form, has it
    // ('' otherwise). A form is: exactly one label under the suffix, starting with the rule's prefix and followed by
    // digits, a-f and "-" only (the address written into the name).
    private function crawlerDnsSuffix(string $host): string
    {
        if (strlen($host) > 253 || preg_match('/^[a-z0-9._-]+$/D', $host) !== 1) {
            return '';
        }
        $sfx = $this->crw['dns']['suffixes'];
        $first = strpos($host, '.');
        for ($at = $first; $at !== false && $at > 0; $at = strpos($host, '.', $at + 1)) {
            $rules = $sfx[substr($host, $at + 1)] ?? null;
            if ($rules === null) {
                continue;
            }
            foreach ($rules as $r) {
                if ($r[1] === '' || ($at === $first && Crawlers::labelFits($host, $at, $r[1]))) {
                    return $r[0];
                }
            }
        }
        return '';
    }

    // Bounded: at most Crawlers::DNS_QUEUE addresses wait at once. Beyond that the address is simply not verified now
    // (the ordinary rules apply to it, exactly as without this feature).
    private function crawlerDnsQueue(string $ip): void
    {
        $full = false;
        $this->supd('meta/dnsq', static function ($q) use ($ip, &$full) {
            $q = is_array($q) ? array_values($q) : [];
            if (in_array($ip, $q, true)) {
                return $q;
            }
            if (count($q) >= Crawlers::DNS_QUEUE) {
                $full = true;
                return $q;
            }
            $q[] = $ip;
            return $q;
        }, 600);
        if ($full) {
            $this->bump('c', 'dnsSkipped');
        } else {
            $this->bgWanted = true;
        }
    }

    /** Verifies the queued addresses (at most $max, and it stops early when the resolver is slow). Returns how many were looked up. */
    public function processDnsQueue(int $max = 4): int
    {
        if ($this->crw['dns'] === null) {
            return 0;
        }
        $take = [];
        $this->supd('meta/dnsq', static function ($q) use (&$take, $max) {
            $q = is_array($q) ? array_values($q) : [];
            $take = array_slice($q, 0, $max);
            $rest = array_slice($q, $max);
            return $rest ?: null;
        }, 600);
        $done = 0;
        $back = [];
        $budget = microtime(true) + 4 * $this->crw['dns']['timeoutMs'] / 1000 + 1;
        foreach ($take as $k => $ip) {
            if (!is_string($ip) || microtime(true) > $budget) {
                break;
            }
            if ($this->crawlerDnsRun($ip) === null) {
                // No lookup slot is free: this address and the ones behind it stay queued, and the worker is done.
                $back = array_slice($take, $k);
                break;
            }
            $done++;
        }
        if ($back) {
            $this->supd('meta/dnsq', static function ($q) use ($back) {
                $out = [];
                foreach (array_merge($back, is_array($q) ? array_values($q) : []) as $x) {
                    if (is_string($x) && !in_array($x, $out, true) && count($out) < Crawlers::DNS_QUEUE) {
                        $out[] = $x;
                    }
                }
                return $out ?: null;
            }, 600);
        }
        $this->flush();
        return $done;
    }

    /** The client network an address is counted under for lookup slots: its IPv4 /24 or IPv6 /48. */
    private static function dnsNet(string $ip): string
    {
        if (strpos($ip, ':') === false) {
            return substr($ip, 0, (int) strrpos($ip, '.') + 1);
        }
        $bin = Ip::bin($ip);
        return $bin === null ? $ip : Ip::v6text(substr($bin, 0, 6) . str_repeat("\0", 10)) . '/48';
    }

    /**
     * A lookup slot, leased for DNS_LEASE_MS (one whose worker died frees itself): at most DNS_SLOTS lookups run at once
     * for the installation and at most one for a client network (an IPv4 /24, an IPv6 /48), so that a resolver that is
     * slow for one range of addresses holds one worker and not all of them. Returns the lease, or '' when there is no
     * slot for this address.
     */
    private function dnsSlotTake(string $ip): string
    {
        $net = self::dnsNet($ip);
        $now = $this->nowMs();
        $lease = bin2hex(random_bytes(6));
        $taken = false;
        $this->supd('dns/slots', static function ($cur) use ($lease, $net, $now, &$taken) {
            $taken = false;
            $cur = is_array($cur) ? $cur : [];
            $busy = false;
            foreach ($cur as $k => $row) {
                if (!is_array($row) || !is_numeric($row[0] ?? null) || $row[0] <= $now || !is_string($row[1] ?? null)) {
                    unset($cur[$k]);
                } elseif ($row[1] === $net) {
                    $busy = true;
                }
            }
            if (!$busy && count($cur) < self::DNS_SLOTS) {
                $cur[$lease] = [$now + self::DNS_LEASE_MS, $net];
                $taken = true;
            }
            return $cur ?: null;
        }, 60);
        return $taken ? $lease : '';
    }

    private function dnsSlotFree(string $lease): void
    {
        $this->supd('dns/slots', static function ($cur) use ($lease) {
            if (is_array($cur)) {
                unset($cur[$lease]);
            }
            return $cur ?: null;
        }, 60);
    }

    /** Returns the operator id found ('' for none), or null when no lookup slot was free (nothing was looked up). */
    private function crawlerDnsRun(string $ip): ?string
    {
        $now = $this->nowMs();
        $known = $this->sget('dns/' . $ip);
        if (is_array($known) && is_numeric($known['until'] ?? null) && $known['until'] > $now) {
            return (string) ($known['id'] ?? '');
        }
        $lease = $this->dnsSlotTake($ip);
        if ($lease === '') {
            return null;
        }
        try {
            return $this->crawlerDnsLookup($ip);
        } finally {
            $this->dnsSlotFree($lease);
        }
    }

    private function crawlerDnsLookup(string $ip): string
    {
        // One lookup (a reverse and a forward query) per address per window. The address is marked before the lookup
        // starts, so that a lookup that is slow, fails or never returns (the worker is stopped) is not started again,
        // by the next request or by another worker, until the window (Crawlers::DNS_ERR_MS) is over. Until the
        // answer is known the address is an ordinary client, as before.
        $now = $this->nowMs();
        $mine = false;
        $cur = $this->supd('dns/' . $ip, static function ($known) use ($now, &$mine) {
            if (is_array($known) && is_numeric($known['until'] ?? null) && $known['until'] > $now) {
                return $known;
            }
            $mine = true;
            return ['id' => '', 'until' => $now + Crawlers::DNS_ERR_MS];
        }, (int) (Crawlers::DNS_ERR_MS / 1000));
        if (!$mine) {
            return is_array($cur) ? (string) ($cur['id'] ?? '') : '';
        }
        $this->bump('c', 'dnsLookups');
        try {
            $r = $this->crawlerDnsVerify($ip);
        } catch (\Throwable $e) {
            $r = ['id' => '', 'sure' => false];
        }
        $id = (string) ($r['id'] ?? '');
        $ttlMs = $id !== '' ? Crawlers::DNS_OK_MS : (!empty($r['sure']) ? Crawlers::DNS_NO_MS : Crawlers::DNS_ERR_MS);
        $this->sset('dns/' . $ip, ['id' => $id, 'until' => $this->nowMs() + $ttlMs], (int) ($ttlMs / 1000));
        if ($id !== '') {
            $this->bump('c', 'dnsVerified');
            // Whatever the ordinary rules did to this address while the lookup was pending is undone.
            $this->unquarantine($ip);
            $this->seen('crawler_verified', $ip, '', substr((string) ($r['host'] ?? ''), 0, 120), $id);
        } else {
            $this->bump('c', !empty($r['sure']) ? 'dnsUnverified' : 'dnsFailed');
        }
        return $id;
    }

    // Forward-confirmed reverse DNS: the address must have a PTR name under an accepted suffix, and that name must
    // resolve back to the same address. A PTR record alone proves nothing (whoever holds an address writes its PTR).
    // Returns ['id', 'sure', 'host']: `sure` is false when the answer is a resolver error or a timeout.
    private function crawlerDnsVerify(string $ip): array
    {
        $d = $this->crw['dns'];
        $six = strpos($ip, ':') !== false;
        $res = $d['resolver'] ?? null;
        if ($res === null) {
            $res = [
                'reverse' => static function (string $addr) {
                    $bin = Ip::bin($addr);
                    if ($bin === null) {
                        return [];
                    }
                    $arpa = strlen($bin) === 4
                        ? implode('.', array_reverse(explode('.', $addr))) . '.in-addr.arpa'
                        : implode('.', array_reverse(str_split(bin2hex($bin)))) . '.ip6.arpa';
                    $rows = @dns_get_record($arpa, DNS_PTR);
                    if ($rows === false) {
                        throw new \RuntimeException('resolver error');
                    }
                    return array_column($rows, 'target');
                },
                'resolve' => static function (string $host, int $family) {
                    $rows = @dns_get_record($host, $family === 6 ? DNS_AAAA : DNS_A);
                    if ($rows === false) {
                        throw new \RuntimeException('resolver error');
                    }
                    return array_column($rows, $family === 6 ? 'ipv6' : 'ip');
                },
            ];
        }
        // A resolver call cannot be interrupted, but no further one is started once the time allowed has passed.
        $deadline = microtime(true) + 4 * $d['timeoutMs'] / 1000;
        try {
            $names = ($res['reverse'])($ip);
            $tried = 0;
            foreach (array_slice(is_array($names) ? $names : [], 0, 8) as $raw) {
                $host = rtrim(strtolower(is_string($raw) ? $raw : ''), '.');
                $id = $this->crawlerDnsSuffix($host);
                if ($id === '') {
                    continue;
                }
                if (++$tried > 2) {
                    break;
                }
                if (microtime(true) > $deadline) {
                    return ['id' => '', 'sure' => false]; // too slow: remembered, like an error, for a few minutes
                }
                $back = ($res['resolve'])($host, $six ? 6 : 4);
                foreach (array_slice(is_array($back) ? $back : [], 0, 64) as $a) {
                    if (Ip::clean($a) === $ip) {
                        return ['id' => $id, 'sure' => true, 'host' => $host];
                    }
                }
            }
            return ['id' => '', 'sure' => true];
        } catch (\Throwable $e) {
            return ['id' => '', 'sure' => in_array($e->getMessage(), ['ENOTFOUND', 'ENODATA'], true)];
        }
    }

    /**
     * Replaces the ranges of the operators named in $doc (['ops' => [id => [cidr, …]]], as Crawlers::fetchRanges() and
     * `redme-shield crawlers update` produce) and keeps them in the store. An operator's list is taken only if every
     * entry validates and it neither shrank by more than half nor grew beyond the limits; otherwise the list in use
     * is kept and the reason reported. Returns ['updated' => [ids], 'kept' => [id => reason]].
     */
    public function loadCrawlerRanges($doc, string $source = 'loaded', string $sig = ''): array
    {
        $rep = ['updated' => [], 'kept' => []];
        $given = is_array($doc) && isset($doc['ops']) && is_array($doc['ops']) && ($doc['ops'] === [] || array_keys($doc['ops']) !== range(0, count($doc['ops']) - 1)) ? $doc['ops'] : null;
        if ($given === null) {
            $rep['kept']['*'] = 'not a crawler ranges document';
            return $rep;
        }
        $spec = Crawlers::spec();
        $inUse = $sig !== '' ? null : $this->crawlerLists(); // a file is judged against the built-in snapshot
        $cur = $inUse ?? Crawlers::builtinLists();
        $next = $cur;
        $grew = [];
        foreach ($spec['ids'] as $id) {
            if (!array_key_exists($id, $given)) {
                continue;
            }
            $list = $given[$id];
            try {
                if (!is_array($list) || count(array_filter($list, 'is_string')) !== count($list)) {
                    throw new \RuntimeException('not a list of prefixes');
                }
                $list = array_values($list);
                Crawlers::checkList($list);
                $had = $inUse !== null ? count($cur[$id] ?? []) : (int) $spec['published'][$id];
                $n = count($list);
                if ($n * 2 < $had) {
                    throw new \RuntimeException("shrank from {$had} to {$n} entries");
                }
                if ($n > max($had * Crawlers::GROW, Crawlers::GROW_ENTRIES)) {
                    throw new \RuntimeException("grew from {$had} to {$n} entries");
                }
                [$was4, $was6] = Crawlers::space($cur[$id] ?? []);
                [$now4, $now6] = Crawlers::space($list);
                $i = static function (float $x): string {
                    return sprintf('%.0f', floor($x));
                };
                if ($now4 > Crawlers::MAX_V4) {
                    throw new \RuntimeException("covers {$i($now4)} IPv4 addresses, more than the " . Crawlers::MAX_V4 . ' allowed for one operator');
                }
                if ($now6 > Crawlers::MAX_V6) {
                    throw new \RuntimeException("covers {$i($now6)} IPv6 /64s, more than the " . Crawlers::MAX_V6 . ' allowed for one operator');
                }
                if ($now4 > max($was4 * Crawlers::GROW, Crawlers::GROW_V4)) {
                    throw new \RuntimeException("covers {$i($now4)} IPv4 addresses, more than " . Crawlers::GROW . " times the {$i($was4)} in use");
                }
                if ($now6 > max($was6 * Crawlers::GROW, Crawlers::GROW_V6)) {
                    throw new \RuntimeException("covers {$i($now6)} IPv6 /64s, more than " . Crawlers::GROW . " times the {$i($was6)} in use");
                }
                if ($now4 > $was4 * 1.5 && $now4 > Crawlers::GROW_V4) {
                    $grew[] = "{$id} {$i($was4)} to {$i($now4)} IPv4 addresses";
                }
                $next[$id] = array_map('trim', $list);
                $rep['updated'][] = $id;
            } catch (\Throwable $e) {
                $rep['kept'][$id] = substr($e->getMessage(), 0, 120);
            }
        }
        if ($rep['updated']) {
            $t4 = 0.0;
            $t6 = 0.0;
            foreach ($next as $list) {
                [$a, $b] = Crawlers::space($list);
                $t4 += $a;
                $t6 += $b;
            }
            if ($t4 > Crawlers::TOTAL_V4 || $t6 > Crawlers::TOTAL_V6) {
                foreach ($rep['updated'] as $id) {
                    $rep['kept'][$id] = sprintf('the combined ranges would cover %.0f IPv4 addresses and %.0f IPv6 /64s, more than the %d and %d allowed', $t4, floor($t6), Crawlers::TOTAL_V4, Crawlers::TOTAL_V6);
                }
                $rep['updated'] = [];
                return $rep;
            }
            $updated = isset($doc['updated']) && is_string($doc['updated']) && preg_match('/^[0-9T:.Z+-]{10,35}$/D', $doc['updated']) === 1 ? $doc['updated'] : gmdate('Y-m-d\TH:i:s.000\Z');
            $kept = ['sig' => $sig, 'lists' => $next, 'source' => substr($source, 0, 16), 'updated' => $updated];
            $this->sset('crw/lists', $kept, 0);
            $this->useCrawlerLists($kept);
            if ($grew) {
                $this->log('warn', 'crawlers_list_grew', 'Crawler ranges: a list grew by more than half (' . implode('; ', array_slice($grew, 0, 4)) . "). Check that the source is the operator's own.");
            }
        }
        return $rep;
    }

    /**
     * Opt-in: downloads the published lists now and applies them. Nothing calls this for you, and it blocks while it
     * downloads: run it from `redme-shield crawlers update` or a scheduled job.
     */
    public function refreshCrawlerRanges(int $timeoutMs = 5000): array
    {
        if (!$this->crw['on']) {
            return ['updated' => [], 'kept' => ['*' => 'known crawlers are switched off']];
        }
        $doc = Crawlers::fetchRanges($timeoutMs, $this->transport);
        $rep = $this->loadCrawlerRanges($doc, 'refreshed');
        $refused = array_keys($rep['kept']);
        foreach ($doc['failed'] as $id => $why) {
            $rep['kept'][$id] = $why;
        }
        if ($refused) {
            $this->log('warn', 'crawlers_update_kept', 'Crawler range update: the ranges in use were kept for ' . implode(', ', array_slice($refused, 0, 8)) . ' (' . substr((string) $rep['kept'][$refused[0]], 0, 100) . ').');
        }
        return $rep;
    }

    private function crawlerStats(array $statsDoc): array
    {
        $k = $this->crw;
        $c = (array) ($statsDoc['c'] ?? []);
        $dns = ['enabled' => false];
        if ($k['dns'] !== null) {
            $sfx = [];
            foreach ($k['dns']['suffixes'] as $s => $rules) {
                foreach ($rules as $r) {
                    $sfx[] = $r[1] !== '' ? "{$r[1]}*.{$s}" : (string) $s;
                }
            }
            $q = $this->sget('meta/dnsq');
            $dns = ['enabled' => true, 'suffixes' => $sfx, 'refused' => $k['dns']['refused'], 'timeoutMs' => $k['dns']['timeoutMs'], 'queued' => is_array($q) ? count($q) : 0,
                'lookups' => (int) ($c['dnsLookups'] ?? 0), 'verified' => (int) ($c['dnsVerified'] ?? 0), 'unverified' => (int) ($c['dnsUnverified'] ?? 0), 'failed' => (int) ($c['dnsFailed'] ?? 0), 'skipped' => (int) ($c['dnsSkipped'] ?? 0)];
        }
        if ($k['on']) {
            try {
                $this->crawlerLists();
            } catch (\Throwable $e) {
                // the built-in snapshot stays in effect
            }
            $k = $this->crw;
        }
        $ops = [];
        foreach (Crawlers::spec()['ids'] as $id) {
            if (!isset($k['skip'][$id])) {
                $ops[] = $id;
            }
        }
        return [
            'enabled' => $k['on'],
            'snapshot' => Crawlers::snapshot(),
            'source' => $k['source'],
            'updated' => $k['updated'] ?? Crawlers::snapshot(),
            'operators' => $ops,
            'customRanges' => $k['custom'] ? $k['custom']->size() : 0,
            'passed' => (int) ($c['crwPassed'] ?? 0),
            'byRule' => (array) ($statsDoc['crwRule'] ?? []),
            'byCrawler' => (array) ($statsDoc['crwBy'] ?? []),
            'dns' => $dns,
        ];
    }

    // ==== paired mode =========================================================================================
    // The paired mode (REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET set): signed calls to the rule server, the lists it
    // sends, and the telemetry that goes back. The wire protocol is the one the other engines speak.
    //
    // An unpaired engine never comes here: it makes no network call at all.
    //
    // PHP cannot keep a timer running between requests, so the periodic work (rule refresh, sending queued reports,
    // the dependency inventory, crawler DNS checks) is done in tick(), which is called
    //   - after the response has been handed to the client (PHP-FPM / LiteSpeed: fastcgi_finish_request), or
    //   - by a scheduled `vendor/bin/redme-shield tick` (cron), which is the only way under SAPIs that cannot finish a
    //     request early. A request is never made to wait for it.
    //

    /** @var Lists|null */
    private $listsMemo = null;
    private $listsLoaded = false;
    private $bgWanted = false;
    private $cloudDoc = null;
    private $out = ['probes' => [], 'events' => []];
    private $lastSigned = false;
    /** Whether the last "not modified" answer carried a valid signature. */
    private $last304Signed = false;

    /** The lists of a paired rule server, or null when there are none (unpaired, not received yet, or too old). */
    private function lists(): ?Lists
    {
        if ($this->listsLoaded) {
            return $this->listsMemo;
        }
        $this->listsLoaded = true;
        $this->listsMemo = null;
        if (!$this->cloudEnabled) {
            return null;
        }
        $meta = $this->sget('lists/meta');
        if (!is_array($meta) || !isset($meta['gen'])) {
            return null;
        }
        // Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
        if ($this->listsMaxStaleMs > 0 && is_numeric($meta['listsOk'] ?? null) && $meta['listsOk'] > 0 && $this->nowMs() - $meta['listsOk'] > $this->listsMaxStaleMs) {
            return null;
        }
        return $this->listsMemo = new Lists($meta, $this->store);
    }

    private function cloud(): array
    {
        if ($this->cloudDoc === null) {
            $d = $this->sget('cloud/state');
            $d = is_array($d) ? $d : [];
            foreach (['fails', 'pausedUntil', 'lastOk', 'listsOk', 'nextRefresh', 'sbomSentAt', 'sbomTry', 'probesAt', 'nextTick', 'lastTick', 'signedAt', 'recheckMs'] as $numeric) {
                if (isset($d[$numeric]) && !is_numeric($d[$numeric])) {
                    unset($d[$numeric]);
                }
            }
            // `signedAt` and `recheckMs` are kept with the rest of this state: a PHP process is gone after a request,
            // and when an earlier one last had a signed answer must hold for the next.
            $this->cloudDoc = $d + ['state' => $this->cloudEnabled ? 'starting' : 'off', 'fails' => 0, 'pausedUntil' => 0, 'lastOk' => 0, 'listsOk' => 0, 'listsExpired' => false, 'nextRefresh' => 0, 'signedLists' => false, 'skewS' => null, 'sbomSentAt' => 0, 'sbomTry' => 0, 'probesAt' => 0, 'nextTick' => 0, 'lastTick' => 0, 'signedAt' => 0, 'recheckMs' => 0];
        }
        return $this->cloudDoc;
    }

    private function saveCloud(): void
    {
        if ($this->cloudDoc !== null) {
            $this->sset('cloud/state', $this->cloudDoc, 0);
        }
    }

    private function cloudReady(): bool
    {
        $cl = $this->cloud();
        return $this->cloudEnabled && $this->nowMs() >= $cl['pausedUntil'] && $cl['state'] !== 'degraded' && $cl['state'] !== 'auth_failed';
    }

    private function cloudOk(): void
    {
        $this->cloud();
        $was = $this->cloudDoc['state'];
        $this->cloudDoc['fails'] = 0;
        $this->cloudDoc['lastOk'] = $this->nowMs();
        $this->cloudDoc['state'] = 'ok';
        if ($was === 'degraded' || $was === 'auth_failed') {
            $this->unwarn(['cloud_degraded', 'cloud_auth', 'cloud_recovered']);
            $this->log('info', 'cloud_recovered', 'Cloud connection recovered; rule updates and telemetry resumed.');
            $this->notify(['type' => 'cloud_recovered']);
        }
    }

    private function cloudFail(string $kind, $detail): void
    {
        $this->cloud();
        $cl = &$this->cloudDoc;
        if ($kind === 'rate_limited') {
            // Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure.
            $cl['pausedUntil'] = $this->nowMs() + $detail;
            $this->notify(['type' => 'cloud_paused', 'ms' => $detail]);
            return;
        }
        if ($kind === 'auth') {
            if ($cl['state'] !== 'auth_failed') {
                $cl['state'] = 'auth_failed';
                $skew = $cl['skewS'] !== null && abs($cl['skewS']) > 120 ? " This host's clock differs from the server by {$cl['skewS']}s, which invalidates request signatures." : '';
                $this->log('warn', 'cloud_auth', "Cloud rejected the signed request (HTTP {$detail}). Local rules stay active; rule updates and telemetry are paused.{$skew} Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with `vendor/bin/redme-shield doctor`.");
                $this->notify(['type' => 'cloud_degraded', 'reason' => 'auth']);
            }
            $cl['fails']++;
            return;
        }
        $cl['fails']++;
        if ($cl['fails'] >= 3 && $cl['state'] !== 'degraded') {
            $cl['state'] = 'degraded';
            $this->unwarn(['cloud_recovered']);
            $this->log('warn', 'cloud_degraded', "Cloud unreachable ({$detail}). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.");
            $this->notify(['type' => 'cloud_degraded', 'reason' => (string) $detail]);
        }
    }

    /**
     * One signed call. Returns the decoded document, or null for 304. Throws on every failure. With $text the answer is
     * ['text' => the body itself], and a failure does not change the state of the connection.
     */
    private function signedCall(string $method, string $path, string $bodyStr = '', string $etag = '', bool $probe = false, bool $text = false): ?array
    {
        if (!$probe && $this->nowMs() < $this->cloud()['pausedUntil']) {
            throw new \RuntimeException('CLOUD_PAUSED');
        }
        $this->lastSigned = false;
        $this->last304Signed = false;
        // The version of the rules in use goes back in a header: only a short printable token does.
        if ($etag !== '' && preg_match(self::ETAG_RX, $etag) !== 1) {
            $etag = '';
        }
        $ts = (string) time();
        $nonce = bin2hex(random_bytes(16));
        $sig = hash_hmac('sha256', "{$ts}\n{$nonce}\n{$method}\n{$path}\n" . hash('sha256', $bodyStr), $this->sec);
        $headers = [
            'content-type' => 'application/json',
            'x-shield-key' => $this->keyId,
            'x-shield-ts' => $ts,
            'x-shield-nonce' => $nonce,
            'x-shield-sig' => $sig,
            'user-agent' => 'redmeshield-php/' . self::VERSION . ' sdk/' . self::SDK_VERSION,
        ];
        if ($etag !== '') {
            $headers['if-none-match'] = $etag;
        }
        try {
            $r = ($this->transport)($method, $this->base . $path, $headers, $method === 'POST' ? $bodyStr : '', $this->timeoutMs, self::MAX_RESP_BYTES);
        } catch (\Throwable $e) {
            $r = ['status' => 0, 'headers' => [], 'body' => '', 'error' => 'network'];
        }
        $status = (int) ($r['status'] ?? 0);
        $h = isset($r['headers']) && is_array($r['headers']) ? $r['headers'] : [];
        $txt = (string) ($r['body'] ?? '');
        if ($text) {
            if ($status < 200 || $status > 299 || strlen($txt) > self::MAX_RESP_BYTES) {
                throw new \RuntimeException("HTTP_{$status}");
            }
            return ['text' => $txt];
        }
        if ($status === 0) {
            if (($r['error'] ?? '') === 'RESPONSE_TOO_LARGE') {
                throw new \RuntimeException('RESPONSE_TOO_LARGE');
            }
            $this->cloudFail('network', substr((string) ($r['error'] ?? 'network'), 0, 40));
            throw new \RuntimeException((string) ($r['error'] ?? 'network'));
        }
        $srv = isset($h['date']) ? strtotime((string) $h['date']) : false;
        if ($srv !== false) {
            $this->cloud();
            $this->cloudDoc['skewS'] = time() - $srv;
        }
        $ra = $h['retry-after'] ?? '';
        if ($status === 429 || ($status === 503 && $ra !== '')) {
            $s = is_numeric($ra) && (float) $ra > 0 ? (float) $ra : 30;
            $this->cloudFail('rate_limited', max(1000, min(300000, $s * 1000)));
            throw new \RuntimeException("HTTP_{$status}");
        }
        if ($status === 401 || $status === 403) {
            $this->cloudFail('auth', $status);
            throw new \RuntimeException("HTTP_{$status}");
        }
        if ($status === 304) {
            // Not modified. It confirms the rules in use only when it answers a version this engine asked about and,
            // where rules documents are signed, carries a signature of its own (over the nonce, the status and an empty body).
            if ($etag === '') {
                $this->cloudFail('http', 'unexpected 304');
                throw new \RuntimeException('UNEXPECTED_304');
            }
            $sig304 = (string) ($h['x-shield-resp-sig'] ?? '');
            $ok304 = false;
            if ($sig304 !== '') {
                $want = hash_hmac('sha256', "resp\n{$nonce}\n304\n" . hash('sha256', ''), $this->sec);
                $ok304 = hash_equals($want, $sig304);
                if (!$ok304) {
                    $this->cloudFail('http', 'bad response signature');
                    throw new \RuntimeException('BAD_RESPONSE_SIGNATURE');
                }
            }
            $this->cloudOk();
            $this->last304Signed = $ok304;
            return null;
        }
        if ($status < 200 || $status > 299) {
            if ($status >= 500) {
                $this->cloudFail('http', "HTTP {$status}");
            }
            throw new \RuntimeException("HTTP_{$status}");
        }
        if (strlen($txt) > self::MAX_RESP_BYTES) {
            throw new \RuntimeException('RESPONSE_TOO_LARGE');
        }
        // Optional response authentication (servers that send it): HMAC over our nonce + status + body hash.
        $rsig = (string) ($h['x-shield-resp-sig'] ?? '');
        if ($rsig !== '') {
            $want = hash_hmac('sha256', "resp\n{$nonce}\n{$status}\n" . hash('sha256', $txt), $this->sec);
            if (!hash_equals($want, $rsig)) {
                $this->cloudFail('http', 'bad response signature');
                throw new \RuntimeException('BAD_RESPONSE_SIGNATURE');
            }
            $this->lastSigned = true;
        }
        // An answer is a JSON object. Anything else (null, a number, a string, true, false, a list) is a malformed
        // answer like invalid JSON: nothing is confirmed by it.
        $doc = json_decode($txt, true);
        if (!is_array($doc) || substr(ltrim($txt, " \t\r\n"), 0, 1) !== '{') {
            $why = json_last_error() !== JSON_ERROR_NONE ? 'invalid JSON in response' : 'response is not a JSON object';
            $this->cloudFail('http', $why);
            throw new \RuntimeException($why);
        }
        $this->cloudOk();
        return $doc;
    }

    /** Fetches the lists now (blocking, at most timeoutMs for each of the two calls it may take). True when the rule server answered. */
    public function refreshNow(): bool
    {
        if (!$this->cloudEnabled) {
            return false;
        }
        $this->cloud();
        $ok = false;
        try {
            $prev = $this->sget('lists/meta');
            $prev = is_array($prev) ? $prev : [];
            // Lists kept in an older layout are not read (see Lists::has): the whole document is asked for. So are lists
            // kept from an unsigned document where signatures are required: only a signed answer replaces them. And lists
            // that a release before 7.3.0 kept: it did not read which list of throw-away mailboxes is current.
            $stale = $this->cloudDoc['listsExpired'] || !isset($prev['gen']) || (int) ($prev['fmt'] ?? 0) !== Lists::FMT || ($this->requireSignedLists && ($prev['signed'] ?? false) !== true) || !isset($prev['mail']);
            $doc = $this->signedCall('GET', '/v1/lists', '', $stale ? '' : (string) ($prev['version'] ?? ''), $this->nowMs() >= $this->cloudDoc['pausedUntil']);
            $now = $this->nowMs();
            // Where rules documents must be signed (the default), an unsigned answer confirms and changes nothing.
            $mustSign = $this->requireSignedLists;
            $unconfirmed = false;
            if ($doc !== null) {
                if (!$this->lastSigned && $mustSign) {
                    throw new \RuntimeException('UNSIGNED_LISTS_REJECTED');
                }
                if ($this->lastSigned) {
                    $this->cloudDoc['signedAt'] = $now;
                }
                $meta = Lists::compile($doc, $this->store, $prev);
                $meta['signed'] = $this->lastSigned;
                $meta['listsOk'] = $now;
                $meta['mail'] = 1;
                $this->sset('lists/meta', $meta, 0);
                $this->cloudDoc['signedLists'] = $this->lastSigned;
                if ($meta['rejected']) {
                    $ranges = (int) ($meta['rejectedRanges'] ?? 0);
                    $this->log('info', 'rules_rejected', "{$meta['rejected']} rule(s) from the cloud were not applied locally: {$ranges} address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, " . ($meta['rejected'] - $ranges) . " path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.");
                }
            } elseif ($mustSign && !$this->last304Signed) {
                // Not modified, but not signed: the rules in use keep their age, and after about an hour without a
                // signed answer the whole document is asked for again.
                if ((float) $this->cloudDoc['recheckMs'] <= 0) {
                    $this->cloudDoc['recheckMs'] = self::recheckMs();
                }
                if ($now - (float) $this->cloudDoc['signedAt'] > (float) $this->cloudDoc['recheckMs']) {
                    if (isset($prev['gen'])) {
                        $prev['version'] = '';
                        $this->sset('lists/meta', $prev, 0);
                    }
                    $this->cloudDoc['recheckMs'] = self::recheckMs();
                }
                $unconfirmed = true;
            } else {
                if ($this->last304Signed) {
                    $this->cloudDoc['signedAt'] = $now;
                }
                if (isset($prev['gen'])) {
                    $prev['listsOk'] = $now;
                    $this->sset('lists/meta', $prev, 0);
                }
            }
            $this->listsLoaded = false;
            if (!$unconfirmed) {
                $this->cloudDoc['listsOk'] = $now;
                if ($this->cloudDoc['listsExpired']) {
                    $this->cloudDoc['listsExpired'] = false;
                    $this->unwarn(['lists_expired']);
                }
            }
            $this->lastError = null;
            $ok = true;
            $sha = $doc !== null && $this->lastSigned ? ($doc['disposable_sha'] ?? '') : '';
            $this->refreshMailList(is_string($sha) && preg_match('/^[0-9a-f]{20}$/D', $sha) === 1 ? $sha : '');
        } catch (\Throwable $e) {
            $this->lastError = substr($e->getMessage(), 0, 120);
            if ($this->lastError === 'UNSIGNED_LISTS_REJECTED') {
                $this->log('warn', 'unsigned_lists', 'The rule server answered without a valid signature, and rules documents must be signed (requireSignedLists is on by default; REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 switches it off); the update was not applied.');
            }
        }
        // Healthy: steady cadence. Failing: exponential backoff (capped at 5 min) with jitter; the next attempt is the probe.
        $fails = $this->cloudDoc['fails'];
        $backoff = $fails > 0 ? min(300000, $this->refreshMs * 2 ** min($fails, 6)) : $this->refreshMs;
        $this->cloudDoc['nextRefresh'] = $this->nowMs() + $backoff * ($fails > 0 ? 0.75 + mt_rand(0, 1000) / 2000 : 1) - 50;
        $this->saveCloud();
        return $ok;
    }

    /** How long (ms) an installation that was last answered with a signed rules document waits before it asks for the whole document again: 45 to 75 minutes. */
    private static function recheckMs(): float
    {
        return (45 + mt_rand(0, 30000) / 1000) * 60000;
    }

    private function recordProbe(string $stage, string $method, string $host, string $path, string $query, int $statusCode, string $clientIp, string $ua): void
    {
        if (!$this->cloudEnabled) {
            return;
        }
        $now = time();
        $cip = Ip::clean($clientIp);
        if ($cip !== '' && Ip::isProtected($cip)) {
            return; // loopback, private and link-local clients (local tests, health checks) are not reported
        }
        $pClean = self::shapePath($path, $this->pathWords);
        $qKeys = [];
        foreach (array_slice(explode('&', substr($query, 0, 1024)), 0, 16) as $kv) {
            $eq = strpos($kv, '=');
            if ($eq === false || $eq < 1) {
                continue; // a bare `?value` is data, not a key name
            }
            $k = substr(strtolower(trim(substr($kv, 0, $eq))), 0, 32);
            if (preg_match('/^[a-z_][a-z0-9_.\[\]-]*$/D', $k) === 1 && preg_match_all('/\d/', $k) <= 3 && preg_match(self::SENSITIVE_QKEY_RX, $k) !== 1) {
                $qKeys[] = $k;
            }
        }
        $key = intdiv($now, 60) . "|{$cip}|{$stage}|{$method}|{$pClean}|{$statusCode}";
        if (isset($this->out['probes'][$key])) {
            $this->out['probes'][$key]['n']++;
            return;
        }
        $this->out['probes'][$key] = ['ts' => $now, 'n' => 1, 'ip' => $cip, 'stage' => $stage, 'method' => substr($method !== '' ? $method : 'GET', 0, 10), 'host' => substr($host, 0, 120), 'path' => $pClean, 'query_keys' => $qKeys, 'status_code' => $statusCode, 'ua' => substr($ua, 0, 180)];
    }

    // Automatic telemetry (decoy / canary hits) is coalesced per address and budgeted, so a probe flood can never
    // turn this server into a request cannon or exhaust the workspace's cloud rate limit.
    private function autoEvent(string $kind, string $ip, array $detail): void
    {
        if (!$this->cloudEnabled || ($ip !== '' && Ip::isProtected($ip))) {
            return; // nothing is reported about loopback, private and link-local clients
        }
        $this->out['events'][] = ['auto' => true, 'kind' => $kind, 'ip' => $ip, 'detail' => $detail];
    }

    /** Reports something your application noticed (a failed login burst, an abuse report) to the paired rule server. Queued; sent by the next tick. */
    public function event(string $kind, array $what = []): void
    {
        if (!$this->cloudEnabled) {
            return;
        }
        $this->out['events'][] = ['auto' => false, 'kind' => substr($kind, 0, 64), 'ip' => Ip::clean($what['ip'] ?? ''), 'account' => (array) ($what['account'] ?? []), 'detail' => (array) ($what['detail'] ?? [])];
        try {
            $this->flush();
        } catch (\Throwable $e) {
            // fail open
        }
    }

    private function flushOut(): void
    {
        if (!$this->out['probes'] && !$this->out['events']) {
            return;
        }
        $out = $this->out;
        $this->out = ['probes' => [], 'events' => []];
        $now = $this->nowMs();
        $dropped = 0;
        $droppedProbes = 0;
        $this->supd('cloud/out', static function ($cur) use ($out, $now, &$dropped, &$droppedProbes) {
            $dropped = 0;
            $droppedProbes = 0;
            $cur = (is_array($cur) ? $cur : []) + ['probes' => [], 'events' => [], 'evSeen' => [], 'evTokens' => 20, 'evRefill' => $now];
            $recon = 0;
            foreach ($cur['probes'] as $pv) {
                $recon += ($pv['stage'] ?? '') === 'recon_404' ? 1 : 0;
            }
            foreach ($out['probes'] as $key => $item) {
                if (isset($cur['probes'][$key])) {
                    $cur['probes'][$key]['n'] += $item['n'];
                    continue;
                }
                // When the queue is full, reports of unknown paths (`recon_404`) keep a quarter of it and the rest keeps
                // three quarters: a flood of one kind never pushes the other one out. A report of the kind that is over
                // its part is dropped; otherwise it takes the place of the oldest one of the other kind.
                $isRecon = ($item['stage'] ?? '') === 'recon_404';
                if (count($cur['probes']) >= 256) {
                    $droppedProbes++;
                    if ($isRecon ? $recon >= 64 : $recon <= 64) {
                        continue;
                    }
                    foreach ($cur['probes'] as $pk => $pv) {
                        if ((($pv['stage'] ?? '') === 'recon_404') !== $isRecon) {
                            unset($cur['probes'][$pk]);
                            break;
                        }
                    }
                    $recon -= $isRecon ? 0 : 1;
                }
                $recon += $isRecon ? 1 : 0;
                $cur['probes'][$key] = $item;
            }
            foreach ($out['events'] as $e) {
                if (!empty($e['auto'])) {
                    $k = $e['kind'] . '|' . $e['ip'];
                    if (isset($cur['evSeen'][$k]) && $now - $cur['evSeen'][$k] < 10000) {
                        continue;
                    }
                    if (count($cur['evSeen']) >= 1024) {
                        $cur['evSeen'] = [];
                    }
                    $cur['evSeen'][$k] = $now;
                    $cur['evTokens'] = min(20, $cur['evTokens'] + (($now - $cur['evRefill']) / 1000));
                    $cur['evRefill'] = $now;
                    // The last 5 of the 20 tokens are kept for a canary trip: a flood of other reports cannot use up the
                    // report of a quarantine.
                    if ($cur['evTokens'] < ($e['kind'] === 'canary_trip' ? 1 : 1 + self::EVENT_RESERVE)) {
                        $dropped++;
                        continue;
                    }
                    $cur['evTokens'] -= 1;
                }
                if (count($cur['events']) >= 100) {
                    $dropped++;
                    continue;
                }
                unset($e['auto']);
                $cur['events'][] = $e;
            }
            return $cur;
        }, 3600);
        if ($dropped) {
            $this->bump('c', 'droppedEvents', $dropped);
        }
        if ($droppedProbes) {
            $this->bump('c', 'droppedProbes', $droppedProbes);
        }
        $this->bgWanted = true;
    }

    // Entries that expired, and the oldest ones when the store is over its cap, are removed at most once an hour. The
    // file store starts a clean-up of its own only when its count of new entries passes the cap; this is the regular one.
    private function cleanStore(): void
    {
        if (!($this->store instanceof FileStore)) {
            return;
        }
        $now = time();
        $due = false;
        $this->supd('meta/gc', static function ($next) use ($now, &$due) {
            if (is_numeric($next) && $next > $now) {
                return $next;
            }
            $due = true;
            return $now + 3600;
        }, 3600);
        if ($due) {
            try {
                $this->store->gc();
                $this->noteStoreEvictions();
            } catch (\Throwable $e) {
                $this->storeFail($e);
            }
        }
    }

    /** Cleans the store now, and counts and reports what had to be given up. Returns what the store says it did. */
    public function gc(): array
    {
        $res = $this->store->gc();
        $this->noteStoreEvictions();
        $this->flush();
        return is_array($res) ? $res : [];
    }

    /**
     * The periodic work, for whoever can afford to wait for it: rule refresh, queued reports, the dependency
     * inventory, crawler DNS checks, store clean-up. One process at a time (a 20-second lease in the store); stops at
     * the first network failure. Returns what it did.
     */
    public function tick(): array
    {
        $did = ['refreshed' => false, 'probes' => 0, 'events' => 0, 'sbom' => false, 'dns' => 0, 'busy' => false];
        if ($this->disabled) {
            return $did;
        }
        try {
            if ($this->crw['dns'] !== null) {
                $did['dns'] = $this->processDnsQueue();
            }
            $this->cleanStore();
            if (!$this->cloudEnabled) {
                $this->flush();
                return $did;
            }
            $now = $this->nowMs();
            $busy = false;
            $this->supd('cloud/lease', static function ($until) use ($now, &$busy) {
                $busy = is_numeric($until) && $until > $now;
                return $busy ? $until : $now + 20000;
            }, 30);
            if ($busy) {
                $did['busy'] = true;
                $this->flush();
                return $did;
            }
            $this->cloudDoc = null;
            $this->cloud();
            $cl = &$this->cloudDoc;
            if ($this->listsMaxStaleMs > 0 && $cl['listsOk'] && !$cl['listsExpired'] && $now - $cl['listsOk'] > $this->listsMaxStaleMs) {
                $prev = $this->sget('lists/meta');
                if (is_array($prev)) {
                    Lists::drop($this->store, $prev);
                }
                $this->sdel('lists/meta');
                $this->listsLoaded = false;
                $cl['listsExpired'] = true;
                $this->log('warn', 'lists_expired', 'No rule update for ' . round($this->listsMaxStaleMs / 3600000) . 'h: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).');
                $this->notify(['type' => 'lists_expired']);
            }
            $failed = false;
            if ($now >= $cl['nextRefresh'] && $now >= $cl['pausedUntil']) {
                $did['refreshed'] = $this->refreshNow();
                $failed = !$did['refreshed'];
            }
            $out = $this->sget('cloud/out');
            $out = is_array($out) ? $out : [];
            if (!$failed && !empty($out['probes']) && $this->cloudReady() && $this->nowMs() - $cl['probesAt'] >= 3000) {
                $items = array_values($out['probes']);
                $total = count($items);
                if ($total > 100) {
                    // One call carries 100 lines: a quarter of them is for unknown paths when there are that many.
                    $isRecon = static function ($p) { return ($p['stage'] ?? '') === 'recon_404'; };
                    $recon = array_values(array_filter($items, $isRecon));
                    $rest = array_values(array_filter($items, static function ($p) use ($isRecon) { return !$isRecon($p); }));
                    $rest = array_slice($rest, 0, 100 - min(count($recon), 25));
                    $items = array_merge($rest, array_slice($recon, 0, 100 - count($rest)));
                    $this->bump('c', 'droppedProbes', $total - count($items));
                }
                $this->supd('cloud/out', static function ($cur) {
                    if (is_array($cur)) {
                        $cur['probes'] = [];
                    }
                    return $cur;
                }, 3600);
                $cl['probesAt'] = $this->nowMs();
                try {
                    $this->signedCall('POST', '/v1/probes', (string) json_encode(['items' => $items], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE));
                    $did['probes'] = count($items);
                } catch (\Throwable $e) {
                    $this->bump('c', 'droppedProbes', count($items));
                    $failed = true;
                }
            }
            if (!$failed && !empty($out['events'])) {
                $send = [];
                $this->supd('cloud/out', static function ($cur) use (&$send) {
                    if (is_array($cur)) {
                        $send = array_slice((array) $cur['events'], 0, 10);
                        $cur['events'] = array_slice((array) $cur['events'], 10);
                    }
                    return $cur;
                }, 3600);
                foreach ($send as $e) {
                    if ($failed || !$this->cloudReady()) {
                        $this->bump('c', 'droppedEvents');
                        continue;
                    }
                    $payload = json_encode([
                        'kind' => substr((string) ($e['kind'] ?? ''), 0, 64),
                        'ip' => ($e['ip'] ?? '') !== '' ? $e['ip'] : null,
                        'account' => (object) ($e['account'] ?? []),
                        'detail' => (object) ($e['detail'] ?? []),
                        'sdk' => 'php/' . self::VERSION,
                    ], JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                    try {
                        $this->signedCall('POST', '/v1/events', (string) $payload);
                        $did['events']++;
                    } catch (\Throwable $e2) {
                        $this->lastError = substr($e2->getMessage(), 0, 120);
                        $failed = true;
                    }
                }
            }
            // Dependency inventory: every 12 h; after a failed attempt, not again for 10 minutes.
            $wall = microtime(true) * 1000;
            if (!$failed && $this->sbomEnabled && $cl['state'] === 'ok' && $wall - $cl['sbomSentAt'] >= 43200000 && $wall - $cl['sbomTry'] >= 600000) {
                $cl['sbomTry'] = $wall;
                $did['sbom'] = $this->reportSbomNow();
            }
            $cl['lastTick'] = $this->nowMs();
            $cl['nextTick'] = $cl['lastTick'] + min($this->refreshMs, 10000);
            $this->saveCloud();
            $this->sdel('cloud/lease');
            $this->flush();
        } catch (\Throwable $e) {
            $this->lastError = substr($e->getMessage(), 0, 120);
        }
        return $did;
    }

    /**
     * Call when the application has answered a request that was let through (the adapters do): records a 404/401
     * answer and writes this request's counters. Cheap, and safe to call before the response is sent.
     */
    public function finish(?array $ctx = null, ?int $status = null): void
    {
        if ($this->disabled) {
            return;
        }
        try {
            if ($ctx !== null && $status !== null) {
                $this->noteResponse($status, (array) ($ctx['who'] ?? []), (string) ($ctx['path'] ?? '/'), (string) ($ctx['method'] ?? 'GET'), (string) ($ctx['host'] ?? ''), (string) ($ctx['query'] ?? ''), (string) ($ctx['ua'] ?? ''), is_array($ctx['headers'] ?? null) ? $ctx['headers'] : []);
            }
            $this->flush();
        } catch (\Throwable $e) {
            // strict fail-open
        }
    }

    /**
     * Call only AFTER the response has been written (the adapters do, from a shutdown function or terminate()).
     * When periodic work is due and this SAPI can hand the response over first (PHP-FPM, LiteSpeed), the client is
     * released and tick() runs. Otherwise nothing happens here and the scheduled `redme-shield tick` does the work.
     */
    public function background(): void
    {
        if ($this->disabled || $this->background === 'off') {
            return;
        }
        try {
            $this->flush();
            $due = $this->bgWanted;
            if (!$due && $this->cloudEnabled) {
                $due = $this->nowMs() >= $this->cloud()['nextTick'];
            }
            if (!$due) {
                return;
            }
            $this->bgWanted = false;
            if ($this->background === 'auto' && self::releaseClient()) {
                @ignore_user_abort(true);
                // The application is done (this runs in the last shutdown function). Its session is written and
                // unlocked now, exactly as PHP would do a moment later, so that the visitor's next request does not
                // wait for this one's background work.
                self::releaseSession();
                $this->tick();
            } elseif ($this->cloudEnabled && $this->nowMs() - $this->cloud()['lastTick'] > 300000) {
                $this->log('warn', 'no_background', 'Rule updates and reports are waiting: this PHP setup cannot hand a response over before doing background work (no fastcgi_finish_request), and no scheduled run was seen in the last 5 minutes. Add a cron entry that runs `vendor/bin/redme-shield tick` every minute (with REDME_SHIELD_STORE=file so both see the same state). Local decoys, canaries and quarantine work without it.');
            }
        } catch (\Throwable $e) {
            // strict fail-open
        }
    }

    /** Writes and unlocks an open session (not on the command line). True when one was closed. */
    public static function releaseSession(string $sapi = PHP_SAPI): bool
    {
        if ($sapi !== 'cli' && function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
            return (bool) @session_write_close();
        }
        return false;
    }

    /** Hands the response over so the client stops waiting. False when this SAPI cannot do that. */
    private static function releaseClient(): bool
    {
        if (function_exists('fastcgi_finish_request')) {
            fastcgi_finish_request();
            return true;
        }
        if (function_exists('litespeed_finish_request')) {
            litespeed_finish_request();
            return true;
        }
        return PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg';
    }

    public function reportSbomNow(): bool
    {
        if (!$this->cloudEnabled || !$this->sbomEnabled) {
            return false;
        }
        try {
            $this->signedCall('POST', '/v1/sbom', (string) json_encode(self::collectRuntimeSbom(), JSON_UNESCAPED_SLASHES));
            $this->cloud();
            $this->cloudDoc['sbomSentAt'] = microtime(true) * 1000;
            return true;
        } catch (\Throwable $e) {
            $this->lastError = 'sbom: ' . substr($e->getMessage(), 0, 100);
            return false;
        }
    }

    /**
     * What the app runs on: names and versions of its Composer packages, read from composer.lock (or, without one,
     * vendor/composer/installed.json) found in $startDir or at most two levels above it. Only names and versions that
     * read like names and versions are kept; a file is read only if it is a regular file below a size limit (a
     * symbolic link is skipped); at most 600 packages. Development-only packages are left out.
     */
    public static function collectRuntimeSbom(?string $startDir = null): array
    {
        $found = [];
        try {
            $root = realpath($startDir ?? (string) getcwd());
            $read = static function (string $file, int $limit) {
                if (is_link($file) || !is_file($file) || filesize($file) > $limit) {
                    return null;
                }
                $doc = json_decode((string) file_get_contents($file), true);
                return is_array($doc) ? $doc : null;
            };
            $keep = static function ($name, $version) use (&$found): void {
                if (count($found) >= 600 || !is_string($name) || !is_string($version)) {
                    return;
                }
                $n = strtolower(trim($name));
                $v = ltrim(trim($version), 'v');
                if (isset($found[$n]) || strlen($n) > 140 || preg_match('#^[a-z0-9]([a-z0-9._-]*[a-z0-9])?/[a-z0-9]([a-z0-9._-]*[a-z0-9])?$#D', $n) !== 1) {
                    return;
                }
                if (preg_match('/^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$/D', $v) !== 1 || preg_match('/\d/', $v) !== 1) {
                    return;
                }
                $found[$n] = $v;
            };
            for ($level = 0; $level < 3 && is_string($root) && $root !== ''; $level++) {
                $lock = $read($root . '/composer.lock', 4194304);
                if ($lock !== null) {
                    foreach ((array) ($lock['packages'] ?? []) as $p) {
                        if (is_array($p)) {
                            $keep($p['name'] ?? null, $p['version'] ?? null);
                        }
                    }
                    break;
                }
                $inst = $read($root . '/vendor/composer/installed.json', 4194304);
                if ($inst !== null) {
                    $dev = array_flip(array_filter((array) ($inst['dev-package-names'] ?? []), 'is_string'));
                    foreach ((array) ($inst['packages'] ?? $inst) as $p) {
                        if (is_array($p) && is_string($p['name'] ?? null) && !isset($dev[$p['name']])) {
                            $keep($p['name'], $p['version'] ?? null);
                        }
                    }
                    break;
                }
                $up = dirname($root);
                if ($up === $root) {
                    break;
                }
                $root = $up;
            }
        } catch (\Throwable $e) {
            // report what was found so far rather than fail the app
        }
        ksort($found);
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : -1;
        $packages = [];
        foreach ($found as $name => $version) {
            $packages[] = ['ecosystem' => 'Packagist', 'name' => (string) $name, 'version' => $version];
        }
        return [
            'running_as_root' => $uid === 0,
            'runtime_info' => ['sdk' => 'php/' . self::VERSION, 'runtime' => 'php/' . substr(PHP_VERSION, 0, 24), 'uid' => $uid],
            'packages' => $packages,
        ];
    }

    /**
     * What each event becomes in a SIEM: [severity, category, type]. Categories and types are pairs that the Elastic
     * Common Schema 8.11 allows together. An event that is not listed is a notice (3, configuration, info).
     */
    private const ECS_KINDS = [
        'canary_trip' => [12, 'intrusion_detection', 'info'],
        'quarantine' => [10, 'intrusion_detection', 'info'],
        'quarantine_evicted' => [10, 'intrusion_detection', 'info'],
        'decoy_hit' => [8, 'intrusion_detection', 'info'],
        'canary_seen' => [8, 'intrusion_detection', 'info'],
        'burst' => [8, 'intrusion_detection', 'info'],
        'refused' => [6, 'intrusion_detection', 'denied'],
        'scanner_ua' => [6, 'intrusion_detection', 'info'],
        'headless_ua' => [6, 'intrusion_detection', 'info'],
        'protected_hit' => [6, 'intrusion_detection', 'info'],
        'policy_rejected' => [6, 'configuration', 'info'],
        'lists_expired' => [6, 'configuration', 'info'],
        'cloud_degraded' => [6, 'configuration', 'info'],
        'crawler_pass' => [3, 'web', 'access'],
        'crawler_verified' => [3, 'web', 'access'],
    ];

    /** The first $max characters of a text, safe to show, without spaces around it. */
    private static function ecsText($v, int $max = 120): string
    {
        if (!is_string($v)) {
            return '';
        }
        $s = self::plainPath(substr($v, 0, $max * 4)); // UTF-8 from here on
        return trim(preg_match('/^.{0,' . $max . '}/us', $s, $m) ? $m[0] : '', ' ');
    }

    /**
     * An `onEvent` / `stats()['recent']` entry as an Elastic Common Schema (ECS 8.11.0) document with a Wazuh level.
     * Nothing is sent or written: hand the result to the log shipper you already have.
     */
    public static function formatEcs(array $event, array $opts = []): array
    {
        $text = static function (string $k, int $max = 120) use ($event): string {
            return self::ecsText($event[$k] ?? null, $max);
        };
        $first = static function (string ...$all): string {
            foreach ($all as $s) {
                if ($s !== '') {
                    return $s;
                }
            }
            return '';
        };
        $action = $first((string) preg_replace('/[^a-z0-9_.-]/', '', strtolower($text('type', 64))), 'log');
        [$severity, $category, $type] = self::ECS_KINDS[$action] ?? [3, 'configuration', 'info'];
        $doc = [
            '@timestamp' => $first(self::ecsText($opts['at'] ?? null, 64), $text('at', 64), gmdate('Y-m-d\TH:i:s\Z')),
            'ecs' => ['version' => '8.11.0'],
            'event' => [
                'kind' => $category === 'intrusion_detection' ? 'alert' : 'event',
                'category' => [$category],
                'type' => [$type],
                'module' => 'redme_shield',
                'dataset' => 'redme_shield.event',
                'action' => $action,
                'severity' => $severity,
            ],
            'rule' => ['id' => $first($text('rule'), $text('code'), $action), 'ruleset' => 'redme-shield'],
        ];
        // `source.ip` only takes an address; a masked one goes to `source.address` alone.
        $address = $text('ip', 64);
        if ($address !== '') {
            $doc['source'] = ['address' => $address];
            if (filter_var($address, FILTER_VALIDATE_IP) !== false) {
                $doc['source']['ip'] = $address;
            }
        }
        if ($text('path') !== '') {
            $doc['url'] = ['path' => $text('path')];
        }
        foreach (['host', 'service'] as $k) {
            $name = self::ecsText($opts[$k] ?? null, 128);
            if ($name !== '') {
                $doc[$k] = ['name' => $name];
            }
        }
        if ($text('message', 240) !== '') {
            $doc['message'] = $text('message', 240);
        }
        $own = ['edition' => self::EDITION, 'sdk_version' => self::SDK_VERSION];
        if (is_int($event['count'] ?? null) && $event['count'] > 0) {
            $own['count'] = $event['count'];
        }
        foreach (['crawler' => 64, 'table' => 32, 'section' => 64, 'reason' => 120] as $k => $max) {
            if ($text($k, $max) !== '') {
                $own[$k] = $text($k, $max);
            }
        }
        $doc['redme_shield'] = $own;
        $doc['wazuh_rule_level'] = $severity;
        $doc['tags'] = ['redme-shield', 'redme-shield-' . $action];
        return $doc;
    }

    private function cloudStats(int $dropped, int $droppedProbes = 0): array
    {
        $cl = $this->cloud();
        $now = $this->nowMs();
        $num = static function ($v): float {
            return is_numeric($v) ? (float) $v : 0.0;
        };
        $l = $this->lists();
        return [
            'enabled' => $this->cloudEnabled,
            'state' => is_string($cl['state']) ? $cl['state'] : 'off',
            'consecutiveFailures' => (int) $num($cl['fails']),
            'pausedForMs' => $num($cl['pausedUntil']) > $now ? (int) round($num($cl['pausedUntil']) - $now) : 0,
            'lastOkAgoS' => $num($cl['lastOk']) > 0 ? (int) round(($now - $num($cl['lastOk'])) / 1000) : null,
            'listsAgeS' => $num($cl['listsOk']) > 0 ? (int) round(($now - $num($cl['listsOk'])) / 1000) : null,
            'listsExpired' => $cl['listsExpired'] === true,
            'signedLists' => $cl['signedLists'] === true,
            'clockSkewS' => is_numeric($cl['skewS']) ? (int) $cl['skewS'] : null,
            'rejectedRules' => $l !== null && is_numeric($l->meta['rejected']) ? (int) $l->meta['rejected'] : 0,
            'droppedEvents' => $dropped,
            'droppedProbes' => $droppedProbes,
            'mailList' => (int) ($this->mail()['n'] ?? 0),
            'background' => $this->background,
            'lastTickAgoS' => $num($cl['lastTick']) > 0 ? (int) round(($now - $num($cl['lastTick'])) / 1000) : null,
        ];
    }
}
