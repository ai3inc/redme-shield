package ai.redme.shield;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * The settings of a {@link Shield}. {@link #fromEnv} reads them from REDME_SHIELD_* environment variables; a setting that is
 * left alone keeps its default. Every method returns the same object, so calls can be chained.
 */
public final class ShieldOptions {
    static final String DEFAULT_URL = "https://redme.ai";

    // Text is kept as byte strings (see B). Nothing here is ever null, except the hooks.
    final Function<String, String> lookup;
    String url = DEFAULT_URL;
    String keyId = "";
    String secret = "";
    String mode = "";
    String mirageMode = "";
    boolean disabled;
    boolean trustProxy = true;
    int trustProxyHops;
    final List<String> trustedProxies = new ArrayList<String>();
    String clientIpHeader = "";
    final List<String> allowPaths = new ArrayList<String>();
    final List<String> allowIps = new ArrayList<String>();
    final Map<String, String> extraDecoys = new HashMap<String, String>();
    final List<String> noDecoyAt = new ArrayList<String>();
    Predicate<ShieldRequest> isProtected;
    Consumer<ShieldEvent> onEvent;
    BiConsumer<String, String> logger;
    long quarantineTtlMs;
    long listsMaxStaleMs;
    boolean allowUnsignedLists;
    String policy = "";
    String usage = "";
    String testToken = "";
    String bypassToken = "";
    String telemetryPaths = "";
    String seed = "";
    String decoyNotice = "";
    int blockStatus;
    String blockContentType = "";
    String blockBody = "";
    String neverPaths = "";
    String scannerUa = "";
    String headlessUa = "";
    String burst = "";
    int burstThreshold;
    String quarantineScope = "";
    boolean quarantineEscalate;
    String quarantineWiden = "";
    boolean maskIps;
    String knownCrawlers = "";
    final List<String> excludeCrawlers = new ArrayList<String>();
    final List<String> allowCrawlerCidrs = new ArrayList<String>();
    boolean crawlerDns;
    final List<String> allowCrawlerDomains = new ArrayList<String>();
    long crawlerDnsTimeoutMs;
    CrawlerResolver crawlerDnsResolver;
    String crawlersFile = "";

    /**
     * Defaults. Environment variables are not consulted, except the REDME_SHIELD_DISABLED emergency switch,
     * REDME_SHIELD_QUIET, REDME_SHIELD_SBOM and REDME_SHIELD_REQUIRE_SIGNED_LISTS.
     */
    public ShieldOptions() {
        this(environment());
    }

    private ShieldOptions(Function<String, String> lookup) {
        this.lookup = lookup;
    }

    /** A setting is looked for in the environment, then as a Java system property of the same name. */
    static Function<String, String> environment() {
        return new Function<String, String>() {
            @Override
            public String apply(String name) {
                try {
                    String v = System.getenv(name);
                    return v != null ? v : System.getProperty(name);
                } catch (SecurityException e) {
                    return null;
                }
            }
        };
    }

    /** All settings from REDME_SHIELD_* environment variables (or Java system properties of the same names). */
    public static ShieldOptions fromEnv() {
        return from(environment());
    }

    /** All settings from another source, which is asked for each REDME_SHIELD_* name and answers null for one it has not. */
    public static ShieldOptions from(Function<String, String> lookup) {
        ShieldOptions o = new ShieldOptions(lookup);
        String url = B.trim(o.env("REDME_SHIELD_URL"));
        o.url = url.isEmpty() ? DEFAULT_URL : url;
        o.keyId = o.env("REDME_SHIELD_KEY_ID");
        o.secret = o.env("REDME_SHIELD_SECRET");
        o.mode = o.word("REDME_SHIELD_MODE");
        o.mirageMode = o.word("REDME_SHIELD_MIRAGE");
        o.trustProxy = !Shield.off(o.env("REDME_SHIELD_TRUST_PROXY"));
        o.trustProxyHops = (int) Math.max(0, Math.min(Integer.MAX_VALUE, o.number("REDME_SHIELD_TRUST_PROXY_HOPS", 0)));
        o.list("REDME_SHIELD_TRUSTED_PROXIES", o.trustedProxies);
        o.clientIpHeader = o.env("REDME_SHIELD_CLIENT_IP_HEADER");
        o.list("REDME_SHIELD_ALLOW_PATHS", o.allowPaths);
        o.list("REDME_SHIELD_ALLOW_IPS", o.allowIps);
        o.policy = o.env("REDME_SHIELD_POLICY");
        o.usage = o.env("REDME_SHIELD_USAGE");
        o.testToken = o.env("REDME_SHIELD_TEST_TOKEN");
        o.bypassToken = o.env("REDME_SHIELD_BYPASS_TOKEN");
        o.telemetryPaths = o.env("REDME_SHIELD_TELEMETRY_PATHS");
        o.seed = o.env("REDME_SHIELD_SEED");
        o.decoyNotice = o.env("REDME_SHIELD_DECOY_NOTICE");
        o.scannerUa = o.env("REDME_SHIELD_SCANNER_UA");
        o.headlessUa = o.env("REDME_SHIELD_HEADLESS_UA");
        o.burst = o.env("REDME_SHIELD_BURST");
        o.neverPaths = o.env("REDME_SHIELD_NEVER_PATHS");
        o.quarantineScope = o.env("REDME_SHIELD_QUARANTINE_SCOPE");
        o.quarantineEscalate = o.flag("REDME_SHIELD_QUARANTINE_ESCALATE");
        o.quarantineWiden = o.env("REDME_SHIELD_QUARANTINE_WIDEN");
        o.maskIps = o.flag("REDME_SHIELD_MASK_IPS");
        o.knownCrawlers = o.env("REDME_SHIELD_CRAWLERS");
        o.list("REDME_SHIELD_CRAWLERS_EXCLUDE", o.excludeCrawlers);
        o.list("REDME_SHIELD_CRAWLER_CIDRS", o.allowCrawlerCidrs);
        o.crawlerDns = o.flag("REDME_SHIELD_CRAWLER_DNS");
        o.list("REDME_SHIELD_CRAWLER_DOMAINS", o.allowCrawlerDomains);
        o.crawlersFile = o.env("REDME_SHIELD_CRAWLERS_FILE");
        long stale = o.number("REDME_SHIELD_LISTS_MAX_STALE_MS", Long.MIN_VALUE);
        o.listsMaxStaleMs = stale == Long.MIN_VALUE ? 0 : stale <= 0 ? -1 : stale;
        return o;
    }

    String env(String name) {
        return B.in(lookup.apply(name));
    }

    String word(String name) {
        return B.lower(B.trim(env(name)));
    }

    boolean flag(String name) {
        return Arrays.asList("1", "true", "on", "yes").contains(word(name));
    }

    private long number(String name, long dflt) {
        String v = B.trim(env(name));
        try {
            return v.isEmpty() || v.length() > 18 ? dflt : Long.parseLong(v);
        } catch (NumberFormatException e) {
            return dflt;
        }
    }

    private void list(String name, List<String> into) {
        for (String p : B.split(env(name), ',')) {
            if (!B.trim(p).isEmpty()) {
                into.add(B.trim(p));
            }
        }
    }

    private static void set(List<String> into, Collection<String> from) {
        into.clear();
        for (String x : from) {
            into.add(B.in(x));
        }
    }

    /** The address of the paired rule server (REDME_SHIELD_URL); https://redme.ai when not set. */
    public ShieldOptions url(String v) {
        url = B.trim(B.in(v)).isEmpty() ? DEFAULT_URL : B.trim(B.in(v));
        return this;
    }

    /** The credentials of a paired workspace (REDME_SHIELD_KEY_ID, REDME_SHIELD_SECRET). Without them nothing is sent. */
    public ShieldOptions credentials(String id, String key) {
        keyId = B.in(id);
        secret = B.in(key);
        return this;
    }

    /** "enforce" (default) or "observe" (REDME_SHIELD_MODE): matched requests are counted and pass. */
    public ShieldOptions mode(String v) {
        mode = B.in(v);
        return this;
    }

    /** "deceive" (default), "observe" or "off" (REDME_SHIELD_MIRAGE): what happens on a decoy path. */
    public ShieldOptions mirageMode(String v) {
        mirageMode = B.in(v);
        return this;
    }

    /** Emergency switch: pass every request through untouched (REDME_SHIELD_DISABLED=1). */
    public ShieldOptions disabled(boolean v) {
        disabled = v;
        return this;
    }

    /** False (REDME_SHIELD_TRUST_PROXY=0): ignore forwarding headers entirely; the client is the address of the connection. */
    public ShieldOptions trustProxy(boolean v) {
        trustProxy = v;
        return this;
    }

    /** The number of proxies in front of the application (REDME_SHIELD_TRUST_PROXY_HOPS); 0 = not declared. */
    public ShieldOptions trustProxyHops(int v) {
        trustProxyHops = v;
        return this;
    }

    /** Addresses and ranges of your proxies, "private" or "loopback" (REDME_SHIELD_TRUSTED_PROXIES). */
    public ShieldOptions trustedProxies(String... v) {
        set(trustedProxies, Arrays.asList(v));
        return this;
    }

    /** A header with the client address, "CF-Connecting-IP" for example; read only from a trusted proxy (REDME_SHIELD_CLIENT_IP_HEADER). */
    public ShieldOptions clientIpHeader(String v) {
        clientIpHeader = B.in(v);
        return this;
    }

    /** Path prefixes that are never looked at (REDME_SHIELD_ALLOW_PATHS). */
    public ShieldOptions allowPaths(String... v) {
        set(allowPaths, Arrays.asList(v));
        return this;
    }

    /** Addresses and ranges that are never refused (REDME_SHIELD_ALLOW_IPS). */
    public ShieldOptions allowIps(String... v) {
        set(allowIps, Arrays.asList(v));
        return this;
    }

    /** One more decoy path, and the kind of file it answers with ("env", "sql", "php" ...). */
    public ShieldOptions extraDecoy(String path, String kind) {
        extraDecoys.put(B.in(path), B.in(kind));
        return this;
    }

    /**
     * Paths at which your application answers itself although a decoy stands there. Each takes away the decoy at exactly this
     * path (as written, with the context path) and nothing else: the request is looked at like every other one. A decoy of your
     * own ({@link #extraDecoy}) stays. The Spring Boot configuration calls this for /actuator/env when that endpoint is exposed.
     */
    public ShieldOptions noDecoyAt(String... paths) {
        for (String p : paths) {
            noDecoyAt.add(B.in(p));
        }
        return this;
    }

    /** True for a caller that is never refused and never deceived automatically, a signed-in user for example. */
    public ShieldOptions isProtected(Predicate<ShieldRequest> v) {
        isProtected = v;
        return this;
    }

    /** Told about every detection. Called on the thread of the request: do not wait in it. */
    public ShieldOptions onEvent(Consumer<ShieldEvent> v) {
        onEvent = v;
        return this;
    }

    /** Gets the log lines: level ("info", "warn"), message. Default: standard error. */
    public ShieldOptions logger(BiConsumer<String, String> v) {
        logger = v;
        return this;
    }

    /** How long an address stays quarantined, in seconds. Default 1800, 10 to 86400. */
    public ShieldOptions quarantineTtlSeconds(long v) {
        quarantineTtlMs = v <= 0 ? 0 : Math.min(v, 86400) * 1000;
        return this;
    }

    /** How long lists of the rule server are used without a confirmation, in milliseconds. Default a day; negative: for ever. */
    public ShieldOptions listsMaxStaleMs(long v) {
        listsMaxStaleMs = v;
        return this;
    }

    /** Take a rules document without a valid signature (REDME_SHIELD_REQUIRE_SIGNED_LISTS=0); its plan and policy stay ignored. */
    public ShieldOptions allowUnsignedLists(boolean v) {
        allowUnsignedLists = v;
        return this;
    }

    /** "off" ignores the plan and policy a paired rule server sends (REDME_SHIELD_POLICY). */
    public ShieldOptions policy(String v) {
        policy = B.in(v);
        return this;
    }

    /** "off" sends no request totals to the paired console (REDME_SHIELD_USAGE). */
    public ShieldOptions usage(String v) {
        usage = B.in(v);
        return this;
    }


    /** Requests that carry it in X-Redme-Shield-Test are answered like any other and leave no trace (REDME_SHIELD_TEST_TOKEN, 16+ characters). */
    public ShieldOptions testToken(String v) {
        testToken = B.in(v);
        return this;
    }

    /** Requests that carry X-Redme-Shield-Bypass are exempt from the headless browser rule only (REDME_SHIELD_BYPASS_TOKEN, 16+ characters). */
    public ShieldOptions bypassToken(String v) {
        bypassToken = B.in(v);
        return this;
    }

    /** "words" (default) or "shape": reports never carry path words (REDME_SHIELD_TELEMETRY_PATHS). */
    public ShieldOptions telemetryPaths(String v) {
        telemetryPaths = B.in(v);
        return this;
    }

    /**
     * The installation secret (REDME_SHIELD_SEED, 16+ characters), the same for every instance: canaries are derived from it,
     * so every worker recognises them, also after a restart. Never logged or reported.
     */
    public ShieldOptions seed(String v) {
        seed = B.in(v);
        return this;
    }

    /** An optional comment line in decoys whose format allows one (REDME_SHIELD_DECOY_NOTICE). */
    public ShieldOptions decoyNotice(String v) {
        decoyNotice = B.in(v);
        return this;
    }

    /** What a refusal looks like. Default 403, "text/plain; charset=utf-8", "Forbidden\n". 0 and null keep the default. */
    public ShieldOptions block(int status, String contentType, String body) {
        blockStatus = status;
        blockContentType = B.in(contentType);
        blockBody = B.in(body);
        return this;
    }

    /** "on" (default: paths nobody asks an application for are handled like a decoy path) or "off" (REDME_SHIELD_NEVER_PATHS). */
    public ShieldOptions neverPaths(String v) {
        neverPaths = B.in(v);
        return this;
    }

    /** User-Agents of public scanning tools: "observe" (default), "block" or "off" (REDME_SHIELD_SCANNER_UA). */
    public ShieldOptions scannerUa(String v) {
        scannerUa = B.in(v);
        return this;
    }

    /** User-Agents of headless browsers: "observe" (default), "block" or "off" (REDME_SHIELD_HEADLESS_UA). */
    public ShieldOptions headlessUa(String v) {
        headlessUa = B.in(v);
        return this;
    }

    /** 404 and 401 bursts per address: "observe" (default), "quarantine" or "off" (REDME_SHIELD_BURST). */
    public ShieldOptions burst(String v) {
        burst = B.in(v);
        return this;
    }

    /** 404 and 401 answers per address per minute that count as a burst. Default 120, at least 10. */
    public ShieldOptions burstThreshold(int v) {
        burstThreshold = v;
        return this;
    }

    /** "ip" (default) or "ip+ua": a quarantine names one User-Agent behind the address (REDME_SHIELD_QUARANTINE_SCOPE). */
    public ShieldOptions quarantineScope(String v) {
        quarantineScope = B.in(v);
        return this;
    }

    /** First offence 2 minutes, second 10 minutes, then the full time (REDME_SHIELD_QUARANTINE_ESCALATE=1). */
    public ShieldOptions quarantineEscalate(boolean v) {
        quarantineEscalate = v;
        return this;
    }

    /**
     * An IPv6 client that holds more than a /64: "56" (default) also quarantines its /56 after 8 /64s, "48" its /48 after 64 as
     * well, "off" neither (REDME_SHIELD_QUARANTINE_WIDEN).
     */
    public ShieldOptions quarantineWiden(String v) {
        quarantineWiden = B.in(v);
        return this;
    }

    /** Mask the last part of addresses in events, statistics and log lines (REDME_SHIELD_MASK_IPS=1). */
    public ShieldOptions maskIPs(boolean v) {
        maskIps = v;
        return this;
    }

    /**
     * "off" switches the recognition of known crawlers off (REDME_SHIELD_CRAWLERS). They are recognised by source address only;
     * a request from a published crawler range is never refused, quarantined or answered with a decoy.
     */
    public ShieldOptions knownCrawlers(String v) {
        knownCrawlers = B.in(v);
        return this;
    }

    /** Operators that get no special treatment (REDME_SHIELD_CRAWLERS_EXCLUDE). */
    public ShieldOptions excludeCrawlers(String... v) {
        set(excludeCrawlers, Arrays.asList(v));
        return this;
    }

    /** More addresses and ranges treated as a known crawler (REDME_SHIELD_CRAWLER_CIDRS). */
    public ShieldOptions allowCrawlerCidrs(String... v) {
        set(allowCrawlerCidrs, Arrays.asList(v));
        return this;
    }

    /** Recognise crawlers without published ranges by forward-confirmed reverse DNS, in the background (REDME_SHIELD_CRAWLER_DNS=1). */
    public ShieldOptions crawlerDns(boolean v) {
        crawlerDns = v;
        return this;
    }

    /** More reverse-DNS suffixes to accept, "example-bot.com" for example; switches crawlerDns on (REDME_SHIELD_CRAWLER_DOMAINS). */
    public ShieldOptions allowCrawlerDomains(String... v) {
        set(allowCrawlerDomains, Arrays.asList(v));
        return this;
    }

    /** Time allowed for one verification, in milliseconds. Default 300, 50 to 2000. */
    public ShieldOptions crawlerDnsTimeoutMs(long v) {
        crawlerDnsTimeoutMs = v;
        return this;
    }

    /** Who answers the lookups. Default: the resolver of the platform. */
    public ShieldOptions crawlerDnsResolver(CrawlerResolver v) {
        crawlerDnsResolver = v;
        return this;
    }

    /** A crawler ranges document on disk, read once at start (REDME_SHIELD_CRAWLERS_FILE). */
    public ShieldOptions crawlersFile(String v) {
        crawlersFile = B.in(v);
        return this;
    }

    /** No value of a setting is shown: some are secrets. */
    @Override
    public String toString() {
        return "ShieldOptions";
    }
}
