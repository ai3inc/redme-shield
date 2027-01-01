// Redme Shield, open source. MIT License.
package ai.redme.shield;

import java.io.Closeable;
import java.lang.ref.WeakReference;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Redme Shield, a shield against AI hacking (Java 8 and later, JDK only).
 *
 * <p>Most applications never touch this class: the servlet filters ({@link JakartaShieldFilter}, {@link JavaxShieldFilter})
 * and the Spring Boot auto-configuration make one from the environment. An instance is shared by all threads; two of its own
 * are started only when it is paired with a rule server. {@link #close} stops them.
 *
 * <p>Security and responsible disclosure: support@redme.ai (https://redme.ai/.well-known/security.txt)
 */
public final class Shield implements Closeable {
    /**
     * The wire-compatible family tag. {@link #SDK_VERSION} is the exact release, reported in the User-Agent so a paired
     * console can flag outdated installs.
     */
    static final String VERSION = "6-oss";
    /** The release of this engine. */
    public static final String SDK_VERSION = "7.4.1";
    /** The edition of this engine. */
    public static final String EDITION = "oss";
    static final String SDK = "java/" + VERSION;

    static final int MAX_PATH = 2048;
    static final int MAX_UA = 512;
    static final int MAX_AUTH = 8192;
    private static final int MAX_QUERY = 4096;
    private static final Pattern PATH_WORD = Pattern.compile("^\\.?[a-z][a-z0-9._-]{0,23}+\\z");
    private static final long START = System.nanoTime();

    // Settings, fixed when the engine is made.
    final String base;
    final String keyId;
    final String mode;
    final boolean enforce;
    final String mirageMode;
    final boolean deceive;
    final boolean disabled;
    final boolean quiet;
    final boolean trustProxy;
    final int trustProxyHops;
    private final boolean explicitHops;
    final boolean trustPrivatePeers;
    final IpSet trustedProxies; // null when none were declared
    final String clientIpHeader;
    private final List<String> allowPaths = new ArrayList<String>();
    final IpSet allowIPs;
    private final Map<String, String> extraDecoys = new HashMap<String, String>();
    private final java.util.Set<String> noDecoyAt = new java.util.HashSet<String>();
    private final Predicate<ShieldRequest> isProtected;
    private final Consumer<ShieldEvent> onEvent;
    private final BiConsumer<String, String> logger;
    final long quarantineTtl;
    final long listsMaxStale;
    final boolean requireSigned;
    final boolean sbomOn;
    private final byte[] testDigest;
    private final byte[] bypassDigest;
    final boolean pathWords;
    private final boolean seeded;
    private final String scannerUa;
    private final String headlessUa;
    private final boolean neverOff;
    final String burstMode;
    final int burstLimit;
    final boolean uaScope;
    final boolean escalate;
    private final boolean maskIps;
    final boolean widen56;
    final boolean widen48;
    final Decision forbidden;
    final String caps;

    // Parts.
    final Canary canary;
    final Decoys decoys;
    final Report report;
    final Quarantine quarantine;
    final Crawlers crawlers;
    final Bursts bursts;
    final Policy policy;
    final Usage usage;
    final MailList mail = new MailList();
    private final Signup signup = new Signup();
    private final ClientIp clients;
    final Cloud cloud;
    volatile Lists lists = Lists.EMPTY;
    final WeakReference<ClassLoader> loader = new WeakReference<ClassLoader>(Thread.currentThread().getContextClassLoader());

    // Counters.
    final LongAdder nRequests = new LongAdder();
    private final LongAdder nPassed = new LongAdder();
    private final LongAdder nBlocked = new LongAdder();
    private final LongAdder nDeceived = new LongAdder();
    private final LongAdder nProtected = new LongAdder();
    private final LongAdder nAllowlisted = new LongAdder();
    private final LongAdder nTests = new LongAdder();
    private final LongAdder nScanner = new LongAdder();
    private final LongAdder nHeadless = new LongAdder();
    private final LongAdder nCanarySeen = new LongAdder();
    private final LongAdder nBrowser = new LongAdder();
    final LongAdder nSkipped = new LongAdder();
    final LongAdder nBursts = new LongAdder();
    final LongAdder nEvicted = new LongAdder();
    private final double[] samples = new double[512]; // guarded by itself
    private int sampleN;

    private final TreeSet<String> warned = new TreeSet<String>(); // guarded by itself
    private final Map<String, String> scannerSeen = new ConcurrentHashMap<String, String>();
    private final Map<String, String> headlessSeen = new ConcurrentHashMap<String, String>();
    private final ScheduledThreadPoolExecutor timers;
    volatile boolean closed;
    final Http.Caller net;
    private final long started = System.nanoTime();
    /** Tests only: moves the clocks of this engine forward, and sets the wall clock. */
    volatile long testShiftMs;
    volatile long testWall = -1;

    /** An engine with these settings. */
    public Shield(ShieldOptions o) {
        this(o, new Http.Net());
    }

    /** With another caller than the network nothing runs in the background: the tests say when. */
    Shield(ShieldOptions o, Http.Caller net) {
        this.net = net;
        String secret = B.trim(o.secret);
        String seed = B.trim(o.seed);
        // What a warning needs comes first: the parts below may have something to say.
        isProtected = o.isProtected;
        onEvent = o.onEvent;
        logger = o.logger;
        quiet = o.flag("REDME_SHIELD_QUIET");
        maskIps = o.maskIps;
        timers = new ScheduledThreadPoolExecutor(2, new ThreadFactory() {
            @Override
            public Thread newThread(Runnable r) {
                return daemon("redme-shield-timer", r);
            }
        });
        timers.setKeepAliveTime(60, TimeUnit.SECONDS);
        timers.allowCoreThreadTimeOut(true);
        timers.setRemoveOnCancelPolicy(true);

        base = B.trimRight(o.url, "/");
        keyId = B.trim(o.keyId);
        disabled = o.disabled || o.flag("REDME_SHIELD_DISABLED");
        mode = o.mode.equals("observe") ? "observe" : "enforce";
        enforce = mode.equals("enforce");
        mirageMode = o.mirageMode.equals("off") || o.mirageMode.equals("observe") ? o.mirageMode : "deceive";
        deceive = mirageMode.equals("deceive");
        trustProxy = o.trustProxy;
        explicitHops = o.trustProxyHops >= 1;
        trustProxyHops = explicitHops ? Math.min(o.trustProxyHops, 16) : 1;
        clientIpHeader = B.trim(o.clientIpHeader);
        List<String> ranges = new ArrayList<String>();
        boolean privatePeers = o.trustedProxies.isEmpty();
        for (String p : o.trustedProxies) {
            if (p.equals("private") || p.equals("loopback")) {
                privatePeers = true;
            } else {
                ranges.add(p);
            }
        }
        trustPrivatePeers = privatePeers;
        trustedProxies = o.trustedProxies.isEmpty() ? null : IpSet.of(ranges);
        for (String p : o.allowPaths) {
            if (p.startsWith("/") && allowPaths.size() < 64) {
                allowPaths.add(B.lower(p));
            }
        }
        allowIPs = IpSet.of(o.allowIps);
        for (Map.Entry<String, String> e : o.extraDecoys.entrySet()) {
            if (e.getKey().startsWith("/")) {
                extraDecoys.put(B.lower(e.getKey()), e.getValue());
            }
        }
        for (String p : o.noDecoyAt) {
            if (p.startsWith("/") && noDecoyAt.size() < 64) {
                noDecoyAt.add(p);
            }
        }
        quarantineTtl = o.quarantineTtlMs <= 0 ? 1800000 : Math.max(10000, Math.min(o.quarantineTtlMs, 86400000L));
        listsMaxStale = o.listsMaxStaleMs == 0 ? 86400000L : o.listsMaxStaleMs;
        // Signed rules documents are the default; only the operator switches that off.
        requireSigned = !(o.allowUnsignedLists || off(o.env("REDME_SHIELD_REQUIRE_SIGNED_LISTS")));
        sbomOn = !off(o.env("REDME_SHIELD_SBOM"));
        testDigest = o.testToken.length() >= 16 ? B.sha256(B.bytes(o.testToken)) : null;
        String bypass = B.trim(o.bypassToken);
        bypassDigest = bypass.length() >= 16 ? B.sha256(B.bytes(bypass)) : null;
        pathWords = !B.lower(B.trim(o.telemetryPaths)).equals("shape");
        seeded = seed.length() >= 16;
        scannerUa = pick(o.scannerUa, "observe", "off", "block");
        headlessUa = pick(o.headlessUa, "observe", "off", "block");
        neverOff = pick(o.neverPaths, "on", "off").equals("off");
        burstMode = pick(o.burst, "observe", "off", "quarantine");
        burstLimit = o.burstThreshold < 10 ? 120 : o.burstThreshold;
        uaScope = pick(o.quarantineScope, "ip", "ip+ua").equals("ip+ua");
        escalate = o.quarantineEscalate;
        String widen = B.lower(B.trim(o.quarantineWiden));
        widen56 = !widen.equals("off");
        widen48 = widen.equals("48");
        Decision no = new Decision(o.blockStatus >= 400 && o.blockStatus <= 599 ? o.blockStatus : 403, o.blockContentType.isEmpty() ? "text/plain; charset=utf-8" : B.cut(o.blockContentType, 120), B.bytes(o.blockBody.isEmpty() ? "Forbidden\n" : B.cut(o.blockBody, 65536)));
        forbidden = no.header("Cache-Control", "private, no-store").header("X-Content-Type-Options", "nosniff");

        boolean paired = !keyId.isEmpty() && !secret.isEmpty() && !disabled;
        canary = new Canary(seed, secret);
        decoys = new Decoys(canary, B.printable(o.decoyNotice, 200));
        report = new Report(this);
        quarantine = new Quarantine(this);
        clients = new ClientIp(this);
        bursts = new Bursts(this);
        crawlers = new Crawlers(this, o);
        warnings(o, widen, seed, secret);

        policy = new Policy(this, paired && !off(o.policy));
        // Settings of the commercial engine do nothing here. Said once, so that nobody believes a feature is on.
        List<String> other = new ArrayList<String>();
        for (String k : new String[] {"REDME_SHIELD_DLP", "REDME_SHIELD_MAZE"}) {
            if (!B.trim(o.env(k)).isEmpty() && !off(o.env(k))) {
                other.add(k);
            }
        }
        if (!other.isEmpty()) {
            logOnce("warn", "pro_engine", B.join(other, ", ") + " is set, but this is the open-source engine, which does not have that feature. It is part of the Redme Shield Pro engine (Pro and Ultra plans): run `java -jar redme-shield.jar init` to get it.");
        }
        policy.start();
        usage = new Usage(this, paired && !off(o.usage));
        List<String> announced = new ArrayList<String>();
        if (policy.on) {
            announced.add(Policy.CAP);
            for (Policy.Section h : policy.enabled) {
                announced.add(h.cap);
            }
        }
        if (usage.on) {
            announced.add(Usage.CAP);
        }
        caps = B.join(announced, ";");
        cloud = new Cloud(this, paired, secret);
        if (net instanceof Http.Net) {
            cloud.start();
        }
    }

    /** An engine with the settings of the environment (REDME_SHIELD_*). */
    public static Shield fromEnv() {
        return new Shield(ShieldOptions.fromEnv());
    }

    private void warnings(ShieldOptions o, String widen, String seed, String secret) {
        if (!Arrays.asList("", "48", "56", "off").contains(widen)) {
            logOnce("warn", "bad_quarantine_widen", "Unknown quarantineWiden \"" + B.printable(o.quarantineWiden, 20) + "\" (expected \"48\", \"56\" or \"off\"); using \"56\".");
        }
        List<String> unknown;
        try {
            unknown = unknownSettings(settings());
        } catch (RuntimeException e) { // a notice never keeps an application from starting
            unknown = Collections.emptyList();
        }
        if (!unknown.isEmpty()) {
            logOnce("warn", "setting_unknown", B.join(unknown, ", ") + (unknown.size() > 1 ? " are" : " is") + " set, but this engine has no such setting, so it does nothing. Check the spelling, and which edition and version the setting belongs to.");
        }
        if (!seed.isEmpty() && !seeded) {
            logOnce("warn", "seed_short", "REDME_SHIELD_SEED is shorter than 16 characters and was ignored.");
        }
        if (!seeded && secret.isEmpty() && !disabled) {
            logOnce("warn", "no_seed", "REDME_SHIELD_SEED is not set: canary tokens are tied to this process, so a token handed out by one worker or before a restart is not recognised by another. Run `java -jar redme-shield.jar init` (it writes a seed to .env) or set REDME_SHIELD_SEED to a random string of 32+ characters, the same for every instance.");
        }
        // Settings that are only safe when the origin cannot be reached except through the declared proxy: say so once at
        // start, also when they were given in code (doctor only sees environment variables).
        if (!clientIpHeader.isEmpty() && (trustedProxies == null || trustedProxies.size() == 0)) {
            logOnce("warn", "header_no_ranges", "ClientIPHeader=" + B.printable(clientIpHeader, 60) + " is set without proxy ranges in TrustedProxies: the header is accepted from any private-address peer. This is safe only if your proxy overwrites that header and nothing else can reach the app; otherwise whoever reaches the proxy can name any address as the client. Declare the proxy/CDN ranges in TrustedProxies.");
        }
        if (trustedProxies == null && trustProxyHops >= 2) {
            logOnce("warn", "hops_multi", "TrustProxyHops=" + trustProxyHops + " assumes every request passed all " + trustProxyHops + " proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined). Let only your CDN reach the origin, or declare its ranges in TrustedProxies instead.");
        }
        if (!Arrays.asList("", "observe", "enforce").contains(o.mode)) {
            logOnce("warn", "bad_mode", "Unknown mode \"" + B.printable(o.mode, 20) + "\" (expected \"observe\" or \"enforce\"); running in enforce mode.");
        }
        if (disabled) {
            logOnce("warn", "disabled", "REDME_SHIELD_DISABLED is set: every request passes through untouched.");
        }
    }

    /** Stops the threads of this engine. It keeps answering, without the rule server. */
    @Override
    public void close() {
        if (!closed) {
            closed = true;
            cloud.close();
            timers.shutdownNow();
            report.flush();
        }
    }

    // ---- small things the parts share ----

    private static String pick(String v, String dflt, String... other) {
        String w = B.lower(B.trim(v));
        return Arrays.asList(other).contains(w) ? w : dflt;
    }

    // A REDME_SHIELD_* name that is none of these does nothing: said once, so that nobody relies on a misspelt setting, or on one of
    // another edition. The names of all engines are here (one .env often serves several), the same in each (tests/test_settings.mjs).
    private static final String SETTINGS = " "
            + "ALLOW_IPS ALLOW_PATHS BACKGROUND BURST BYPASS_TOKEN CACHE CLIENT_IP_HEADER CONFIG CRAWLERS CRAWLERS_EXCLUDE "
            + "CRAWLERS_FILE CRAWLER_CIDRS CRAWLER_DNS CRAWLER_DOMAINS DECOY_NOTICE DISABLED HEADLESS_UA KEY_ID LISTS_MAX_STALE_MS "
            + "MASK_IPS MIRAGE MODE NEVER_PATHS PATH POLICY PRESET QUARANTINE_ESCALATE QUARANTINE_SCOPE QUARANTINE_WIDEN QUIET "
            + "REQUIRE_SIGNED_LISTS SBOM SCANNER_UA SECRET SEED STATE_DIR STATE_MAX STORE TELEMETRY_PATHS TEST_TOKEN TRUSTED_PROXIES "
            + "TRUST_PROXY TRUST_PROXY_HOPS URL USAGE ";

    /** Names in the environment; a Java system property counts where the environment has no such name. */
    static List<String> unknownSettings(Map<String, String> env) {
        String known = SETTINGS;
        List<String> out = new ArrayList<String>();
        for (Map.Entry<String, String> e : env.entrySet()) {
            String k = e.getKey();
            if (!k.matches("REDME_SHIELD_[A-Za-z0-9_]{1,40}") || known.contains(" " + k.substring(13) + " ") || B.trim(e.getValue()).isEmpty() || off(e.getValue())) {
                continue;
            }
            if (k.equals("REDME_SHIELD_DLP") || k.equals("REDME_SHIELD_MAZE")) {
                continue;
            }
            out.add(k);
        }
        Collections.sort(out);
        return out.size() > 10 ? out.subList(0, 10) : out;
    }

    private static Map<String, String> settings() {
        Map<String, String> all = new HashMap<String, String>();
        try {
            for (String k : System.getProperties().stringPropertyNames()) {
                if (k.startsWith("REDME_SHIELD_")) {
                    all.put(k, System.getProperty(k, ""));
                }
            }
            all.putAll(System.getenv());
        } catch (SecurityException e) {
            return all;
        }
        return all;
    }

    static boolean off(String v) {
        return Arrays.asList("off", "0", "false", "no").contains(B.lower(B.trim(v)));
    }

    static void bump(Map<String, Long> m, String k) {
        Long n = m.get(k);
        m.put(k, n == null ? 1L : n + 1);
    }

    static String iso(long ms) {
        String t = Instant.ofEpochMilli(ms).truncatedTo(ChronoUnit.SECONDS).toString();
        return t.substring(0, t.length() - 1) + "." + String.valueOf(1000 + ms % 1000).substring(1) + "Z";
    }

    static Thread daemon(String name, Runnable r) {
        Thread t = new Thread(r, name);
        t.setDaemon(true);
        return t;
    }

    /** Waits until these threads have ended, all together no longer than ms. */
    static void await(long ms, Thread... threads) {
        long end = System.nanoTime() + ms * 1000000;
        try {
            for (Thread t : threads) {
                long left = (end - System.nanoTime()) / 1000000;
                if (t != Thread.currentThread() && left > 0) {
                    t.join(left);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Milliseconds that never go back, from a positive start. */
    long now() {
        return 1000000000L + (System.nanoTime() - START) / 1000000 + testShiftMs;
    }

    /** Unix seconds. */
    long wall() {
        return testWall >= 0 ? testWall : (System.currentTimeMillis() + testShiftMs) / 1000;
    }

    /** Runs a task later, on a thread of this engine; null when the engine was closed. */
    Future<?> later(long ms, Runnable task) {
        try {
            return timers.schedule(task, ms, TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            return null;
        }
    }

    boolean explicitProxy() {
        return explicitHops || trustedProxies != null || !clientIpHeader.isEmpty();
    }

    /** An address as events, statistics and log lines show it. */
    String shownIp(String ip) {
        if (!maskIps || ip.isEmpty()) {
            return ip;
        }
        if (ip.indexOf(':') < 0) {
            return ip.lastIndexOf('.') < 0 ? ip : ip.substring(0, ip.lastIndexOf('.')) + ".x";
        }
        List<String> parts = B.split(ip, ':');
        return parts.size() > 3 ? B.join(parts.subList(0, 3), ":") + "::x" : ip;
    }

    void notify(ShieldEvent e) {
        if (onEvent != null) {
            try {
                onEvent.accept(e);
            } catch (Throwable t) {
                rethrowFatal(t); // a hook that fails changes nothing for the request
            }
        }
    }

    /** What must not be kept from the virtual machine, whatever is being guarded against. */
    static void rethrowFatal(Throwable t) {
        if (t instanceof ThreadDeath || t instanceof OutOfMemoryError) {
            throw (Error) t;
        }
    }

    boolean warned(String code) {
        synchronized (warned) {
            return warned.contains(code);
        }
    }

    void unwarn(String... codes) {
        synchronized (warned) {
            warned.removeAll(Arrays.asList(codes));
        }
    }

    void logOnce(String level, String code, String msg) {
        synchronized (warned) {
            if (!warned.add(code)) {
                return;
            }
        }
        emitLog(level, code, msg);
    }

    /** Tells a log line to onEvent and writes it, without any rule about how often. */
    void emitLog(String level, String code, String msg) {
        ShieldEvent e = new ShieldEvent("log");
        e.level = level;
        e.code = code;
        e.message = B.out(msg);
        notify(e);
        write(level, msg);
    }

    void write(String level, String msg) {
        if (quiet) {
            return;
        }
        String line = "[redme-shield] " + B.out(msg);
        try {
            if (logger != null) {
                logger.accept(level, line);
            } else {
                System.err.println(line);
            }
        } catch (Throwable t) {
            rethrowFatal(t);
        }
    }

    // ---- paths ----

    /**
     * Describes what a path looks like without what it says. Segments that read like a dictionary word of a URL scheme
     * ("wp-login.php", ".env", "api") are kept: that is what attack probes consist of. Anything else (tokens, ids, e-mail
     * addresses, file names, non-ASCII text) becomes "~&lt;length&gt;". With words=false every segment does.
     */
    static String shapePath(String path, boolean words) {
        List<String> segs = B.split(B.cut(path.isEmpty() ? "/" : path, 512), '/');
        List<String> out = new ArrayList<String>();
        for (String seg : segs.subList(0, Math.min(12, segs.size()))) {
            int digits = 0;
            for (int i = 0; i < seg.length(); i++) {
                digits += seg.charAt(i) >= '0' && seg.charAt(i) <= '9' ? 1 : 0;
            }
            out.add(seg.isEmpty() || words && digits <= 3 && PATH_WORD.matcher(seg).find() ? seg : "~" + B.runeCount(seg));
        }
        String s = B.cut(B.join(out, "/"), 180);
        return s.isEmpty() ? "/" : s;
    }

    /**
     * The (lower-cased) path holds a `/.` or `/..` segment (also one that goes on with `;`, as in `/..;/`), `//`, a backslash,
     * a control character, or an encoded `/`, `\`, `.` or control character: what a server behind the application makes of it
     * need not be what the prefix says.
     */
    static boolean unsettled(String pl) {
        int n = pl.length();
        for (int i = 0; i < n; i++) {
            char c = pl.charAt(i);
            if (c < 0x20 || c == 0x7f || c == '\\') {
                return true;
            }
            if (c == '/' && i + 1 < n) {
                char d = pl.charAt(i + 1);
                if (d == '/' || d == '.' && (ends(pl, i + 2) || pl.charAt(i + 2) == '.' && ends(pl, i + 3))) {
                    return true;
                }
            }
            if (c == '%' && i + 2 < n) {
                char d = pl.charAt(i + 1);
                char e = pl.charAt(i + 2);
                if (d == '2' && (e == 'f' || e == 'e') || d == '5' && e == 'c' || d == '7' && e == 'f' || (d == '0' || d == '1') && B.hexVal(e) >= 0) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean ends(String pl, int i) {
        return i == pl.length() || pl.charAt(i) == '/' || pl.charAt(i) == ';';
    }

    /**
     * A path may be exempt by its prefix only when it is no longer than the engine looks at and is settled. raw is the path as
     * it came, pl its lower-cased first MAX_PATH bytes.
     */
    static boolean exemptPath(String raw, String pl) {
        return raw.length() <= MAX_PATH && !unsettled(pl);
    }

    /** The path of a request as bytes, percent-escapes read once; as it stands when they are malformed. */
    static String path(ShieldRequest r) {
        String raw = B.wire(r.rawPath());
        if (!raw.startsWith("/")) { // "GET http://host/path": some containers hand it out whole
            int at = raw.indexOf("://");
            int slash = at < 0 ? -1 : raw.indexOf('/', at + 3);
            raw = at < 0 ? raw : slash < 0 ? "/" : raw.substring(slash);
        }
        if (raw.indexOf('%') < 0) {
            return raw;
        }
        String p = B.unescape(raw, false);
        return p == null ? raw : p;
    }

    private static String query(ShieldRequest r) {
        return B.wire(r.rawQuery());
    }

    // ---- who may be acted on ----

    /**
     * Whether a matched rule may act. Protected or allow-listed callers are never blocked or deceived: the hit is counted and
     * reported instead.
     */
    boolean mayAct(String rule, Ip ip, Ip scope, String pl, ShieldRequest r, boolean test) {
        if (test) {
            return true;
        }
        // Only the address established by the trust boundary (socket, or attested by a trusted proxy) can be allow-listed. A
        // forwarded *claim* (scope) never is: anyone can write an allow-listed address into a header.
        if (ip != null && allowIPs.has(ip)) {
            nAllowlisted.increment();
            return false;
        }
        // A known crawler (by address: a forwarded claim or a User-Agent never counts) is let through and reported.
        // One exception: an operator that fetches whatever a person asks for (Crawlers.ASKED) says nothing about who asked. Its
        // address is never quarantined, but this one request gets the decoy it asked for, or the refusal a replayed canary
        // leads to.
        if (ip != null) {
            String id = crawlers.of(ip, true);
            if (!id.isEmpty() && !(Crawlers.ASKED.contains(id) && (rule.equals("decoy") || rule.equals("canary")))) {
                crawlers.pass(id, rule, ip.toString(), pl);
                return false;
            }
        }
        if (isProtected == null || r == null || !asked(r)) {
            return true;
        }
        nProtected.increment();
        ShieldEvent e = new ShieldEvent("protected_hit");
        e.rule = rule;
        e.ip = ip == null ? "" : shownIp(ip.toString());
        e.path = Report.plain(B.cut(pl, 120));
        notify(e);
        // A protected caller is a real user: only the shape of the path leaves the process.
        cloud.event("protected_hit", ip, shapePath(pl, false), "", rule, 0, "", null);
        return false;
    }

    private boolean asked(ShieldRequest r) {
        try {
            return isProtected.test(r);
        } catch (Throwable t) {
            rethrowFatal(t);
            // A failing hook protects the caller (never block on our own doubt), and says so, because a hook that always fails
            // would silently switch enforcement off.
            logOnce("warn", "hook_error", "isProtected failed (" + t.getClass().getSimpleName() + "); the caller was treated as protected (not blocked). Fix the hook: while it fails, matched rules do not act.");
            return true;
        }
    }

    boolean isTest(ShieldRequest r) {
        if (testDigest == null) {
            return false;
        }
        String got = r.get("X-Redme-Shield-Test");
        return !got.isEmpty() && got.length() <= 256 && B.same(B.sha256(B.bytes(got)), testDigest);
    }

    /**
     * A 5-minute signed X-Redme-Shield-Bypass header ("v1.&lt;ts&gt;.&lt;hmac&gt;") for a bypass token of 16 characters or more, "" for a
     * shorter one. The token itself never goes over the wire.
     */
    public static String mintHeadlessBypass(String token) {
        return mintHeadlessBypass(token, System.currentTimeMillis() / 1000);
    }

    static String mintHeadlessBypass(String token, long nowSec) {
        String s = B.trim(B.in(token));
        if (s.length() < 16) {
            return "";
        }
        return "v1." + nowSec + "." + B.hex(B.hmac(B.sha256(B.bytes(s)), "shield-bypass:" + nowSec));
    }

    private boolean isBypass(ShieldRequest r) {
        String got = B.trim(r.get("X-Redme-Shield-Bypass"));
        if (bypassDigest == null || got.length() < 16 || got.length() > 256) {
            return false;
        }
        if (!got.startsWith("v1.")) {
            return B.same(B.sha256(B.bytes(got)), bypassDigest);
        }
        List<String> p = B.split(got, '.');
        if (p.size() != 3 || p.get(1).length() < 9 || p.get(1).length() > 12 || !B.digits(p.get(1)) || p.get(2).length() != 64) {
            return false;
        }
        long diff = wall() - Long.parseLong(p.get(1));
        return diff >= -300 && diff <= 300 && B.same(B.lower(p.get(2)), B.hex(B.hmac(bypassDigest, "shield-bypass:" + p.get(1))));
    }

    /** The first signature the User-Agent holds, "" for none; the answers for the first 1024 different ones are remembered. */
    private static String signature(String ua, String[] words, Map<String, String> seen) {
        String had = seen.get(ua);
        if (had != null) {
            return had;
        }
        String sig = Rules.firstIn(B.lower(ua), words);
        if (seen.size() < 1024) {
            seen.put(ua, sig);
        }
        return sig;
    }

    private static boolean forwarded(Ip ip, Ip scope) {
        return scope != null && !scope.equals(ip);
    }

    private String uaKey(String ua, Ip ip, Ip scope) {
        return uaScope && !ua.isEmpty() && !forwarded(ip, scope) ? "ua~" + canary.h("ua|" + ua).substring(0, 10) : "";
    }

    /** "quarantine" or "blocklist" when a rule names the address, else "". */
    private String ipRule(Ip a, Ip scope, Lists l, boolean shared) {
        boolean scopeOk = !Ip.isProtected(scope);
        if (Ip.isProtected(a)) {
            return scopeOk && l.block.has(scope) ? "blocklist" : "";
        }
        // The local quarantine names the key of an address; the lists of the rule server are matched as sent.
        if (quarantine.has(a, scope)) {
            return "quarantine";
        }
        return l.block.has(a) || scopeOk && l.block.has(scope) ? "blocklist" : "";
    }

    // ---- a request ----

    /** What became of a request, and what the adapter needs once the application has answered. */
    static final class Handled {
        Decision decision = Decision.PASS;
        ClientIp.Client client;
        String path = "";
    }

    /** Decides a request. Whatever goes wrong inside, the request passes. */
    Handled handle(ShieldRequest r) {
        Handled h = new Handled();
        try {
            nRequests.increment();
            h.path = path(r);
            // One request in 32 is measured.
            if (java.util.concurrent.ThreadLocalRandom.current().nextInt(32) != 0) {
                h.decision = decide(r, h);
                return h;
            }
            long t0 = System.nanoTime();
            h.decision = decide(r, h);
            double us = (System.nanoTime() - t0) / 1000.0;
            synchronized (samples) {
                samples[sampleN++ & 511] = us;
            }
        } catch (Throwable t) {
            rethrowFatal(t);
            h.decision = Decision.PASS;
            logOnce("warn", "internal_error", "An internal error was ignored and the request passed (" + t.getClass().getSimpleName() + "). Please report it to support@redme.ai.");
        }
        return h;
    }

    /** Whether the status the application answers with is of any use here. */
    boolean follows(Handled h) {
        return !burstMode.equals("off") && h.client != null && h.client.ip != null;
    }

    /** The application has answered with that status. */
    void answered(Handled h, ShieldRequest r, int status) {
        try {
            if ((status == 404 || status == 401) && h.client != null && h.client.ip != null) {
                bursts.note(status, h.client, h.path, Headers.chosenByOthers(r));
            }
        } catch (Throwable t) {
            rethrowFatal(t);
        }
    }

    private Decision refuse(boolean test) {
        if (!test) {
            nBlocked.increment();
        }
        return forbidden;
    }

    /** The answer to a request, {@link Decision#PASS} for one that goes to the application. */
    Decision decide(ShieldRequest r, Handled h) {
        String written = B.cut(h.path, MAX_PATH);
        String pl = B.lower(written);
        // A path with a `..` or `.` segment or a doubled slash is never exempt: what the application (or a server behind it)
        // makes of such a path need not lie under the exempt prefix.
        for (String ap : allowPaths) {
            if (pl.startsWith(ap)) {
                if (!exemptPath(h.path, pl)) {
                    break;
                }
                nPassed.increment();
                nSkipped.increment();
                return Decision.PASS;
            }
        }
        ClientIp.Client client = clients.resolve(r);
        Ip ip = client.ip;
        Ip scope = client.scope;
        h.client = client;
        String ua = Headers.all(r, "User-Agent", MAX_UA);
        boolean test = isTest(r);
        if (test) {
            nTests.increment();
        }
        String ipStr = client.text();
        Lists l = lists;

        // 1. A replayed canary token: the caller is using credentials that only ever existed inside a decoy.
        String uaKey = uaKey(ua, ip, scope);
        // Reported with a hit: whether a quarantine for this request names the address alone (1), or the address together with
        // a forwarded client or a User-Agent (2). The rule server does not share a narrowed one with other servers.
        int narrow = !uaKey.isEmpty() || forwarded(ip, scope) ? 2 : 1;
        Headers.Hit hit = Headers.findCanary(r, pl, query(r), canary);
        if (!hit.nonce.isEmpty() && canaryUsed(hit.nonce, hit.where, ip, scope, ipStr, uaKey, narrow, pl, ua, r, test)) {
            report.count("canary", pl, r, test, enforce);
            if (enforce) {
                return refuse(test);
            }
        }

        // 2. Local quarantine and the paired blocklist.
        String rule = ipRule(ip, scope, l, !test && !forwarded(ip, scope));
        if (rule.isEmpty() && !uaKey.isEmpty() && !Ip.isProtected(ip) && quarantine.hasAgent(ip, uaKey)) {
            rule = "quarantine";
        }
        if (!rule.isEmpty() && mayAct(rule, ip, scope, pl, r, test)) {
            report.count(rule, pl, r, test, enforce);
            if (enforce) {
                if (!test) {
                    report.seen("refused", ipStr, pl, rule);
                }
                return refuse(test);
            }
        }

        if (!ua.isEmpty()) {
            Decision d = byAgent(r, ip, scope, ipStr, pl, ua, l, test);
            if (d.code != 0) {
                return d;
            }
        }

            // 4. Mirage decoys.
            {
            Decision d = decoy(r, ip, scope, ipStr, pl, written, ua, uaKey, narrow, l, test);
            if (d.code != 0) {
                return d;
            }
        }
        nPassed.increment();
        usage.host(r.get("Host"));
        return Decision.PASS;
    }

    private Decision byAgent(ShieldRequest r, Ip ip, Ip scope, String ipStr, String pl, String ua, Lists l, boolean test) {
        // 3. Paired User-Agent signatures.
        if (!l.agents.isEmpty()) {
            String low = B.lower(ua);
            for (String sig : l.agents) {
                if (low.contains(sig)) {
                    if (mayAct("ua", ip, scope, pl, r, test)) {
                        report.count("ua", pl, r, test, enforce);
                        if (enforce) {
                            return refuse(test);
                        }
                    }
                    break;
                }
            }
        }
        // 3b. Default User-Agents of public scanning tools: observed and reported; refused only when asked to.
        String sig = test || scannerUa.equals("off") ? "" : signature(ua, Rules.SCANNER_UAS, scannerSeen);
        if (!sig.isEmpty() && mayAct("ua", ip, scope, pl, r, test)) {
            nScanner.increment();
            report.scannerRequest();
            // Reported once per address per 10 minutes (every request is counted): a scan must not use up the event budget
            // that decoy hits, quarantines and bursts need.
            if (report.firstAgent(false, ipStr)) {
                report.seen("scanner_ua", ipStr, pl, sig);
            }
            if (scannerUa.equals("block") && enforce) {
                report.acted("ua");
                return refuse(test);
            }
        }
        // 3c. Explicit headless browser / automation User-Agents: observed by default; refused when headlessUa is "block".
        sig = test || headlessUa.equals("off") ? "" : signature(ua, Rules.HEADLESS_UAS, headlessSeen);
        if (!sig.isEmpty()) {
            if (isBypass(r)) {
                nAllowlisted.increment();
            } else if (mayAct("ua", ip, scope, pl, r, test)) {
                nHeadless.increment();
                if (report.firstAgent(true, ipStr)) {
                    report.seen("headless_ua", ipStr, pl, sig);
                }
                if (headlessUa.equals("block") && enforce) {
                    report.acted("ua");
                    return refuse(test);
                }
            }
        }
        return Decision.PASS;
    }

    private static String or(String a, String b) {
        return !a.isEmpty() ? a : b == null ? "" : b;
    }

    /** A path without the parameters of its segments: "/a;x=1/b;y" is "/a/b", and so is "/a/;x/b". */
    static String noParams(String path) {
        if (path.indexOf(';') < 0) {
            return path;
        }
        StringBuilder b = new StringBuilder(path.length());
        boolean in = false;
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            boolean ended = in && c == '/';
            in = c == ';' || in && c != '/';
            if (!in && !(ended && b.length() > 0 && b.charAt(b.length() - 1) == '/')) {
                b.append(c);
            }
        }
        return b.toString();
    }

    /** The kind of the decoy that stands at exactly this path ("" for none), and the path to report it under. */
    private String[] named(ShieldRequest r, String pl, String written, Lists l) {
        String kind = or("", extraDecoys.get(pl));
        String shownAs = pl;
        kind = or(kind, l.decoys.get(pl));
        return new String[] {or(kind, Rules.DECOYS.get(pl)), shownAs};
    }

    private Decision decoy(ShieldRequest r, Ip ip, Ip scope, String ipStr, String pl, String written, String ua, String uaKey, int narrow, Lists l, boolean test) {
        if (mirageMode.equals("off")) {
            return Decision.PASS;
        }
        // Servlet containers take the parameters of a path ("/a;x=1/b") away before they look for the resource. Such a request
        // is compared as it is written and then without them. This is for finding a decoy only: what is exempt is decided from
        // the path as it is written.
        String plain = pl.indexOf(';') < 0 ? pl : noParams(pl);
        String[] found = named(r, pl, written, l);
        if (found[0].isEmpty() && !plain.equals(pl)) {
            found = named(r, plain, noParams(written), l);
        }
        String kind = found[0];
        String shownAs = found[1];
        boolean exact = !kind.isEmpty();
        for (int i = 0; kind.isEmpty() && i < l.prefixes.size(); i++) {
            kind = pl.startsWith(l.prefixes.get(i)) || plain.startsWith(l.prefixes.get(i)) ? "env" : "";
        }
        if (!kind.isEmpty() && !noDecoyAt.isEmpty() && !extraDecoys.containsKey(plain) && noDecoyAt.contains(noParams(written))) {
            return Decision.PASS;
        }
        if (kind.isEmpty() && !neverOff) {
            kind = Rules.neverPath(pl);
            kind = kind.isEmpty() && !plain.equals(pl) ? Rules.neverPath(plain) : kind;
            // An upload names a file of the sender's own.
            if (!kind.isEmpty() && (!Rules.neverMethod(r.method()) || Rules.NEVER_PREVIEW.matcher(ua).find() || Headers.chosenByOthers(r))) {
                kind = "";
            }
        }
        if (kind.isEmpty() || !mayAct("decoy", ip, scope, pl, r, test)) {
            return Decision.PASS;
        }
        if (!test) {
            // A request a browser assembled does not prove who wanted the file: a page on another site, or a post on this one,
            // can make a visitor's browser ask for any path (an image link is enough). Such a request gets the decoy and is
            // reported, and nobody is quarantined for it.
            boolean viaBrowser = Headers.chosenByOthers(r);
            // The same goes for a service that fetches what people ask it to: nobody is quarantined for that either.
            String askedBy = askedBy(ip);
            narrow = askedBy.isEmpty() ? narrow : 2;
            if (!askedBy.isEmpty() && !viaBrowser) {
                report.seen("decoy_hit", ipStr, pl, kind + " (" + askedBy + ")");
            } else if (viaBrowser) {
                report.seen("decoy_hit", ipStr, pl, kind + " (browser)");
                nBrowser.increment();
            } else {
                report.seen("decoy_hit", ipStr, pl, kind);
                if (quarantine.set(ip, scope, uaKey, quarantineTtl)) {
                    report.seen("quarantine", ipStr, pl, "decoy");
                }
            }
            if (cloud.on) {
                Map<String, Object> extra = new LinkedHashMap<String, Object>();
                if (viaBrowser) {
                    extra.put("browser", true);
                }
                String shape = Headers.shape(r);
                if (!shape.isEmpty()) {
                    extra.put("hdr_sig", shape);
                }
                // The path is reported as written only when it is a decoy path itself; under a prefix rule the rest of the path
                // is whatever the caller asked for, so it is shaped like every other reported path.
                cloud.event("decoy_hit", ip, exact ? B.cut(shownAs, 120) : shapePath(pl, pathWords), B.cut(ua, 160), "", viaBrowser ? 2 : narrow, "", extra);
            }
        }
        report.count("decoy", pl, r, test, deceive);
        if (!deceive) {
            return Decision.PASS;
        }
        if (!test) {
            nDeceived.increment();
        }
        String more = "";
        return decoys.render(kind, ipStr, pl, more);
    }


    /**
     * What a canary that came back leads to (see Headers.findCanary for the places). True when the request is one to refuse: the
     * canary stood in a credential header, a URL or another header, and the caller is not exempt.
     */
    /** The id of the operator when this address belongs to one that fetches what people ask for, "" otherwise. */
    private String askedBy(Ip ip) {
        String id = ip == null ? "" : crawlers.of(ip, false);
        return Crawlers.ASKED.contains(id) ? id : "";
    }

    private boolean canaryUsed(String nonce, String where, Ip ip, Ip scope, String ipStr, String uaKey, int narrow, String pl, String ua, ShieldRequest r, boolean test) {
        if (where.equals("cookie")) {
            if (!test && mayAct("canary", ip, scope, pl, r, test)) {
                nCanarySeen.increment();
                report.seen("canary_seen", ipStr, pl, "cookie");
            }
            return false;
        }
        if (!mayAct("canary", ip, scope, pl, r, test)) {
            return false;
        }
        if (test) {
            return true;
        }
        String issued = canary.holder(B.cut(nonce, 12));
        String tag = nonce.length() >= 13 ? nonce.substring(12, 13) : "";
        // A planted canary was given to nobody: it names itself (the label the operator chose), never an address.
        String planted = !tag.equals("t") ? "" : nonce.length() > 13 ? "planted:" + nonce.substring(13) : "planted:?";
        // The label of a planted canary stays here: it is in the local event only.
        String trap = planted.isEmpty() ? "" : "planted";
        Map<String, Object> tie = new LinkedHashMap<String, Object>();
        String shown = shapePath(pl, pathWords);
        narrow = askedBy(ip).isEmpty() ? narrow : 2;
        if (where.equals("credential")) {
            if (quarantine.set(ip, scope, uaKey, quarantineTtl * 2)) {
                report.seen("quarantine", ipStr, pl, "canary");
            }
            report.seen("canary_trip", ipStr, pl, !planted.isEmpty() ? planted : issued.isEmpty() ? "canary" : "issued to " + (maskIps ? "a requester" : issued));
            cloud.event("canary_trip", ip, shown, B.cut(ua, 160), "", narrow, trap, tie);
            return true;
        }
        // Not proof that this caller is the one who took the canary: refuse this request, quarantine nobody.
        nCanarySeen.increment();
        report.seen("canary_seen", ipStr, pl, planted.isEmpty() ? where : where + " (" + planted + ")");
        if (where.equals("browser")) {
            // A canary in a credential header of a request a browser assembled: reported with that mark.
            Map<String, Object> extra = new LinkedHashMap<String, Object>();
            extra.put("where", "browser");
            extra.put("browser", true);
            String shape = Headers.shape(r);
            if (!shape.isEmpty()) {
                extra.put("hdr_sig", shape);
            }
            cloud.event("canary_seen", ip, shown, B.cut(ua, 160), "", 2, trap, extra);
        }
        return true;
    }

    // ---- for the application ----

    /**
     * For the one place the engine cannot look into: a request body. Call it where your application has just refused a
     * credential (a login, a token check). It answers whether the value holds a canary of this installation (one from a decoy,
     * or one you planted). With the request as second argument, the caller is treated as if the value had arrived in a
     * credential header: a tool's address is quarantined and reported; a request a browser assembled is reported only, because
     * a page on another site can make a visitor's browser submit a form. With null nothing happens besides the answer. It never
     * throws. (The servlet filters have a method of the same name that takes the HttpServletRequest.)
     */
    public boolean isDecoyCredential(String value, ShieldRequest r) {
        boolean found = false;
        try {
            String v = B.in(value);
            if (v.length() < 37) {
                return false;
            }
            String nonce = canary.scan(B.cut(v, MAX_AUTH), Canary.Budget.request());
            found = !nonce.isEmpty();
            if (!found || r == null || disabled) {
                return found;
            }
            ClientIp.Client c = clients.resolve(r);
            if (c.ip == null) {
                return true;
            }
            String pl = B.lower(B.cut(path(r), MAX_PATH));
            String ua = Headers.all(r, "User-Agent", MAX_UA);
            String uaKey = uaKey(ua, c.ip, c.scope);
            boolean test = isTest(r);
            // "body": a request put together by hand, with nothing of a received one in it, says nothing about its sender.
            String where = r.headerNames().isEmpty() && B.wire(r.rawPath()).isEmpty() ? "body" : Headers.sentByBrowser(r, true) ? "browser" : "credential";
            if (canaryUsed(nonce, where, c.ip, c.scope, c.text(), uaKey, !uaKey.isEmpty() || forwarded(c.ip, c.scope) ? 2 : 1, pl, ua, r, test)) {
                report.count("canary", pl, r, test, enforce);
            }
        } catch (Throwable t) {
            rethrowFatal(t);
        }
        return found;
    }

    /** A canary for one requester: a credential that is worth nothing and is recognised when it comes back. */
    public String mintCanary(String ip, String label) {
        return canary.token(B.in(ip), B.in(label));
    }

    /**
     * A canary to put where only an intruder looks (a configuration file, a secrets store, a wiki page). It names itself when it
     * comes back.
     *
     * @param label 1 to 24 characters of a-z, 0-9, "_", "." and "-", starting with a letter or a digit
     * @param kind "key", "bearer", "session" or "reset"
     * @throws IllegalArgumentException for another label or kind
     * @throws IllegalStateException when no seed is set: no other worker would know the value
     */
    public String plantCanary(String label, String kind) {
        return canary.plant(label, kind);
    }

    /** The text holds a canary of this installation. */
    public boolean verifyCanary(String text) {
        return canary.verify(B.in(text));
    }

    /** A rule would refuse the address now, for a check outside a request (a WebSocket, a job). */
    public boolean blockedIP(String raw) {
        Ip a = Ip.parse(B.in(raw));
        if (disabled || !enforce || a == null || allowIPs.has(a)) {
            return false;
        }
        String rule = ipRule(a, null, lists, true);
        if (rule.isEmpty()) {
            return false;
        }
        String id = crawlers.of(a, true);
        if (!id.isEmpty()) {
            crawlers.pass(id, rule, a.toString(), "");
            return false;
        }
        return true;
    }

    /** The known crawler an address belongs to, "" for none. */
    public String crawlerOf(String ip) {
        Ip a = Ip.parse(B.in(ip));
        return a == null ? "" : crawlers.of(a, false);
    }

    /** The same, and looks the address up in the DNS now when crawlerDns is on. It waits for the answer. */
    public String verifyCrawler(String ip) {
        Ip a = Ip.parse(B.in(ip));
        return a == null ? "" : crawlers.verify(a);
    }

    /** Fetches the published ranges of the known crawlers now; the operators that were updated. It waits for the answers. */
    public List<String> refreshCrawlerRanges() {
        return new ArrayList<String>(crawlers.refresh().updated);
    }

    /** Takes crawler ranges from a document (JSON text); the operators that were updated. */
    public List<String> loadCrawlerRanges(String json) {
        return new ArrayList<String>(crawlers.load(B.in(json), "manual").updated);
    }

    /** Whether a sign-up looks like a script that is testing the application. Any argument may be null. */
    public SignupRisk signupRisk(String email, String name, String organisation, String ip) {
        try {
            return disabled ? SignupRisk.NONE : signup.risk(B.in(email), B.in(name), B.in(organisation), B.in(ip), wall(), canary, mail);
        } catch (Throwable t) {
            rethrowFatal(t);
            return SignupRisk.NONE;
        }
    }

    /** The mailbox belongs to a throw-away provider on the list of the rule server; always false when not paired. */
    public boolean isDisposable(String email) {
        return mail.has(B.in(email));
    }

    /** Asks the rule server for rules now, and waits for the answer. Whether it answered with something that could be used. */
    public boolean refreshNow() {
        return cloud.refresh();
    }

    /** An event as an Elastic Common Schema (ECS 8.11.0) document with a Wazuh level, as JSON text. host and service may be null. */
    public static String formatEcs(ShieldEvent e, String host, String service) {
        return B.out(Json.write(Ecs.format(e, B.in(host), B.in(service), "")));
    }

    // ---- statistics ----

    private static Object text(Object v) {
        if (v instanceof String) {
            return B.out((String) v);
        }
        if (v instanceof Map) {
            Map<String, Object> m = new LinkedHashMap<String, Object>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                m.put(B.out((String) e.getKey()), text(e.getValue()));
            }
            return m;
        }
        if (v instanceof Collection) {
            List<Object> l = new ArrayList<Object>();
            for (Object x : (Collection<?>) v) {
                l.add(text(x));
            }
            return l;
        }
        return v;
    }

    /** A snapshot for dashboards and for the step from observe to enforce: maps, lists, text, numbers and booleans. */
    public Map<String, Object> stats() {
        return Json.map(text(snapshot()));
    }

    /** {@link #stats} as JSON text. */
    public String statsJson() {
        return B.out(Json.write(snapshot()));
    }

    private Map<String, Object> snapshot() {
        Map<String, Object> st = new LinkedHashMap<String, Object>();
        st.put("sdk", "java/" + SDK_VERSION);
        st.put("mode", mode);
        st.put("mirage_mode", mirageMode);
        st.put("disabled", disabled);
        st.put("uptime_s", (System.nanoTime() - started) / 1000000000L);
        st.put("requests", nRequests.sum());
        st.put("passed", nPassed.sum());
        st.put("blocked", nBlocked.sum());
        st.put("deceived", nDeceived.sum());
        report.stats(st);
        st.put("scanner_ua", nScanner.sum());
        st.put("headless_ua", nHeadless.sum());
        st.put("canary_seen", nCanarySeen.sum());
        st.put("decoy_browser", nBrowser.sum());
        st.put("bursts", nBursts.sum());
        st.put("canary_seeded", canary.stable());
        st.put("protected_hits", nProtected.sum());
        st.put("allowlisted", nAllowlisted.sum());
        st.put("test_requests", nTests.sum());
        st.put("overhead", overhead());
        quarantine.stats(st);
        st.put("crawlers", crawlers.stats());
        Map<String, Object> cl = cloud.stats();
        st.put("cloud", cl);
        List<String> w;
        synchronized (warned) {
            w = new ArrayList<String>(warned);
        }
        w.remove("rules_rejected"); // that one is a note, counted in cloud.rejected_rules
        st.put("warnings", w);
        return st;
    }

    private Map<String, Object> overhead() {
        double[] s;
        synchronized (samples) {
            s = Arrays.copyOf(samples, Math.min(sampleN, 512));
        }
        Arrays.sort(s);
        int n = s.length;
        Map<String, Object> o = new LinkedHashMap<String, Object>();
        o.put("samples", n);
        o.put("p50_us", n == 0 ? 0.0 : s[n / 2]);
        o.put("p99_us", n == 0 ? 0.0 : s[Math.min(n - 1, (int) (n * 0.99))]);
        o.put("max_us", n == 0 ? 0.0 : s[n - 1]);
        return o;
    }

    @Override
    public String toString() {
        return "Shield[" + mode + "]";
    }
}
