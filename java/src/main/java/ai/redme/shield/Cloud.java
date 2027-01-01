package ai.redme.shield;

import java.io.IOException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/**
 * The link to a paired rule server: signed requests, signed answers, rule updates and reports. It has two threads of its own;
 * a request of the application never waits for it.
 */
final class Cloud implements Runnable {
    private static final int MAX_ANSWER = 4 * 1024 * 1024;
    private static final int TIMEOUT = 3000;
    /** Of the 20 reports sent in a burst, the last ones only a returned canary may use. */
    private static final int RESERVE = 5;

    static final class Item {
        String kind;
        String ip;
        Map<String, Object> detail;
    }

    static final class Result {
        final int status; // 0: no answer
        final byte[] body;
        final boolean signed;
        final boolean ok;

        Result(int status, byte[] body, boolean signed, boolean ok) {
            this.status = status;
            this.body = body;
            this.signed = signed;
            this.ok = ok;
        }
    }

    private static final Result NONE = new Result(0, new byte[0], false, false);

    private final Shield s;
    final boolean on;
    private final byte[] secret;
    private final ArrayBlockingQueue<Item> events = new ArrayBlockingQueue<Item>(256);
    final LongAdder dropped = new LongAdder();
    private volatile boolean closed;
    private Thread refresher;
    private Thread sender;

    // Guarded by this. Times are those of Shield.now(); 0 is "never".
    private String state;
    private int fails;
    private long pausedUntil;
    private long listsOk;
    private boolean expired;
    private long nextRefresh;
    private boolean signedLists;
    private long skewS;
    private boolean skewKnown;
    private long signedAt;
    private long recheck = newRecheck();
    private String etag = "";
    private final Map<String, Long> evSeen = new HashMap<String, Long>();
    private double evTokens = 20;
    private long evRefill;
    private long sbomAt;

    Cloud(Shield s, boolean on, String secret) {
        this.s = s;
        this.on = on;
        this.secret = B.bytes(secret);
        state = on ? "starting" : "off";
        evRefill = s.now();
    }

    /** Without a signed answer for 45 to 75 minutes the whole document is asked for again; not by all processes at once. */
    private static long newRecheck() {
        return (long) ((45 + ThreadLocalRandom.current().nextDouble() * 30) * 60000);
    }

    void start() {
        if (!on) {
            return;
        }
        refresher = Shield.daemon("redme-shield-rules", this);
        sender = Shield.daemon("redme-shield-events", new Runnable() {
            @Override
            public void run() {
                sendLoop();
            }
        });
        refresher.start();
        sender.start();
    }

    void close() {
        closed = true;
        // A call that is under way would keep its thread, and with it the classes of an application that is being replaced.
        if (s.net instanceof Http.Net) {
            ((Http.Net) s.net).close();
        }
        if (refresher != null) {
            refresher.interrupt();
            sender.interrupt();
            Shield.await(1000, refresher, sender);
        }
    }

    synchronized boolean ready() {
        return on && s.now() >= pausedUntil && !state.equals("degraded") && !state.equals("auth_failed");
    }

    private void good() {
        boolean was;
        synchronized (this) {
            was = state.equals("degraded") || state.equals("auth_failed");
            fails = 0;
            state = "ok";
        }
        if (was) {
            s.unwarn("cloud_degraded", "cloud_auth", "cloud_recovered");
            s.logOnce("info", "cloud_recovered", "Cloud connection recovered; rule updates and telemetry resumed.");
            s.notify(new ShieldEvent("cloud_recovered"));
        }
    }

    private void tell(String type, String reason) {
        ShieldEvent e = new ShieldEvent(type);
        e.reason = reason;
        s.notify(e);
    }

    /** Being rate limited is not an outage: wait as told, keep every local rule, and do not count a failure. */
    private void limited(String retryAfter) {
        double secs = 30;
        try {
            double x = Double.parseDouble(retryAfter);
            secs = x > 0 ? Math.max(1, Math.min(300, x)) : 30;
        } catch (NumberFormatException e) {
            secs = 30;
        }
        synchronized (this) {
            pausedUntil = s.now() + (long) (secs * 1000);
        }
        tell("cloud_paused", (long) secs + "s");
    }

    private void refused(int code) {
        boolean first;
        String hint = "";
        synchronized (this) {
            first = !state.equals("auth_failed");
            state = "auth_failed";
            fails++;
            if (skewKnown && Math.abs(skewS) > 120) {
                hint = " This host's clock differs from the server by " + skewS + "s, which invalidates request signatures.";
            }
        }
        if (first) {
            s.logOnce("warn", "cloud_auth", "Cloud rejected the signed request (HTTP " + code + "). Local rules stay active; rule updates and telemetry are paused." + hint + " Check REDME_SHIELD_KEY_ID / REDME_SHIELD_SECRET with `java -jar redme-shield.jar doctor`.");
            tell("cloud_degraded", "auth");
        }
    }

    private void bad(String detail) {
        boolean turn;
        synchronized (this) {
            fails++;
            turn = fails >= 3 && !state.equals("degraded");
            state = turn ? "degraded" : state;
        }
        if (turn) {
            s.unwarn("cloud_recovered");
            s.logOnce("warn", "cloud_degraded", "Cloud unreachable (" + detail + "). Local decoys, canaries, quarantine and the last received lists stay enforced; telemetry is paused and the connection is re-tested with backoff.");
            tell("cloud_degraded", detail);
        }
    }

    /** The signature of a request: over the time, a value used once, the method, the path and the hash of the body. */
    static String sign(byte[] secret, String ts, String nonce, String method, String path, byte[] body) {
        return B.hex(B.hmac(secret, ts + "\n" + nonce + "\n" + method + "\n" + path + "\n" + B.hex(B.sha256(body))));
    }

    /** The signature of an answer: over the value of the request it answers, the status and the hash of the body. */
    static String signAnswer(byte[] secret, String nonce, int status, byte[] body) {
        return B.hex(B.hmac(secret, "resp\n" + nonce + "\n" + status + "\n" + B.hex(B.sha256(body))));
    }

    private Http.Answer send(String method, String path, byte[] body, String nonce, String version, boolean caps, int max) throws IOException {
        String ts = Long.toString(System.currentTimeMillis() / 1000);
        String[] h = {"Content-Type", "application/json", "X-Shield-Key", s.keyId, "X-Shield-Ts", ts, "X-Shield-Nonce", nonce,
            "X-Shield-Sig", sign(secret, ts, nonce, method, path, body), "User-Agent", "redmeshield-java/" + Shield.VERSION + " sdk/" + Shield.SDK_VERSION,
            "", "", "", ""};
        int n = 12;
        if (!version.isEmpty()) {
            h[n++] = "If-None-Match";
            h[n++] = version;
        }
        if (caps && !s.caps.isEmpty()) {
            h[n++] = "X-Shield-Caps";
            h[n++] = s.caps;
        }
        return s.net.call(method, s.base + path, method.equals("POST") ? body : null, TIMEOUT, max, java.util.Arrays.copyOf(h, n));
    }

    private synchronized boolean paused() {
        return s.now() < pausedUntil;
    }

    /** A call whose outcome must not change the connection state: a failed one never pauses rule updates or events. */
    Result side(String method, String path, byte[] body) {
        if (!on || paused()) {
            return NONE;
        }
        try {
            Http.Answer a = send(method, path, body, B.hex(B.random(16)), "", false, MAX_ANSWER);
            return new Result(a.status, a.body, false, a.status >= 200 && a.status < 300);
        } catch (IOException e) {
            return NONE;
        }
    }

    /** Drives the state of the connection for every outcome. markOk false: the caller says itself that the answer is good. */
    private Result call(String method, String path, byte[] body, String version, boolean probe, boolean markOk, boolean caps) {
        if (!probe && paused()) {
            return NONE;
        }
        String nonce = B.hex(B.random(16));
        Http.Answer a;
        try {
            a = send(method, path, body, nonce, version, caps, MAX_ANSWER);
        } catch (Http.TooLarge e) {
            return NONE;
        } catch (IOException e) {
            if (!closed) {
                bad("network error");
            }
            return NONE;
        }
        if (a.date > 0) {
            synchronized (this) {
                skewS = (System.currentTimeMillis() - a.date) / 1000;
                skewKnown = true;
            }
        }
        int code = a.status;
        Result failed = new Result(code, new byte[0], false, false);
        if (code == 429 || code == 503 && !a.retryAfter.isEmpty()) {
            limited(a.retryAfter);
            return failed;
        }
        if (code == 401 || code == 403) {
            refused(code);
            return failed;
        }
        if (code == 304 && version.isEmpty()) {
            bad("unexpected 304");
            return failed;
        }
        if (code >= 500) {
            bad("HTTP " + code);
            return failed;
        }
        if (code != 304 && (code < 200 || code >= 300)) {
            return failed;
        }
        // "Not modified" confirms the rules in use only when it answers a version this engine asked about and, where rules
        // documents are signed, carries a signature of its own (over an empty body).
        byte[] got = code == 304 ? new byte[0] : a.body;
        if (!a.signature.isEmpty() && !B.same(a.signature, signAnswer(secret, nonce, code, got))) {
            bad("bad response signature");
            return failed;
        }
        if (markOk || code == 304) {
            good();
        }
        return new Result(code, got, !a.signature.isEmpty(), true);
    }

    // ---- reports ----

    /**
     * Automatic telemetry (decoy and canary hits) is coalesced per address and budgeted, so a probe flood can never turn this
     * process into a request cannon or exhaust the workspace's rate limit. It never waits.
     *
     * @param narrow 0 for nothing, 1 when a quarantine names the address alone, 2 when it was narrowed
     */
    void event(String kind, Ip ip, String path, String ua, String rule, int narrow, String trap, Map<String, Object> extra) {
        if (!on || Ip.isProtected(ip)) {
            return; // nothing is reported about loopback, private and link-local clients
        }
        String key = kind + "|" + ip;
        long now = s.now();
        boolean ok;
        synchronized (this) {
            Long last = evSeen.get(key);
            if (last != null && now - last < 10000) {
                return;
            }
            if (evSeen.size() >= 1024) {
                evSeen.clear();
            }
            evSeen.put(key, now);
            ok = token(kind, now);
        }
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("path", path);
        d.put("ua", ua);
        if (!rule.isEmpty()) {
            d.put("rule", rule);
        }
        if (narrow != 0) {
            d.put("narrow", narrow == 2);
        }
        if (!trap.isEmpty()) {
            d.put("kind", trap);
        }
        if (extra != null) {
            d.putAll(extra);
        }
        if (!ok) {
            dropped.increment();
            return;
        }
        offer(kind, ip.toString(), d);
    }

    /** One of the reports this process may send; called with the lock held. */
    private boolean token(String kind, long now) {
        evTokens = Math.min(20, evTokens + (now - evRefill) / 1000.0);
        evRefill = now;
        // The last reports of the budget are kept for a returned canary, so that a flood of another kind cannot use up what the
        // report of a quarantine needs.
        boolean ok = evTokens >= (kind.equals("canary_trip") ? 1 : 1 + RESERVE);
        evTokens -= ok ? 1 : 0;
        return ok;
    }


    /** Puts a report in the queue as it is; ip may be null. */
    void offer(String kind, String ip, Map<String, Object> detail) {
        Item it = new Item();
        it.kind = kind;
        it.ip = ip;
        it.detail = detail;
        if (!ready() || !events.offer(it)) {
            dropped.increment();
        }
    }

    /** Tests only: the reports that wait. */
    java.util.List<Item> drain() {
        java.util.List<Item> l = new java.util.ArrayList<Item>();
        events.drainTo(l);
        return l;
    }

    private void sendLoop() {
        while (!closed) {
            try {
                Item it = events.take();
                if (!ready()) {
                    dropped.increment();
                    continue;
                }
                Map<String, Object> doc = new LinkedHashMap<String, Object>();
                doc.put("kind", it.kind);
                doc.put("ip", it.ip);
                doc.put("detail", it.detail);
                doc.put("sdk", Shield.SDK);
                call("POST", "/v1/events", B.bytes(Json.write(doc)), "", false, true, false);
            } catch (InterruptedException e) {
                return;
            } catch (Throwable e) {
                dropped.increment(); // one report that cannot be sent does not end the loop
            }
        }
    }

    // ---- rule updates ----

    private synchronized void forgetVersion() {
        etag = "";
    }

    void expireIfStale() {
        if (s.listsMaxStale <= 0) {
            return;
        }
        boolean stale;
        synchronized (this) {
            stale = listsOk != 0 && !expired && s.now() - listsOk > s.listsMaxStale;
            expired |= stale;
        }
        if (stale) {
            // Never keep blocking on rules nobody could confirm or retract for this long: fall back to built-in rules.
            s.lists = Lists.EMPTY;
            forgetVersion();
            s.logOnce("warn", "lists_expired", "No rule update for " + Math.round(s.listsMaxStale / 3600000.0) + "h: lists received from the cloud were dropped (built-in decoys, canaries and local quarantine remain active).");
            s.notify(new ShieldEvent("lists_expired"));
            s.policy.drop();
        }
        // A policy nobody confirmed for that long goes the same way, also while rule updates still arrive.
        if (s.policy.olderThan(s.listsMaxStale)) {
            s.policy.drop();
            forgetVersion();
        }
    }

    /** Fetches the paired rules once. Whether the rule server answered with something that could be used. */
    boolean refresh() {
        if (!on) {
            return false;
        }
        String version;
        boolean probe;
        synchronized (this) {
            version = etag;
            probe = s.now() >= pausedUntil;
        }
        Result r = call("GET", "/v1/lists", new byte[0], version, probe, false, true);
        boolean ok = false;
        boolean unconfirmed = false;
        if (r.ok && r.status == 304) {
            ok = true;
            // Where rules documents are signed, an unsigned "not modified" confirms nothing: the rules in use keep their age,
            // and after a while without a signed answer the whole document is asked for again.
            synchronized (this) {
                if (s.requireSigned && !r.signed) {
                    if (s.now() - signedAt > recheck) {
                        etag = "";
                        recheck = newRecheck();
                    }
                    unconfirmed = true;
                } else if (r.signed) {
                    signedAt = s.now();
                }
            }
            if (!unconfirmed) {
                s.policy.confirm(r.signed);
            }
        } else if (r.ok && r.status == 200 && r.body.length > 0) {
            ok = take(B.of(r.body), r.signed);
        }
        if (ok) {
            String sha = s.mail.due(s.now());
            if (!sha.isEmpty()) {
                Result m = side("GET", MailList.PATH, new byte[0]);
                if (m.ok) {
                    s.mail.take(m.body, sha);
                }
            }
        }
        long asked = s.policy.refreshMs();
        synchronized (this) {
            if (ok && !unconfirmed) {
                listsOk = s.now();
                signedLists = r.signed || r.status == 304 && signedLists;
                expired = false;
            }
            // Healthy: steady cadence. Failing: exponential backoff (at most 5 minutes) with jitter; the next attempt is the
            // probe.
            long wait = asked > 0 ? asked : 30000;
            if (fails > 0) {
                wait = (long) (Math.min(300000L, 30000L << Math.min(6, fails)) * (0.75 + ThreadLocalRandom.current().nextDouble() * 0.5));
            }
            nextRefresh = s.now() + wait;
        }
        if (ok && !unconfirmed) {
            s.unwarn("lists_expired");
        }
        return ok;
    }

    private boolean take(String raw, boolean signed) {
        if (s.requireSigned && !signed) {
            s.logOnce("warn", "unsigned_lists", "The rule server answered without a valid signature; the update was not applied and the rules in use stay in force. Rules documents must be signed unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 (allowUnsignedLists) is set.");
            return false;
        }
        Lists l;
        try {
            boolean more = false;
            l = Lists.read(raw, more);
        } catch (Json.Bad e) {
            bad("invalid JSON in response");
            return false;
        }
        boolean stale = s.policy.stale(l.seq, signed);
        good();
        if (stale) {
            s.logOnce("info", "stale_lists", "The rule server answered with a rules document older than the one in use; it was not applied.");
            return false;
        }
        s.lists = l;
        synchronized (this) {
            if (signed) {
                signedAt = s.now();
            }
            // The version comes back in a request header: anything that is not a short printable token is not kept.
            etag = l.version.length() <= 128 && token(l.version) ? l.version : "";
        }
        if (signed && !l.mailSha.isEmpty()) {
            s.mail.want(l.mailSha);
        }
        s.policy.accept(raw, signed);
        if (l.rejected > 0) {
            s.logOnce("info", "rules_rejected", l.rejected + " rule(s) from the cloud were not applied locally: " + l.rejectedRanges + " address range(s) broader than /20 (IPv4) or /48 (IPv6) or covering private addresses, " + (l.rejected - l.rejectedRanges) + " path or User-Agent rule(s) broad enough to match ordinary traffic. This is the engine's own safety limit; nothing needs to be done.");
        }
        return true;
    }

    private static boolean token(String v) {
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) < 0x21 || v.charAt(i) > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private boolean reportSbom() {
        return call("POST", "/v1/sbom", B.bytes(Json.write(Sbom.collect(s.loader.get()))), "", false, true, false).ok;
    }

    @Override
    public void run() {
        while (!closed) {
            try {
                expireIfStale();
                boolean due;
                synchronized (this) {
                    due = s.now() >= nextRefresh && s.now() >= pausedUntil;
                }
                if (s.usage.due()) {
                    s.usage.flush();
                }
                if (due) {
                    refresh();
                    boolean healthy;
                    synchronized (this) {
                        healthy = state.equals("ok");
                    }
                    if (healthy && s.sbomOn && s.now() >= sbomAt) {
                        // Twice a day; after a failure again in ten minutes, not on every refresh.
                        sbomAt = s.now() + 600000;
                        if (reportSbom()) {
                            sbomAt = s.now() + 43200000;
                        }
                    }
                }
            } catch (Throwable e) {
                s.logOnce("warn", "cloud_error", "An internal error in the rule update was ignored (" + e.getClass().getSimpleName() + ").");
            }
            try {
                TimeUnit.SECONDS.sleep(10);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    Map<String, Object> stats() {
        Map<String, Object> st = new LinkedHashMap<String, Object>();
        synchronized (this) {
            long now = s.now();
            st.put("enabled", on);
            st.put("state", state);
            st.put("consecutive_failures", fails);
            st.put("paused_for_s", Math.max(0, pausedUntil - now) / 1000.0);
            st.put("lists_age_s", listsOk == 0 ? 0.0 : (now - listsOk) / 1000.0);
            st.put("lists_expired", expired);
            st.put("signed_lists", signedLists);
            st.put("clock_skew_s", skewS);
        }
        st.put("rejected_rules", s.lists.rejected);
        st.put("dropped_events", dropped.sum());
        st.put("mail_list", s.mail.size());
        st.put("policy", s.policy.stats());
        Map<String, Object> u = new LinkedHashMap<String, Object>();
        u.put("enabled", s.usage.on);
        u.put("reports", s.usage.sent);
        st.put("usage", u);
        return st;
    }
}
