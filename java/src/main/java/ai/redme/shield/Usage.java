package ai.redme.shield;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ThreadLocalRandom;

/**
 * Request totals for the paired console: how many requests and how many site names, once per five minutes, and only when there
 * is something to say. Site names are counted by registered domain; the names never leave the process.
 */
final class Usage {
    static final String CAP = "usage1";
    private static final long EVERY = 300000;
    private static final int MAX_HOSTS = 64;

    private static final class Window {
        /** Host headers as received, at most 256. */
        final Set<String> seen = ConcurrentHashMap.newKeySet();
        final Set<String> hosts = new HashSet<String>(); // guarded by itself
        volatile boolean full;
    }

    private final Shield s;
    final boolean on;
    private final String instance = B.hex(B.random(16));
    private volatile Window window = new Window();
    // Used by the background thread only.
    private long from = System.currentTimeMillis() / 1000;
    private long base;
    private long nextAt;
    volatile long sent;

    Usage(Shield s, boolean on) {
        this.s = s;
        this.on = on;
        nextAt = s.now() + (long) ((0.2 + ThreadLocalRandom.current().nextDouble() * 0.8) * EVERY);
    }

    /**
     * The registered domain of a Host header ("" for an address, a single label or anything that is not a host name). An
     * approximation without a suffix list: the last two labels, or three under a country-code second-level suffix.
     */
    static String registeredDomain(String raw) {
        if (raw.isEmpty() || raw.length() > 261 || raw.charAt(0) == '[') {
            return "";
        }
        int colon = raw.lastIndexOf(':');
        String host = B.lower(colon >= 0 ? raw.substring(0, colon) : raw);
        host = host.endsWith(".") ? host.substring(0, host.length() - 1) : host;
        if (host.isEmpty() || host.length() > 253) {
            return "";
        }
        List<String> l = B.split(host, '.');
        int n = l.size();
        for (String x : l) {
            if (x.isEmpty() || x.length() > 63 || !Crawlers.hostChars(x, "-")) {
                return "";
            }
        }
        if (n < 2 || l.get(n - 1).charAt(0) < 'a' || l.get(n - 1).charAt(0) > 'z') {
            return "";
        }
        int keep = n >= 3 && Crawlers.publicSuffix(l.get(n - 2), l.get(n - 1)) ? 3 : 2;
        return B.join(l.subList(n - keep, n), ".");
    }

    void host(String host) {
        Window w = window;
        if (!on || w.full || host.isEmpty() || host.length() > 261 || w.seen.contains(host)) {
            return;
        }
        String d = registeredDomain(host);
        synchronized (w.hosts) {
            if (w.seen.size() < 256) {
                w.seen.add(host);
            }
            if (!d.isEmpty() && w.hosts.size() < MAX_HOSTS) {
                w.hosts.add(d);
                w.full = w.hosts.size() >= MAX_HOSTS;
            }
        }
    }

    boolean due() {
        return on && s.now() >= nextAt;
    }

    /**
     * Sent once: a report that fails is dropped, never retried or added to the next one, and a failure changes nothing else.
     */
    boolean flush() {
        if (!on) {
            return false;
        }
        Window old = window;
        window = new Window();
        int hosts;
        synchronized (old.hosts) {
            hosts = old.hosts.size();
        }
        nextAt = s.now() + EVERY;
        long total = s.nRequests.sum() - s.nSkipped.sum();
        long req = Math.max(0, total - base);
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> doc = new LinkedHashMap<String, Object>();
        doc.put("inst", instance);
        doc.put("from", from);
        doc.put("to", now);
        doc.put("req", req);
        doc.put("hosts", hosts);
        from = now;
        base = total;
        boolean extra = false;
        for (Policy.Section h : s.policy.enabled) {
            Map<String, Object> part = h.usage(s);
            if (part != null) {
                doc.put(h.name, part);
                extra = true;
            }
        }
        List<Object> refusals = s.policy.refusals();
        doc.put("policy_rejected", refusals);
        if (req == 0 && !extra && refusals.isEmpty() || !s.cloud.ready()) {
            return false;
        }
        int code = s.cloud.side("POST", "/v1/usage", B.bytes(Json.write(doc))).status;
        if (code < 200 || code > 299) {
            // A rule server that does not know this call: ask again in six hours, not every five minutes.
            if (code == 404 || code == 405 || code == 501) {
                nextAt = s.now() + 6 * 3600000L;
            }
            return false;
        }
        sent++;
        return true;
    }
}
