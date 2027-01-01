package ai.redme.shield;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * What happened, for the operator: bounded callbacks, a ring of recent detections, one summary line a minute, and the
 * counts behind the observe-to-enforce decision.
 */
final class Report {
    /** A budget of events: so many at once, one more every so often. */
    private static final class Budget {
        private final double limit;
        private final double everyMs;
        private double tokens;
        private long refill;

        Budget(double limit, double everyMs, long now) {
            this.limit = limit;
            this.everyMs = everyMs;
            tokens = limit;
            refill = now;
        }

        boolean take(long now) {
            tokens = Math.min(limit, tokens + (now - refill) / everyMs);
            refill = now;
            if (tokens < 1) {
                return false;
            }
            tokens--;
            return true;
        }
    }

    private final Shield s;
    // Counted for every request of a busy scanner or crawler, so nobody waits for a lock there.
    private final LongAdder scannerRequests = new LongAdder();
    private final LongAdder crawlers = new LongAdder();
    private final Map<String, LongAdder> byRule = new ConcurrentHashMap<String, LongAdder>();
    private volatile boolean timer; // written under the lock
    // Everything below is guarded by this.
    private final ArrayDeque<Map<String, Object>> recent = new ArrayDeque<Map<String, Object>>();
    private final Budget common;
    // A returned canary, a quarantine and a crawler each have a small budget of their own, so a flood of cheaper events
    // cannot keep them from the operator.
    private final Budget canaries;
    private final Budget quarantines;
    private final Budget crawlerEvents;
    private final List<String> quarantined = new ArrayList<String>();
    private int nQuarantine;
    private int nDecoy;
    private int nCanary;
    private int nSeen;
    private int nScanner;
    private long toldScannerRequests; // how many of them the log has told of
    private int nBurst;
    private int nRefused;
    private long toldCrawlers;
    private long suppressed;
    private final Map<String, Long> wouldByRule = new TreeMap<String, Long>();
    private final Map<String, Long> topPaths = new HashMap<String, Long>();
    private long would;
    private long likelyLegit;
    private final Map<String, Long> scannerSeen = new HashMap<String, Long>();
    private final Map<String, Long> headlessSeen = new HashMap<String, Long>();

    Report(Shield s) {
        this.s = s;
        long now = s.now();
        common = new Budget(30, 2000, now);
        canaries = new Budget(10, 6000, now);
        quarantines = new Budget(10, 6000, now);
        crawlerEvents = new Budget(10, 6000, now);
    }

    /** What must not reach a terminal or a log viewer from a request: control characters and marks that turn the text. */
    private static boolean unsafe(int r) {
        return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x061c || r == 0x200e || r == 0x200f || r >= 0x2028 && r <= 0x202e || r >= 0x2066 && r <= 0x2069;
    }

    /** Text of a request as events and statistics show it: such characters, and bytes that are not UTF-8, are a "?". */
    static String plain(String p) {
        for (int i = 0; i < p.length(); i++) {
            if (p.charAt(i) >= 0x20 && p.charAt(i) < 0x7f) {
                continue;
            }
            StringBuilder b = new StringBuilder(p.length()).append(p, 0, i);
            while (i < p.length()) {
                int r = B.rune(p, i);
                int n = r & 7;
                b.append(r >>> 3 == 0xfffd && n == 1 || unsafe(r >>> 3) ? "?" : p.substring(i, i + n));
                i += n;
            }
            return b.toString();
        }
        return p;
    }

    private void remember(String type, String ip, String path, String rule, String crawler) {
        if (recent.size() >= 20) {
            recent.removeFirst();
        }
        Map<String, Object> d = new LinkedHashMap<String, Object>();
        d.put("at", Shield.iso(System.currentTimeMillis()));
        d.put("type", type);
        d.put("ip", ip);
        d.put("path", path);
        d.put("rule", rule);
        if (!crawler.isEmpty()) {
            d.put("crawler", crawler);
        }
        recent.addLast(d);
    }

    /** Call it after the counting: flush takes the timer away before it reads. */
    private void startTimer() {
        if (timer || s.quiet) {
            return;
        }
        synchronized (this) {
            if (timer) {
                return;
            }
            timer = s.later(60000, new Runnable() {
                @Override
                public void run() {
                    flush();
                }
            }) != null;
        }
    }

    private void tell(String type, String ip, String path, String rule, String crawler) {
        ShieldEvent e = new ShieldEvent(type);
        e.ip = ip;
        e.path = path;
        e.rule = rule;
        e.crawler = crawler;
        s.notify(e);
    }

    void seen(String type, String ip, String rawPath, String rule) {
        String shown = s.shownIp(ip);
        String path = B.cut(plain(rawPath), 120);
        boolean notify = false;
        synchronized (this) {
            if (!type.equals("refused")) {
                remember(type, shown, path, rule, "");
                Budget b = type.equals("canary_trip") ? canaries : type.equals("quarantine") ? quarantines : common;
                notify = b.take(s.now());
                suppressed += notify ? 0 : 1;
            }
            switch (type) {
                case "quarantine":
                    if (quarantined.size() < 5) {
                        quarantined.add(shown);
                    }
                    nQuarantine++;
                    break;
                case "decoy_hit": nDecoy++; break;
                case "canary_trip": nCanary++; break;
                case "canary_seen": nSeen++; break;
                case "scanner_ua": nScanner++; break;
                case "burst": nBurst++; break;
                default: nRefused++;
            }
            startTimer();
        }
        if (notify) {
            tell(type, shown, path, rule, "");
        }
    }

    /** Crawler events have a budget of their own, so they cannot use up the budget of other detections. */
    void seenCrawler(String type, String ip, String rawPath, String rule, String crawler) {
        String shown = s.shownIp(ip);
        String path = plain(B.cut(rawPath, 120));
        synchronized (this) {
            if (!crawlerEvents.take(s.now())) {
                suppressed++;
                return;
            }
            remember(type, shown, path, rule, crawler);
        }
        tell(type, shown, path, rule, crawler);
    }

    void crawler() {
        crawlers.increment();
        startTimer();
    }

    void scannerRequest() {
        scannerRequests.increment();
        startTimer();
    }

    /** Once per address per 10 minutes: a scan must not use up the event budget the other detections need. */
    synchronized boolean firstAgent(boolean headless, String ip) {
        Map<String, Long> m = headless ? headlessSeen : scannerSeen;
        long now = s.now();
        Long last = m.get(ip);
        if (last != null && now - last <= 600000) {
            return false;
        }
        if (m.size() >= 1024) {
            m.clear();
        }
        m.put(ip, now);
        return true;
    }

    synchronized void suppressedOne() {
        suppressed++;
    }

    void acted(String rule) {
        LongAdder n = byRule.get(rule);
        if (n == null) {
            LongAdder first = new LongAdder();
            n = byRule.putIfAbsent(rule, first);
            n = n == null ? first : n;
        }
        n.increment();
    }

    /** A rule matched; in observe mode what it would have done is counted instead. */
    void count(String rule, String pl, ShieldRequest r, boolean test, boolean enforced) {
        if (test) {
            return;
        }
        if (enforced) {
            acted(rule);
            return;
        }
        // Heuristic only: a request that carries a session cookie or credentials is more likely a real user.
        boolean legit = r != null && (!r.get("Cookie").isEmpty() || !r.get("Authorization").isEmpty());
        synchronized (this) {
            would++;
            Shield.bump(wouldByRule, rule);
            likelyLegit += legit ? 1 : 0;
            if (rule.equals("quarantine")) {
                return; // follow-up requests of an already detected client would bury the paths that matter
            }
            String key = B.cut(pl, 80);
            if (topPaths.containsKey(key) || topPaths.size() < 64) {
                Shield.bump(topPaths, key);
            }
        }
    }

    private static void part(List<String> parts, long n, String text) {
        if (n > 0) {
            parts.add(n + " " + text);
        }
    }

    void flush() {
        List<String> parts = new ArrayList<String>();
        boolean observe = s.mode.equals("observe");
        synchronized (this) {
            timer = false;
            long nScannerRequests = scannerRequests.sum() - toldScannerRequests;
            toldScannerRequests += nScannerRequests;
            long nCrawler = crawlers.sum() - toldCrawlers;
            toldCrawlers += nCrawler;
            part(parts, nQuarantine, "address(es) " + (observe ? "would have been quarantined" : "quarantined") + " (" + B.join(quarantined, ", ") + (nQuarantine > quarantined.size() ? ", …" : "") + ")");
            part(parts, nDecoy, "decoy hit(s)");
            part(parts, nCanary, "canary replay(s)");
            part(parts, nSeen, "request(s) carrying a canary in a URL, cookie or other non-credential place (refused, not quarantined)");
            part(parts, nScannerRequests, "request(s) with a scanner User-Agent (" + nScanner + " address(es) first seen this minute)");
            part(parts, nBurst, "address(es) with a 404/401 burst");
            part(parts, nRefused, "request(s) refused");
            part(parts, nCrawler, "request(s) from known crawler addresses matched a rule and were let through");
            quarantined.clear();
            nQuarantine = nDecoy = nCanary = nSeen = nScanner = nBurst = nRefused = 0;
        }
        if (!parts.isEmpty()) {
            s.write("info", "last minute: " + B.join(parts, ", ") + (observe ? " (observe mode: nothing was refused)" : "") + ".");
        }
    }

    synchronized void stats(Map<String, Object> st) {
        Map<String, Long> acted = new TreeMap<String, Long>();
        for (Map.Entry<String, LongAdder> e : byRule.entrySet()) {
            acted.put(e.getKey(), e.getValue().sum());
        }
        st.put("by_rule", acted);
        Map<String, Object> o = new LinkedHashMap<String, Object>();
        o.put("would_block", would);
        o.put("by_rule", new TreeMap<String, Long>(wouldByRule));
        List<Map.Entry<String, Long>> top = new ArrayList<Map.Entry<String, Long>>(topPaths.entrySet());
        Collections.sort(top, new Comparator<Map.Entry<String, Long>>() {
            @Override
            public int compare(Map.Entry<String, Long> a, Map.Entry<String, Long> b) {
                return b.getValue().compareTo(a.getValue());
            }
        });
        List<Object> paths = new ArrayList<Object>();
        for (Map.Entry<String, Long> e : top.subList(0, Math.min(10, top.size()))) {
            Map<String, Object> p = new LinkedHashMap<String, Object>();
            p.put("path", plain(e.getKey()));
            p.put("n", e.getValue());
            paths.add(p);
        }
        o.put("top_paths", paths);
        o.put("likely_legit", likelyLegit);
        o.put("likely_legit_pct", would == 0 ? 0.0 : (long) ((double) likelyLegit / would * 1000) / 10.0);
        st.put("observe", o);
        st.put("recent", new ArrayList<Map<String, Object>>(recent));
        st.put("suppressed_events", suppressed);
    }
}
