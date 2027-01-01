package ai.redme.shield;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The addresses this process refuses for a while. Everything is bounded: a table that is full drops the entries that ran
 * out, then its oldest ones.
 */
final class Quarantine {
    /**
     * Live quarantines of one IPv6 /56 after which the next /64 of it is quarantined as the whole /56, and live quarantines
     * of one IPv4 /24 or IPv6 /48 after which the next one is not told apart (for IPv6: the whole /48 is quarantined when
     * QuarantineWiden is "48").
     */
    static final int WIDE56_AFTER = 8;
    static final int PER_SUBNET = 64;
    /** Most wide quarantines (a /56 or a /48 each) held at once. */
    static final int WIDE_MAX = 1024;
    private static final long DAY = 24 * 3600 * 1000L;

    private final Shield s;
    // Guarded by this. The values are times of Shield.now().
    final Map<Ip, Long> ips = new LinkedHashMap<Ip, Long>();
    /** An address behind a shared one, and one User-Agent behind an address: "key|scope" and "key|mark of the User-Agent". */
    final Map<String, Long> scoped = new LinkedHashMap<String, Long>();
    final Map<String, Long> agents = new LinkedHashMap<String, Long>();
    final Map<Ip.Net, Integer> perSubnet = new HashMap<Ip.Net, Integer>();
    final Map<Ip.Net, Integer> per56 = new HashMap<Ip.Net, Integer>();
    final Map<Ip.Net, Long> wide = new LinkedHashMap<Ip.Net, Long>();
    private final Map<Ip, Integer> strikes = new LinkedHashMap<Ip, Integer>();
    private long swept = -DAY;
    private long evictLog = -DAY;
    private long wideLog = -DAY;
    /** False while there is nothing to look for, which is what an ordinary request finds. */
    private volatile boolean any;
    /** Tests only: runs when an address was found to be no known crawler and is not quarantined yet. */
    Runnable testGap;

    Quarantine(Shield s) {
        this.s = s;
    }

    /**
     * The address lies in global unicast space (2000::/3), Teredo (2001:0::/32) excepted. That is where a quarantine names an
     * IPv6 client by its /64.
     */
    private static boolean global(Ip a) {
        return !a.v4 && a.hi >>> 61 == 1 && a.hi >>> 32 != 0x20010000L;
    }

    /**
     * What a quarantine names for a client address. An IPv6 address in global unicast space is named by its /64, the network a
     * provider hands to one customer. Every other address is its own key.
     */
    static Ip key(Ip a) {
        return global(a) ? a.masked(64) : a;
    }

    /** The network whose quarantines are counted together for a key: the /24 of an IPv4 address, the /48 of a /64, or null. */
    private static Ip.Net subnet(Ip k) {
        return k.v4 ? new Ip.Net(k, 24) : wideName(k, 48);
    }

    /** The /56 or /48 that holds a key; null for a key that is no /64 of global unicast space. */
    private static Ip.Net wideName(Ip k, int bits) {
        return global(k) && k.lo == 0 ? new Ip.Net(k, bits) : null;
    }

    private static void less(Map<Ip.Net, Integer> m, Ip.Net p) {
        Integer n = p == null ? null : m.get(p);
        if (n != null) {
            if (n > 1) {
                m.put(p, n - 1);
            } else {
                m.remove(p);
            }
        }
    }

    private static void more(Map<Ip.Net, Integer> m, Ip.Net p) {
        Integer n = m.get(p);
        m.put(p, n == null ? 1 : n + 1);
    }

    private static int count(Map<Ip.Net, Integer> m, Ip.Net p) {
        Integer n = m.get(p);
        return n == null ? 0 : n;
    }

    private void forget(Ip k) {
        less(perSubnet, subnet(k));
        less(per56, wideName(k, 56));
    }

    private void delete(Ip k) {
        if (ips.remove(k) != null) {
            forget(k);
        }
    }

    private void dropExpired(long now) {
        for (Iterator<Map.Entry<Ip, Long>> it = ips.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<Ip, Long> e = it.next();
            if (now >= e.getValue()) {
                it.remove();
                forget(e.getKey());
            }
        }
        expire(wide, now);
    }

    /** Drops what has run out, so that the count of a network holds live quarantines only. At most once a second. */
    private void sweep(long now) {
        if (now - swept >= 1000) {
            swept = now;
            dropExpired(now);
        }
    }

    private static <K> void expire(Map<K, Long> m, long now) {
        for (Iterator<Long> it = m.values().iterator(); it.hasNext(); ) {
            if (now >= it.next()) {
                it.remove();
            }
        }
    }

    /** Makes room in a full table; returns how many live entries were given up. */
    private static <K> int makeRoom(Map<K, Long> m, long now, int max, int drop) {
        if (m.size() <= max) {
            return 0;
        }
        expire(m, now);
        return m.size() > max ? dropOldest(m, drop) : 0;
    }

    private static int dropOldest(Map<?, ?> m, int n) {
        int dropped = 0;
        for (Iterator<?> it = m.keySet().iterator(); it.hasNext() && dropped < n; dropped++) {
            it.next();
            it.remove();
        }
        return dropped;
    }

    private int setWide(Ip.Net p, long now, long exp) {
        int evicted = 0;
        if (!wide.containsKey(p) && wide.size() >= WIDE_MAX) {
            expire(wide, now);
            evicted = wide.size() >= WIDE_MAX ? dropOldest(wide, WIDE_MAX / 4) : 0;
        }
        wide.put(p, exp);
        return evicted;
    }

    /**
     * Lifts the local quarantine of an address: its own entry (for an IPv6 address the one of its /64, and of the /56 and the
     * /48 that hold it) and the entries that name it together with a forwarded client or a User-Agent.
     */
    synchronized void lift(Ip a) {
        Ip k = key(a);
        delete(k);
        Ip.Net p56 = wideName(k, 56);
        if (p56 != null) {
            wide.remove(p56);
            wide.remove(wideName(k, 48));
        }
        String pre = k + "|";
        for (Map<String, ?> m : java.util.Arrays.asList(scoped, agents)) {
            for (Iterator<String> it = m.keySet().iterator(); it.hasNext(); ) {
                if (it.next().startsWith(pre)) {
                    it.remove();
                }
            }
        }
    }

    /**
     * Quarantines an address; true when it was not quarantined before.
     *
     * @param scope narrows the quarantine to one forwarded client behind a shared address (CDN edge, corporate proxy) whenever
     *     the proxy topology was not declared, so one probe never locks out everyone behind it; or null
     * @param uaKey narrows it to one User-Agent behind the address (quarantineScope "ip+ua"); or ""
     */
    boolean set(Ip a, Ip scope, String uaKey, long ttlMs) {
        if (Ip.isProtected(a) || s.allowIPs.has(a)) {
            return false;
        }
        if (!s.crawlers.of(a, false).isEmpty()) {
            return false; // last line of defence: a known crawler is never quarantined
        }
        boolean narrow = scope != null && !scope.equals(a);
        // A declared proxy stands for every client it forwards: quarantined, it would refuse all of them in the same form.
        // The address is one of them when the header named proxies only, so the connecting proxy stands for the client.
        if (s.trustedProxies != null && !narrow && s.trustedProxies.has(a)) {
            s.logOnce("warn", "proxy_not_quarantined", "The client address resolved for a request was one of the proxies declared in TrustedProxies, so no quarantine was set for it. Check the header that the proxy sets: it should name the client.");
            return false;
        }
        long ttl = Math.min(ttlMs <= 0 ? s.quarantineTtl : ttlMs, DAY);
        long now = s.now();
        Told t = new Told();
        boolean fresh;
        if (testGap != null) {
            testGap.run();
        }
        synchronized (this) {
            fresh = setLocked(key(a), narrow ? key(scope) : null, uaKey, ttl, now, t);
            any = true;
        }
        if (!s.crawlers.of(a, false).isEmpty()) {
            // Its lookup ended since the question above, and may have looked for a quarantine to undo before there was one. What
            // is left would not refuse the crawler itself, but whoever else is named by it: the other addresses of its network,
            // or the others behind the same address.
            lift(a);
            fresh = false;
            t.widened = 0;
        }
        if (t.evicted > 0) {
            s.nEvicted.add(t.evicted);
            tellEvicted(t, now);
        }
        if (t.widened > 0) {
            tellWidened(t.widened, now);
        }
        return fresh;
    }

    /** What has to be said once the lock is released. */
    private static final class Told {
        int evicted;
        String table = "";
        int cap;
        int widened;

        void evicted(int n, String table, int cap) {
            if (n > 0) {
                this.evicted = n;
                this.table = table;
                this.cap = cap;
            }
        }
    }

    private boolean setLocked(Ip k, Ip scope, String uaKey, long base, long now, Told t) {
        long ttl = base;
        if (s.escalate) {
            // Optional: first offence 2 minutes, second 10 minutes, then the full duration.
            Integer had = strikes.get(k);
            int n = had == null ? 0 : had;
            if (n == 0 && strikes.size() >= 4096) {
                dropOldest(strikes, 1);
            }
            strikes.put(k, n + 1);
            if (n < 2) {
                ttl = Math.min(ttl, n == 0 ? 120000L : 600000L);
            }
        }
        long exp = now + ttl;
        if (scope != null || !uaKey.isEmpty()) {
            Map<String, Long> m = scope != null ? scoped : agents;
            t.evicted(makeRoom(m, now, 2048, 512), "scoped", 2048);
            Long had = m.put(k + "|" + (scope != null ? scope.toString() : uaKey), exp);
            return had == null || now >= had;
        }
        // An IPv6 client that holds more than a /64 (a provider hands out /56s and /48s) is named by that network once
        // enough of its /64s were quarantined: 8 live ones in a /56 quarantine the whole /56, 64 in a /48 the whole /48 (the
        // /48 only when quarantineWiden is "48"). The /64 entries it replaces are left to run out.
        Ip.Net p56 = wideName(k, 56);
        Ip.Net p48 = wideName(k, 48);
        if (p56 != null && !wide.isEmpty()) {
            for (Ip.Net p : new Ip.Net[] {p48, p56}) {
                Long had = wide.get(p);
                if (had == null) {
                    continue;
                }
                if (now < had) {
                    t.evicted(setWide(p, now, exp), "wide", WIDE_MAX);
                    return false;
                }
                wide.remove(p);
            }
        }
        if (!ips.containsKey(k)) {
            // At most 64 quarantines per /24 (IPv4) or /48 (the /64s of IPv6), counting the live ones only.
            Ip.Net sub = subnet(k);
            if (sub != null) {
                if (full56(p56) || count(perSubnet, sub) >= PER_SUBNET) {
                    sweep(now);
                }
                if (full56(p56)) {
                    t.evicted(setWide(p56, now, exp), "wide", WIDE_MAX);
                    t.widened = 56;
                    return true;
                }
                if (count(perSubnet, sub) >= PER_SUBNET) {
                    if (p48 == null || !s.widen48) {
                        return false;
                    }
                    t.evicted(setWide(p48, now, exp), "wide", WIDE_MAX);
                    t.widened = 48;
                    return true;
                }
            }
            if (ips.size() > 4096) {
                dropExpired(now);
                // Still full: drop a quarter instead of wiping every entry at once.
                int n = 0;
                if (ips.size() > 4096) {
                    for (Iterator<Ip> it = ips.keySet().iterator(); it.hasNext() && n < 1024; n++) {
                        Ip old = it.next();
                        it.remove();
                        forget(old);
                    }
                }
                t.evicted(n, "ips", 4096);
            }
            if (sub != null) {
                more(perSubnet, sub);
                if (p56 != null) {
                    more(per56, p56);
                }
            }
        }
        return ips.put(k, exp) == null;
    }

    private boolean full56(Ip.Net p56) {
        return p56 != null && s.widen56 && count(per56, p56) >= WIDE56_AFTER;
    }

    /** Says, at most once every 5 minutes, that live quarantines were given up because a table was full. */
    private void tellEvicted(Told t, long now) {
        synchronized (this) {
            if (now - evictLog < 300000) {
                return;
            }
            evictLog = now;
        }
        s.emitLog("warn", "quarantine_evicted", "Quarantine table (" + t.table + ") reached its capacity (" + t.cap + "); " + t.evicted + " live entries were evicted to keep memory bounded.");
        ShieldEvent e = new ShieldEvent("quarantine_evicted");
        e.count = t.evicted;
        e.table = t.table;
        s.notify(e);
    }

    /** Says, at most once a minute, that a whole /56 or /48 was quarantined. No address is named. */
    private void tellWidened(int step, long now) {
        synchronized (this) {
            if (now - wideLog < 60000) {
                return;
            }
            wideLog = now;
        }
        if (step == 56) {
            s.emitLog("warn", "quarantine_widened", WIDE56_AFTER + " networks (/64) of one IPv6 /56 were quarantined, so the whole /56 is now quarantined for the quarantine time. A client that holds a /56 is not stopped by moving to another /64. Set quarantineWiden (REDME_SHIELD_QUARANTINE_WIDEN) to \"off\" to quarantine single /64 networks only.");
        } else {
            s.emitLog("warn", "quarantine_widened", PER_SUBNET + " networks (/64) of one IPv6 /48 were quarantined, so the whole /48 is now quarantined for the quarantine time. A client that holds a /48 is not stopped by moving to another /64. quarantineWiden (REDME_SHIELD_QUARANTINE_WIDEN) is \"48\"; \"56\", the default, does not go this far.");
        }
    }

    /** The address (or the forwarded client behind it) is in the local quarantine. */
    boolean has(Ip a, Ip scope) {
        if (!any) {
            return false;
        }
        long now = s.now();
        Ip k = key(a);
        synchronized (this) {
            Long exp = ips.get(k);
            if (exp != null) {
                if (now < exp) {
                    return true;
                }
                delete(k);
            }
            if (!wide.isEmpty()) {
                Ip.Net p = wideName(k, 56);
                if (p != null && (live(wide, p, now) || live(wide, wideName(k, 48), now))) {
                    return true;
                }
            }
            if (scope != null && !scoped.isEmpty() && live(scoped, k + "|" + key(scope), now)) {
                return true;
            }
            any = !(ips.isEmpty() && wide.isEmpty() && scoped.isEmpty() && agents.isEmpty());
            return false;
        }
    }

    private static <K> boolean live(Map<K, Long> m, K k, long now) {
        Long exp = m.get(k);
        if (exp != null && now >= exp) {
            m.remove(k);
            return false;
        }
        return exp != null;
    }

    /** One User-Agent behind the address is in the local quarantine. */
    boolean hasAgent(Ip a, String uaKey) {
        if (!any) {
            return false;
        }
        synchronized (this) {
            return !agents.isEmpty() && live(agents, key(a) + "|" + uaKey, s.now());
        }
    }

    synchronized void stats(Map<String, Object> st) {
        long now = s.now();
        Map<String, Object> q = new LinkedHashMap<String, Object>();
        q.put("ips", ips.size());
        q.put("scoped", scoped.size() + agents.size());
        q.put("ttl_s", s.quarantineTtl / 1000.0);
        q.put("evictions", s.nEvicted.sum());
        st.put("quarantine", q);
        int[] n = new int[2];
        for (Map.Entry<Ip.Net, Long> e : wide.entrySet()) {
            if (now < e.getValue()) {
                n[e.getKey().bits == 56 ? 0 : 1]++;
            }
        }
        Map<String, Object> w = new LinkedHashMap<String, Object>();
        w.put("56", n[0]);
        w.put("48", n[1]);
        st.put("quarantine_wide", w);
    }

    /** How many are in force now. */
    synchronized int size() {
        long now = s.now();
        expire(scoped, now);
        expire(agents, now);
        dropExpired(now);
        return ips.size() + scoped.size() + agents.size() + wide.size();
    }
}
