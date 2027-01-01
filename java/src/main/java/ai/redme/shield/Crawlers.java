package ai.redme.shield;

import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;

/**
 * Search engines, link-preview fetchers and AI crawlers are recognised by the address a request comes from, never by its
 * User-Agent. The snapshot in the jar holds the ranges each operator publishes. A request from one of these addresses is
 * never refused, quarantined or answered with a decoy: the rule that matched is reported ("crawler_pass") and the request
 * goes on to the application. Nothing here makes a network call unless {@link Shield#refreshCrawlerRanges} is called or DNS
 * verification is switched on.
 */
final class Crawlers {
    // A published prefix is accepted only if it is a public range no broader than this (same floor in every engine).
    private static final int MIN_V4 = 12;
    private static final int MIN_V6 = 24;
    private static final int MAX_BYTES = 1024 * 1024;
    private static final int MAX_ENTRIES = 5000;
    private static final int DNS_CACHE = 4096; // addresses remembered (verified or not)
    private static final int DNS_FLYING = 8; // lookups in progress at once
    private static final long DNS_OK = 24 * 3600000L;
    private static final long DNS_NO = 3600000L;
    private static final long DNS_ERR = 300000L;

    // What an update may bring in (the same numbers in every engine). Entries are counted as written, not merged, so a list
    // with overlapping entries counts higher, never lower.
    private static final int GROW = 3; // a list may not grow beyond this many times the one in use ...
    private static final int GROW_ENTRIES = 128; // ... but may always have this many entries,
    private static final long GROW_V4 = 16384; // ... this many IPv4 addresses (a /18)
    private static final double GROW_V6 = 1 << 18; // ... and this many IPv6 /64s (four /48s)
    private static final long MAX_V4 = 1 << 21; // one operator: at most this many IPv4 addresses
    private static final double MAX_V6 = 1L << 40; // one operator: at most this many IPv6 /64s (a /24)
    private static final long TOTAL_V4 = 1 << 22; // all operators together
    private static final double TOTAL_V6 = 1L << 41;

    static final String SNAPSHOT;
    static final List<String> IDS = new ArrayList<String>();
    static final Map<String, Integer> PUBLISHED = new HashMap<String, Integer>();
    static final Map<String, String> SOURCES = new HashMap<String, String>();
    /** Operators that fetch what a person asks them to, at that moment (see Shield.mayAct). */
    static final Set<String> ASKED = new HashSet<String>();
    private static final Map<String, List<String>> BUILTIN = new HashMap<String, List<String>>();
    private static final List<List<String>> DNS_RULES = new ArrayList<List<String>>(); // suffix, operator id, label prefix
    // Domains refused as a crawler domain: names a provider hands to every customer, names anyone can register and point at
    // any address, and public suffixes (see tools/gen_crawlers.py for the reasoning; one list for all engines).
    private static final List<String> RENTED;
    private static final Set<String> SLD;
    private static final Set<String> SLD_CC = new HashSet<String>();
    private static final List<String> DNS_PREFIXED = new ArrayList<String>();
    private static final long[][] V4_RESERVED = {{0x00000000L, 0x00ffffffL}, {0x0a000000L, 0x0affffffL}, {0x64400000L, 0x647fffffL}, {0x7f000000L, 0x7fffffffL}, {0xa9fe0000L, 0xa9feffffL}, {0xac100000L, 0xac1fffffL}, {0xc0a80000L, 0xc0a8ffffL}, {0xe0000000L, 0xffffffffL}};

    static {
        Map<String, Object> spec = Json.map(Json.parse(Rules.resource("crawlers.json")));
        SNAPSHOT = Json.str(spec.get("date"));
        for (Object o : Json.list(spec.get("ops"))) {
            List<Object> row = Json.list(o);
            String id = (String) row.get(0);
            IDS.add(id);
            PUBLISHED.put(id, ((Number) row.get(1)).intValue());
            BUILTIN.put(id, B.split((String) row.get(2), ' '));
        }
        for (Map.Entry<String, Object> e : Json.map(spec.get("src")).entrySet()) {
            SOURCES.put(e.getKey(), Json.str(e.getValue()));
        }
        ASKED.addAll(Json.strings(spec.get("asked")));
        for (Object o : Json.list(spec.get("dns"))) {
            List<String> row = Json.strings(o);
            if (row.size() == 3) {
                DNS_RULES.add(row);
                if (!row.get(2).isEmpty()) {
                    DNS_PREFIXED.add(row.get(0));
                }
            }
        }
        RENTED = Json.strings(spec.get("rented"));
        SLD = new HashSet<String>(Json.strings(spec.get("sld")));
        for (Map.Entry<String, Object> e : Json.map(spec.get("sldcc")).entrySet()) {
            for (String cc : B.fields(Json.str(e.getValue()))) {
                SLD_CC.add(e.getKey() + "." + cc);
            }
        }
    }

    /** One published prefix; null when it is malformed, not public, or too broad. */
    static Ip.Net range(String text) {
        String raw = B.trim(text);
        if (raw.isEmpty() || raw.length() > 49 || raw.indexOf('%') >= 0) {
            return null;
        }
        int slash = raw.indexOf('/');
        Ip a = Ip.strict(slash < 0 ? raw : raw.substring(0, slash));
        if (a == null) {
            return null;
        }
        int bits = a.width();
        if (slash >= 0) {
            String b = raw.substring(slash + 1);
            if (!B.digits(b) || b.length() > 3) {
                return null;
            }
            bits = Integer.parseInt(b);
        }
        if (bits > a.width() || bits < (a.v4 ? MIN_V4 : MIN_V6)) {
            return null;
        }
        Ip.Net n = new Ip.Net(a, bits);
        if (a.v4) {
            for (long[] r : V4_RESERVED) {
                if (n.addr.lo <= r[1] && a.last(bits).lo >= r[0]) {
                    return null;
                }
            }
        } else if (n.addr.hi >>> 61 != 1) { // global unicast (2000::/3) only
            return null;
        }
        return n;
    }

    /**
     * Disjoint, sorted ranges with the operator each belongs to. Where two lists overlap, the range that starts first (then
     * the operator listed first) names the address. Looked up by binary search.
     */
    private static final class Table {
        private final List<Row> rows = new ArrayList<Row>();

        private static final class Row {
            final Ip lo;
            final Ip hi;
            final int rank;
            final String id;

            Row(Ip lo, Ip hi, int rank, String id) {
                this.lo = lo;
                this.hi = hi;
                this.rank = rank;
                this.id = id;
            }
        }

        Table(Map<String, List<String>> lists, Set<String> skip) {
            List<Row> all = new ArrayList<Row>();
            int rank = 0;
            for (String id : IDS) {
                rank++;
                if (skip.contains(id) || lists.get(id) == null) {
                    continue;
                }
                for (String c : lists.get(id)) {
                    Ip.Net n = range(c);
                    if (n != null) {
                        all.add(new Row(n.addr, n.addr.last(n.bits), rank, id));
                    }
                }
            }
            Collections.sort(all, new Comparator<Row>() {
                @Override
                public int compare(Row a, Row b) {
                    int c = a.lo.compareTo(b.lo);
                    return c != 0 ? c : Integer.compare(a.rank, b.rank);
                }
            });
            Ip last = null;
            for (Row r : all) {
                if (last == null || last.v4 != r.lo.v4 || r.lo.compareTo(last) > 0) {
                    rows.add(r);
                    last = r.hi;
                } else if (r.hi.compareTo(last) > 0) {
                    rows.add(new Row(last.next(), r.hi, r.rank, r.id));
                    last = r.hi;
                }
            }
        }

        String find(Ip a) {
            int lo = 0;
            int hi = rows.size();
            while (lo < hi) {
                int mid = lo + hi >>> 1;
                if (rows.get(mid).lo.compareTo(a) > 0) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            Row r = lo == 0 ? null : rows.get(lo - 1);
            return r != null && r.lo.v4 == a.v4 && a.compareTo(r.hi) <= 0 ? r.id : "";
        }
    }

    private static final class Default {
        static final Table TABLE = new Table(BUILTIN, Collections.<String>emptySet());
    }

    /** How much address space a list covers: IPv4 addresses, and IPv6 /64s (a /48 is 65,536 of them). */
    private static double[] space(List<String> list) {
        double[] out = new double[2];
        for (String c : list) {
            Ip.Net n = range(c);
            if (n != null) {
                out[n.addr.v4 ? 0 : 1] += Math.pow(2, (n.addr.v4 ? 32 : 64) - n.bits);
            }
        }
        return out;
    }

    /** "co.kr" and the like: a second-level name under a country code that unrelated sites share. */
    static boolean publicSuffix(String sld, String tld) {
        return tld.length() == 2 && (SLD.contains(sld) || SLD_CC.contains(sld + "." + tld));
    }

    private static boolean under(String d, String parent) {
        return d.equals(parent) || d.endsWith("." + parent);
    }

    /**
     * Why a reverse-DNS domain given as a crawler domain cannot be used ("" when it can). d is lower-case, without "*." and
     * surrounding dots.
     */
    static String domainFault(String d) {
        List<String> labels = B.split(d, '.');
        String tld = labels.get(labels.size() - 1);
        int n = B.runeCount(d);
        if (n < 4 || n > 253 || labels.size() < 2) {
            return "not a domain name (at least two labels needed)";
        }
        for (String l : labels) {
            if (l.isEmpty() || l.length() > 63 || l.startsWith("-") || l.endsWith("-") || !hostChars(l, "-")) {
                return "not a valid domain name";
            }
        }
        if (B.digits(tld)) {
            return "not a valid domain name";
        }
        if (labels.size() == 2 && publicSuffix(labels.get(0), tld)) {
            return "a public suffix, shared by unrelated sites";
        }
        for (String r : RENTED) {
            if (under(d, r)) {
                return "at or under " + r + ", where names go to every customer or to anyone who registers one";
            }
        }
        for (String r : DNS_PREFIXED) {
            if (under(d, r)) {
                return r + " is recognised only by the host-name form its operator documents, which is built in";
            }
        }
        int numeric = 0;
        for (String l : labels) {
            int groups = 0;
            for (String g : B.split(l, '-')) {
                groups += B.digits(g) ? 1 : 0;
            }
            numeric = B.digits(l) ? numeric + 1 : 0;
            if (groups >= 4 || groups >= 3 && l.startsWith("ip-") || numeric >= 4) {
                return "a name derived from an IP address";
            }
        }
        return "";
    }

    /** Not empty, and only a-z, 0-9 and the characters named. */
    static boolean hostChars(String s, String more) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || more.indexOf(c) >= 0)) {
                return false;
            }
        }
        return !s.isEmpty();
    }

    /** Anything that is not a list of valid public prefixes rejects the whole list. "" when it is fine. */
    private static String listFault(List<String> list) {
        if (list.isEmpty()) {
            return "empty list";
        }
        if (list.size() > MAX_ENTRIES) {
            return "too many entries";
        }
        for (String c : list) {
            if (range(c) == null) {
                return "an entry is malformed, not public or too broad";
            }
        }
        return "";
    }

    /**
     * A list as an operator publishes it: {"prefixes":[{"ipv4Prefix":...}|{"ipv6Prefix":...}]} or one prefix per line. Throws
     * IOException with the reason when it cannot be used.
     */
    static List<String> parseList(String raw) throws IOException {
        String text = raw.startsWith("\u00ef\u00bb\u00bf") ? raw.substring(3) : raw;
        List<String> out = new ArrayList<String>();
        if (B.trimLeft(text, " \t\r\n").startsWith("{")) {
            Map<String, Object> doc = Json.map(Json.parseOr(text, null));
            if (doc == null) {
                throw new IOException("not JSON");
            }
            List<Object> items = Json.list(doc.get("prefixes"));
            if (items == null) {
                throw new IOException("no prefixes");
            }
            for (int i = 0; i < items.size() && i <= MAX_ENTRIES; i++) {
                Map<String, Object> it = Json.map(items.get(i));
                Object v = it == null ? null : it.get("ipv4Prefix") != null ? it.get("ipv4Prefix") : it.get("ipv6Prefix");
                if (!(v instanceof String)) {
                    throw new IOException("an entry has no prefix");
                }
                out.add(B.trim((String) v));
            }
        } else {
            for (String line : B.split(text, '\n')) {
                String c = B.trim(line);
                if (!c.isEmpty() && c.charAt(0) != '#') {
                    out.add(c);
                }
            }
        }
        String why = listFault(out);
        if (!why.isEmpty()) {
            throw new IOException(why);
        }
        return out;
    }

    /** Which lists were replaced and, for the others, why the list in use was kept. */
    static final class Report {
        final List<String> updated = new ArrayList<String>();
        final Map<String, String> kept = new TreeMap<String, String>();
    }

    private static final class DnsRule {
        final String id;
        final String pre;

        DnsRule(String id, String pre) {
            this.id = id;
            this.pre = pre;
        }
    }

    private static final class Known {
        final String id;
        final long until;

        Known(String id, long until) {
            this.id = id;
            this.until = until;
        }
    }

    /** A lookup under way. It ends when everything that follows from its answer is done. */
    private static final class Job extends CountDownLatch {
        volatile Thread by;

        Job() {
            super(1);
        }
    }

    /** Forward-confirmed reverse DNS, for operators that publish no ranges. Opt-in. Guarded by itself. */
    private static final class Dns {
        final Map<String, List<DnsRule>> suffixes = new TreeMap<String, List<DnsRule>>();
        List<String> refused = Collections.emptyList();
        long timeout;
        CrawlerResolver resolver;
        final Map<Ip, Known> cache = new LinkedHashMap<Ip, Known>();
        final Map<Ip, Job> flying = new HashMap<Ip, Job>();
        double tokens = 20;
        long refill;
        long lookups;
        long verified;
        long unverified;
        long failed;
        long skipped;

        void add(String suffix, String id, String pre) {
            List<DnsRule> l = suffixes.get(suffix);
            if (l == null) {
                l = new ArrayList<DnsRule>();
                suffixes.put(suffix, l);
            }
            for (DnsRule r : l) {
                if (r.id.equals(id) && r.pre.equals(pre)) {
                    return;
                }
            }
            l.add(new DnsRule(id, pre));
        }

        synchronized String known(Ip a, long now) {
            Known k = cache.get(a);
            return k != null && now < k.until ? k.id : null;
        }

        /**
         * The operator of a host name that lies under an accepted suffix and, where the rule names a form, has it. A form is:
         * exactly one label under the suffix, starting with the rule's prefix and followed by digits, a-f and "-" only (the
         * address written into the name).
         */
        String operator(String host) {
            if (host.length() > 253 || !hostChars(host, "._-")) {
                return "";
            }
            int first = host.indexOf('.');
            for (int at = first; at > 0; at = host.indexOf('.', at + 1)) {
                List<DnsRule> l = suffixes.get(host.substring(at + 1));
                for (DnsRule r : l == null ? Collections.<DnsRule>emptyList() : l) {
                    if (r.pre.isEmpty() || at == first && fits(host, at, r.pre)) {
                        return r.id;
                    }
                }
            }
            return "";
        }

        private static boolean fits(String host, int end, String pre) {
            if (end <= pre.length() || !host.startsWith(pre)) {
                return false;
            }
            for (int i = pre.length(); i < end; i++) {
                if (!Canary.lowerHex(host.charAt(i)) && host.charAt(i) != '-') {
                    return false;
                }
            }
            return true;
        }
    }

    /**
     * The resolver of the platform. It gives one name for an address and does not say whether a failure is certain, so every
     * failure counts as "no answer" and is asked again soon.
     */
    private static final class PlatformResolver implements CrawlerResolver {
        private static InetAddress literal(Ip a) throws UnknownHostException {
            byte[] b = new byte[a.v4 ? 4 : 16];
            for (int i = 0; i < b.length; i++) {
                b[b.length - 1 - i] = (byte) ((i < 8 ? a.lo : a.hi) >>> 8 * (i & 7));
            }
            return InetAddress.getByAddress(b);
        }

        @Override
        public List<String> names(String ip) throws IOException {
            InetAddress a = literal(Ip.parse(ip));
            String name = a.getCanonicalHostName();
            if (Ip.parse(name) != null) {
                throw new IOException("no name");
            }
            return Collections.singletonList(name);
        }

        @Override
        public List<String> addresses(String host) throws IOException {
            List<String> out = new ArrayList<String>();
            try {
                for (InetAddress a : InetAddress.getAllByName(host)) {
                    out.add(a.getHostAddress());
                }
            } catch (UnknownHostException e) {
                throw new IOException("no address");
            }
            return out;
        }
    }

    private final Shield s;
    final boolean on;
    private final Set<String> skip;
    private final IpSet custom; // null when there is none
    private Dns dns; // null while DNS verification is off
    private volatile Table table;
    final LongAdder passed = new LongAdder();
    // Guarded by this.
    private Map<String, List<String>> lists; // null while the snapshot is in use
    private String source = "builtin";
    private String updated = SNAPSHOT;
    private final Map<String, Long> byRule = new TreeMap<String, Long>();
    private final Map<String, Long> byOperator = new TreeMap<String, Long>();
    private final Map<String, Long> seen = new HashMap<String, Long>();

    private static List<String> ids(Collection<String> v) {
        List<String> out = new ArrayList<String>();
        for (String x : v) {
            String t = B.lower(B.trim(x));
            if (!t.isEmpty() && out.size() < 64) {
                out.add(t);
            }
        }
        return out;
    }

    Crawlers(Shield s, ShieldOptions o) {
        this.s = s;
        on = !s.disabled && !Shield.off(o.knownCrawlers);
        skip = new HashSet<String>(ids(o.excludeCrawlers));
        IpSet c = IpSet.of(o.allowCrawlerCidrs);
        custom = c.size() > 0 ? c : null;
        setupDns(o);
        String file = B.trim(o.crawlersFile);
        if (on && !file.isEmpty()) {
            loadFile(file);
        }
    }

    private void setupDns(ShieldOptions o) {
        Dns d = new Dns();
        for (List<String> r : DNS_RULES) {
            if (!skip.contains(r.get(1))) {
                d.add(r.get(0), r.get(1), r.get(2));
            }
        }
        List<String> refused = new ArrayList<String>();
        boolean named = false;
        for (String raw : ids(o.allowCrawlerDomains)) {
            String dom = B.trimRight(raw, ".");
            dom = B.trimLeft(dom.startsWith("*.") ? dom.substring(2) : dom, ".");
            String why = domainFault(dom);
            if (!why.isEmpty()) {
                refused.add("\"" + B.cut(raw, 60) + "\" (" + why + ")");
                continue;
            }
            named = true;
            if (!d.suffixes.containsKey(dom)) {
                d.add(dom, dom, "");
            }
        }
        // DNS verification is opt-in: the option for it, or naming a domain of your own.
        if (on && (o.crawlerDns || named)) {
            d.refused = refused.subList(0, Math.min(8, refused.size()));
            d.timeout = o.crawlerDnsTimeoutMs <= 0 ? 300 : Math.max(50, Math.min(2000, o.crawlerDnsTimeoutMs));
            d.resolver = o.crawlerDnsResolver == null ? new PlatformResolver() : o.crawlerDnsResolver;
            d.refill = s.now();
            dns = d;
        }
        if (on && !refused.isEmpty()) {
            s.logOnce("warn", "crawler_domain_refused", "Configuration error in AllowCrawlerDomains: ignored " + B.join(refused, "; ") + ". No crawler is recognised through an ignored entry. Use a domain you control, or the domain of a crawler operator that documents its host names.");
        }
    }

    private void loadFile(String file) {
        String why = "";
        try {
            Path p = Paths.get(B.out(file));
            if (!Files.isRegularFile(p) || Files.size(p) > 2 * MAX_BYTES) {
                why = "not a regular file under 2 MB";
            } else {
                Report rep = load(B.of(Files.readAllBytes(p)), "file");
                if (rep.updated.isEmpty()) {
                    why = rep.kept.isEmpty() ? "no operator list in it" : rep.kept.values().iterator().next();
                } else if (!rep.kept.isEmpty()) {
                    List<String> kept = new ArrayList<String>(rep.kept.keySet());
                    s.logOnce("warn", "crawlers_file_partial", "Crawler ranges file: the built-in list was kept for " + B.join(kept.subList(0, Math.min(8, kept.size())), ", ") + " (" + B.cut(rep.kept.get(kept.get(0)), 80) + ").");
                }
            }
        } catch (IOException e) {
            why = "unreadable";
        } catch (RuntimeException e) {
            why = "unreadable";
        }
        if (!why.isEmpty()) {
            s.logOnce("warn", "crawlers_file", "The crawler ranges file could not be used (" + B.cut(why, 80) + "); the built-in snapshot of " + SNAPSHOT + " stays in effect.");
        }
    }

    /**
     * Which known crawler (if any) an address belongs to: "" or an operator id. It never waits. Published ranges and the
     * operator's own are a table lookup. With DNS verification on, an address outside every range is known only once its
     * lookup has finished: the lookup is started here, in the background, and until it answers the address is not a crawler.
     * This runs only when a rule is about to act on a request, never for a request that passes.
     */
    String of(Ip a, boolean start) {
        if (!on || a == null) {
            return "";
        }
        if (custom != null && custom.has(a)) {
            return "custom";
        }
        Table t = table;
        if (t == null) {
            synchronized (this) {
                t = table;
                if (t == null) {
                    t = lists == null && skip.isEmpty() ? Default.TABLE : new Table(lists == null ? BUILTIN : lists, skip);
                    table = t;
                }
            }
        }
        String id = t.find(a);
        Dns d = dns;
        if (!id.isEmpty() || d == null || Ip.isProtected(a)) {
            return id;
        }
        String known = d.known(a, s.now());
        if (known == null && start) {
            startLookup(d, a);
        }
        return known == null ? "" : known;
    }

    /** Like {@link #of}, but waits for a DNS verification that is in progress, and for the quarantine it undoes. */
    String verify(Ip a) {
        String id = of(a, true);
        Dns d = dns;
        if (d == null || a == null) {
            return id;
        }
        Job job;
        synchronized (d) {
            job = d.flying.get(a);
        }
        if (job == null && !id.isEmpty()) {
            return id;
        }
        if (job != null && job.by != Thread.currentThread()) { // an event hook may ask from the lookup itself
            try {
                job.await(d.timeout + 50, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        String known = d.known(a, s.now());
        return known == null ? "" : known;
    }

    /** A rule matched a request of a known crawler, which goes on to the application: it is counted and reported. */
    void pass(String id, String rule, String ip, String pl) {
        passed.increment();
        long now = s.now();
        boolean tell = true;
        synchronized (this) {
            Shield.bump(byRule, rule);
            Shield.bump(byOperator, id);
            // Every request is counted; it is reported once per address and rule per 10 minutes. A replayed canary is
            // reported each time (within the event budget): a crawler has no reason to send one.
            if (!rule.equals("canary")) {
                String key = ip + "|" + rule;
                Long last = seen.get(key);
                tell = last == null || now - last > 600000;
                if (tell) {
                    if (seen.size() >= 1024) {
                        seen.clear();
                    }
                    seen.put(key, now);
                }
            }
        }
        s.report.crawler();
        if (tell) {
            s.report.seenCrawler("crawler_pass", ip, pl, rule, id);
        }
    }

    /**
     * Bounded: at most {@link #DNS_FLYING} lookups at once and about ten new ones a second. Beyond that the address is simply
     * not verified now (the ordinary rules apply to it, exactly as without this feature).
     */
    private void startLookup(final Dns d, final Ip a) {
        final Job job = new Job();
        long now = s.now();
        synchronized (d) {
            if (d.flying.containsKey(a) || d.known(a, now) != null) { // it may have ended since the caller looked
                return;
            }
            d.tokens = Math.min(20, d.tokens + (now - d.refill) / 100.0);
            d.refill = now;
            if (d.flying.size() >= DNS_FLYING || d.tokens < 1) {
                d.skipped++;
                return;
            }
            d.tokens--;
            d.lookups++;
            d.flying.put(a, job);
        }
        Thread t = new Thread("redme-shield-dns") {
            @Override
            public void run() {
                job.by = this;
                try {
                    finish(d, a);
                } finally {
                    synchronized (d) {
                        d.flying.remove(a);
                    }
                    job.countDown();
                }
            }
        };
        t.setDaemon(true);
        try {
            t.start();
        } catch (Throwable e) { // no thread to be had: the address stays unverified
            synchronized (d) {
                d.flying.remove(a);
                d.failed++;
            }
            job.countDown();
        }
    }

    private void finish(Dns d, Ip a) {
        String[] host = {""};
        String id = null; // null: no certain answer
        try {
            id = lookup(d, a, host);
        } catch (Exception e) {
            id = null;
        } finally {
            synchronized (d) {
                if (id == null) {
                    d.failed++;
                } else if (id.isEmpty()) {
                    d.unverified++;
                } else {
                    d.verified++;
                }
                if (!d.cache.containsKey(a) && d.cache.size() >= DNS_CACHE) {
                    Iterator<Ip> it = d.cache.keySet().iterator();
                    it.next();
                    it.remove();
                }
                d.cache.put(a, new Known(id == null ? "" : id, s.now() + (id == null ? DNS_ERR : id.isEmpty() ? DNS_NO : DNS_OK)));
            }
        }
        if (id != null && !id.isEmpty()) {
            // Whatever the ordinary rules did to this address while the lookup ran is undone.
            s.quarantine.lift(a);
            s.report.seenCrawler("crawler_verified", a.toString(), "", B.cut(host[0], 120), id);
        }
    }

    /**
     * Forward-confirmed reverse DNS: the address must have a name under an accepted suffix, and that name must resolve back to
     * the same address. A PTR record alone proves nothing (whoever holds an address writes its PTR). An answer that arrives
     * after the time allowed counts as a failed lookup, whatever it says. null when there is no certain answer.
     */
    private String lookup(Dns d, Ip a, String[] host) throws IOException {
        long t0 = s.now();
        try {
            int n = 0;
            int tried = 0;
            for (String raw : d.resolver.names(a.toString())) {
                if (n++ >= 8) {
                    break;
                }
                String h = B.lower(B.in(raw));
                h = h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
                String op = d.operator(h);
                if (op.isEmpty()) {
                    continue;
                }
                if (++tried > 2) {
                    break;
                }
                int k = 0;
                for (String back : d.resolver.addresses(h)) {
                    if (k++ >= 64) {
                        break;
                    }
                    if (a.equals(Ip.parse(back))) {
                        host[0] = h;
                        return s.now() - t0 > d.timeout ? null : op;
                    }
                }
            }
        } catch (UnknownHostException e) {
            // certain that there is no such name
        }
        return s.now() - t0 > d.timeout ? null : "";
    }

    /**
     * Replaces the ranges of the operators named in a crawler ranges document. An operator's list is taken only if every entry
     * validates, it is not less than half as long as the list in use, and it does not grow beyond the limits above; otherwise
     * the list in use is kept and the reason reported.
     */
    Report load(String text, String from) {
        Map<String, Object> top = Json.map(Json.parseOr(text, null));
        Map<String, Object> ops = top == null ? null : Json.map(top.get("ops"));
        if (ops == null) {
            Report rep = new Report();
            rep.kept.put("*", "not a crawler ranges document");
            return rep;
        }
        return load(ops, Json.str(top.get("updated")), from);
    }

    synchronized Report load(Map<String, Object> given, String when, String from) {
        Report rep = new Report();
        Map<String, List<String>> cur = lists == null ? BUILTIN : lists;
        Map<String, List<String>> next = new HashMap<String, List<String>>(cur);
        List<String> grew = new ArrayList<String>();
        for (String id : IDS) {
            if (!given.containsKey(id)) {
                continue;
            }
            List<Object> items = Json.list(given.get(id));
            List<String> list = Json.strings(items);
            if (list == null || list.size() != items.size()) {
                rep.kept.put(id, "not a list of prefixes");
                continue;
            }
            String why = listFault(list);
            int had = lists == null ? PUBLISHED.get(id) : cur.get(id).size();
            double[] was = space(cur.get(id));
            double[] now = space(list);
            if (why.isEmpty()) {
                if (list.size() * 2 < had) {
                    why = "shrank from " + had + " to " + list.size() + " entries";
                } else if (list.size() > Math.max(had * GROW, GROW_ENTRIES)) {
                    why = "grew from " + had + " to " + list.size() + " entries";
                } else if (now[0] > MAX_V4) {
                    why = "covers " + (long) now[0] + " IPv4 addresses, more than the " + MAX_V4 + " allowed for one operator";
                } else if (now[1] > MAX_V6) {
                    why = "covers " + (long) now[1] + " IPv6 /64s, more than the " + (long) MAX_V6 + " allowed for one operator";
                } else if (now[0] > Math.max(was[0] * GROW, GROW_V4)) {
                    why = "covers " + (long) now[0] + " IPv4 addresses, more than " + GROW + " times the " + (long) was[0] + " in use";
                } else if (now[1] > Math.max(was[1] * GROW, GROW_V6)) {
                    why = "covers " + (long) now[1] + " IPv6 /64s, more than " + GROW + " times the " + (long) was[1] + " in use";
                }
            }
            if (!why.isEmpty()) {
                rep.kept.put(id, why);
                continue;
            }
            if (now[0] > was[0] * 1.5 && now[0] > GROW_V4) {
                grew.add(id + " " + (long) was[0] + " to " + (long) now[0] + " IPv4 addresses");
            }
            next.put(id, list);
            rep.updated.add(id);
        }
        if (rep.updated.isEmpty()) {
            return rep;
        }
        double t4 = 0;
        double t6 = 0;
        for (List<String> l : next.values()) {
            double[] n = space(l);
            t4 += n[0];
            t6 += n[1];
        }
        if (t4 > TOTAL_V4 || t6 > TOTAL_V6) {
            for (String id : rep.updated) {
                rep.kept.put(id, "the combined ranges would cover " + (long) t4 + " IPv4 addresses and " + (long) t6 + " IPv6 /64s, more than the " + TOTAL_V4 + " and " + (long) TOTAL_V6 + " allowed");
            }
            rep.updated.clear();
            return rep;
        }
        if (!grew.isEmpty()) {
            s.logOnce("warn", "crawlers_list_grew", "Crawler ranges: a list grew by more than half (" + B.join(grew.subList(0, Math.min(4, grew.size())), "; ") + "). Check that the source is the operator's own.");
        }
        lists = next;
        table = null;
        source = B.cut(from, 16);
        updated = isoLike(when) ? when : Shield.iso(System.currentTimeMillis());
        return rep;
    }

    private static boolean isoLike(String t) {
        for (int i = 0; i < t.length(); i++) {
            if ("0123456789T:.Z+-".indexOf(t.charAt(i)) < 0) {
                return false;
            }
        }
        return t.length() >= 10 && t.length() <= 35;
    }

    /**
     * Downloads the lists the operators publish (fixed https addresses, no redirects, 1 MB and 5 seconds per list) and applies
     * them. The only thing here that contacts those hosts, and nothing calls it but the operator's own code. It waits.
     */
    Report refresh() {
        Report rep;
        if (!on) {
            rep = new Report();
            rep.kept.put("*", "known crawlers are switched off");
            return rep;
        }
        Map<String, Object> got = new LinkedHashMap<String, Object>();
        Map<String, String> failed = new TreeMap<String, String>();
        for (String id : IDS) {
            String url = SOURCES.get(id);
            if (url == null || url.isEmpty()) {
                continue;
            }
            try {
                Http.Answer a = s.net.call("GET", url, null, 5000, MAX_BYTES, "Accept", "application/json, text/plain", "User-Agent", "redme-shield/" + Shield.SDK_VERSION + " (crawler range update)");
                if (a.status != 200) {
                    throw new IOException("HTTP " + a.status);
                }
                got.put(id, parseList(B.of(a.body)));
            } catch (IOException e) {
                failed.put(id, B.printable(String.valueOf(e.getMessage()), 80));
            }
        }
        rep = load(got, Shield.iso(System.currentTimeMillis()), "refreshed");
        TreeSet<String> refused = new TreeSet<String>(rep.kept.keySet());
        if (!refused.isEmpty()) {
            List<String> l = new ArrayList<String>(refused);
            s.logOnce("warn", "crawlers_update_kept", "Crawler range update: the ranges in use were kept for " + B.join(l.subList(0, Math.min(8, l.size())), ", ") + " (" + B.cut(rep.kept.get(l.get(0)), 100) + ").");
        }
        rep.kept.putAll(failed);
        return rep;
    }

    List<String> refusedDomains() {
        return dns == null ? Collections.<String>emptyList() : dns.refused;
    }

    Map<String, Object> stats() {
        Map<String, Object> st = new LinkedHashMap<String, Object>();
        st.put("enabled", on);
        st.put("snapshot", SNAPSHOT);
        synchronized (this) {
            st.put("source", source);
            st.put("updated", updated);
        }
        List<String> ops = new ArrayList<String>();
        for (String id : IDS) {
            if (!skip.contains(id)) {
                ops.add(id);
            }
        }
        st.put("operators", ops);
        st.put("custom_ranges", custom == null ? 0 : custom.size());
        st.put("passed", passed.sum());
        synchronized (this) {
            st.put("by_rule", new TreeMap<String, Long>(byRule));
            st.put("by_crawler", new TreeMap<String, Long>(byOperator));
        }
        Map<String, Object> o = new LinkedHashMap<String, Object>();
        Dns d = dns;
        o.put("enabled", d != null);
        if (d != null) {
            TreeSet<String> sfx = new TreeSet<String>();
            for (Map.Entry<String, List<DnsRule>> e : d.suffixes.entrySet()) {
                for (DnsRule r : e.getValue()) {
                    sfx.add(r.pre.isEmpty() ? e.getKey() : r.pre + "*." + e.getKey());
                }
            }
            o.put("suffixes", new ArrayList<String>(sfx));
            o.put("refused", new ArrayList<String>(d.refused));
            o.put("timeout_s", d.timeout / 1000.0);
            synchronized (d) {
                o.put("cached", d.cache.size());
                o.put("in_progress", d.flying.size());
                o.put("lookups", d.lookups);
                o.put("verified", d.verified);
                o.put("unverified", d.unverified);
                o.put("failed", d.failed);
                o.put("skipped", d.skipped);
            }
        }
        st.put("dns", o);
        return st;
    }
}
