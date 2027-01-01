package ai.redme.shield;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import org.junit.Test;

/** What the shared vectors do not hold: failures, limits, time, and what goes on beside the request. */
public class EngineTest {
    private static final String[] BROWSER = {"Sec-Fetch-Site", "cross-site"};

    private static String wide(int net, int hi, int lo, int host) {
        return "2001:db8:" + Integer.toHexString(net) + ":" + Integer.toHexString(hi << 8 | lo) + "::" + Integer.toHexString(host);
    }

    /** Eight /64s to a /56, so that no /56 holds more than eight. */
    private static String spread(int net, int i) {
        return wide(net, i / 8, i % 8, 1);
    }

    private static ShieldOptions direct() {
        return T.seeded().trustProxy(false);
    }

    private static double wide56(Shield s) {
        return T.stat(s, "quarantine_wide.56");
    }

    private static double wide48(Shield s) {
        return T.stat(s, "quarantine_wide.48");
    }

    /** The counts per network are what the table holds. */
    private static void counts(Shield s) {
        Map<Ip.Net, Integer> n48 = new HashMap<Ip.Net, Integer>();
        Map<Ip.Net, Integer> n56 = new HashMap<Ip.Net, Integer>();
        synchronized (s.quarantine) {
            for (Ip k : s.quarantine.ips.keySet()) {
                boolean six = k.toString().contains(":");
                n48.merge(Ip.Net.parse(k.toString() + (six ? "/48" : "/24"), null), 1, Integer::sum);
                if (six) {
                    n56.merge(Ip.Net.parse(k.toString() + "/56", null), 1, Integer::sum);
                }
            }
            assertEquals(n48, s.quarantine.perSubnet);
            assertEquals(n56, s.quarantine.per56);
        }
    }

    // ---- fail open ----

    /** A request whose every answer is a failure of the container or of the application's own code. */
    private static final class Broken extends ShieldRequest {
        @Override
        public String method() {
            throw new IllegalStateException("method");
        }

        @Override
        public String rawPath() {
            throw new IllegalStateException("path");
        }

        @Override
        public String rawQuery() {
            throw new IllegalStateException("query");
        }

        @Override
        public String remoteAddr() {
            throw new IllegalStateException("peer");
        }

        @Override
        public String header(String name) {
            throw new IllegalStateException("header");
        }

        @Override
        public List<String> headers(String name) {
            throw new IllegalStateException("headers");
        }

        @Override
        public List<String> headerNames() {
            throw new IllegalStateException("names");
        }
    }

    @Test
    public void whateverFailsTheRequestPasses() {
        Shield s = T.shield();
        Shield.Handled h = s.handle(new Broken());
        assertEquals(0, h.decision.code);
        s.answered(h, new Broken(), 404);
        // nothing at all where a container should give something
        T.Req none = T.req(null, "/x");
        none.path = null;
        none.method = null;
        none.head("X-Null", (String) null);
        assertEquals(0, T.ask(s, none).code);
        // hooks of the application that throw
        Shield hooks = T.shield(T.seeded().isProtected(r -> {
            throw new IllegalStateException("made up");
        }).onEvent(e -> {
            throw new IllegalStateException("made up");
        }).logger((l, m) -> {
            throw new IllegalStateException("made up");
        }));
        assertEquals("a hook that fails protects the caller", 0, T.code(hooks, "203.0.113.10", "/.env"));
        assertTrue(hooks.stats().get("warnings").toString().contains("hook_error"));
        assertEquals(0, T.code(hooks, "198.51.100.7", "/"));
        Shield told = T.shield(T.seeded().onEvent(e -> {
            throw new IllegalStateException("made up");
        }));
        assertEquals(200, T.code(told, "203.0.113.10", "/.env"));
        assertEquals(403, T.code(told, "203.0.113.10", "/"));
        // an error that is no exception of the engine's own making is not swallowed
        Shield fatal = T.shield(T.seeded().isProtected(r -> {
            throw new OutOfMemoryError("made up");
        }));
        try {
            T.code(fatal, "203.0.113.10", "/.env");
        } catch (OutOfMemoryError e) {
            assertEquals("made up", e.getMessage());
        }
    }

    @Test
    public void everySettingMayBeNonsense() {
        String[] words = {"", " ", "nonsense", "-1", "0", "999999999999999999999", "true", "\u0000", "\uD55C", "a,b,,c", "%", "10.0.0.0/99", "[", "1e9"};
        for (final String w : words) {
            Shield s = T.shield(ShieldOptions.from(name -> name.equals("REDME_SHIELD_QUIET") ? "1" : name.equals("REDME_SHIELD_DISABLED") || name.equals("REDME_SHIELD_URL") ? null : w));
            assertEquals(w, 0, T.code(s, "198.51.100.7", "/api/orders"));
            s.close();
        }
    }

    @Test
    public void hostileInputCostsLittle() {
        Shield s = T.shield();
        int big = 1000000;
        List<T.Req> all = new ArrayList<T.Req>();
        for (int i = 0; i < 12; i++) {
            all.add(T.req("203.0.113.9", "/x"));
        }
        all.get(0).path = "/" + T.repeat("%2e", big / 3);
        all.get(1).query = T.repeat("a=1&", big / 4);
        all.get(2).head("User-Agent", T.repeat("rms1_", big / 5));
        all.get(3).head("Authorization", "Bearer " + T.repeat("rms1_aaaaaaaa_", big / 14));
        all.get(4).head("X-Forwarded-For", T.repeat("1.1.1.1,", big / 8));
        all.get(5).path = "/" + T.repeat("A", big) + "/.env";
        all.get(6).path = T.repeat("/", big);
        all.get(7).path = "/" + T.repeat("../", big / 3);
        all.get(8).head("Origin", "https://" + T.repeat("a", big));
        all.get(9).head("Cookie", T.repeat("a=b; ", big / 5));
        all.get(10).head("Authorization", "Basic " + T.repeat("QUFB", big / 4));
        all.get(11).query = T.repeat("%", big);
        for (int round = 0; round < 3; round++) {
            for (int i = 0; i < all.size(); i++) {
                long t0 = System.nanoTime();
                Decision d = T.ask(s, all.get(i));
                long ms = (System.nanoTime() - t0) / 1000000;
                assertEquals("shape " + i, 0, d.code);
                assertTrue("shape " + i + " took " + ms + " ms", ms < (round == 0 ? 500 : 50));
            }
        }
        // thousands of header lines, among them the one that counts
        String canary = s.mintCanary("198.51.100.1", "env");
        String[] names = {"Authorization", "Proxy-Authorization", "X-Api-Key", "X-Internal-Token", "X-Client-Secret"};
        for (int i = 0; i < names.length; i++) {
            T.Req r = T.req("192.0.2." + (i + 1), "/api");
            for (int j = 0; j < 5000; j++) {
                r.head("X-Pad-" + j, "1");
            }
            r.head(names[i], "Bearer " + canary);
            assertEquals(names[i], 403, T.ask(s, r).code);
        }
        // random bytes everywhere
        Random rnd = new Random(7);
        for (int i = 0; i < 20000; i++) {
            StringBuilder b = new StringBuilder("/");
            for (int n = rnd.nextInt(30); n > 0; n--) {
                b.append(rnd.nextInt(4) == 0 ? "/.%25;\\\u0000".charAt(rnd.nextInt(8)) : (char) rnd.nextInt(256));
            }
            T.Req r = T.req(rnd.nextInt(9) == 0 ? b.toString() : "45.1." + (i >> 8) + "." + (i & 255), "/");
            r.path = b.toString();
            r.query = b.reverse().toString();
            r.head("User-Agent", b.toString()).head("X-Forwarded-For", b.toString()).head("Cookie", b.toString());
            int c = T.ask(s, r).code;
            assertTrue(c == 0 || c == 200 || c == 403);
        }
    }

    // ---- quarantine ----

    @Test
    public void eightQuarantined64sQuarantineThe56() {
        T.Events ev = new T.Events();
        Shield s = T.shield(direct().onEvent(ev));
        for (int lo = 0; lo < 8; lo++) {
            assertEquals(200, T.code(s, wide(1, 2, lo, 1), "/.env"));
            assertEquals(403, T.code(s, wide(1, 2, lo, 1), "/"));
        }
        assertEquals(8, T.stat(s, "quarantine.ips"), 0);
        assertEquals(0, wide56(s) + wide48(s), 0);
        assertEquals("a /64 that did nothing", 0, T.code(s, wide(1, 2, 200, 1), "/"));
        assertEquals("the ninth gets its decoy", 200, T.code(s, wide(1, 2, 8, 1), "/.env"));
        assertEquals(1, wide56(s), 0);
        assertEquals(8, T.stat(s, "quarantine.ips"), 0);
        for (String a : new String[] {wide(1, 2, 8, 0x55), wide(1, 2, 0, 2), wide(1, 2, 100, 1), wide(1, 2, 255, 0xffff)}) {
            assertEquals(a, 403, T.code(s, a, "/"));
        }
        for (String a : new String[] {wide(1, 3, 0, 1), wide(1, 1, 255, 1), wide(2, 2, 0, 1), "2001:db9:1:200::1"}) {
            assertEquals(a, 0, T.code(s, a, "/"));
        }
        counts(s);
        for (ShieldEvent e : ev.of("quarantine")) {
            assertFalse("a network is named: " + e.ip(), e.ip().contains("/"));
        }
        assertEquals(1, ev.codes("quarantine_widened").size());
        // It runs out, and a refused request does not renew it.
        s.testShiftMs = 29 * 60000;
        assertEquals(403, T.code(s, wide(1, 2, 100, 1), "/.env"));
        s.testShiftMs = 31 * 60000;
        assertEquals(0, T.code(s, wide(1, 2, 100, 1), "/"));
        assertEquals(0, wide56(s), 0);
        counts(s);
    }

    @Test
    public void widenIsASetting() {
        Object[][] cases = {{"", true, false}, {"48", true, true}, {"56", true, false}, {"off", false, false}, {" OFF ", false, false}};
        for (Object[] c : cases) {
            Shield s = T.shield(direct().quarantineWiden((String) c[0]));
            for (int lo = 0; lo < 9; lo++) {
                T.code(s, wide(1, 2, lo, 1), "/.env");
            }
            for (int i = 0; i < 65; i++) {
                assertEquals(200, T.code(s, spread(3, i), "/.env"));
            }
            assertEquals("widen " + c[0], (Boolean) c[1] ? 403 : 0, T.code(s, wide(1, 2, 9, 1), "/"));
            assertEquals("widen " + c[0], (Boolean) c[2] ? 403 : 0, T.code(s, spread(3, 65), "/"));
            assertEquals("widen " + c[0], (Boolean) c[1], wide56(s) > 0);
            assertEquals("widen " + c[0], (Boolean) c[2], wide48(s) > 0);
        }
    }

    @Test
    public void whoIsNotToBeLockedOutPassesInsideAWideQuarantine() {
        String allowed = wide(1, 2, 90, 9);
        String crawler = wide(1, 2, 91, 9);
        Shield s = T.shield(direct().allowIps(allowed).allowCrawlerCidrs(crawler).isProtected(r -> r.header("X-Staff") != null));
        for (int lo = 0; lo < 9; lo++) {
            T.code(s, wide(1, 2, lo, 1), "/.env");
        }
        for (String a : new String[] {allowed, crawler}) {
            assertEquals(a, 0, T.code(s, a, "/"));
            T.code(s, a, "/.env");
            assertEquals(a, 0, T.code(s, a, "/"));
        }
        assertEquals(403, T.code(s, wide(1, 2, 90, 10), "/"));
        assertEquals("the hook says who is staff", 0, T.code(s, wide(1, 2, 100, 1), "/", "X-Staff", "1"));
        assertEquals(403, T.code(s, wide(1, 2, 100, 1), "/"));
        assertEquals(0, T.code(s, "fd00::1", "/"));
    }

    @Test
    public void whatDoesNotQuarantineIsNotCounted() {
        Shield s = T.shield(direct());
        for (int i = 0; i < 200; i++) {
            assertEquals(200, T.code(s, wide(5, i, i % 7, 1), "/.env", BROWSER));
            T.code(s, "fd00:" + Integer.toHexString(i) + "::1", "/.env");
        }
        assertEquals(200, T.stat(s, "decoy_browser"), 0);
        assertTrue(s.quarantine.ips.isEmpty() && s.quarantine.perSubnet.isEmpty() && s.quarantine.per56.isEmpty() && s.quarantine.wide.isEmpty());
        // NAT64, Teredo and space that is not global unicast are named one by one
        for (int i = 0; i < 80; i++) {
            T.code(s, "64:ff9b::c633:" + Integer.toHexString(0x6400 + i), "/.env");
            T.code(s, "2001:0:1234:" + Integer.toHexString(0x200 + i) + "::1", "/.env");
        }
        assertEquals(0, wide56(s) + wide48(s), 0);
        assertEquals(403, T.code(s, "64:ff9b::c633:6401", "/"));
        assertEquals(0, T.code(s, "64:ff9b::c633:7001", "/"));
        // narrowed to a forwarded client, or to a User-Agent
        Shield behind = T.shield();
        for (int lo = 0; lo < 12; lo++) {
            String xff = wide(7, 7, lo, 1) + ", 203.0.113.5";
            T.code(behind, "10.0.0.1", "/.env", "X-Forwarded-For", xff);
            assertEquals(403, T.code(behind, "10.0.0.1", "/", "X-Forwarded-For", xff));
        }
        assertEquals(0, T.code(behind, "10.0.0.1", "/", "X-Forwarded-For", wide(7, 7, 100, 1) + ", 203.0.113.5"));
        assertEquals(12, T.stat(behind, "quarantine.scoped"), 0);
        Shield agents = T.shield(direct().quarantineScope("ip+ua"));
        T.code(agents, "45.1.1.1", "/.env", "User-Agent", "probe/1");
        assertEquals(403, T.code(agents, "45.1.1.1", "/", "User-Agent", "probe/1"));
        assertEquals(0, T.code(agents, "45.1.1.1", "/", "User-Agent", "browser/2"));
    }

    @Test
    public void theTableIsBounded() {
        Shield s = T.shield(direct());
        for (int i = 0; i < 6000; i++) {
            T.code(s, (20 + i % 150) + "." + (i >> 8 & 255) + "." + (i & 255) + ".9", "/.env");
        }
        assertTrue(s.quarantine.ips.size() + " entries", s.quarantine.ips.size() <= 4097 && s.quarantine.ips.size() >= 2000);
        counts(s);
        Shield one = T.shield(direct());
        for (int i = 0; i < 200; i++) {
            T.code(one, "203.0.113." + i, "/.env");
        }
        assertEquals("a /24 can never be quarantined wholesale", 64, one.quarantine.ips.size());
        Shield up = T.shield(direct().quarantineEscalate(true));
        T.code(up, "203.0.113.10", "/.env");
        up.testShiftMs = 110000;
        assertEquals(403, T.code(up, "203.0.113.10", "/"));
        up.testShiftMs = 130000;
        assertEquals("a first offence lasts two minutes", 0, T.code(up, "203.0.113.10", "/"));
    }

    @Test
    public void aDeclaredProxyIsNeverQuarantined() {
        T.Events ev = new T.Events();
        Shield s = T.shield(T.seeded().clientIpHeader("X-Forwarded-For").trustedProxies("private", "203.0.113.0/24", "2001:db8:aaaa::/48").onEvent(ev));
        for (int i = 0; i < 3; i++) {
            assertEquals(200, T.code(s, "203.0.113.5", "/.env", "X-Forwarded-For", "203.0.113.9, 203.0.113.5"));
        }
        assertEquals(0, T.code(s, "203.0.113.5", "/", "X-Forwarded-For", "203.0.113.9, 203.0.113.5"));
        assertEquals(0, T.code(s, "203.0.113.5", "/", "X-Forwarded-For", "198.51.100.77, 203.0.113.5"));
        assertEquals(0, T.stat(s, "quarantine.ips"), 0);
        assertEquals(1, ev.codes("proxy_not_quarantined").size());
        assertTrue(ev.of("quarantine").isEmpty());
        T.code(s, "10.0.0.2", "/.env", "X-Forwarded-For", "198.51.100.9, 203.0.113.5");
        assertEquals(403, T.code(s, "10.0.0.2", "/", "X-Forwarded-For", "198.51.100.9, 203.0.113.5"));
        assertEquals("a second visitor through the same edge", 0, T.code(s, "10.0.0.2", "/", "X-Forwarded-For", "192.0.2.44, 203.0.113.5"));
    }

    @Test
    public void forwardingHeadersCanBeSwitchedOffFromTheEnvironment() {
        for (final String v : new String[] {"0", "false", " OFF ", "no", "1", "true", "", "nonsense"}) {
            Shield s = T.shield(ShieldOptions.from(n -> n.equals("REDME_SHIELD_TRUST_PROXY") ? v : n.equals("REDME_SHIELD_QUIET") ? "1" : null).seed(T.SEED));
            assertEquals(200, T.code(s, "45.1.1.1", "/.env", "X-Forwarded-For", "45.9.9.1"));
            // ignored: the connection's address is held whatever it writes; otherwise the quarantine covers what was written
            assertEquals(v, Shield.off(v) ? 403 : 0, T.code(s, "45.1.1.1", "/", "X-Forwarded-For", "45.9.9.2"));
        }
    }

    @Test
    public void manyThreadsKeepTheCountsTrue() throws Exception {
        final Shield s = T.shield(direct());
        final AtomicInteger failed = new AtomicInteger();
        Thread[] all = new Thread[8];
        for (int t = 0; t < all.length; t++) {
            final int g = t;
            all[t] = new Thread(() -> {
                try {
                    for (int i = 0; i < 1500; i++) {
                        String a = wide(1 + (i + g) % 2, (i * 7 + g) % 256, (i * 13 + g) % 6, 1 + g);
                        T.code(s, a, i % 3 == 0 ? "/" : "/.env");
                        if (i % 97 == 0) {
                            s.quarantine.lift(Ip.parse(a));
                        }
                        if (i % 50 == 0) {
                            s.statsJson();
                        }
                    }
                } catch (RuntimeException e) {
                    failed.incrementAndGet();
                }
            });
            all[t].start();
        }
        for (Thread t : all) {
            t.join();
        }
        assertEquals(0, failed.get());
        counts(s);
    }

    // ---- paths, bursts, canaries ----

    @Test
    public void anExemptPrefixNeverExemptsAPathThatIsNotSettled() {
        Shield s = T.shield(direct().allowPaths("/health"));
        T.code(s, "198.51.100.7", "/.env");
        String[] open = {"/health", "/health/ok", "/health/a;b", "/health/v1.2/x", "/health/.well-known"};
        String[] shut = {"/health/" + T.repeat("a", 2048) + "/../../admin", "/health/..;/admin", "/health/.;x/admin", "/health/..;", "/health/.;", "/health/\u0000", "/health/a\u001fb", "/health/a\u007f", "/health/a\tb",
            "/health/%00", "/health/%1f", "/health/%7F", "/health/%0a", "/health/../admin", "/health/%2e%2e/admin", "/health//admin", "/health\\admin"};
        for (String p : open) {
            T.Req r = T.req("198.51.100.7", "/");
            r.path = p;
            assertEquals(p, 0, T.ask(s, r).code);
        }
        for (String p : shut) {
            T.Req r = T.req("198.51.100.7", "/");
            r.path = p;
            assertEquals(p, 403, T.ask(s, r).code);
        }
    }

    @Test
    public void unsettledIsWhatThePatternSays() {
        Pattern rx = Pattern.compile("/\\.{1,2}(?:/|;|$)|//|\\\\|%2f|%5c|%2e|%7f|%[01][0-9a-f]|[\\x00-\\x1f\\x7f]");
        Random rnd = new Random(641);
        String alphabet = "/./%25ecf\\ab;017\u0000\u007f";
        for (int i = 0; i < 200000; i++) {
            StringBuilder b = new StringBuilder();
            for (int n = rnd.nextInt(9); n > 0; n--) {
                b.append(alphabet.charAt(rnd.nextInt(alphabet.length())));
            }
            String p = b.toString();
            assertEquals(Json.write(p), rx.matcher(p).find(), Shield.unsettled(p));
        }
    }

    @Test
    public void bursts() {
        Shield s = T.shield();
        for (int i = 0; i < 300; i++) {
            assertEquals("only reported", 0, T.ask(s, T.req("203.0.113.10", "/nope"), 404).code);
        }
        assertEquals(1, T.stat(s, "bursts"), 0);
        Shield q = T.shield(T.seeded().burst("quarantine").burstThreshold(50));
        int passed = 0;
        for (int i = 0; i < 200; i++) {
            passed += T.ask(q, T.req("203.0.113.10", "/nope"), 404).code == 0 ? 1 : 0;
            assertEquals("a browser", 0, T.ask(q, T.req("203.0.113.11", "/nope.png").head("Sec-Fetch-Site", "cross-site"), 404).code);
        }
        assertEquals(50, passed);
    }

    @Test
    public void lookalikesDoNotHideACanaryAndAreNone() {
        Shield s = T.shield(direct());
        String real = s.mintCanary("203.0.113.50", "env");
        String prefix = real.substring(0, 4);
        StringBuilder stuffed = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            stuffed.append("c").append(i).append('=').append(prefix).append('_').append(String.format("%032x", i + 1)).append("; ");
        }
        String bare = "live-" + T.repeat("A", 30) + prefix + "ZZZZ";
        assertEquals(0, T.code(s, "45.9.10.1", "/api/x", "Cookie", stuffed.toString(), "Authorization", "Bearer xx" + prefix + "yy" + T.repeat("b", 40)));
        assertEquals(0, T.code(s, "45.9.10.1", "/api/x", "Cookie", stuffed.toString(), "X-Api-Key", bare));
        assertEquals(0, T.code(s, "45.9.10.1", "/"));
        assertEquals(403, T.code(s, "45.9.11.1", "/api/x", "Cookie", stuffed.toString(), "X-Api-Key", real));
        assertEquals(403, T.code(s, "45.9.11.1", "/"));
        // in a query it is refused and nobody is quarantined: a page can make a browser send that
        T.Req r = T.req("45.9.12.1", "/reset");
        r.query = "token=" + real;
        assertEquals(403, T.ask(s, r).code);
        assertEquals(0, T.code(s, "45.9.12.1", "/"));
        // what is told holds no control characters
        T.Events ev = new T.Events();
        Shield t = T.shield(direct().onEvent(ev));
        T.Req c = T.req("45.9.13.1", "/");
        c.path = "/a\u0000b\u001b[31m\r\n\u007f/" + real;
        assertEquals(403, T.ask(t, c).code);
        assertEquals("/a?b?[31m???/" + real, ev.of("canary_seen").get(0).path());
    }

    @Test
    public void whatIsToldIsBounded() {
        T.Events ev = new T.Events();
        final List<String> lines = Collections.synchronizedList(new ArrayList<String>());
        Shield s = T.shield(ShieldOptions.from(n -> null).seed(T.SEED).onEvent(ev).logger((l, m) -> lines.add(m)));
        T.code(s, "203.0.113.10", "/.env");
        for (int i = 0; i < 500; i++) {
            T.code(s, "203.0.113.10", "/probe-" + i);
        }
        for (int i = 0; i < 200; i++) {
            T.code(s, "198.51." + i + ".7", "/.env");
        }
        assertEquals(403, T.code(s, "192.0.2.77", "/api", "Authorization", "Bearer " + s.mintCanary("203.0.113.10", "env")));
        assertEquals("a returned canary is told whatever else goes on", 1, ev.of("canary_trip").size());
        int n = ev.all.size() - ev.of("log").size();
        assertTrue(n + " events", n <= 52);
        assertEquals(20, T.list(s.stats().get("recent")).size());
        s.report.flush();
        String last = lines.get(lines.size() - 1);
        assertTrue(last, Pattern.compile("last minute: 202 address\\(es\\) quarantined \\(203\\.0\\.113\\.10, .*\\), 201 decoy hit\\(s\\), 1 canary replay\\(s\\), 500 request\\(s\\) refused").matcher(last).find());
    }

    @Test
    public void aDecoyIsTheSameFileOnEveryInstanceWithTheSeed() {
        Decision d = T.get(T.shield(), "203.0.113.10", "/.env");
        T.Req again = T.req("203.0.113.10", "/.env").head("If-None-Match", d.header("ETag"));
        Decision e = T.shield().handle(again).decision;
        assertEquals(T.body(d), T.body(e));
        assertTrue(Decoys.held(again, e.header("ETag"), e.header("Last-Modified")));
        assertNotEquals(T.body(d), T.body(T.get(T.shield(T.options().seed("another-seed-0123456789")), "203.0.113.10", "/.env")));
    }

    // ---- the rule server ----

    private static T.RuleServer rules(ShieldOptions o, String... ips) {
        T.RuleServer h = new T.RuleServer(o);
        h.doc.put("ip", Arrays.asList(ips));
        return h;
    }

    private static int events(T.RuleServer h) {
        return h.s.cloud.drain().size();
    }

    @Test
    public void beingToldToWaitIsNotAnOutage() {
        T.RuleServer h = rules(T.seeded(), "198.51.100.9");
        assertTrue(h.s.refreshNow());
        h.status = 429;
        h.retryAfter = "7";
        for (int i = 0; i < 10; i++) {
            h.s.testShiftMs += 60000;
            assertFalse(h.s.refreshNow());
        }
        assertEquals(0, T.stat(h.s, "cloud.consecutive_failures"), 0);
        assertNotEquals("degraded", T.map(h.s.stats().get("cloud")).get("state"));
        double wait = T.stat(h.s, "cloud.paused_for_s");
        assertTrue("" + wait, wait > 5 && wait <= 7);
        assertEquals(403, T.code(h.s, "198.51.100.9", "/"));
        assertEquals(200, T.code(h.s, "203.0.113.10", "/.env"));
        assertEquals("nothing is sent while the server asked to wait", 0, events(h));
    }

    @Test
    public void anOutageIsAnnouncedAndEnds() {
        T.RuleServer h = rules(T.seeded(), "198.51.100.9");
        h.doc.put("dynamic_uas", Arrays.asList("zzmadeupscanner"));
        assertTrue(h.s.refreshNow());
        h.down = true;
        for (int i = 0; i < 3; i++) {
            h.s.testShiftMs += 600000;
            assertFalse(h.s.refreshNow());
        }
        assertEquals("degraded", T.map(h.s.stats().get("cloud")).get("state"));
        assertEquals(1, h.events.of("cloud_degraded").size());
        assertEquals(403, T.code(h.s, "198.51.100.9", "/"));
        assertEquals(403, T.code(h.s, "203.0.113.1", "/api", "User-Agent", "zzmadeupscanner/1.8"));
        assertEquals(200, T.code(h.s, "203.0.113.10", "/.env"));
        assertEquals(0, T.code(h.s, "198.51.100.7", "/"));
        h.down = false;
        h.s.testShiftMs += 600000;
        assertTrue(h.s.refreshNow());
        assertEquals("ok", T.map(h.s.stats().get("cloud")).get("state"));
        assertEquals(1, h.events.of("cloud_recovered").size());
    }

    @Test
    public void rulesThatNobodyConfirmsRunOut() {
        T.RuleServer h = rules(T.seeded().listsMaxStaleMs(60000), "198.51.100.9");
        h.s.refreshNow();
        assertTrue(h.s.blockedIP("198.51.100.9"));
        h.s.testShiftMs += 120000;
        h.s.cloud.expireIfStale();
        assertFalse(h.s.blockedIP("198.51.100.9"));
        assertEquals(1, h.events.codes("lists_expired").size());
        assertEquals(200, T.code(h.s, "203.0.113.10", "/.env"));
        assertTrue(h.s.refreshNow() && h.s.blockedIP("198.51.100.9"));
    }

    @Test
    public void onlySignedAnswersCount() {
        T.RuleServer h = rules(T.seeded(), "45.7.7.7");
        h.sign = false;
        assertFalse(h.s.refreshNow());
        assertEquals(0, T.code(h.s, "45.7.7.7", "/"));
        h.sign = true;
        h.wrong = true;
        assertFalse(h.s.refreshNow());
        assertEquals(0, T.code(h.s, "45.7.7.7", "/"));
        h.wrong = false;
        assertTrue(h.s.refreshNow());
        assertEquals(403, T.code(h.s, "45.7.7.7", "/"));
        h.sign = false;
        h.doc.put("ip", Arrays.asList("45.8.8.8"));
        assertFalse(h.s.refreshNow());
        assertTrue(h.s.blockedIP("45.7.7.7") && !h.s.blockedIP("45.8.8.8"));
        T.RuleServer open = rules(T.seeded().allowUnsignedLists(true), "45.7.7.7");
        open.sign = false;
        assertTrue(open.s.refreshNow() && open.s.blockedIP("45.7.7.7"));
        // an answer that is no document changes nothing, signed or not
        for (String body : new String[] {"null", "0", "false", "\"\"", "[]", "[{\"version\":\"v2\"}]", " null ", "1e3", "{", "{\"ip\":[}", ""}) {
            for (boolean sign : new boolean[] {true, false}) {
                T.RuleServer x = rules(T.seeded().allowUnsignedLists(true), "198.51.100.9");
                assertTrue(x.s.refreshNow());
                x.raw = body;
                x.sign = sign;
                assertFalse(body, x.s.refreshNow());
                assertTrue(body, x.s.blockedIP("198.51.100.9"));
            }
        }
    }

    @Test
    public void notModified() {
        T.RuleServer h = rules(T.seeded().listsMaxStaleMs(60000), "198.51.100.9");
        h.s.refreshNow();
        h.s.testShiftMs += 50000;
        h.notModified = true;
        assertTrue(h.s.refreshNow());
        assertEquals("v1", h.lists.get(1).h.get("if-none-match"));
        h.s.testShiftMs += 50000;
        h.s.cloud.expireIfStale();
        assertTrue("a signed one confirms", h.s.blockedIP("198.51.100.9"));
        h.sign = false;
        h.s.refreshNow();
        assertEquals("the server answered", 0, T.stat(h.s, "cloud.consecutive_failures"), 0);
        h.s.testShiftMs += 50000;
        h.s.cloud.expireIfStale();
        assertFalse("an unsigned one does not", h.s.blockedIP("198.51.100.9"));
        h.sign = true;
        h.wrong = true;
        T.RuleServer fresh = rules(T.seeded());
        fresh.notModified = true;
        assertFalse("nothing was asked about", fresh.s.refreshNow());
        assertTrue(T.stat(fresh.s, "cloud.consecutive_failures") > 0);
    }

    @Test
    public void anOlderDocumentIsRefusedAsAWhole() {
        T.RuleServer h = rules(T.seeded(), "45.7.7.7");
        h.doc.put("seq", 500);
        assertTrue(h.s.refreshNow());
        h.doc.put("seq", 499);
        h.doc.put("ip", Arrays.asList("45.8.8.8"));
        assertFalse(h.s.refreshNow());
        assertTrue(h.s.blockedIP("45.7.7.7") && !h.s.blockedIP("45.8.8.8"));
        assertEquals(0, T.stat(h.s, "cloud.consecutive_failures"), 0);
        h.doc.put("seq", 500);
        assertTrue(h.s.refreshNow());
        for (Object odd : new Object[] {"501", null, 1.5, true}) {
            h.doc.put("seq", odd);
            assertTrue("no mark: " + odd, h.s.refreshNow());
        }
    }

    @Test
    public void aFieldInAnotherFormIsLeftOut() {
        T.RuleServer h = rules(T.seeded());
        h.raw = "{\"version\":\"forms-1\",\"ip\":[\"45.7.7.9\",7,null],\"cidr\":\"none\",\"dynamic_prefixes\":{\"/zz-made-up/\":\"env\"},\"dynamic_decoys\":{\"/zz-made-up.txt\":\"env\",\"/zz-other.txt\":7},\"dynamic_uas\":[\"zzmadeupscanner\",7],\"server_notice\":5,\"zz_later\":{\"a\":[1,2]}}";
        assertTrue(h.s.refreshNow());
        assertEquals(403, T.code(h.s, "45.7.7.9", "/"));
        assertEquals(0, T.code(h.s, "45.7.7.10", "/zz-made-up/x"));
        assertEquals(200, T.code(h.s, "45.7.7.11", "/zz-made-up.txt"));
        assertEquals(200, T.code(h.s, "45.7.7.12", "/zz-other.txt"));
    }

    @Test
    public void rulesThatWouldRefuseOrdinaryPeopleAreNotApplied() {
        T.RuleServer h = rules(T.seeded());
        h.doc.put("cidr", Arrays.asList("198.51.0.0/16", "10.0.0.0/8", "203.0.113.0/24"));
        h.doc.put("dynamic_uas", Arrays.asList("mozilla/5.0"));
        assertTrue(h.s.refreshNow());
        assertEquals(3, T.stat(h.s, "cloud.rejected_rules"), 0);
        List<ShieldEvent> note = h.events.of("log");
        assertEquals(1, h.events.codes("rules_rejected").size());
        assertTrue(note.toString(), note.get(note.size() - 1).message().startsWith("3 rule(s) from the cloud were not applied locally: 2 address range(s)"));
        for (String ip : new String[] {"127.0.0.1", "10.1.2.3", "192.168.0.5", "172.16.9.9", "169.254.1.1"}) {
            assertEquals(200, T.code(h.s, ip, "/.env"));
        }
        assertEquals("nothing is reported about local clients", 0, events(h));
        assertEquals(200, T.code(h.s, "8.8.4.4", "/.env"));
        assertEquals(1, events(h));
    }

    @Test
    public void refusedCredentialsAndTheClock() {
        T.RuleServer h = rules(T.seeded());
        h.status = 401;
        h.date = System.currentTimeMillis() - 15 * 60000;
        assertFalse(h.s.refreshNow());
        assertEquals("auth_failed", T.map(h.s.stats().get("cloud")).get("state"));
        assertEquals(900, Math.abs(T.stat(h.s, "cloud.clock_skew_s")), 5);
        assertEquals(200, T.code(h.s, "203.0.113.10", "/.env"));
        assertEquals("redmeshield-java/6-oss sdk/" + Shield.SDK_VERSION, h.lists.get(0).h.get("user-agent"));
        assertFalse(h.lists.get(0).h.toString().contains(T.RuleServer.SECRET));
    }

    @Test
    public void reportsAreBudgeted() {
        T.RuleServer h = rules(direct());
        h.s.refreshNow();
        for (int i = 0; i < 5000; i++) {
            T.code(h.s, "45." + (9 + (i >> 8)) + "." + (i & 255) + ".7", "/.env");
        }
        assertEquals(403, T.code(h.s, "46.8.1.1", "/api/x", "X-Api-Key", h.s.mintCanary("45.9.1.7", "env")));
        List<Cloud.Item> l = h.s.cloud.drain();
        assertTrue(l.size() + " reports", l.size() <= 21);
        boolean trip = false;
        for (Cloud.Item i : l) {
            trip |= i.kind.equals("canary_trip") && i.ip.equals("46.8.1.1");
        }
        assertTrue("room is kept for a returned canary", trip);
        assertTrue(T.stat(h.s, "cloud.dropped_events") > 4000);
    }

    @Test
    public void anEngineThatIsNotPairedCallsNobody() {
        final AtomicInteger calls = new AtomicInteger();
        Shield s = new Shield(T.seeded(), (method, url, body, timeoutMs, maxBytes, headers) -> {
            calls.incrementAndGet();
            throw new IOException("called");
        });
        T.code(s, "203.0.113.10", "/.env");
        T.ask(s, T.req("203.0.113.11", "/missing"), 404);
        assertFalse(s.refreshNow());
        s.cloud.drain();
        assertEquals(0, calls.get());
    }

    // ---- crawlers by host name ----

    private static final class Names implements CrawlerResolver {
        final Map<String, List<String>> ptr = new HashMap<String, List<String>>();
        final Map<String, List<String>> fwd = new HashMap<String, List<String>>();
        final List<String> log = Collections.synchronizedList(new ArrayList<String>());
        CountDownLatch hold;

        Names add(String ip, String... names) {
            ptr.put(ip, Arrays.asList(names));
            return this;
        }

        Names host(String name, String... ips) {
            fwd.put(name, Arrays.asList(ips));
            return this;
        }

        @Override
        public List<String> names(String ip) throws IOException {
            log.add("ptr " + ip);
            if (hold != null) {
                try {
                    hold.await();
                } catch (InterruptedException e) {
                    throw new IOException("interrupted");
                }
            }
            if (!ptr.containsKey(ip)) {
                throw new UnknownHostException(ip);
            }
            return ptr.get(ip);
        }

        @Override
        public List<String> addresses(String host) throws IOException {
            log.add("fwd " + host);
            if (!fwd.containsKey(host)) {
                throw new UnknownHostException(host);
            }
            return fwd.get(host);
        }
    }

    @Test
    public void aCrawlerConfirmedByDnsIsLetThroughAndItsQuarantineUndone() {
        String ip = "198.51.100.60";
        String host = "crawl.198-51-100-60.web.naver.com";
        Names dns = new Names().add(ip, host + ".").host(host, "198.51.100.61", ip);
        T.Events ev = new T.Events();
        Shield s = T.shield(T.seeded().crawlerDns(true).crawlerDnsTimeoutMs(5000).crawlerDnsResolver(dns).onEvent(ev));
        assertEquals("not known yet", 200, T.code(s, ip, "/.env"));
        assertEquals("naver", s.verifyCrawler(ip));
        assertEquals(0, T.stat(s, "quarantine.ips"), 0);
        assertEquals(0, T.code(s, ip, "/.env"));
        assertEquals("naver", s.crawlerOf(ip));
        assertEquals("asked once each", 2, dns.log.size());
        assertEquals(1, ev.of("crawler_verified").size());
        s.close();
    }

    /** Whoever asks for the answer gets it when the quarantine is undone and the event is out, not a moment before. */
    @Test(timeout = 20000)
    public void theAnswerAboutACrawlerComesAfterWhatFollowsFromIt() throws Exception {
        final String ip = "198.51.100.62";
        String host = "crawl.198-51-100-62.web.naver.com";
        Names dns = new Names().add(ip, host).host(host, ip);
        final CountDownLatch told = new CountDownLatch(1);
        final java.util.concurrent.atomic.AtomicBoolean over = new java.util.concurrent.atomic.AtomicBoolean();
        final java.util.concurrent.atomic.AtomicReference<Shield> it = new java.util.concurrent.atomic.AtomicReference<Shield>();
        final java.util.concurrent.atomic.AtomicReference<String> inside = new java.util.concurrent.atomic.AtomicReference<String>();
        Shield s = T.shield(T.seeded().crawlerDns(true).crawlerDnsTimeoutMs(2000).crawlerDnsResolver(dns).onEvent(new java.util.function.Consumer<ShieldEvent>() {
            @Override
            public void accept(ShieldEvent e) {
                if (e.type().equals("crawler_verified")) {
                    told.countDown();
                    long t0 = System.nanoTime();
                    inside.set(it.get().verifyCrawler(ip) + (System.nanoTime() - t0 < 1000000000L ? "" : " after a wait for itself"));
                    try {
                        Thread.sleep(200);
                    } catch (InterruptedException x) {
                        Thread.currentThread().interrupt();
                    }
                    over.set(true);
                }
            }
        }));
        it.set(s);
        assertEquals(200, T.code(s, ip, "/.env"));
        told.await();
        assertEquals("passes from the moment it is known", 0, T.code(s, ip, "/.env"));
        assertEquals("naver", s.verifyCrawler(ip));
        assertTrue("answered before the lookup was over", over.get());
        assertEquals(0, T.stat(s, "quarantine.ips"), 0);
        assertEquals("naver", inside.get());
        s.close();
    }

    /**
     * A quarantine names more than one address: the /64 of an IPv6 address, a whole /56 or /48, a forwarded client, a
     * User-Agent. Whether the lookup of a crawler ends before its quarantine is entered or after it, nothing of it stays for the
     * others who are named by it.
     */
    @Test(timeout = 60000)
    public void nothingStaysOfTheQuarantineOfAConfirmedCrawler() {
        final String crawler = "2001:db9:7:1200::9";
        String host = "crawl.2001-db9-7-1200--9.web.naver.com";
        for (String form : new String[] {"/64", "/56", "/48", "forwarded", "agent"}) {
            for (final boolean before : new boolean[] {true, false}) {
                String what = form + (before ? ", the lookup ends first" : ", the quarantine comes first");
                Names dns = new Names().add(crawler, host).host(host, crawler);
                T.Events ev = new T.Events();
                ShieldOptions o = T.seeded().crawlerDns(true).crawlerDnsTimeoutMs(5000).crawlerDnsResolver(dns).onEvent(ev).quarantineWiden(form.equals("/48") ? "48" : "56");
                final Shield s = T.shield(form.equals("agent") ? o.quarantineScope("ip+ua") : o);
                String[] head = form.equals("forwarded") ? new String[] {"X-Forwarded-For", "198.51.100.77", "User-Agent", "Mozilla/5.0 one"} : new String[] {"User-Agent", "Mozilla/5.0 one"};
                // Networks around it that did scan: one less than makes the next one a wide quarantine.
                List<String> scanned = new ArrayList<String>();
                for (int i = 0; i < (form.equals("/56") ? 8 : form.equals("/48") ? 64 : 0); i++) {
                    String a = "2001:db9:7:" + Integer.toHexString(form.equals("/56") ? 0x1201 + i : 0x2000 + (i << 8)) + "::1";
                    s.testShiftMs += 10000; // a lookup for each of them
                    assertEquals(what, 200, T.code(s, a, "/.env"));
                    s.verifyCrawler(a);
                    scanned.add(a);
                }
                final CountDownLatch hold = new CountDownLatch(1);
                dns.hold = hold;
                final List<String> inside = new ArrayList<String>();
                s.quarantine.testGap = new Runnable() {
                    @Override
                    public void run() {
                        if (before) {
                            hold.countDown();
                            inside.add(s.verifyCrawler(crawler)); // comes back when the lookup is over
                        }
                    }
                };
                s.testShiftMs += 10000;
                assertEquals(what, 200, T.code(s, crawler, "/.env", head));
                assertEquals(what, before ? Arrays.asList("naver") : new ArrayList<String>(), inside);
                s.quarantine.testGap = null;
                if (!before) {
                    assertEquals(what, 403, T.code(s, "2001:db9:7:1200::b", "/", head));
                    assertEquals(what, form.equals("/56") || form.equals("/48") ? 403 : 0, T.code(s, "2001:db9:7:12ff::b", "/", head));
                    assertEquals(what, form.equals("/48") ? 403 : 0, T.code(s, "2001:db9:7:ff00::b", "/", head));
                    hold.countDown();
                    assertEquals(what, "naver", s.verifyCrawler(crawler));
                }
                assertEquals(what, 0, T.code(s, crawler, "/", head));
                assertEquals(what + ": a neighbour", 0, T.code(s, "2001:db9:7:1200::b", "/", head));
                assertEquals(what + ": another network of the /56", 0, T.code(s, "2001:db9:7:12ff::b", "/", head));
                assertEquals(what + ": another network of the /48", 0, T.code(s, "2001:db9:7:ff00::b", "/", head));
                assertEquals(what, scanned.size(), s.quarantine.size());
                for (String a : scanned) {
                    assertEquals(what + ": it did scan", 403, T.code(s, a, "/"));
                }
                if (before) {
                    assertEquals(what, new ArrayList<String>(), ev.codes("quarantine_widened"));
                }
                s.close();
            }
        }
    }

    /** The other way round: who scanned stays in quarantine when its lookup says that it is nobody's crawler. */
    @Test(timeout = 60000)
    public void aLookupThatConfirmsNobodyUndoesNothing() {
        final String scanner = "2001:db9:7:1200::5";
        for (final boolean before : new boolean[] {true, false}) {
            final Shield s = T.shield(T.seeded().crawlerDns(true).crawlerDnsTimeoutMs(5000).crawlerDnsResolver(new Names().add(scanner, "host5.example.net", "crawl.x.web.naver.com").host("crawl.x.web.naver.com", "2001:db9:7:1200::9")));
            s.quarantine.testGap = new Runnable() {
                @Override
                public void run() {
                    if (before) {
                        assertEquals("", s.verifyCrawler(scanner));
                    }
                }
            };
            assertEquals(200, T.code(s, scanner, "/.env"));
            assertEquals("", s.verifyCrawler(scanner));
            assertEquals(403, T.code(s, scanner, "/"));
            assertEquals("the /64 it holds", 403, T.code(s, "2001:db9:7:1200::b", "/"));
            assertEquals("", s.verifyCrawler("2001:db9:7:1200::b"));
            assertEquals(403, T.code(s, "2001:db9:7:1200::b", "/"));
            s.close();
        }
    }

    @Test
    public void aNameAloneProvesNothing() {
        String[][] cases = {
            {"198.51.100.70", "crawl-66-249-66-1.googlebot.com", "66.249.66.1"}, {"198.51.100.71", "googlebot.com.attacker.example", "198.51.100.71"},
            {"198.51.100.72", "notgooglebot.com", "198.51.100.72"}, {"198.51.100.73", "googlebot.com", "198.51.100.73"}, {"198.51.100.74", "crawl-1.googlebot.com", ""},
            {"198.51.100.75", "ec2-198-51-100-75.compute-1.amazonaws.com", "198.51.100.75"}, {"198.51.100.76", "x y.googlebot.com", "198.51.100.76"},
        };
        for (String[] c : cases) {
            Names dns = new Names().add(c[0], c[1]);
            if (!c[2].isEmpty()) {
                dns.host(c[1], c[2]);
            }
            Shield s = T.shield(T.seeded().crawlerDns(true).allowCrawlerDomains("amazonaws.com", "com", "*.example-bot.com").crawlerDnsResolver(dns));
            assertEquals(c[1], "", s.verifyCrawler(c[0]));
            assertEquals(200, T.code(s, c[0], "/.env"));
            assertEquals(403, T.code(s, c[0], "/"));
            assertTrue(s.stats().get("warnings").toString().contains("crawler_domain_refused"));
            s.close();
        }
    }

    @Test
    public void aSlowResolverCostsTheRequestNothing() {
        Names dns = new Names();
        dns.hold = new CountDownLatch(1);
        Shield s = T.shield(T.seeded().crawlerDns(true).crawlerDnsTimeoutMs(200).crawlerDnsResolver(dns));
        T.code(s, "198.51.100.1", "/");
        long t0 = System.nanoTime();
        for (int i = 0; i < 300; i++) {
            assertEquals(200, T.code(s, "45.3." + i / 200 + "." + i % 200, "/.env"));
        }
        long ms = (System.nanoTime() - t0) / 1000000;
        assertTrue(ms + " ms", ms < 1000);
        assertEquals("", s.verifyCrawler("198.51.100.90"));
        dns.hold.countDown();
        s.close();
    }

    @Test
    public void refreshedRangesAreValidated() throws Exception {
        Shield s = T.shield();
        // a file that is no list, a list that covers half the world, and one that is sound
        for (String bad : new String[] {"", "[]", "{", "{\"googlebot\":[\"0.0.0.0/0\"]}", "{\"googlebot\":7}"}) {
            List<String> took;
            try {
                took = s.loadCrawlerRanges(bad);
            } catch (IllegalArgumentException e) {
                took = Collections.emptyList();
            }
            assertTrue(bad, took.isEmpty());
        }
        assertEquals("googlebot", s.crawlerOf("66.249.66.1"));
        assertEquals("", s.crawlerOf("45.1.1.1"));
    }

    /** Containers take the parameters of a path away before they look for the resource. */
    @Test
    public void parametersInAPathDoNotHideADecoyAndExemptNothing() {
        for (String p : new String[] {"/actuator/env;a=1", "/actuator;a/env", "/actuator;a=1;b/env;", "/;x/actuator/env", "/backup.sql;x", "/.aws/credentials;x", "/.git;x/config"}) {
            Shield s = T.shield();
            assertEquals(p, 200, T.code(s, "203.0.113.10", p));
            assertEquals(p, 403, T.code(s, "203.0.113.10", "/"));
        }
        for (String p : new String[] {"/shop;jsessionid=0123456789ABCDEF", "/env;a=1", "/a;b=/actuator", "/docs;v=1/env.html", "/;", ";", "/actuator;/actuator/env"}) {
            Shield s = T.shield();
            assertEquals(p, 0, T.code(s, "203.0.113.10", p));
            assertEquals(p, 0, T.code(s, "203.0.113.10", "/"));
        }
        // An exempt prefix is compared with the path as it is written.
        Shield s = T.shield(T.seeded().allowPaths("/actuator/"));
        assertEquals(0, T.code(s, "203.0.113.10", "/actuator/env;a=1"));
        assertEquals(200, T.code(s, "203.0.113.10", "/actuator;a/env"));
        assertEquals("/a/b/", Shield.noParams("/a;x=1/b;y;z/;"));
        assertEquals("/a/b//c", Shield.noParams("/;x/a/;y;/b//c"));
        assertEquals("/", Shield.noParams("/;"));
        assertEquals("", Shield.noParams(";"));
    }

    @Test
    public void aPathOfTheApplicationWhereADecoyWouldStand() {
        Shield s = T.shield(T.seeded().noDecoyAt("/actuator/env", "nonsense", ""));
        for (String p : new String[] {"/actuator/env", "/actuator/env;a=1", "/actuator;a/env", "/"}) {
            assertEquals(p, 0, T.code(s, "203.0.113.10", p));
        }
        for (String p : new String[] {"/Actuator/env", "/.env", "/actuator/env/.env", "/.git/config"}) {
            assertEquals("this decoy and no other: " + p, 200, T.code(T.shield(T.seeded().noDecoyAt("/actuator/env")), "203.0.113.10", p));
        }
        // It is not exempt: whoever was caught elsewhere is refused here too.
        assertEquals(200, T.code(s, "203.0.113.11", "/.env"));
        assertEquals(403, T.code(s, "203.0.113.11", "/actuator/env"));
        assertEquals("a decoy of the operator's own", 200, T.code(T.shield(T.seeded().noDecoyAt("/x/y").extraDecoy("/x/y", "env")), "203.0.113.10", "/x/y"));
    }

    /** web.xml: init parameters that cannot be read, classes that are missing. */
    @Test
    public void aFilterThatCannotStartLetsEverythingPass() throws Exception {
        final List<String> logged = new ArrayList<String>();
        for (final Throwable t : new Throwable[] {new IllegalStateException("x"), new NoClassDefFoundError("x"), new ExceptionInInitializerError("x"), new java.util.ServiceConfigurationError("x"), new OutOfMemoryError("x"), new StackOverflowError("x")}) {
            final Object context = java.lang.reflect.Proxy.newProxyInstance(EngineTest.class.getClassLoader(), new Class<?>[] {javax.servlet.ServletContext.class}, new java.lang.reflect.InvocationHandler() {
                @Override
                public Object invoke(Object p, java.lang.reflect.Method m, Object[] a) {
                    logged.add(m.getName() + " " + a[0]);
                    return null;
                }
            });
            javax.servlet.FilterConfig config = (javax.servlet.FilterConfig) java.lang.reflect.Proxy.newProxyInstance(EngineTest.class.getClassLoader(), new Class<?>[] {javax.servlet.FilterConfig.class}, new java.lang.reflect.InvocationHandler() {
                @Override
                public Object invoke(Object p, java.lang.reflect.Method m, Object[] a) throws Throwable {
                    if (m.getName().equals("getServletContext")) {
                        return context;
                    }
                    throw t;
                }
            });
            JavaxShieldFilter f = new JavaxShieldFilter();
            logged.clear();
            try {
                f.init(config);
                assertFalse("it is the container's: " + t, t instanceof VirtualMachineError);
            } catch (VirtualMachineError e) {
                assertEquals(t, e);
                continue;
            }
            assertTrue(logged.toString(), logged.size() == 1 && logged.get(0).startsWith("log [redme-shield] could not start (" + t.getClass().getSimpleName()));
            final int[] passed = {0};
            f.doFilter(null, null, new javax.servlet.FilterChain() {
                @Override
                public void doFilter(javax.servlet.ServletRequest q, javax.servlet.ServletResponse p) {
                    passed[0]++;
                }
            });
            assertEquals(1, passed[0]);
            f.destroy();
        }
    }

    /** The quick look before the longest expression of the paths changes no answer, and saves most of the work. */
    @Test
    public void theQuickLookChangesNoAnswer() {
        // The look was written for this expression. When it changes, look at Rules.begins again before writing the new value here.
        assertEquals("6119fd8fc61179e23b86cdf6418808d6d3588b68954abab1c4d2225858963b95", B.hex(B.sha256(B.bytes((String) Rules.RAW.get("neverPayloadRx")))));
        String[] parts = {"'", "%27", ")", "%29", ";", "%3b", "||", "|", "%7c%7c", "{{", "{", "%7b%7b", "%7b", "}}", "%7d%7d", "$", "%24", "${", "jndi", ":", "%3a", "ldap", "dns", " ", "%20", "+", "\t", "  ", "1", "0", "42", "1000000",
            "or", "and", "union", "all", "select", "null", ",", "%2c", "-", "--", "#", "%23", "=", "%3d", "@@", "concat", "version", "(", "%28", "pg_sleep", "benchmark", "md5", "extractvalue", "updatexml", "group_", "waitfor", "delay", "*", "%2a", "/", "x", "%", "."};
        String[] whole = {"1 union select null,", "' or '1'='1", "'or 1=1--", "%27%20or%201=1%23", ") union all select 1,2", "' union select version(", "1 union select @@", ";pg_sleep(5)--", "'||pg_sleep(5)--", "||select pg_sleep(5)#",
            ";benchmark(1000000,md5(", "1 and benchmark(1000000,sha1(", "' or extractvalue(1,concat(", ";updatexml(1,group_concat(", "'waitfor delay '0:0:5'--", "%3bwaitfor+delay+%270%3a0%3a5%27%23", "{{7*7}}", "%7b%7b 7 %2a 7 %7d%7d", "${jndi:ldap:", "%24%7b jndi%3adns%3a"};
        java.util.Random rnd = new java.util.Random(7);
        T.Bad bad = new T.Bad();
        int found = 0;
        for (int k = 0; k < 200000; k++) {
            StringBuilder b = new StringBuilder("/");
            for (int i = rnd.nextInt(6); i > 0; i--) {
                b.append(parts[rnd.nextInt(parts.length)]);
            }
            if (k % 2 == 0) {
                b.append(whole[k / 2 % whole.length]);
                for (int i = rnd.nextInt(3); i > 0; i--) { // one part taken out, or put in
                    int at = 1 + rnd.nextInt(b.length() - 1);
                    if (rnd.nextBoolean()) {
                        b.deleteCharAt(at);
                    } else {
                        b.insert(at, parts[rnd.nextInt(parts.length)]);
                    }
                }
            }
            for (int i = rnd.nextInt(4); i > 0; i--) {
                b.append(parts[rnd.nextInt(parts.length)]);
            }
            String s = b.toString();
            boolean want = Rules.NEVER_PAYLOAD.matcher(s).find();
            found += want ? 1 : 0;
            bad.ok(s + ": " + want, Rules.payload(s) == want);
        }
        for (String w : whole) {
            assertTrue(w, Rules.payload("/x" + w));
        }
        bad.done(200000);
        assertTrue("found in " + found, found > 20000 && found < 180000);
        // What it saves: the expression is tried at none of the places of a path that is nothing but quotes, instead of at each.
        for (String part : new String[] {"'", "%27", "' ", "{{", "%7b%7b", ")", "1 ", "${"}) {
            String path = "/" + T.repeat(part, 2047 / part.length());
            int tried = 0;
            for (int i = 0; i < path.length(); i++) {
                tried += Rules.begins(path, i, path.length()) ? 1 : 0;
            }
            assertEquals(part, 0, tried);
            assertFalse(part, Rules.payload(path));
        }
    }

    /** A payload is found in the path without its parameters too, whatever the parameters made the path as it was written look like. */
    @Test
    public void aParameterDoesNotHideAPayload() {
        for (String path : new String[] {"/1%20union%20select%201,2/src/x", "/;a/1%20union%20select%201,2/src/x", "/a'%20or%20'1'='1;x", "/a'%20or%20'1'='1"}) {
            Shield s = T.shield();
            assertEquals(path, 200, T.code(s, "45.77.10.10", path)); // the decoy
            assertEquals(path, 403, T.code(s, "45.77.10.10", "/"));
            s.close();
        }
    }

    /** Requests that are only counted do not wait for whoever writes down an event. */
    @Test(timeout = 60000)
    public void countingWaitsForNobody() throws Exception {
        final Shield s = T.shield();
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 3; i++) {
                    s.report.scannerRequest();
                    s.report.crawler();
                    s.report.count("ua", "/", null, false, true);
                }
            }
        });
        synchronized (s.report) {
            t.start();
            t.join(20000);
            assertFalse("it waits", t.isAlive());
        }
        s.close();
    }

    @Test
    public void aMisspeltSettingIsNamed() {
        java.util.Map<String, String> env = new java.util.HashMap<String, String>();
        env.put("REDME_SHIELD_MOED", "observe-me");
        env.put("REDME_SHIELD_ALOW_IPS", "203.0.113.5");
        env.put("REDME_SHIELD_MODE", "enforce");
        env.put("REDME_SHIELD_STATE_DIR", "/x");
        env.put("REDME_SHIELD_NO_SUCH", "off");
        env.put("REDME_SHIELD_EMPTY", "");
        env.put("HOME", "/x");
        assertEquals(java.util.Arrays.asList("REDME_SHIELD_ALOW_IPS", "REDME_SHIELD_MOED"), Shield.unknownSettings(env));
    }
}
