package e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Test;

/**
 * What the shield does in a real server, the same for every one of them. The client is a proxy on loopback, so the address of
 * a visitor is the last one in X-Forwarded-For, as it is behind nginx or a load balancer.
 */
public abstract class Checks {
    static final String SEED = "e2e-made-up-seed-0123456789abcdef";
    static final String PROBER = "203.0.113.10";
    static final String VISITOR = "198.51.100.7";
    static final Pattern CANARY = Pattern.compile("[a-z][a-z0-9]{3}_[0-9a-f]{32}");
    static final Path VECTORS = Paths.get("../../../tests");

    /** Starts the application. settings: REDME_SHIELD_* values, or null for the application without the shield. */
    abstract App start(Map<String, String> settings) throws Exception;

    static Map<String, String> settings(String... kv) {
        Map<String, String> m = new HashMap<String, String>();
        m.put("REDME_SHIELD_QUIET", "1");
        m.put("REDME_SHIELD_SEED", SEED);
        for (int i = 0; i < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return m;
    }

    static Map<String, String> paired(String url, String... kv) {
        Map<String, String> m = settings(kv);
        m.put("REDME_SHIELD_URL", url);
        m.put("REDME_SHIELD_KEY_ID", RuleServer.ID);
        m.put("REDME_SHIELD_SECRET", RuleServer.SECRET);
        return m;
    }

    static Wire.Reply get(App a, String path, String ip, String... headers) throws Exception {
        String[] h = Arrays.copyOf(headers, headers.length + 2);
        h[headers.length] = "X-Forwarded-For";
        h[headers.length + 1] = ip;
        return Wire.send(a.port(), Wire.get(path, h));
    }

    static String canary(Wire.Reply r) {
        assertEquals(r.head, 200, r.status);
        Matcher m = CANARY.matcher(r.text());
        assertTrue("a decoy carries a canary: " + r.text(), m.find());
        return m.group();
    }

    interface Condition {
        boolean met() throws Exception;
    }

    static void until(String what, Condition c) throws Exception {
        for (long end = System.nanoTime() + 15000000000L; !c.met(); Thread.sleep(50)) {
            assertTrue("timed out: " + what, System.nanoTime() < end);
        }
    }

    /** What an application is asked in a day: pages, uploads, streams, late answers, errors, odd headers. */
    static List<String> ordinary() {
        String big = new String(new char[300000]).replace('\0', 'x');
        List<String> l = new ArrayList<String>();
        for (String p : new String[] {"/hello", "/hello?q=a%20b&q=%ff&x", "/json", "/page", "/big", "/stream", "/events", "/late", "/late-404", "/status401", "/boom", "/nothing-here", "/caf%C3%A9", "/a%20b", "/hello;v=1", "/redirect"}) {
            l.add(Wire.get(p, "X-Forwarded-For", VISITOR, "User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0.0.0", "Cookie", "sid=0123456789abcdef", "Accept", "*/*"));
        }
        l.add(Wire.request("POST", "/echo", "a=1&b=2", "X-Forwarded-For", VISITOR, "Content-Type", "application/x-www-form-urlencoded"));
        l.add(Wire.request("POST", "/echo", big, "X-Forwarded-For", VISITOR, "Content-Type", "application/octet-stream"));
        l.add(Wire.request("HEAD", "/hello", null, "X-Forwarded-For", VISITOR));
        l.add(Wire.request("OPTIONS", "/hello", null, "X-Forwarded-For", VISITOR, "Origin", "https://shop.example"));
        l.add(Wire.get("/hello", "X-Forwarded-For", "not an address", "X-Odd", "\u00ff\u00fe", "Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x"));
        l.add(Wire.get("/hello"));
        return l;
    }

    /** What a scanner sends, also in forms a server or a library would repair. */
    static List<String> probes() {
        List<String> l = new ArrayList<String>();
        for (String p : new String[] {"/.env", "/.git/config", "/%2eenv", "/.%65nv", "/./.env", "//.env", "/x/../.env", "/x/..%2f.env", "/.env;a=1", "/.env%00", "/.env%ff", "/%c0%ae%c0%ae/.env", "/.ENV", "/api/v1/../../.env", "/.env?x=%zz", "/wp-config.php.bak", "/\u00ff/.env"}) {
            l.add(Wire.get(p, "X-Forwarded-For", PROBER));
        }
        return l;
    }

    static List<String> answers(App a, List<String> requests) throws Exception {
        List<String> out = new ArrayList<String>();
        for (String r : requests) {
            out.add(Wire.send(a.port(), r).same());
        }
        return out;
    }

    static void sameAnswers(String when, List<String> requests, List<String> want, List<String> got) {
        for (int i = 0; i < want.size(); i++) {
            String r = requests.get(i);
            assertEquals(when + ": " + r.substring(0, Math.min(200, r.length())), want.get(i), got.get(i));
        }
    }

    @Test
    public void ordinaryTrafficIsAnsweredAsWithoutTheShield() throws Exception {
        List<String> requests = ordinary();
        List<String> want;
        try (App plain = start(null)) {
            want = answers(plain, requests);
        }
        assertTrue(want.get(0), want.get(0).startsWith("HTTP/1.1 200") && want.get(0).endsWith("hello"));
        try (App a = start(settings())) {
            sameAnswers("enforce", requests, want, answers(a, requests));
            assertEquals("nobody was refused", 200, get(a, "/hello", VISITOR).status);
        }
        // A rule server that is not there, and one that takes the connection and never answers.
        int closed;
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            closed = s.getLocalPort();
        }
        try (App a = start(paired("http://127.0.0.1:" + closed))) {
            sameAnswers("rule server down", requests, want, answers(a, requests));
            canary(get(a, "/.env", PROBER));
            assertEquals("local rules stay in force", 403, get(a, "/hello", PROBER).status);
        }
        try (RuleServer rules = new RuleServer()) {
            rules.silent = true;
            try (App a = start(paired(rules.url()))) {
                until("the engine asks", () -> rules.called("silent"));
                long t0 = System.nanoTime();
                for (int i = 0; i < 50; i++) {
                    assertEquals(200, get(a, "/hello", VISITOR).status);
                }
                long ms = (System.nanoTime() - t0) / 1000000;
                assertTrue("50 requests took " + ms + " ms", ms < 2000);
                sameAnswers("rule server silent", requests, want, answers(a, requests));
            }
        }
    }

    @Test
    public void observeAndDisabledChangeNothing() throws Exception {
        List<String> requests = probes();
        requests.addAll(probes()); // the second round comes from an address that has asked for decoys
        String canary;
        try (App a = start(settings())) {
            canary = canary(get(a, "/.env", PROBER));
        }
        requests.add(Wire.get("/hello", "X-Forwarded-For", "198.51.100.20", "Authorization", "Bearer " + canary));
        requests.add(Wire.get("/hello", "X-Forwarded-For", "198.51.100.20"));
        requests.addAll(ordinary());
        List<String> want;
        try (App plain = start(null)) {
            want = answers(plain, requests);
        }
        try (App a = start(settings("REDME_SHIELD_MODE", "observe", "REDME_SHIELD_MIRAGE", "observe"))) {
            sameAnswers("observe", requests, want, answers(a, requests));
            assertTrue("it is counted", a.shield().statsJson().contains("\"observe\""));
        }
        try (App a = start(settings("REDME_SHIELD_DISABLED", "1"))) {
            sameAnswers("disabled", requests, want, answers(a, requests));
        }
    }

    @Test
    public void aDecoyThenAQuarantine() throws Exception {
        try (App a = start(settings())) {
            canary(get(a, "/.env", PROBER));
            for (String p : new String[] {"/hello", "/late", "/", "/echo"}) {
                assertEquals(p, 403, get(a, p, PROBER).status);
            }
            assertEquals("others are not", 200, get(a, "/hello", VISITOR).status);
            // known crawlers, private addresses
            for (String ip : new String[] {"66.249.66.1", "10.1.2.3", "192.168.7.7"}) {
                get(a, "/.env", ip);
                assertEquals(ip, 200, get(a, "/hello", ip).status);
            }
            assertNotEquals("a crawler gets the answer of the application", 200, get(a, "/.env", "66.249.66.1").status);
            Wire.send(a.port(), Wire.get("/.env"));
            assertEquals("loopback", 200, Wire.send(a.port(), Wire.get("/hello")).status);
        }
    }

    @Test
    public void everyFormOfAPathThatTheServerLetsThrough() throws Exception {
        List<String> requests = probes();
        List<String> want;
        try (App plain = start(null)) {
            want = answers(plain, requests);
        }
        int n = 0;
        try (App a = start(settings())) {
            for (int i = 0; i < requests.size(); i++) {
                // an address of its own for each, so that none is refused for what another did
                Wire.Reply r = Wire.send(a.port(), requests.get(i).replace(PROBER, "203.0.113." + (30 + i)));
                String what = requests.get(i).split("\r\n")[0] + " -> " + r.status;
                assertTrue(what, r.status < 500);
                if (want.get(i).startsWith("HTTP/1.1 400")) {
                    assertEquals("the server refuses it before the shield sees it: " + what, 400, r.status);
                } else if (r.status == 200) {
                    n += CANARY.matcher(r.text()).find() ? 1 : 0;
                }
            }
        }
        assertTrue(n + " decoys", n >= 8);
    }

    @Test
    public void aCanaryThatComesBack() throws Exception {
        try (App a = start(settings())) {
            String canary = canary(get(a, "/.env", PROBER));
            String[][] ways = {{"Authorization", "Bearer " + canary}, {"X-Api-Key", canary}, {"Authorization", "Basic " + java.util.Base64.getEncoder().encodeToString(("admin:" + canary).getBytes(StandardCharsets.US_ASCII))}};
            for (int i = 0; i < ways.length; i++) {
                String ip = "198.51.100." + (20 + i);
                assertEquals("before", 200, get(a, "/hello", ip).status);
                assertEquals(ways[i][0], 403, get(a, "/hello", ip, ways[i]).status);
                assertEquals("quarantined for it", 403, get(a, "/hello", ip).status);
            }
            assertTrue(a.shield().statsJson(), a.shield().statsJson().contains("\"canary\":3"));
            // a cookie can be planted in the browser of a visitor: it is reported and nothing else
            assertEquals(200, get(a, "/hello", "198.51.100.40", "Cookie", "session=" + canary).status);
            // one that was made up, and one of another installation, are ordinary wrong passwords
            String forged = canary.substring(0, canary.length() - 6) + "000000";
            assertEquals(200, get(a, "/hello", VISITOR, "Authorization", "Bearer " + forged).status);
        }
    }

    @Test
    public void theRuleServer() throws Exception {
        try (RuleServer rules = new RuleServer()) {
            try (App a = start(paired(rules.url()))) {
                until("a listed address is refused", () -> get(a, "/hello", "198.51.100.66").status == 403);
                assertEquals(200, get(a, "/hello", VISITOR).status);
                canary(get(a, "/.env", PROBER));
                until("the event is reported", () -> rules.called("POST /v1/events") && rules.calls.toString().contains(PROBER));
                assertEquals("every call was signed", "[]", rules.refused.toString());
            }
        }
        try (RuleServer rules = new RuleServer()) {
            rules.signed = false;
            try (App a = start(paired(rules.url()))) {
                until("the engine asks", () -> rules.called("GET /v1/lists"));
                Thread.sleep(500);
                assertEquals("rules without a signature are not applied", 200, get(a, "/hello", "198.51.100.66").status);
            }
        }
    }

    @Test
    public void streamsArriveAsTheyAreWritten() throws Exception {
        try (App a = start(settings())) {
            for (String p : new String[] {"/stream", "/events"}) {
                Wire.Reply r = get(a, p, VISITOR);
                assertEquals(200, r.status);
                assertTrue(p + ": first byte after " + r.firstMs + " ms, last after " + r.lastMs, r.lastMs - r.firstMs >= 300);
            }
        }
    }

    @Test
    public void manyAtOnce() throws Exception {
        try (App a = start(settings())) {
            ExecutorService pool = Executors.newFixedThreadPool(24);
            List<Future<Integer>> all = new ArrayList<Future<Integer>>();
            for (int t = 0; t < 24; t++) {
                final int n = t;
                all.add(pool.submit(new Callable<Integer>() {
                    @Override
                    public Integer call() throws Exception {
                        int wrong = 0;
                        for (int i = 0; i < 100; i++) {
                            String ip = "198.51.100." + (100 + n);
                            wrong += get(a, i % 2 == 0 ? "/hello" : "/late", ip).status == 200 ? 0 : 1;
                            String bad = "203.0.113." + (100 + n);
                            int s = get(a, "/.env", bad).status;
                            wrong += s == (i == 0 ? 200 : s) && (s == 200 || s == 403) ? 0 : 1;
                        }
                        return wrong;
                    }
                }));
            }
            for (Future<Integer> f : all) {
                assertEquals(0, (int) f.get());
            }
            pool.shutdown();
        }
    }

}
