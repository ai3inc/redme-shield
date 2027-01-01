package ai.redme.shield;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What the tests share. No socket is opened: requests are objects, and the rule server is an object too. */
final class T {
    static final String SEED = "unit-test-seed-0123456789abcdef";
    /** A canary is "&lt;4-character prefix&gt;_&lt;32 hex&gt;"; prefix and key derive from the seed. */
    static final Pattern CANARY = Pattern.compile("[a-z][a-z0-9]{3}_[0-9a-f]{32}");

    private T() {}

    // ---- the shared vectors: byte strings, as everything inside the engine ----

    static String file(String path) {
        try {
            return B.of(Files.readAllBytes(Paths.get(path)));
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    static Map<String, Object> vectors(String name) {
        return map(Json.parse(file("../tests/" + name + ".json")));
    }

    static Map<String, Object> map(Object v) {
        return v == null ? Collections.<String, Object>emptyMap() : Json.map(v);
    }

    static List<Object> list(Object v) {
        return v == null ? Collections.emptyList() : Json.list(v);
    }

    static List<Map<String, Object>> maps(Object v) {
        List<Map<String, Object>> out = new ArrayList<Map<String, Object>>();
        for (Object o : list(v)) {
            out.add(map(o));
        }
        return out;
    }

    static String str(Object v) {
        return v == null ? "" : (String) v;
    }

    static int num(Object v) {
        return v == null ? 0 : ((Number) v).intValue();
    }

    static boolean is(Object v) {
        return Boolean.TRUE.equals(v);
    }

    static String[] strs(Object v) {
        List<String> l = new ArrayList<String>();
        for (Object o : list(v)) {
            l.add(str(o));
        }
        return l.toArray(new String[0]);
    }

    /** Numbers compare by value, whatever class they have. */
    static String json(Object v) {
        return Json.write(sorted(v));
    }

    private static Object sorted(Object v) {
        if (v instanceof Map) {
            Map<String, Object> m = new java.util.TreeMap<String, Object>();
            for (Map.Entry<String, Object> e : map(v).entrySet()) {
                m.put(e.getKey(), sorted(e.getValue()));
            }
            return m;
        }
        if (v instanceof java.util.Collection) {
            List<Object> l = new ArrayList<Object>();
            for (Object o : (java.util.Collection<?>) v) {
                l.add(sorted(o));
            }
            return l;
        }
        return v;
    }

    /** Collects what is wrong, so that one run shows all of it. */
    static final class Bad {
        private final List<String> l = new ArrayList<String>();
        int checked;

        void eq(String what, Object got, Object want) {
            checked++;
            if (got == null ? want != null : !got.equals(want)) {
                l.add(what + ": got <" + got + "> want <" + want + ">");
            }
        }

        void ok(String what, boolean good) {
            checked++;
            if (!good) {
                l.add(what);
            }
        }

        void done(int atLeast) {
            assertTrue(l.size() + " wrong:\n" + String.join("\n", l.subList(0, Math.min(20, l.size()))), l.isEmpty());
            assertTrue("only " + checked + " checks", checked >= atLeast);
        }
    }

    // ---- a request ----

    static final class Req extends ShieldRequest {
        String method = "GET";
        String path;
        String query;
        String peer;
        final Map<String, List<String>> h = new LinkedHashMap<String, List<String>>();

        Req(String peer, String path) {
            this.peer = peer;
            this.path = path.replace("%", "%25"); // the vectors give the path as an application reads it
            head("Host", "app.example.com");
        }

        Req head(String name, String... values) {
            h.put(B.lower(name), Arrays.asList(values));
            return this;
        }

        Req heads(Map<String, Object> m) {
            for (Map.Entry<String, Object> e : m.entrySet()) {
                head(e.getKey(), str(e.getValue()));
            }
            return this;
        }

        @Override
        public String method() {
            return method;
        }

        @Override
        public String rawPath() {
            return path;
        }

        @Override
        public String rawQuery() {
            return query;
        }

        @Override
        public String remoteAddr() {
            return peer;
        }

        @Override
        public String header(String name) {
            List<String> l = h.get(B.lower(name));
            return l == null ? null : l.get(0);
        }

        @Override
        public List<String> headers(String name) {
            List<String> l = h.get(B.lower(name));
            return l == null ? Collections.<String>emptyList() : l;
        }

        @Override
        public List<String> headerNames() {
            return new ArrayList<String>(h.keySet());
        }

    }

    static Req req(String peer, String path) {
        return new Req(peer, path);
    }

    /** The answer to a request, in front of an application that answers `app`; code 0 when the application was asked. */
    static Decision ask(Shield s, ShieldRequest r, int app) {
        Shield.Handled h = s.handle(r);
        if (h.decision.code == 0) {
            s.answered(h, r, app);
        }
        return h.decision;
    }

    static Decision ask(Shield s, ShieldRequest r) {
        return ask(s, r, 200);
    }

    static Decision get(Shield s, String peer, String path) {
        return ask(s, req(peer, path));
    }

    static int code(Shield s, String peer, String path, String... headers) {
        Req r = req(peer, path);
        for (int i = 0; i < headers.length; i += 2) {
            r.head(headers[i], headers[i + 1]);
        }
        return ask(s, r).code;
    }

    /** A number out of stats(), by its way: "quarantine.ips". */
    static double stat(Shield s, String way) {
        Object v = s.stats();
        for (String k : way.split("\\.")) {
            v = map(v).get(k);
        }
        return ((Number) v).doubleValue();
    }

    static String body(Decision d) {
        return B.of(d.body);
    }

    static String canary(String text) {
        Matcher m = CANARY.matcher(text);
        return m.find() ? m.group() : "";
    }

    /** No network, no threads. */
    static final Http.Caller NONE = new Http.Caller() {
        @Override
        public Http.Answer call(String method, String url, byte[] body, int timeoutMs, int maxBytes, String... headers) throws IOException {
            throw new IOException("no network in tests");
        }
    };

    /** Only what the test sets, whatever the environment of the machine says; nothing is written to the console. */
    static ShieldOptions options() {
        return ShieldOptions.from(new java.util.function.Function<String, String>() {
            @Override
            public String apply(String name) {
                return name.equals("REDME_SHIELD_QUIET") ? "1" : null;
            }
        });
    }

    static ShieldOptions seeded() {
        return options().seed(SEED);
    }

    static Shield shield(ShieldOptions o) {
        return new Shield(o, NONE);
    }

    static Shield shield() {
        return shield(seeded());
    }

    static final class Events implements Consumer<ShieldEvent> {
        final List<ShieldEvent> all = Collections.synchronizedList(new ArrayList<ShieldEvent>());

        @Override
        public void accept(ShieldEvent e) {
            all.add(e);
        }

        List<ShieldEvent> of(String type) {
            List<ShieldEvent> out = new ArrayList<ShieldEvent>();
            for (ShieldEvent e : new ArrayList<ShieldEvent>(all)) {
                if (e.type().equals(type)) {
                    out.add(e);
                }
            }
            return out;
        }

        List<String> codes(String prefix) {
            List<String> out = new ArrayList<String>();
            for (ShieldEvent e : of("log")) {
                if (e.code().startsWith(prefix)) {
                    out.add(e.code());
                }
            }
            return out;
        }
    }

    /** A rule server that is an object. It signs its answers with a made-up pairing secret. */
    static final class RuleServer implements Http.Caller {
        static final String SECRET = "shs_test";

        static final class Call {
            String method;
            String path;
            String body;
            final Map<String, String> h = new LinkedHashMap<String, String>();
        }

        Shield s;
        final Events events = new Events();
        Map<String, Object> doc = new LinkedHashMap<String, Object>();
        String raw; // instead of doc
        boolean sign = true;
        boolean down;
        int status = 200;
        String retryAfter = "";
        long date;
        boolean notModified;
        boolean wrong; // a signature that does not fit
        String mail;
        final List<Call> lists = new ArrayList<Call>();
        final List<Call> other = new ArrayList<Call>();

        RuleServer(ShieldOptions o) {
            doc.put("version", "v1");
            s = new Shield(o.credentials("sk_test_000000000000", SECRET).onEvent(events), this);
        }

        @Override
        public synchronized Http.Answer call(String method, String url, byte[] body, int timeoutMs, int maxBytes, String... headers) throws IOException {
            if (down) {
                throw new IOException("down");
            }
            Call c = new Call();
            c.method = method;
            c.path = url.replaceFirst("^https?://[^/]+", "");
            c.body = body == null ? "" : B.of(body);
            for (int i = 0; i < headers.length; i += 2) {
                c.h.put(B.lower(headers[i]), headers[i + 1]);
            }
            Http.Answer a = new Http.Answer();
            if (!c.path.equals("/v1/lists")) {
                other.add(c);
                a.status = 200;
                a.body = B.bytes(c.path.equals(MailList.PATH) && mail != null ? mail : "{\"ok\":true}");
                return a;
            }
            lists.add(c);
            a.status = notModified ? 304 : status;
            a.retryAfter = retryAfter;
            a.date = date;
            a.body = a.status == 304 ? new byte[0] : B.bytes(raw != null ? raw : Json.write(doc));
            if (sign) {
                a.signature = Cloud.signAnswer(B.bytes(SECRET), wrong ? "x" : c.h.get("x-shield-nonce"), a.status, a.body);
            }
            return a;
        }
    }

    static void same(Object got, Object want) {
        assertEquals(json(want), json(got));
    }

    static Map<String, Object> m(Object... kv) {
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        for (int i = 0; i < kv.length; i += 2) {
            out.put((String) kv[i], kv[i + 1]);
        }
        return out;
    }

    static String repeat(String s, int n) {
        StringBuilder b = new StringBuilder(s.length() * n);
        for (int i = 0; i < n; i++) {
            b.append(s);
        }
        return b.toString();
    }
}
