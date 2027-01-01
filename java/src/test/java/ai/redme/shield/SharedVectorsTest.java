package ai.redme.shield;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import org.junit.Test;

/** The cases in tests/*.json that every engine has to answer in the same way. */
public class SharedVectorsTest {
    private static final Map<String, Object> V = T.vectors("vectors");

    private static ShieldOptions options(Map<String, Object> c) {
        List<String> known = Arrays.asList("mode", "mirage_mode", "trust_proxy", "trust_proxy_hops", "trusted_proxies", "client_ip_header", "allow_paths", "allow_ips", "test_token", "disabled", "seed", "decoy_notice", "scanner_ua",
                "never_paths", "quarantine_scope", "block_status", "block_body", "protected_header");
        assertTrue("a setting this test does not know: " + c.keySet(), known.containsAll(c.keySet()));
        ShieldOptions o = T.options().mode(T.str(c.get("mode"))).mirageMode(T.str(c.get("mirage_mode"))).trustProxyHops(T.num(c.get("trust_proxy_hops"))).trustedProxies(T.strs(c.get("trusted_proxies")))
                .clientIpHeader(T.str(c.get("client_ip_header"))).allowPaths(T.strs(c.get("allow_paths"))).allowIps(T.strs(c.get("allow_ips"))).testToken(T.str(c.get("test_token"))).disabled(T.is(c.get("disabled")))
                .seed(T.str(c.get("seed"))).decoyNotice(T.str(c.get("decoy_notice"))).scannerUa(T.str(c.get("scanner_ua"))).neverPaths(T.str(c.get("never_paths"))).quarantineScope(T.str(c.get("quarantine_scope")))
                .block(T.num(c.get("block_status")), null, T.str(c.get("block_body")));
        if (Boolean.FALSE.equals(c.get("trust_proxy"))) {
            o.trustProxy(false);
        }
        final String header = T.str(c.get("protected_header"));
        if (!header.isEmpty()) {
            o.isProtected(new Predicate<ShieldRequest>() {
                @Override
                public boolean test(ShieldRequest r) {
                    return !r.get(header).isEmpty();
                }
            });
        }
        return o;
    }

    @Test
    public void headerShape() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(V.get("header_shape"))) {
            T.Req r = T.req("203.0.113.10", "/").heads(T.map(c.get("headers")));
            bad.eq(T.json(c.get("headers")), Headers.shape(r), c.get("want"));
        }
        bad.done(13);
    }

    @Test
    public void shapePath() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(V.get("shape_path"))) {
            bad.eq(T.str(c.get("in")), Shield.shapePath(T.str(c.get("in")), !Boolean.FALSE.equals(c.get("words"))), c.get("out"));
        }
        bad.done(22);
    }

    @Test
    public void rulesTooBroad() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(V.get("rules_too_broad"))) {
            bad.eq(c.get("kind") + ":" + c.get("value"), Rules.tooBroad(T.str(c.get("kind")), T.str(c.get("value"))), c.get("broad"));
        }
        bad.done(47);
    }

    @Test
    public void clientIp() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(V.get("client_ip"))) {
            ClientIp.Client got = new ClientIp(T.shield(options(T.map(c.get("config"))))).resolve(T.req(T.str(c.get("peer")), "/").heads(T.map(c.get("headers"))));
            bad.eq(T.str(c.get("name")), got.text() + "|" + (got.scope == null ? "" : got.scope), T.str(c.get("ip")) + "|" + T.str(c.get("scope")));
        }
        bad.done(33);
    }

    private static String basic(String v) {
        return "Basic " + Base64.getEncoder().encodeToString(v.getBytes(StandardCharsets.ISO_8859_1));
    }

    /** Puts a canary into a request the way the step says. */
    private static void carry(T.Req r, Map<String, Object> step, String tok) {
        String how = T.str(step.get("canary_in"));
        switch (how) {
            case "basic": r.head("Authorization", basic("ci:" + tok)); break;
            case "bearer_after_basic": r.head("Authorization", basic("ci:pw") + ", Bearer " + tok); break;
            case "bearer_after_basic_lines": r.head("Authorization", basic("ci:pw"), "Bearer " + tok); break;
            case "basic_after_basic": r.head("Authorization", basic("ci:pw") + ", " + basic("ci:" + tok)); break;
            case "basic_before_bearer": r.head("Authorization", basic("ci:" + tok) + ", Bearer abc"); break;
            case "cookie": r.head("Cookie", "theme=dark; session=" + tok + "; x=1"); break;
            case "header": r.head("X-Internal-Token", tok); break;
            case "query_encoded": r.query = "next=%2Fhome&key=" + tok.replaceFirst("_", "%5F"); break;
            case "referer": r.head("Referer", "https://forum.example/t?x=" + tok); break;
            case "plain_header": r.head("X-Request-Note", tok); break;
            case "path": r.path += "/" + tok + ".png"; break;
            case "bearer": case "": r.head("Authorization", "Bearer " + T.repeat("x", T.num(step.get("canary_pad"))) + " " + tok); break;
            default: fail("a place this test does not know: " + how);
        }
        int stuff = T.num(step.get("canary_stuff"));
        if (stuff > 0) { // look-alikes: the first five characters of the token and one hex digit 32 times
            List<String> fakes = new ArrayList<String>();
            for (int k = 0; k < stuff; k++) {
                fakes.add(tok.substring(0, 5) + T.repeat(Integer.toHexString(k % 16), 32));
            }
            if (T.str(step.get("canary_stuff_in")).equals("same")) {
                r.head("Authorization", "Bearer " + String.join(" ", fakes) + " " + tok);
            } else {
                r.head("X-Pad", String.join(" ", fakes));
            }
        }
        for (int k = 0; k < T.num(step.get("canary_junk")); k++) {
            r.head("X-Junk-" + k, "1");
        }
        String also = T.str(step.get("canary_also"));
        if (also.equals("plain_header")) {
            r.head("X-Request-Note", tok);
        } else if (also.equals("query")) {
            r.query = "next=" + tok;
        } else {
            assertEquals("", also);
        }
    }

    @Test
    public void scenarios() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> sc : T.maps(V.get("scenarios"))) {
            scenario(sc, bad);
        }
        bad.done(400);
        assertEquals(81, T.list(V.get("scenarios")).size());
    }

    private static void scenario(Map<String, Object> sc, T.Bad bad) {
        String name = T.str(sc.get("name"));
        Shield s = T.shield(options(T.map(sc.get("config"))));
        if (sc.get("lists") != null) {
            s.lists = Lists.read(Json.write(sc.get("lists")), false);
        }
        List<String> bodies = new ArrayList<String>();
        int i = 0;
        for (Map<String, Object> step : T.maps(sc.get("steps"))) {
            String where = name + " [" + i++ + "]";
            T.Req r = T.req(T.str(step.get("peer")), T.str(step.get("path"))).heads(T.map(step.get("headers")));
            if (step.get("query") != null) {
                r.query = T.str(step.get("query"));
            }
            List<Object> planted = T.list(step.get("planted"));
            if (planted.size() == 2) {
                carry(r, step, s.plantCanary(T.str(planted.get(0)), T.str(planted.get(1))));
            } else if (step.get("canary_from") != null) {
                carry(r, step, T.canary(bodies.get(T.num(step.get("canary_from")))));
            }
            if (step.get("canary_query_from") != null) {
                r.query = "q=" + T.repeat("x", T.num(step.get("canary_pad"))) + "&k=" + T.canary(bodies.get(T.num(step.get("canary_query_from"))));
            }
            long t0 = System.nanoTime();
            Decision d = s.disabled ? Decision.PASS : T.ask(s, r);
            double ms = (System.nanoTime() - t0) / 1e6;
            String body = T.body(d);
            bodies.add(body);
            Object got = d.code == 0 ? "pass" : Integer.toString(d.code);
            bad.eq(where, got, step.get("want") instanceof String ? step.get("want") : Integer.toString(T.num(step.get("want"))));
            if (d.code == 200) {
                bad.ok(where + ": a decoy carries a canary: " + body, T.is(step.get("no_token")) || !T.canary(body).isEmpty());
                bad.ok(where + ": a decoy is served like a static file: " + d.headers, !d.header("ETag").isEmpty() && !d.header("Last-Modified").isEmpty() && d.header("Cache-Control").equals("private, no-cache") && d.header("X-Robots-Tag").equals("noindex, nofollow"));
                bad.ok(where + ": a marker that is the same in every installation", !body.contains("rms1_") && !body.contains("83b4d270"));
            }
            if (d.code == 403) {
                bad.ok(where + ": a refusal is the stock one: " + body, (body.equals("Forbidden\n") || T.is(step.get("custom_403"))) && d.header("Cache-Control").equals("private, no-store"));
            }
            if (step.get("body_not_contains") != null) {
                bad.ok(where + " holds " + step.get("body_not_contains"), !body.contains(T.str(step.get("body_not_contains"))));
            }
            if (step.get("body_contains") != null) {
                bad.ok(where + " does not hold " + step.get("body_contains") + ": " + body, body.contains(T.str(step.get("body_contains"))));
            }
            if (sc.get("max_ms_per_step") != null) {
                bad.ok(where + " took " + ms + " ms", ms <= T.num(sc.get("max_ms_per_step")));
            }
        }
        Map<String, Object> st = s.stats();
        for (Map.Entry<String, Object> e : T.map(sc.get("stats")).entrySet()) {
            boolean min = e.getKey().endsWith("_min");
            String key = min ? e.getKey().substring(0, e.getKey().length() - 4) : e.getKey();
            Object v = key.equals("would_block") ? T.map(st.get("observe")).get(key) : st.get(key);
            bad.ok(name + ": " + e + " but " + v, v != null && (min ? T.num(v) >= T.num(e.getValue()) : T.num(v) == T.num(e.getValue())));
        }
    }

    private static Shield seeded(String mode) {
        return T.shield(T.options().seed(T.str(T.map(V.get("seeded")).get("seed"))).mode(mode));
    }

    @Test
    public void seededValuesAreTheSameBytes() {
        Map<String, Object> v = T.map(V.get("seeded"));
        assertEquals(v.get("prefix"), seeded("").canary.prefix);
        assertEquals(v.get("mint_env_203_0_113_10"), seeded("").mintCanary("203.0.113.10", "env"));
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(v.get("cases"))) {
            Decision d = T.get(seeded(""), T.str(c.get("ip")), T.str(c.get("path")));
            bad.eq(T.str(c.get("path")), B.hex(B.sha256(d.body)) + d.contentType + d.header("ETag") + d.header("Last-Modified"), T.str(c.get("body_sha256")) + c.get("content_type") + c.get("etag") + c.get("last_modified"));
        }
        bad.done(3);
    }

    @Test
    public void oneClientFindsTheSameServerBehindEveryDecoy() {
        Map<String, Object> v = T.map(V.get("seeded"));
        Map<String, Object> oc = T.map(v.get("one_client"));
        String ip = T.str(oc.get("ip"));
        Shield s = seeded("observe"); // the client is not refused after its first decoy, so it can read them all
        T.Bad bad = new T.Bad();
        for (Map<String, Object> f : T.maps(oc.get("files"))) {
            String path = T.str(f.get("path"));
            Decision d = T.get(s, ip, path);
            for (Object text : T.list(f.get("texts"))) {
                bad.ok(path + ": " + text + " is not in " + T.body(d), T.body(d).contains(T.str(text)));
            }
            bad.eq(path, B.hex(B.sha256(d.body)) + d.header("ETag") + d.header("Last-Modified"), T.str(f.get("body_sha256")) + f.get("etag") + f.get("last_modified"));
            for (Decision again : new Decision[] {T.get(s, ip, path), T.get(seeded("observe"), ip, path)}) {
                bad.ok(path + ": not the same answer twice", Arrays.equals(again.body, d.body) && again.headers.equals(d.headers));
            }
            bad.eq(path + ": size in the validator", Integer.parseInt(d.header("ETag").replaceAll("\"|-.*", ""), 16), d.body.length);
        }
        for (Object g : T.list(oc.get("same_body"))) {
            String[] group = T.strs(g);
            for (String p : group) {
                bad.eq(p + " and " + group[0], T.body(T.get(s, ip, p)), T.body(T.get(s, ip, group[0])));
            }
        }
        String[] dates = T.strs(oc.get("same_date"));
        for (String p : dates) {
            bad.eq(p + " and " + dates[0], T.get(s, ip, p).header("Last-Modified"), T.get(s, ip, dates[0]).header("Last-Modified"));
        }
        assertNotEquals(T.body(T.get(s, "198.51.100.45", "/.env")), T.body(T.get(s, ip, "/.env")));
        for (String p : new String[] {"/.env", "/wp-config.php", "/.aws/credentials"}) {
            Matcher m = T.CANARY.matcher(T.body(T.get(s, ip, p)));
            HashSet<String> seen = new HashSet<String>();
            while (m.find()) {
                bad.ok(p + ": one secret stands twice", seen.add(m.group()));
            }
        }
        bad.done(40);
    }

    @Test
    public void plantedCanaries() {
        Map<String, Object> v = T.map(V.get("seeded"));
        Shield s = seeded("");
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(v.get("planted"))) {
            String label = T.str(c.get("label"));
            String value = s.plantCanary(label, T.str(c.get("kind")));
            bad.eq(label, value, c.get("value"));
            String core = value.startsWith("sk_") ? value.substring(3) : value;
            bad.eq(label + ": recognised with its label", s.canary.scan(value, Canary.Budget.request()), core.substring(5, 17) + "t" + label);
            bad.ok(label + ": recognised", s.verifyCanary(value) && s.isDecoyCredential(value, null));
            bad.ok(label + ": of another installation", !T.shield().isDecoyCredential(value, null) || T.SEED.equals(v.get("seed")));
        }
        for (Object o : T.list(v.get("planted_refused"))) {
            String[] c = T.strs(o);
            try {
                bad.ok(c[0] + "/" + c[1] + " accepted: " + s.plantCanary(c[0], c[1]), false);
            } catch (IllegalArgumentException e) {
                bad.checked++;
            }
        }
        bad.done(20);
    }

    @Test
    public void ecs() throws Exception {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(T.vectors("ecs_vectors").get("cases"))) {
            Map<String, Object> in = T.map(c.get("event"));
            ShieldEvent e = new ShieldEvent(T.str(in.get("type")));
            for (Map.Entry<String, Object> kv : in.entrySet()) {
                if (kv.getKey().equals("count")) {
                    e.count = T.num(kv.getValue());
                } else {
                    // Event texts are ordinary Java strings for whoever reads them, except the path (see ShieldEvent.path).
                    String text = T.str(kv.getValue());
                    ShieldEvent.class.getDeclaredField(kv.getKey()).set(e, kv.getKey().equals("path") ? text : B.out(text));
                }
            }
            Map<String, Object> o = T.map(c.get("options"));
            Map<String, Object> want = T.map(c.get("expect"));
            T.map(want.get("redme_shield")).put("edition", Shield.EDITION);
            T.map(want.get("redme_shield")).put("sdk_version", Shield.SDK_VERSION);
            bad.eq(T.str(c.get("name")), T.json(Ecs.format(e, T.str(o.get("host")), T.str(o.get("service")), T.str(o.get("at")))), T.json(want));
        }
        bad.done(12);
    }

    @Test
    public void mailList() {
        Map<String, Object> v = T.vectors("mail_vectors");
        T.RuleServer rs = new T.RuleServer(T.seeded());
        rs.mail = T.str(v.get("list"));
        rs.doc.put("disposable_sha", B.hex(B.sha256(B.bytes(rs.mail))).substring(0, 20));
        assertTrue(rs.s.refreshNow());
        assertTrue(rs.s.refreshNow());
        assertEquals("the list is asked for once", 1, rs.other.size());
        assertFalse(rs.other.get(0).h.get("x-shield-sig").isEmpty());
        assertEquals(T.num(v.get("count")), rs.s.mail.size());
        T.Bad bad = new T.Bad();
        for (String a : T.strs(v.get("listed"))) {
            bad.ok(a + " is listed", rs.s.mail.has(a));
        }
        List<String> not = new ArrayList<String>(Arrays.asList(T.strs(v.get("not_listed"))));
        not.addAll(Arrays.asList("\0", "\u00ff@\u00fe", T.repeat("@", 1000000), "a@" + T.repeat("b.", 500000), "a@" + T.repeat(".", 1200)));
        for (String a : not) {
            bad.ok(B.cut(a, 60) + " is not listed", !rs.s.mail.has(a));
        }
        bad.done(28);
        assertFalse(T.shield().isDisposable("a@throwaway.example"));
        // Another list replaces it; a text that is not the named one does not.
        rs.mail = T.str(v.get("next"));
        rs.doc = T.m("version", "v3", "disposable_sha", B.hex(B.sha256(B.bytes(rs.mail))).substring(0, 20));
        rs.mail += "extra.example\n";
        rs.s.refreshNow();
        assertEquals(T.num(v.get("count")), rs.s.mail.size());
        rs.mail = T.str(v.get("next"));
        rs.s.testShiftMs += 3600000;
        rs.s.refreshNow();
        assertEquals(T.num(v.get("next_count")), rs.s.mail.size());
    }

    @Test
    public void signup() {
        Map<String, Object> v = T.vectors("signup_vectors");
        T.Bad bad = new T.Bad();
        for (Map<String, Object> sc : T.maps(v.get("scenarios"))) {
            Shield s = T.shield();
            int i = 0;
            for (Map<String, Object> st : T.maps(sc.get("steps"))) {
                s.testWall = ((Number) v.get("now")).longValue() + T.num(st.get("dt"));
                SignupRisk got = s.signupRisk(B.out(T.str(st.get("email"))), B.out(T.str(st.get("name"))), B.out(T.str(st.get("org"))), B.out(T.str(st.get("ip"))));
                Map<String, Object> want = T.map(st.get("want"));
                bad.eq(sc.get("name") + " [" + i++ + "]", got.level() + got.reasons(), T.str(want.get("level")) + Arrays.asList(T.strs(want.get("reasons"))));
            }
        }
        bad.done(100);
    }

    @Test
    public void crawlerLookup() throws Exception {
        Map<String, Object> v = T.vectors("crawler_vectors");
        Shield s = T.shield();
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(v.get("lookup"))) {
            bad.eq(T.str(c.get("ip")), s.crawlerOf(T.str(c.get("ip"))), c.get("want"));
        }
        for (Map<String, Object> c : T.maps(T.vectors("crawler_policy").get("ips"))) {
            bad.eq(T.str(c.get("ip")), s.crawlerOf(T.str(c.get("ip"))), c.get("id"));
        }
        bad.done(304);
        // The table the vectors were made from is the one in the jar.
        assertEquals(v.get("date"), T.map(s.stats().get("crawlers")).get("snapshot"));
        assertEquals(v.get("spec_sha256"), B.hex(B.sha256(B.bytes(Rules.resource("crawlers.json").trim()))));
    }

    /** An indexing crawler passes; a service that fetches what people ask for gets the decoy, and its address is never held. */
    @Test
    public void crawlersAndServicesThatFetchForPeople() throws Exception {
        Map<String, Object> v = T.vectors("crawler_vectors");
        List<String> asked = Arrays.asList(T.strs(v.get("asked")));
        assertTrue(asked.size() >= 5);
        T.Bad bad = new T.Bad();
        for (Map.Entry<String, Object> x : T.map(v.get("sample")).entrySet()) {
            String id = x.getKey();
            String ip = T.str(x.getValue());
            T.Events ev = new T.Events();
            Shield s = T.shield(T.seeded().onEvent(ev));
            boolean fetcher = asked.contains(id);
            bad.eq(id + " decoy", T.code(s, ip, "/.env"), fetcher ? 200 : 0);
            bad.eq(id + " page", T.code(s, ip, "/"), 0);
            bad.eq(id + " held", s.blockedIP(ip) || !s.quarantine.ips.isEmpty(), false);
            bad.eq(id + " reported", ev.of(fetcher ? "decoy_hit" : "crawler_pass").size(), 1);
            if (fetcher) {
                bad.eq(id + " rule", ev.of("decoy_hit").get(0).rule(), "env (" + id + ")");
            }
            s.close();
        }
        bad.done(97);
    }

    @Test
    public void crawlerHostNames() throws Exception {
        List<Map<String, Object>> hosts = T.maps(T.vectors("crawler_policy").get("hosts"));
        final Map<String, List<String>> ptr = new HashMap<String, List<String>>();
        final Map<String, List<String>> fwd = new HashMap<String, List<String>>();
        for (int i = 0; i < hosts.size(); i++) {
            String host = T.str(hosts.get(i).get("host"));
            ptr.put("198.51.100." + (100 + i), Collections.singletonList(host + "."));
            fwd.put(host, Collections.singletonList("198.51.100." + (100 + i)));
        }
        CrawlerResolver r = new CrawlerResolver() {
            private List<String> of(Map<String, List<String>> m, String k) {
                return m.containsKey(k) ? m.get(k) : Collections.<String>emptyList();
            }

            @Override
            public List<String> names(String ip) {
                return of(ptr, ip);
            }

            @Override
            public List<String> addresses(String host) {
                return of(fwd, host);
            }
        };
        T.Bad bad = new T.Bad();
        for (int i = 0; i < hosts.size(); i++) {
            Shield s = T.shield(T.seeded().crawlerDns(true).crawlerDnsResolver(r));
            bad.eq(T.str(hosts.get(i).get("host")), s.verifyCrawler("198.51.100." + (100 + i)), hosts.get(i).get("id"));
            s.close();
        }
        bad.done(27);
    }

    @Test
    public void crawlerDomains() {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(T.vectors("crawler_policy").get("domains"))) {
            String in = B.out(T.str(c.get("in")));
            T.Events ev = new T.Events();
            Map<String, Object> st = T.map(T.map(T.shield(T.seeded().allowCrawlerDomains(in).onEvent(ev)).stats().get("crawlers")).get("dns"));
            if (T.is(c.get("ok"))) {
                bad.ok(in + " " + st, T.is(st.get("enabled")) && T.list(st.get("suffixes")).contains(c.get("suffix")) && T.list(st.get("refused")).isEmpty() && ev.codes("crawler_domain_refused").isEmpty());
                continue;
            }
            bad.ok(in + ": refused names alone do not switch the lookups on " + st, !T.is(st.get("enabled")) && ev.codes("crawler_domain_refused").size() == 1);
            for (ShieldEvent e : ev.of("log")) {
                if (e.code().equals("crawler_domain_refused")) {
                    bad.ok(in + ": " + e.message(), e.message().contains(B.out(T.str(c.get("why")))) && e.message().startsWith("Configuration error in AllowCrawlerDomains: ignored \""));
                }
            }
            st = T.map(T.map(T.shield(T.seeded().crawlerDns(true).allowCrawlerDomains(in)).stats().get("crawlers")).get("dns"));
            bad.ok(in + " " + st, T.is(st.get("enabled")) && T.list(st.get("refused")).size() == 1 && T.str(T.list(st.get("refused")).get(0)).contains(B.out(T.str(c.get("why")))));
        }
        bad.done(150);
    }

    @Test
    public void policy() {
        Map<String, Object> v = T.vectors("policy_vectors");
        long now = ((Number) v.get("now")).longValue();
        T.Bad bad = new T.Bad();
        List<Map<String, Object>> cases = T.maps(v.get("policy"));
        for (Map<String, Object> c : cases) {
            String name = T.str(c.get("name"));
            Map<String, Object> doc = T.map(c.get("doc"));
            if (T.map(c.get("gen")).containsKey("pad_bytes")) {
                List<Object> pad = new ArrayList<Object>();
                for (int k = 0; k < T.num(T.map(c.get("gen")).get("pad_bytes")); k += 1000) {
                    pad.add(T.repeat("a", 1000));
                }
                T.map(doc.get("policy")).put("zz_pad", pad);
            }
            Map<String, Object> e = T.map(c.get("expect"));
            Policy.Inspection r = Policy.inspect(Json.write(doc), T.is(c.get("signed")), now, c.get("held_rev") == null ? -1 : T.num(c.get("held_rev")), c.get("enabled") == null ? null : Arrays.asList(T.strs(c.get("enabled"))));
            bad.eq(name + ": state", r.state, e.get("state"));
            if (e.get("rev") != null) {
                bad.eq(name + ": rev", r.rev, ((Number) e.get("rev")).longValue());
            }
            if (e.containsKey("plan")) {
                bad.eq(name + ": plan", r.ent == null ? null : r.ent.plan, e.get("plan"));
            }
            if (e.get("features") != null) {
                bad.eq(name + ": features", r.ent.features, T.list(e.get("features")));
            }
            if (e.get("limits") != null) {
                bad.eq(name + ": limits", T.json(r.ent.limits), T.json(e.get("limits")));
            }
            if (e.get("over") != null) {
                bad.eq(name + ": over", r.ent.over, T.list(e.get("over")));
            }
            if (e.get("refresh_s") != null) {
                bad.eq(name + ": refresh", r.ent.refreshS, T.num(e.get("refresh_s")));
            }
            List<String> want = new ArrayList<String>(Arrays.asList(T.strs(e.get("sections"))));
            Collections.sort(want);
            bad.eq(name + ": sections", new ArrayList<String>(r.sections.keySet()), want);
            bad.eq(name + ": rejected", T.json(r.rejected), T.json(new TreeMap<String, Object>(T.map(e.get("rejected")))));
        }
        bad.done(30);
        for (Object h : T.list(v.get("hosts"))) {
            String[] x = T.strs(h);
            bad.eq(x[0], Usage.registeredDomain(x[0]), x[1]);
        }
        bad.done(cases.size() * 3);
    }
}
