package ai.redme.shield;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** The command line: the shared vectors, the pairing with a stub in place of the network, and what reaches the terminal. */
public class CliTest {
    private static final String ID = "sk_demo-app_0123456789ab";
    private static final String SECRET = "shs_TESTVALUE_0123456789";

    @Rule
    public final TemporaryFolder tmp = new TemporaryFolder();

    /** A machine without a network, a browser or REDME_SHIELD_* settings, and what was done with it. */
    private static final class World extends Cli.World implements Http.Caller {
        final ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        final ByteArrayOutputStream stderr = new ByteArrayOutputStream();
        final Map<String, String> env = new HashMap<String, String>();
        final List<String> calls = new ArrayList<String>();
        final List<String> opened = new ArrayList<String>();
        final Map<String, List<Http.Answer>> answers = new LinkedHashMap<String, List<Http.Answer>>();
        long clock;
        String[] headers;

        World() {
            net = this;
            try {
                out = new PrintStream(stdout, true, "UTF-8");
                err = new PrintStream(stderr, true, "UTF-8");
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }

        @Override
        String env(String name) {
            return env.containsKey(name) ? env.get(name) : "";
        }

        @Override
        void sleep(long ms) {
            clock += ms;
        }

        @Override
        long now() {
            return clock;
        }

        @Override
        boolean browse(String address) {
            opened.add(address);
            return true;
        }

        World answer(String url, int status, String body) {
            return answer(url, status, B.bytes(body));
        }

        World answer(String url, int status, byte[] body) {
            Http.Answer a = new Http.Answer();
            a.status = status;
            a.body = body;
            if (!answers.containsKey(url)) {
                answers.put(url, new ArrayList<Http.Answer>());
            }
            answers.get(url).add(a);
            return this;
        }

        @Override
        public Http.Answer call(String method, String url, byte[] body, int timeoutMs, int maxBytes, String... headers) throws IOException {
            calls.add(method + " " + url + (body == null ? "" : " " + B.of(body)));
            this.headers = headers;
            List<Http.Answer> l = answers.get(url);
            if (l == null) {
                throw new IOException("no route");
            }
            Http.Answer a = l.size() > 1 ? l.remove(0) : l.get(0);
            if (a.body.length > maxBytes) {
                throw new Http.TooLarge();
            }
            return a;
        }

        String out() {
            return text(stdout);
        }

        String err() {
            return text(stderr);
        }

        String all() {
            return out() + err();
        }

        private static String text(ByteArrayOutputStream b) {
            try {
                return b.toString("UTF-8");
            } catch (IOException e) {
                throw new AssertionError(e);
            }
        }
    }

    private static Map<String, String> pairs(Object set) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        for (Object kv : T.list(set)) {
            m.put(T.str(T.list(kv).get(0)), T.str(T.list(kv).get(1)));
        }
        return m;
    }

    private static String read(Path p) throws IOException {
        return B.of(Files.readAllBytes(p));
    }

    private static void write(Path p, String text) throws IOException {
        Files.write(p, B.bytes(text));
    }

    private int run(World w, String... args) {
        return Cli.run(w, args, tmp.getRoot().toPath());
    }

    @Test
    public void sharedPieces() throws Exception {
        Map<String, Object> v = T.vectors("cli_vectors");
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(v.get("slug"))) {
            bad.eq("slug " + c.get("in"), Cli.slug(T.str(c.get("in"))), c.get("out"));
        }
        for (Map<String, Object> c : T.maps(v.get("base_url"))) {
            String got;
            try {
                got = Cli.origin(T.str(c.get("in")));
            } catch (Exception e) {
                got = "refused";
            }
            bad.eq("base_url " + c.get("in"), got, T.is(c.get("ok")) ? c.get("origin") : "refused");
        }
        for (Map<String, Object> c : T.maps(v.get("lock"))) {
            bad.eq("lock " + c, Cli.lock(T.str(c.get("base")), T.str(c.get("paired"))), c.get("out"));
        }
        for (Map<String, Object> c : T.maps(v.get("printable"))) {
            bad.eq("printable " + c.get("in"), Cli.printable(T.str(c.get("in")), 300), c.get("out"));
        }
        for (Map<String, Object> c : T.maps(v.get("env"))) {
            bad.eq("env " + c.get("before"), EnvFile.upsert((String) c.get("before"), pairs(c.get("set"))), c.get("after"));
        }
        for (Map<String, Object> c : T.maps(v.get("env_bytes"))) {
            bad.eq("env_bytes " + c.get("before_hex"), B.hex(B.bytes(EnvFile.upsert(B.of(B.unhex(T.str(c.get("before_hex")))), pairs(c.get("set"))))), c.get("after_hex"));
        }
        for (Map<String, Object> c : T.maps(v.get("seed"))) {
            bad.eq("seed " + c.get("before_hex"), EnvFile.hasSeed(B.of(B.unhex(T.str(c.get("before_hex"))))), c.get("present"));
        }
        bad.done(71);
    }

    @Test
    public void entry() throws Exception {
        T.Bad bad = new T.Bad();
        for (Map<String, Object> c : T.maps(T.vectors("cli_vectors").get("entry"))) {
            World w = new World();
            int code = run(w, T.strs(c.get("args")));
            String what = "entry " + T.json(c.get("args"));
            String result = T.str(c.get("result"));
            if (result.equals("refused")) {
                bad.eq(what, code, 2);
                bad.eq(what, w.out(), "");
                bad.eq(what, w.err().matches(Pattern.quote(T.str(c.get("msg"))) + " Run `[^`]* --help`\\.\\R"), true);
            } else {
                bad.eq(what, code, 0);
                bad.eq(what, w.err(), "");
                bad.eq(what, result.equals("version") ? w.out().trim() : w.out().substring(0, 16), result.equals("version") ? Shield.SDK_VERSION : "Redme Shield CLI");
            }
            bad.eq(what + " calls", w.calls.size() + w.opened.size(), 0);
            bad.eq(what + " files", tmp.getRoot().list().length, 0);
        }
        bad.done(32 * 5);
    }

    @Test
    public void offlineInitWritesASeedOnce() throws Exception {
        Path env = tmp.getRoot().toPath().resolve(".env");
        World w = new World();
        assertEquals(w.err(), 0, run(w, "init", "--offline"));
        Matcher m = Pattern.compile("\\A# Redme Shield\nREDME_SHIELD_SEED=\"([0-9a-f]{64})\"\n\\z").matcher(read(env));
        assertTrue(m.find());
        assertFalse("the seed is not printed", w.all().contains(m.group(1)));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(env)));
        assertTrue(w.calls.isEmpty() && w.opened.isEmpty());
        assertEquals("only .env was written", 1, tmp.getRoot().list().length);
        assertEquals(0, run(new World(), "init", "--offline"));
        assertTrue("a seed is never replaced", read(env).contains(m.group(1)));
        World set = new World();
        set.env.put("REDME_SHIELD_SEED", "from-the-environment-0123456789");
        Files.delete(env);
        assertEquals(0, run(set, "init", "--offline"));
        assertFalse(Files.exists(env));
    }

    private static World pairing(String approved) {
        String base = "https://redme.ai/api/shield/cli/";
        return new World()
            .answer(base + "start", 200, "{\"device_code\":\"dev-1\",\"poll_secret\":\"poll-secret-1\",\"user_code\":\"ABCD-1234\",\"authorize_url\":\"https://redme.ai/cli?c=ABCD\",\"interval\":2,\"expires_in\":600}")
            .answer(base + "poll", 200, "{\"status\":\"pending\"}").answer(base + "poll", 200, approved);
    }

    private static String approved(String more) {
        return "{\"status\":\"approved\",\"key_id\":\"" + ID + "\",\"secret\":\"" + SECRET + "\",\"url\":\"https://redme.ai\",\"brain_tier\":\"shield_pro\"" + more + "}";
    }

    @Test
    public void pairingStoresTheKeyAndPrintsNoSecret() throws Exception {
        Path env = tmp.getRoot().toPath().resolve(".env");
        write(env, "PORT=3000\n");
        Files.setPosixFilePermissions(env, PosixFilePermissions.fromString("rw-r-----"));
        World w = pairing(approved(""));
        assertEquals(w.err(), 0, run(w, "init", "--app", "demo-app"));
        String text = read(env);
        assertTrue(text, text.startsWith("PORT=3000\n\n# Redme Shield\nREDME_SHIELD_SEED=\""));
        assertTrue(text, text.contains("REDME_SHIELD_URL=\"https://redme.ai\"\nREDME_SHIELD_KEY_ID=\"" + ID + "\"\nREDME_SHIELD_SECRET=\"" + SECRET + "\"\n"));
        assertEquals("the mode is kept", "rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(env)));
        assertEquals("POST https://redme.ai/api/shield/cli/start {\"product\":\"demo-app\",\"stack\":\"java\"}", w.calls.get(0));
        assertEquals("POST https://redme.ai/api/shield/cli/poll {\"device_code\":\"dev-1\",\"poll_secret\":\"poll-secret-1\"}", w.calls.get(1));
        assertEquals(3, w.calls.size());
        assertEquals(Arrays.asList("https://redme.ai/cli?c=ABCD"), w.opened);
        for (String hidden : new String[] {SECRET, "poll-secret-1", "dev-1", text.replaceAll("(?s).*SEED=\"([0-9a-f]+)\".*", "$1")}) {
            assertFalse(hidden, w.all().contains(hidden));
        }
        assertTrue(w.out(), w.out().contains("Redme Shield Pro (live rule updates"));
    }

    @Test
    public void pairingRefusesWhatItShould() throws Exception {
        Path root = tmp.getRoot().toPath();
        String start = "https://redme.ai/api/shield/cli/start";
        // a key in another shape, a key for another address, an approval page elsewhere, a redirect, an expired session
        World odd = pairing("{\"status\":\"approved\",\"key_id\":\"" + ID + "\",\"secret\":\"x\\nEVIL=1 0123456789012345\"}");
        assertEquals(1, run(odd, "init", "--no-browser"));
        assertTrue(odd.err(), odd.err().contains("nothing was written"));
        assertFalse(read(root.resolve(".env")).contains("KEY_ID"));

        World other = pairing(approved("").replace("\"url\":\"https://redme.ai\"", "\"url\":\"https://elsewhere.example\""));
        assertEquals(0, run(other, "init", "--no-browser"));
        assertTrue(other.opened.isEmpty());
        assertTrue(read(root.resolve(".env")).contains("REDME_SHIELD_URL=\"https://redme.ai\""));

        World away = new World().answer(start, 200, "{\"device_code\":\"d\",\"poll_secret\":\"p\",\"authorize_url\":\"https://elsewhere.example/x\",\"expires_in\":4}")
            .answer("https://redme.ai/api/shield/cli/poll", 200, "{}");
        assertEquals(1, run(away, "init"));
        assertTrue(away.opened.isEmpty());
        assertTrue(away.err(), away.err().contains("Timed out"));

        World moved = new World().answer(start, 200, "{\"device_code\":\"d\",\"poll_secret\":\"p\",\"authorize_url\":\"https://redme.ai/x\"}").answer("https://redme.ai/api/shield/cli/poll", 302, "");
        assertEquals(1, run(moved, "init"));
        assertTrue(moved.err(), moved.err().contains("redirect"));

        World gone = new World().answer(start, 200, "{\"device_code\":\"d\",\"poll_secret\":\"p\",\"authorize_url\":\"https://redme.ai/x\"}").answer("https://redme.ai/api/shield/cli/poll", 410, "");
        assertEquals(1, run(gone, "init"));
        assertTrue(gone.err(), gone.err().contains("expired"));

        World http = new World();
        assertEquals(1, run(http, "init", "--url", "http://rules.example"));
        assertTrue(http.calls.isEmpty());
        World down = new World();
        assertEquals(1, run(down, "init"));
        assertTrue(down.err(), down.err().contains("Could not start CLI pairing (network error: no route)"));
    }

    @Test
    public void nothingIsIssuedWhenEnvCannotBeWritten() throws Exception {
        Path root = tmp.getRoot().toPath();
        Path real = root.resolve("real.env");
        write(real, "A=1\n");
        Files.createSymbolicLink(root.resolve(".env"), real);
        World link = pairing(approved(""));
        assertEquals(1, run(link, "init"));
        assertTrue(link.calls.isEmpty());
        assertEquals(0, run(new World(), "init", "--offline"));
        assertEquals("a link is left alone", "A=1\n", read(real));
        Files.delete(root.resolve(".env"));
        Files.createDirectory(root.resolve(".env"));
        World dir = pairing(approved(""));
        assertEquals(1, run(dir, "init"));
        assertTrue(dir.calls.isEmpty() && dir.out().contains("not a regular file"));
    }

    @Test
    public void envIsRewrittenInPlaceWhenItHasAnotherName() throws Exception {
        Path root = tmp.getRoot().toPath();
        Path env = root.resolve(".env");
        write(env, "A=1\n");
        Files.createLink(root.resolve("second"), env);
        assertEquals(0, run(new World(), "init", "--offline"));
        assertTrue(read(root.resolve("second")).startsWith("A=1\n\n# Redme Shield\nREDME_SHIELD_SEED="));
        assertEquals(2, root.toFile().list().length);
    }

    @Test
    public void proEngineIsCheckedBeforeItIsStored() throws Exception {
        Path root = tmp.getRoot().toPath();
        byte[] jar = B.random(3000);
        String at = "https://redme.ai/api/shield/pro/redme-shield-pro-9.9.9.jar";
        String file = "{\"name\":\"redme-shield-pro-9.9.9.jar\",\"url\":\"" + at + "\",\"size\":3000,\"sha256\":\"" + B.hex(B.sha256(jar)) + "\"}";
        String offer = ",\"pro_engine\":{\"version\":\"9.9.9\",\"files\":{\"java\":" + file + "}}";
        World ok = pairing(approved(offer)).answer(at, 200, jar);
        assertEquals(0, run(ok, "init"));
        assertArrayEquals(jar, Files.readAllBytes(root.resolve("redme-shield-pro/redme-shield-pro-9.9.9.jar")));
        assertTrue(ok.out(), ok.out().contains("SHA-256 checked"));

        String[][] bad = {
            {offer, "x"}, // another content
            {offer.replace("\"name\":\"", "\"name\":\"../"), null}, {offer.replace("https://redme.ai/api", "https://elsewhere.example/api"), null},
            {offer.replace(":3000", ":99999999"), null}, {offer.replace(".jar\",\"url", ".sh\",\"url"), null}, {",\"pro_engine\":[1]", null}, {",\"pro_engine\":{\"version\":\"9.9.9\"}", null},
        };
        for (String[] b : bad) {
            World w = pairing(approved(b[0].replace("redme-shield-pro-9.9.9.jar\",\"url", "other.jar\",\"url"))).answer(at, 200, b[1] == null ? jar : B.bytes(b[1]));
            assertEquals(0, run(w, "init"));
            assertTrue(b[0] + w.out(), w.out().contains("  ! ") && !w.out().contains("SHA-256 checked"));
            assertEquals(b[0], 1, root.resolve("redme-shield-pro").toFile().list().length);
        }
    }

    @Test
    public void projectsAreRecognised() throws Exception {
        Path root = tmp.getRoot().toPath();
        write(root.resolve("pom.xml"), "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>3.5.16</version></parent><artifactId>shop</artifactId></project>");
        World w = new World();
        assertEquals(0, run(w, "init", "--offline"));
        assertTrue(w.out(), w.out().contains("Java (Spring Boot 3) (app: shop)") && w.out().contains("the filter is registered by itself") && w.out().contains("pom.xml does not require the engine yet"));
        write(root.resolve("pom.xml"), "<project><artifactId>old</artifactId><dependency><groupId>ai.redme</groupId>\n<artifactId>redme-shield</artifactId>\n<version>1.0.0</version></dependency></project>");
        World x = new World();
        assertEquals(0, run(x, "init", "--offline"));
        assertTrue(x.out(), x.out().contains("Java (servlet) (app: old)") && x.out().contains("ai.redme.shield.JavaxShieldFilter"));
        World d = new World();
        run(d, "doctor", "--offline");
        assertTrue(d.out(), d.out().contains("Engine 1.0.0 (pom.xml)"));
        Files.delete(root.resolve("pom.xml"));
        write(root.resolve("build.gradle.kts"), "plugins { id(\"org.springframework.boot\") version \"2.7.18\" }\ndependencies { implementation(\"ai.redme:redme-shield:" + Shield.SDK_VERSION + "\") }");
        write(root.resolve("settings.gradle.kts"), "rootProject.name = \"bank\"\n");
        World g = new World();
        assertEquals(0, run(g, "init", "--offline"));
        assertTrue(g.out(), g.out().contains("Java (Spring Boot 2) (app: bank)") && g.out().contains("(named in build.gradle.kts"));
        World s = new World();
        assertEquals(0, run(s, "status"));
        assertTrue(s.out(), s.out().contains("Installed (named in build.gradle.kts)"));
    }

    @Test
    public void doctor() throws Exception {
        World w = new World();
        assertEquals(w.all(), 0, run(w, "doctor", "--json"));
        Map<String, Object> d = T.map(Json.parse(B.in(w.out())));
        assertEquals("java", d.get("stack"));
        assertEquals(true, d.get("ok"));
        assertTrue("nothing is called when not paired", w.calls.isEmpty());
        int self = 0;
        for (Map<String, Object> r : T.maps(d.get("checks"))) {
            self += r.get("area").equals("self-test") && r.get("level").equals("ok") ? 1 : 0;
        }
        assertEquals(4, self);

        // paired: one signed call, to the address that was set where the key was set
        World p = new World().answer("https://redme.ai/v1/lists", 200, "{\"ip\":[\"45.9.9.1\"]}").answer("https://rules.example/v1/lists", 401, "{}");
        p.env.put("REDME_SHIELD_KEY_ID", ID);
        p.env.put("REDME_SHIELD_SECRET", SECRET);
        write(tmp.getRoot().toPath().resolve(".env"), "REDME_SHIELD_URL=\"https://elsewhere.example\"\n");
        assertEquals(p.all(), 0, run(p, "doctor"));
        assertEquals(Arrays.asList("GET https://redme.ai/v1/lists"), p.calls);
        assertTrue(p.out(), p.out().contains("A key is only sent to an address that is set in the same place") && p.out().contains("no response signature"));
        assertFalse(p.all().contains(SECRET) || Arrays.toString(p.headers).contains(SECRET));
        World q = new World().answer("https://rules.example/v1/lists", 401, "{}");
        q.env.putAll(p.env);
        q.env.put("REDME_SHIELD_URL", "https://rules.example");
        assertEquals(1, run(q, "doctor"));
        assertTrue(q.out(), q.out().contains("rejected the credentials (HTTP 401)"));
        World off = new World();
        off.env.putAll(q.env);
        assertEquals(0, run(off, "doctor", "--offline"));
        assertTrue(off.calls.isEmpty());
        World hops = new World();
        hops.env.put("REDME_SHIELD_TRUST_PROXY_HOPS", "many");
        assertEquals(1, run(hops, "doctor"));
    }

    @Test
    public void selftestCrawlersAndCanary() throws Exception {
        World w = new World();
        assertEquals(w.all(), 0, run(w, "selftest"));
        assertEquals(w.out(), 5, w.out().split("\\[ ok \\]", -1).length - 1);

        World list = new World();
        assertEquals(0, run(list, "crawlers", "--json"));
        assertEquals(Crawlers.IDS.size(), T.list(T.map(Json.parse(list.out())).get("operators")).size());
        World is = new World();
        assertEquals(0, run(is, "crawlers", "check", "66.249.66.1"));
        assertTrue(is.out(), is.out().contains("known crawler \"google"));
        assertEquals(1, run(new World(), "crawlers", "check", "198.51.100.7"));
        assertEquals(1, run(new World(), "crawlers", "check"));
        assertEquals(2, run(new World(), "crawlers", "update"));

        assertEquals(1, run(new World(), "canary", "vault-1"));
        assertEquals(2, run(new World(), "canary", "not a label"));
        assertEquals(2, run(new World(), "canary", "vault-1", "--kind", "other"));
        write(tmp.getRoot().toPath().resolve(".env"), "REDME_SHIELD_SEED='" + T.SEED + "'\n");
        World c = new World();
        assertEquals(c.err(), 0, run(c, "canary", "vault-1"));
        Shield s = T.shield(T.seeded());
        assertEquals("the engine with the same seed plants the same value", s.plantCanary("vault-1", "key"), c.out().trim());
        assertFalse(c.all().contains(T.SEED));
        World e = new World();
        e.env.put("REDME_SHIELD_SEED", "another-seed-0123456789");
        assertEquals(0, run(e, "canary", "vault-1"));
        assertNotEquals(c.out(), e.out());
    }

    @Test
    public void browserCommands() {
        assertEquals("/usr/bin/open", Cli.browser("Mac OS X", "https://a", null).get(0));
        assertEquals("C:\\Windows\\System32\\rundll32.exe", Cli.browser("Windows 11", "https://a", null).get(0));
        assertEquals("xdg-open", Cli.browser("Linux", "https://a", null).get(0));
    }
}
