package e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import ai.redme.shield.Shield;
import ai.redme.shield.ShieldOptions;
import ai.redme.shield.spring.ShieldCustomizer;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.ConfigurableApplicationContext;

/** Spring Boot, with the dependency and settings only. boot3 runs this same class. */
public class BootTest extends Checks {
    static App run(Class<?>[] sources, List<String> args) {
        if (!args.toString().contains("--server.port=")) {
            args.add("--server.port=0");
        }
        args.add("--server.address=127.0.0.1");
        args.add("--spring.main.banner-mode=off");
        args.add("--logging.level.root=OFF");
        final ConfigurableApplicationContext c = new SpringApplicationBuilder(sources).run(args.toArray(new String[0]));
        return new App() {
            @Override
            public int port() {
                return Integer.parseInt(c.getEnvironment().getProperty("local.server.port"));
            }

            @Override
            public Shield shield() {
                return c.getBeanProvider(Shield.class).getIfAvailable();
            }

            @Override
            public void close() {
                c.close();
            }
        };
    }

    @Override
    App start(Map<String, String> settings) {
        List<String> args = new ArrayList<String>();
        if (settings == null) {
            args.add("--redme.shield.enabled=false");
        } else {
            for (Map.Entry<String, String> e : settings.entrySet()) {
                args.add("--" + e.getKey() + "=" + e.getValue());
            }
        }
        return run(new Class<?>[] {Site.class}, args);
    }

    @Test
    public void propertiesInTheStyleOfSpring() throws Exception {
        List<String> args = new ArrayList<String>();
        Collections.addAll(args, "--redme.shield.quiet=1", "--redme.shield.mode=observe", "--redme.shield.mirage=observe", "--redme.shield.allow-ips=203.0.113.10");
        try (App a = run(new Class<?>[] {Site.class}, args)) {
            get(a, "/.env", "203.0.113.11");
            assertTrue(a.shield().statsJson(), a.shield().statsJson().contains("\"observe\""));
            assertEquals(404, get(a, "/.env", "203.0.113.11").status);
        }
    }

    // Without @Configuration: the scan of the application would find it in every test.
    static class Own {
        static Shield made;

        @Bean
        Shield mine() {
            made = new Shield(ShieldOptions.from(settings()::get));
            return made;
        }
    }

    static class Changed {
        @Bean
        ShieldCustomizer paths() {
            return o -> o.allowPaths("/.env");
        }
    }

    @Test
    public void anEngineOrSettingsFromCode() throws Exception {
        try (App a = run(new Class<?>[] {Site.class, Own.class}, new ArrayList<String>())) {
            assertSame(Own.made, a.shield());
            canary(get(a, "/.env", PROBER));
        }
        try (App a = run(new Class<?>[] {Site.class, Changed.class}, new ArrayList<String>(Collections.singletonList("--REDME_SHIELD_QUIET=1")))) {
            assertEquals("a path of the application's own", 404, get(a, "/.env", PROBER).status);
            canary(get(a, "/.git/config", PROBER));
        }
    }

    /** server.forward-headers-strategy=native: Tomcat puts the address of the visitor where the engine looks for the peer. */
    @Test
    public void whenTheServerReadsForwardedHeadersItself() throws Exception {
        for (String how : new String[] {"native", "framework"}) {
            List<String> args = new ArrayList<String>();
            for (Map.Entry<String, String> e : settings().entrySet()) {
                args.add("--" + e.getKey() + "=" + e.getValue());
            }
            args.add("--server.forward-headers-strategy=" + how);
            try (App a = run(new Class<?>[] {Site.class}, args)) {
                canary(get(a, "/.env", PROBER));
                assertEquals(how, 403, get(a, "/hello", PROBER).status);
                assertEquals(how, 403, get(a, "/hello", "192.0.2.77, " + PROBER).status);
                assertEquals(how, 200, get(a, "/hello", VISITOR).status);
                assertEquals(how, 200, get(a, "/hello", PROBER + ", " + VISITOR).status);
            }
        }
    }

    private static App with(Class<?> more, String... args) {
        List<String> l = new ArrayList<String>();
        for (Map.Entry<String, String> e : settings().entrySet()) {
            l.add("--" + e.getKey() + "=" + e.getValue());
        }
        Collections.addAll(l, args);
        l.add("--app.marker=made-up");
        return run(more == null ? new Class<?>[] {Site.class} : new Class<?>[] {Site.class, more}, l);
    }

    private static final String EXPOSED = "--management.endpoints.web.exposure.include=";

    /** The env endpoint of the actuator is a decoy, except where the application really has it. */
    @Test
    public void theActuatorOfTheApplication() throws Exception {
        int port;
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            port = s.getLocalPort();
        }
        String[][] has = {{EXPOSED + "*"}, {EXPOSED + "health, env"}, {EXPOSED.replace("=", "[0]=") + "env"}, {EXPOSED + "*", "--server.port=" + port, "--management.server.port=" + port}};
        for (String[] args : has) {
            String what = String.join(" ", args);
            java.io.PrintStream err = System.err;
            java.io.ByteArrayOutputStream said = new java.io.ByteArrayOutputStream();
            System.setErr(new java.io.PrintStream(said, true));
            try (App a = with(null, args)) {
                assertTrue(what + ": " + said, said.toString().contains("exposes /actuator/env"));
                Wire.Reply r = get(a, "/actuator/env", PROBER);
                assertTrue(what + ": " + r.head + r.text(), r.status == 200 && r.text().contains("app.marker"));
                assertEquals(what, 200, get(a, "/hello", PROBER).status);
                canary(get(a, "/.env", PROBER));
                assertEquals("the endpoint is not exempt", 403, get(a, "/actuator/env", PROBER).status);
                assertEquals(what, 403, get(a, "/hello", PROBER).status);
            } finally {
                System.setErr(err);
            }
        }
        String[][] hasNot = {{}, {EXPOSED + "health"}, {EXPOSED + "*", "--management.endpoints.web.exposure.exclude=env"}, {EXPOSED + "*", "--management.endpoints.web.base-path=/manage"},
            {EXPOSED + "*", "--management.endpoints.web.path-mapping.env=settings"}, {EXPOSED + "*", "--management.endpoint.env.enabled=false"}, {EXPOSED + "*", "--management.server.port=0"}};
        for (String[] args : hasNot) {
            String what = String.join(" ", args);
            try (App a = with(null, args)) {
                Wire.Reply r = get(a, "/actuator/env", PROBER);
                assertTrue(what + ": " + r.head + r.text(), r.status == 200 && !r.text().contains("app.marker"));
                canary(r);
                assertEquals(what, 403, get(a, "/hello", PROBER).status);
            }
        }
        try (App a = with(null, EXPOSED + "*", "--management.endpoints.web.base-path=/manage")) {
            assertTrue("elsewhere it was never a decoy", get(a, "/manage/env", VISITOR).text().contains("app.marker"));
        }
    }

    static class Failing {
        static Throwable what;

        @Bean
        ShieldCustomizer failing() {
            return o -> {
                if (what instanceof Error) {
                    throw (Error) what;
                }
                throw (RuntimeException) what;
            };
        }
    }

    /** What is wrong with the settings of the shield is not a reason for the application not to start. */
    @Test
    public void settingsThatFailSwitchTheShieldOffAndNothingElse() throws Exception {
        for (String s : new String[] {"--redme.shield.seed=${NO_SUCH_VARIABLE}", "--redme.shield.enabled=${NO_SUCH_VARIABLE}", "--REDME_SHIELD_MODE=a${NO_SUCH_VARIABLE}"}) {
            try (App a = run(new Class<?>[] {Site.class}, new ArrayList<String>(Collections.singletonList(s)))) {
                off(s, a);
            }
        }
        for (Throwable t : new Throwable[] {new IllegalStateException("made up"), new NoClassDefFoundError("made up"), new ExceptionInInitializerError("made up")}) {
            Failing.what = t;
            try (App a = with(Failing.class)) {
                off(t.toString(), a);
            }
        }
        Failing.what = new OutOfMemoryError("made up");
        try (App a = with(Failing.class)) {
            throw new AssertionError("an error of the virtual machine is not the shield's to keep");
        } catch (OutOfMemoryError e) {
            assertSame(Failing.what, e);
        } catch (RuntimeException e) {
            Throwable t = e;
            while (t.getCause() != null) {
                t = t.getCause();
            }
            assertSame(Failing.what, t);
        }
    }

    private static void off(String what, App a) throws Exception {
        assertEquals(what, 404, get(a, "/.env", PROBER).status);
        assertEquals(what, 200, get(a, "/hello", PROBER).status);
        assertEquals("nothing is looked at: " + what, 404, Wire.send(a.port(), Wire.get("/.env")).status);
    }

    /** The set-ups of the guide for a server that reads X-Forwarded-For itself. The client writes the first entry. */
    @Test
    public void theSetUpsOfTheGuideForForwardedHeaders() throws Exception {
        String cdn = "192.0.2.50";
        String[][] own = {{"--server.forward-headers-strategy=native", "--redme.shield.trust-proxy=0"}, {"--spring.main.cloud-platform=kubernetes", "--redme.shield.trust-proxy=0"}};
        for (String[] args : own) {
            try (App a = with(null, args)) {
                canary(get(a, "/.env", "9.9.9.1, " + PROBER));
                for (int i = 2; i < 6; i++) {
                    assertEquals(args[0], 403, get(a, "/hello", "9.9.9." + i + ", " + PROBER).status);
                }
                assertEquals(args[0], 200, get(a, "/hello", PROBER + ", " + VISITOR).status);
            }
        }
        // A CDN at public addresses in front of the proxy. Tomcat stops at the CDN: the engine has to be told about it, or Tomcat.
        String[][] far = {{"--server.forward-headers-strategy=native", "--redme.shield.trusted-proxies=192.0.2.0/24"},
            {"--server.forward-headers-strategy=native", "--redme.shield.trust-proxy=0", "--server.tomcat.remoteip.internal-proxies=127\\.0\\.0\\.1|192\\.0\\.2\\.\\d{1,3}"}};
        for (String[] args : far) {
            try (App a = with(null, args)) {
                canary(get(a, "/.env", "9.9.9.1, " + PROBER + ", " + cdn));
                for (int i = 2; i < 6; i++) {
                    assertEquals(args[1], 403, get(a, "/hello", "9.9.9." + i + ", " + PROBER + ", " + cdn).status);
                }
                assertEquals("others behind the same CDN: " + args[1], 200, get(a, "/hello", VISITOR + ", " + cdn).status);
            }
        }
    }

}
