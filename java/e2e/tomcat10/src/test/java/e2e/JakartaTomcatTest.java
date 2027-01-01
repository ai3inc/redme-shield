// Written by java/tools/jakarta.py from JavaxTomcatTest.java. Change that file and run the script.
package e2e;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import ai.redme.shield.JakartaShieldFilter;
import ai.redme.shield.Shield;
import ai.redme.shield.ShieldOptions;
import java.io.File;
import java.lang.reflect.Method;
import java.net.URLEncoder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.apache.catalina.Context;
import org.apache.catalina.core.StandardContext;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.descriptor.web.ErrorPage;
import org.apache.tomcat.util.descriptor.web.FilterDef;
import org.apache.tomcat.util.descriptor.web.FilterMap;
import org.junit.Test;

/** Embedded Tomcat with the filter as web.xml would declare it: by its class, set through init parameters. */
public class JakartaTomcatTest extends Checks {
    private static final Logger QUIET = Logger.getLogger("org.apache");

    static App run(String path, String base, Map<String, String> settings) throws Exception {
        return run(path, base, settings, c -> {});
    }

    static App run(String path, String base, Map<String, String> settings, Consumer<Context> more) throws Exception {
        QUIET.setLevel(Level.OFF);
        Path dir = Files.createTempDirectory("e2e");
        Tomcat t = new Tomcat();
        t.setBaseDir(dir.toString());
        t.setPort(0);
        t.getConnector().setProperty("address", "127.0.0.1");
        Context c;
        if (base != null) {
            t.setAddDefaultWebXmlToWebapp(false);
            c = t.addWebapp(path, new File(base).getAbsolutePath());
        } else {
            c = t.addContext(path, dir.toString());
        }
        Tomcat.addServlet(c, "site", new JakartaSite()).setAsyncSupported(true);
        c.addServletMappingDecoded("/", "site");
        ErrorPage oops = new ErrorPage();
        oops.setErrorCode(500);
        oops.setLocation("/oops");
        c.addErrorPage(oops);
        ErrorPage far = new ErrorPage();
        far.setErrorCode(418);
        far.setLocation("/oops-forward");
        c.addErrorPage(far);
        if (settings != null) {
            FilterDef d = new FilterDef();
            d.setFilterName("redme-shield");
            d.setFilterClass(JakartaShieldFilter.class.getName());
            d.setAsyncSupported("true");
            for (Map.Entry<String, String> e : settings.entrySet()) {
                d.addInitParameter(e.getKey(), e.getValue());
            }
            c.addFilterDef(d);
            FilterMap m = new FilterMap();
            m.setFilterName("redme-shield");
            m.addURLPattern("/*");
            m.addServletName("*");
            for (DispatcherType x : JakartaShieldFilter.dispatcherTypes()) {
                m.setDispatcher(x.name());
            }
            c.addFilterMap(m);
        }
        more.accept(c);
        t.start();
        final int port = t.getConnector().getLocalPort();
        return new App() {
            @Override
            public int port() {
                return port;
            }

            @Override
            public Shield shield() {
                return JakartaShieldFilter.of(c.getServletContext());
            }

            @Override
            public void close() throws Exception {
                t.stop();
                t.destroy();
            }
        };
    }

    @Override
    App start(Map<String, String> settings) throws Exception {
        return run("", null, settings);
    }

    @Test
    public void theExampleWebXml() throws Exception {
        try (App a = run("", Paths.get("../../examples/jakarta").toString(), null)) {
            assertTrue("the filter is there", a.shield() != null);
            assertEquals("it starts in observe mode", 404, get(a, "/.env", PROBER).status);
            assertEquals(200, get(a, "/hello", PROBER).status);
            assertTrue(a.shield().statsJson(), a.shield().statsJson().contains("\"observe\""));
        }
    }

    /** The example of the guide: whom the application knows by its session. */
    @Test
    public void whoeverIsSignedInIsNotRefused() throws Exception {
        Shield s = new Shield(ShieldOptions.from(settings()::get).isProtected(r -> {
            HttpSession h = ((HttpServletRequest) r.unwrap()).getSession(false);
            return h != null && h.getAttribute("staff") != null;
        }));
        try (App a = run("", null, settings(), c -> c.findFilterDef("redme-shield").setFilter(new JakartaShieldFilter(s)))) {
            String cookie = get(a, "/login", PROBER).header("Set-Cookie").split(";")[0];
            assertEquals(404, get(a, "/.env", PROBER, "Cookie", cookie).status);
            assertEquals(200, get(a, "/hello", PROBER, "Cookie", cookie).status);
            canary(get(a, "/.env", PROBER, "Cookie", "JSESSIONID=made-up"));
            assertEquals(403, get(a, "/hello", PROBER).status);
        } finally {
            s.close();
        }
    }


    @Test
    public void nonBlockingOutput() throws Exception {
        for (Map<String, String> s : java.util.Arrays.asList(null, settings())) {
            try (App a = start(s)) {
                assertEquals(1000000, get(a, "/nonblocking", VISITOR).body.length);
            }
        }
    }

    @Test
    public void aRefusedPassword() throws Exception {
        try (App a = start(settings())) {
            String canary = canary(get(a, "/.env", PROBER));
            assertEquals("decoy=false", Wire.send(a.port(), Wire.request("POST", "/credential", "hunter2", "X-Forwarded-For", VISITOR)).text());
            assertEquals("decoy=true", Wire.send(a.port(), Wire.request("POST", "/credential", canary, "X-Forwarded-For", VISITOR)).text());
            assertEquals("whoever sent it is quarantined", 403, get(a, "/hello", VISITOR).status);
        }
    }

    @Test
    public void anApplicationWithAPathOfItsOwn() throws Exception {
        try (App a = run("/shop", null, settings())) {
            assertEquals(200, get(a, "/shop/hello", VISITOR).status);
            canary(get(a, "/shop/.env", PROBER));
            assertEquals(403, get(a, "/shop/hello", PROBER).status);
        }
    }

    @Test
    public void afterTheApplicationStoppedNoThreadIsLeft() throws Exception {
        try (RuleServer rules = new RuleServer()) {
            App a = start(paired(rules.url()));
            until("the engine asks", () -> rules.called("GET /v1/lists"));
            a.close();
            until("its threads end", () -> threads().isEmpty());
            // While a call to a rule server that does not answer is under way: a server that replaces an application looks for
            // threads that are left as soon as it has stopped it.
            rules.silent = true;
            App b = start(paired(rules.url()));
            until("the engine waits", () -> rules.called("silent"));
            long t0 = System.nanoTime();
            b.close();
            assertEquals("[]", threads().toString());
            long ms = (System.nanoTime() - t0) / 1000000;
            assertTrue("stopping took " + ms + " ms", ms < 1500);
        }
    }

    private static List<String> threads() {
        List<String> l = new ArrayList<String>();
        for (Thread t : Thread.getAllStackTraces().keySet()) {
            if (t.getName().startsWith("redme-shield") && !t.getName().equals("redme-shield-timer")) {
                l.add(t.getName());
            }
        }
        return l;
    }
}
