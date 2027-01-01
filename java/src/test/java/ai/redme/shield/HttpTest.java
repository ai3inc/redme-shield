package ai.redme.shield;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.junit.Test;

/** Calls to the rule server: what they take from the virtual machine and what not, and answers in every form. */
public class HttpTest {
    private static final String PASS = "made-up";

    /** Answers every connection with the same bytes, on loopback, and remembers what it was asked. */
    private static final class Server implements Closeable {
        final List<String> asked = Collections.synchronizedList(new ArrayList<String>());
        private final ServerSocket socket;
        private final String answer;
        private final long pause; // between two bytes of the answer

        Server(SSLContext tls, String answer, long pause) throws IOException {
            InetAddress here = InetAddress.getByName("127.0.0.1");
            socket = tls == null ? new ServerSocket(0, 50, here) : tls.getServerSocketFactory().createServerSocket(0, 50, here);
            this.answer = answer;
            this.pause = pause;
            Shield.daemon("test-server", new Runnable() {
                @Override
                public void run() {
                    while (!socket.isClosed()) {
                        try (Socket s = socket.accept()) {
                            serve(s);
                        } catch (Exception e) {
                            continue; // a client that did not want this certificate
                        }
                    }
                }
            }).start();
        }

        private void serve(Socket s) throws Exception {
            InputStream in = s.getInputStream();
            StringBuilder b = new StringBuilder();
            while (b.indexOf("\r\n\r\n") < 0) {
                int c = in.read();
                if (c < 0) {
                    return;
                }
                b.append((char) c);
            }
            asked.add(b.toString());
            if (answer == null) {
                Thread.sleep(20000);
                return;
            }
            for (int i = 0; i < answer.length() && pause > 0; i++) {
                s.getOutputStream().write(answer.charAt(i));
                Thread.sleep(pause);
            }
            s.getOutputStream().write(B.bytes(pause > 0 ? "" : answer));
        }

        int port() {
            return socket.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static final String OK = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

    private static Http.Answer get(int port, int max) throws IOException {
        return new Http.Net().call("GET", "http://127.0.0.1:" + port + "/v1/x?a=1", null, 3000, max, "X-A", "b");
    }

    private static Http.Answer answer(String raw, int max) throws IOException {
        try (Server s = new Server(null, raw, 0)) {
            return get(s.port(), max);
        }
    }

    private static void refused(String what, String raw, int max) {
        try {
            answer(raw, max);
        } catch (IOException e) {
            return;
        }
        fail(what + " was taken for an answer");
    }

    @Test
    public void answersInEveryForm() throws Exception {
        assertEquals("ok", B.of(answer(OK, 10).body));
        assertEquals("abcde", B.of(answer("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 10).body));
        assertEquals("until the end", B.of(answer("HTTP/1.0 200 OK\r\n\r\nuntil the end", 100).body));
        assertEquals("ok", B.of(answer("HTTP/1.1 100 Continue\r\n\r\n" + OK, 10).body));
        Http.Answer a = answer("HTTP/1.1 429 Slow down\r\nretry-after: 7\r\nX-Shield-Resp-Sig: abc\r\nDate: Thu, 31 Dec 2026 00:00:00 GMT\r\nContent-Length: 1\r\n\r\nx", 10);
        assertEquals(429, a.status);
        assertEquals("7", a.retryAfter);
        assertEquals("abc", a.signature);
        assertEquals(1798675200000L, a.date);
        a = answer("HTTP/1.1 304 Not Modified\r\nContent-Length: 500\r\nDate: nonsense\r\n\r\n", 10);
        assertEquals(304, a.status);
        assertEquals(0, a.body.length);
        assertEquals(0, a.date);
        assertEquals("nowhere else is asked", 302, answer("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\n\r\n", 10).status);
        refused("an answer that ends early", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc", 10);
        refused("a piece that ends early", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc", 10);
        refused("a size that is none", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabc", 10);
        refused("two lengths", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc", 10);
        refused("another protocol", "SSH-2.0-OpenSSH_9.9\r\n\r\n", 10);
        refused("nothing", "", 10);
        refused("headers without an end", "HTTP/1.1 200 OK\r\n" + T.repeat("X-Y: " + T.repeat("z", 1000) + "\r\n", 100) + "\r\n", 10);
        for (String big : new String[] {"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n01234567890", "HTTP/1.1 200 OK\r\n\r\n01234567890", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n01234567890\r\n0\r\n\r\n"}) {
            try {
                answer(big, 10);
                fail("longer than allowed");
            } catch (Http.TooLarge e) {
                assertEquals("response too large", e.getMessage());
            }
        }
        for (String url : new String[] {"", "::::", "file:///etc/passwd", "ftp://127.0.0.1/", "http://", "http://127.0.0.1:99999/", "http://127.0.0.1/a b"}) {
            try {
                new Http.Net().call("GET", url, null, 500, 10);
                fail(url);
            } catch (IOException e) {
                assertTrue(e.getMessage(), e.getMessage().length() > 0);
            }
        }
        try (Server s = new Server(null, OK, 0)) {
            new Http.Net().call("POST", "http://127.0.0.1:" + s.port(), B.bytes("body"), 3000, 10, "X-A", "b");
            assertTrue(s.asked.toString(), s.asked.get(0).startsWith("POST / HTTP/1.1\r\nHost: 127.0.0.1:" + s.port() + "\r\n") && s.asked.get(0).contains("\r\nX-A: b\r\n") && s.asked.get(0).contains("\r\nContent-Length: 4\r\n"));
            try {
                new Http.Net().call("GET", "http://127.0.0.1:" + s.port(), null, 3000, 10, "X-A", "b\r\nX-B: c");
                fail("a header in a value");
            } catch (IOException e) {
                assertEquals(1, s.asked.size());
            }
        }
    }

    @Test
    public void oneTimeLimitForAllOfIt() throws Exception {
        try (Server s = new Server(null, "HTTP/1.1 200 OK\r\nX-Slow: " + T.repeat("z", 1000), 20)) {
            long t0 = System.nanoTime();
            try {
                new Http.Net().call("GET", "http://127.0.0.1:" + s.port() + "/", null, 500, 10);
                fail("it never ends");
            } catch (IOException e) {
                long ms = (System.nanoTime() - t0) / 1000000;
                assertTrue(ms + " ms", ms >= 400 && ms < 2000);
            }
        }
    }

    @Test
    public void closingEndsACallThatIsUnderWay() throws Exception {
        final Http.Net net = new Http.Net();
        try (final Server s = new Server(null, null, 0)) {
            final AtomicReference<Throwable> got = new AtomicReference<Throwable>();
            Thread t = Shield.daemon("test-call", new Runnable() {
                @Override
                public void run() {
                    try {
                        net.call("GET", "http://127.0.0.1:" + s.port() + "/", null, 15000, 10);
                    } catch (IOException e) {
                        got.set(e);
                    }
                }
            });
            t.start();
            for (int i = 0; i < 500 && s.asked.isEmpty(); i++) {
                Thread.sleep(10);
            }
            net.close();
            t.join(2000);
            assertFalse("the call has ended", t.isAlive());
            assertTrue(String.valueOf(got.get()), got.get() instanceof IOException);
            try {
                net.call("GET", "http://127.0.0.1:" + s.port() + "/", null, 1000, 10);
                fail("a call after the end");
            } catch (IOException e) {
                assertEquals(1, s.asked.size());
            }
        }
    }

    /** What an application sets for its own calls: a password for whoever asks, a cookie for every address. */
    @Test
    public void nothingOfTheApplicationIsSent() throws Exception {
        final AtomicInteger asked = new AtomicInteger();
        CookieHandler had = CookieHandler.getDefault();
        try (Server s = new Server(null, "HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"x\"\r\nSet-Cookie: a=b\r\nContent-Length: 0\r\n\r\n", 0)) {
            Authenticator.setDefault(new Authenticator() {
                @Override
                protected PasswordAuthentication getPasswordAuthentication() {
                    asked.incrementAndGet();
                    return new PasswordAuthentication("app-user", "app-made-up-password".toCharArray());
                }
            });
            CookieHandler.setDefault(new CookieHandler() {
                @Override
                public Map<String, List<String>> get(URI u, Map<String, List<String>> h) {
                    asked.incrementAndGet();
                    return Collections.singletonMap("Cookie", Collections.singletonList("app=made-up"));
                }

                @Override
                public void put(URI u, Map<String, List<String>> h) {
                    asked.incrementAndGet();
                }
            });
            String url = "http://127.0.0.1:" + s.port() + "/";
            assertEquals(401, new Http.Net().call("GET", url, null, 3000, 10).status);
            assertEquals(401, new Http.Net().call("POST", url, new byte[] {1}, 3000, 10).status);
            assertEquals("asked once each", 2, s.asked.size());
            assertFalse(s.asked.toString(), s.asked.toString().toLowerCase().contains("authorization") || s.asked.toString().contains("made-up"));
            assertEquals("nor is the application asked for it", 0, asked.get());
        } finally {
            Authenticator.setDefault(null);
            CookieHandler.setDefault(had);
        }
    }

    /** A key store with a new certificate for a host name, made by the tool of the running Java. */
    private static KeyStore made(Path file, String name) throws Exception {
        Process p = new ProcessBuilder(Paths.get(System.getProperty("java.home"), "bin", "keytool").toString(), "-genkeypair", "-keystore", file.toString(), "-storetype", "PKCS12", "-storepass", PASS, "-keypass", PASS,
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "2", "-alias", "a", "-dname", "CN=" + name, "-ext", "san=dns:" + name).redirectErrorStream(true).start();
        p.getOutputStream().close();
        while (p.getInputStream().read() >= 0) {
            continue;
        }
        assertEquals("keytool", 0, p.waitFor());
        KeyStore k = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            k.load(in, PASS.toCharArray());
        }
        return k;
    }

    private static SSLContext serving(KeyStore k) throws Exception {
        KeyManagerFactory f = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        f.init(k, PASS.toCharArray());
        SSLContext c = SSLContext.getInstance("TLS");
        c.init(f.getKeyManagers(), null, null);
        return c;
    }

    private static int ask(Server s) throws IOException {
        return new Http.Net().call("GET", "https://localhost:" + s.port() + "/", null, 5000, 10).status;
    }

    private static void refused(String what, Server s) {
        try {
            ask(s);
        } catch (IOException e) {
            assertEquals(what, 0, s.asked.size());
            return;
        }
        fail(what);
    }

    @Test
    public void certificatesAreCheckedWhateverTheApplicationHasSwitchedOff() throws Exception {
        Path dir = Files.createTempDirectory("http");
        Path good = dir.resolve("good.p12");
        Path other = dir.resolve("other.p12");
        SSLContext right = serving(made(good, "localhost"));
        SSLContext wrong = serving(made(other, "wrong.example"));
        SSLSocketFactory factory = HttpsURLConnection.getDefaultSSLSocketFactory();
        HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier();
        SSLContext standard = SSLContext.getDefault();
        try {
            SSLContext all = SSLContext.getInstance("TLS");
            all.init(null, new TrustManager[] {new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] c, String t) {}

                @Override
                public void checkServerTrusted(X509Certificate[] c, String t) {}

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }}, null);
            SSLContext.setDefault(all);
            HttpsURLConnection.setDefaultSSLSocketFactory(all.getSocketFactory());
            HttpsURLConnection.setDefaultHostnameVerifier(new HostnameVerifier() {
                @Override
                public boolean verify(String host, SSLSession s) {
                    return true;
                }
            });
            try (Server s = new Server(right, OK, 0)) {
                refused("a certificate nobody vouches for", s);
                System.setProperty("javax.net.ssl.trustStore", good.toString());
                System.setProperty("javax.net.ssl.trustStorePassword", PASS);
                System.setProperty("javax.net.ssl.trustStoreType", "PKCS12");
                assertEquals("one that is in the trust store of the virtual machine", 200, ask(s));
            }
            System.setProperty("javax.net.ssl.trustStore", other.toString());
            try (Server s = new Server(wrong, OK, 0)) {
                refused("a trusted certificate of another host", s);
            }
        } finally {
            SSLContext.setDefault(standard);
            HttpsURLConnection.setDefaultSSLSocketFactory(factory);
            HttpsURLConnection.setDefaultHostnameVerifier(verifier);
            for (String p : new String[] {"", "Password", "Type"}) {
                System.clearProperty("javax.net.ssl.trustStore" + p);
            }
        }
    }

    @Test
    public void theProxyOfTheVirtualMachine() throws Exception {
        ProxySelector had = ProxySelector.getDefault();
        try (final Server proxy = new Server(null, OK, 0); Server no = new Server(null, "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n", 0)) {
            final AtomicInteger port = new AtomicInteger(proxy.port());
            ProxySelector.setDefault(new ProxySelector() {
                @Override
                public List<Proxy> select(URI u) {
                    return Collections.singletonList(new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved("127.0.0.1", port.get())));
                }

                @Override
                public void connectFailed(URI u, SocketAddress a, IOException e) {}
            });
            assertEquals(200, new Http.Net().call("GET", "http://rules.example/v1/lists", null, 3000, 10).status);
            assertTrue(proxy.asked.get(0), proxy.asked.get(0).startsWith("GET http://rules.example/v1/lists HTTP/1.1\r\nHost: rules.example\r\n"));
            port.set(no.port());
            try {
                new Http.Net().call("GET", "https://rules.example/v1/lists", null, 3000, 10, "X-Shield-Key", "made-up");
                fail("a proxy that says no");
            } catch (IOException e) {
                assertEquals("the proxy answered HTTP 407", e.getMessage());
            }
            assertEquals("the proxy learns the host and nothing else", "CONNECT rules.example:443 HTTP/1.1\r\nHost: rules.example:443\r\n\r\n", no.asked.get(0));
        } finally {
            ProxySelector.setDefault(had);
        }
    }
}
