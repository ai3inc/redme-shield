// Written by java/tools/jakarta.py from JavaxBench.java. Change that file and run the script.
package e2e;

import java.io.BufferedInputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.junit.Test;

/**
 * What the filter adds to an ordinary request, over loopback and keep-alive. Not one of the tests: its name is not among those
 * Maven runs by itself. Run it with "mvn test -pl tomcat9 -Dtest=JakartaBench".
 *
 * <p>Two servers in one process, the same application in both, one with the filter. One client sends one request at a time
 * and goes from one server to the other in blocks of 90 (a connection each: Tomcat ends one after 100 requests), so that whatever else the machine does falls on both.
 */
public class JakartaBench {
    private static final int BLOCK = 90;
    private static final int WARM = 300;
    private static final int ROUNDS = 600;

    private static final class Line implements AutoCloseable {
        private final Socket socket = new Socket();
        private final InputStream in;
        private final byte[] request;

        Line(App a) throws Exception {
            socket.setTcpNoDelay(true);
            socket.connect(new InetSocketAddress("127.0.0.1", a.port()), 5000);
            in = new BufferedInputStream(socket.getInputStream());
            request = Wire.get("/hello", "User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
                "Accept", "text/html,application/xhtml+xml", "Accept-Language", "en", "Accept-Encoding", "gzip", "X-Forwarded-For", "198.51.100.7", "Cookie", "session=0123456789abcdef0123456789abcdef")
                .replace("Connection: close", "Connection: keep-alive").getBytes("ISO-8859-1");
        }

        /** Nanoseconds of every request of a block. */
        void block(List<Long> into) throws Exception {
            for (int i = 0; i < BLOCK; i++) {
                long t0 = System.nanoTime();
                socket.getOutputStream().write(request);
                int status = Wire.read(in, t0).status;
                into.add(System.nanoTime() - t0);
                if (status != 200) {
                    throw new IllegalStateException("status " + status);
                }
            }
        }

        @Override
        public void close() throws Exception {
            socket.close();
        }
    }

    private static double at(List<Long> l, double q) {
        return l.get((int) (l.size() * q)) / 1000.0;
    }

    @Test
    public void ordinaryRequests() throws Exception {
        try (App plain = JakartaTomcatTest.run("", null, null);
            App shield = JakartaTomcatTest.run("", null, Collections.singletonMap("REDME_SHIELD_QUIET", "1"))) {
            List<Long> without = new ArrayList<Long>();
            List<Long> with = new ArrayList<Long>();
            for (int i = 0; i < WARM + ROUNDS; i++) {
                if (i == WARM) {
                    without.clear();
                    with.clear();
                }
                for (App a : i % 2 == 0 ? Arrays.asList(plain, shield) : Arrays.asList(shield, plain)) {
                    try (Line l = new Line(a)) {
                        l.block(a == plain ? without : with);
                    }
                }
            }
            Collections.sort(without);
            Collections.sort(with);
            System.out.println("Java " + System.getProperty("java.version") + ", " + with.size() + " requests each, microseconds:");
            for (double q : new double[] {0.5, 0.9, 0.99}) {
                System.out.printf("p%-3.0f without %7.1f   with %7.1f   difference %+.1f%n", q * 100, at(without, q), at(with, q), at(with, q) - at(without, q));
            }
            System.out.println("inside the engine: " + shield.shield().stats().get("overhead"));
        }
    }
}
