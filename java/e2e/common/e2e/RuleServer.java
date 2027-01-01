package e2e;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * A rule server on loopback, written from the description in SECURITY.md and not with the code of the engine: it checks the
 * signature of every call and signs its answers.
 */
final class RuleServer implements Closeable {
    static final String ID = "sk_e2e_0123456789ab";
    static final String SECRET = "e2e-made-up-pairing-secret";

    volatile String lists = "{\"version\":\"1\",\"ip\":[\"198.51.100.66\"]}";
    volatile boolean silent; // takes the connection and never answers
    volatile boolean signed = true;
    final List<String> calls = Collections.synchronizedList(new ArrayList<String>());
    final List<String> refused = Collections.synchronizedList(new ArrayList<String>());
    private final ServerSocket socket;

    RuleServer() throws IOException {
        socket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(this::accept, "e2e-rule-server");
        t.setDaemon(true);
        t.start();
    }

    String url() {
        return "http://127.0.0.1:" + socket.getLocalPort();
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }

    private void accept() {
        while (true) {
            try {
                Socket s = socket.accept();
                Thread t = new Thread(() -> serve(s), "e2e-rule-server-call");
                t.setDaemon(true);
                t.start();
            } catch (IOException e) {
                return;
            }
        }
    }

    private static String hex(byte[] b) {
        StringBuilder s = new StringBuilder();
        for (byte x : b) {
            s.append(String.format("%02x", x));
        }
        return s.toString();
    }

    private static String sha(byte[] b) throws GeneralSecurityException {
        return hex(MessageDigest.getInstance("SHA-256").digest(b));
    }

    private static String mac(String text) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(SECRET.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return hex(m.doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }

    private void serve(Socket s) {
        try (Socket c = s) {
            DataInputStream in = new DataInputStream(c.getInputStream());
            StringBuilder head = new StringBuilder();
            while (head.indexOf("\r\n\r\n") < 0) {
                int b = in.read();
                if (b < 0) {
                    return;
                }
                head.append((char) b);
            }
            if (silent) {
                calls.add("silent");
                Thread.sleep(20000);
                return;
            }
            String[] lines = head.toString().split("\r\n");
            String[] first = lines[0].split(" ");
            Map<String, String> h = new HashMap<String, String>();
            for (int i = 1; i < lines.length; i++) {
                int colon = lines[i].indexOf(':');
                if (colon > 0) {
                    h.put(lines[i].substring(0, colon).toLowerCase(), lines[i].substring(colon + 1).trim());
                }
            }
            byte[] body = new byte[h.containsKey("content-length") ? Integer.parseInt(h.get("content-length")) : 0];
            in.readFully(body);
            String nonce = h.get("x-shield-nonce");
            boolean good = ID.equals(h.get("x-shield-key"))
                && mac(h.get("x-shield-ts") + "\n" + nonce + "\n" + first[0] + "\n" + first[1] + "\n" + sha(body)).equals(h.get("x-shield-sig"));
            (good ? calls : refused).add(first[0] + " " + first[1] + " " + new String(body, StandardCharsets.UTF_8));
            byte[] out = (first[1].equals("/v1/lists") ? lists : "{\"ok\":true}").getBytes(StandardCharsets.UTF_8);
            String sig = mac("resp\n" + nonce + "\n200\n" + sha(out));
            OutputStream o = c.getOutputStream();
            o.write(("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + out.length + "\r\n" + (signed ? "X-Shield-Resp-Sig: " + sig + "\r\n" : "") + "Connection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            o.write(out);
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            refused.add(e.toString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    boolean called(String start) {
        synchronized (calls) {
            for (String c : calls) {
                if (c.startsWith(start)) {
                    return true;
                }
            }
        }
        return false;
    }
}
