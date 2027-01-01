package e2e;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/** A client that sends exactly the bytes it is given: libraries repair a path or a header on the way, an attacker does not. */
final class Wire {
    private Wire() {}

    static final class Reply {
        int status;
        String head = "";
        byte[] body = new byte[0];
        long firstMs; // from the request to the first byte of the body
        long lastMs;

        String text() {
            return new String(body, StandardCharsets.ISO_8859_1);
        }

        String header(String name) {
            for (String l : head.split("\r\n")) {
                if (l.toLowerCase().startsWith(name.toLowerCase() + ":")) {
                    return l.substring(name.length() + 1).trim();
                }
            }
            return "";
        }

        /** Everything a client gets, without what changes from one second to the next. */
        String same() {
            return head.replaceAll("\r\n(?i:date): [^\r]*", "") + "\r\n\r\n" + text().replaceAll("\"timestamp\":\"[^\"]*\"", "");
        }
    }

    static String get(String path, String... headers) {
        return request("GET", path, null, headers);
    }

    static String request(String method, String path, String body, String... headers) {
        StringBuilder b = new StringBuilder(method + " " + path + " HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n");
        for (int i = 0; i < headers.length; i += 2) {
            b.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
        }
        if (body != null) {
            b.append("Content-Length: ").append(body.length()).append("\r\n");
        }
        return b + "\r\n" + (body == null ? "" : body);
    }

    static Reply send(int port, String raw) throws IOException {
        long t0 = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 5000);
            s.setSoTimeout(30000);
            s.getOutputStream().write(raw.getBytes(StandardCharsets.ISO_8859_1));
            Reply r = read(s.getInputStream(), t0);
            r.lastMs = (System.nanoTime() - t0) / 1000000;
            return r;
        }
    }

    private static String line(InputStream in) throws IOException {
        StringBuilder b = new StringBuilder();
        for (int c = in.read(); c >= 0; c = in.read()) {
            if (c == '\n') {
                break;
            }
            if (c != '\r') {
                b.append((char) c);
            }
        }
        return b.toString();
    }

    static Reply read(InputStream in, long t0) throws IOException {
        Reply r = new Reply();
        String first = line(in);
        if (first.length() < 12) {
            return r;
        }
        r.status = Integer.parseInt(first.substring(9, 12));
        StringBuilder head = new StringBuilder(first);
        for (String l = line(in); !l.isEmpty(); l = line(in)) {
            head.append("\r\n").append(l);
        }
        r.head = head.toString();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean chunked = r.header("Transfer-Encoding").equalsIgnoreCase("chunked");
        long left = r.header("Content-Length").isEmpty() ? Long.MAX_VALUE : Long.parseLong(r.header("Content-Length"));
        byte[] buf = new byte[65536];
        while (true) {
            if (chunked) {
                String size = line(in);
                left = size.isEmpty() ? 0 : Long.parseLong(size, 16);
                if (left == 0) {
                    break;
                }
            }
            while (left > 0) {
                int n = in.read(buf, 0, (int) Math.min(left, buf.length));
                if (n < 0) {
                    break;
                }
                if (out.size() == 0) {
                    r.firstMs = (System.nanoTime() - t0) / 1000000;
                }
                out.write(buf, 0, n);
                left -= n;
            }
            if (!chunked) {
                break;
            }
            line(in);
        }
        r.body = out.toByteArray();
        return r;
    }
}
