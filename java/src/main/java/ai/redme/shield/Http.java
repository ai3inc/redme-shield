package ai.redme.shield;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MalformedURLException;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.NoSuchAlgorithmException;
import java.time.DateTimeException;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManagerFactory;

/**
 * One HTTP call to an address the operator configured: no redirects, one time limit for all of it, a size limit.
 *
 * <p>It does not use HttpURLConnection. That class takes what the application has set for its own calls in the whole virtual
 * machine: a socket factory that trusts everybody, a host name check that says yes, a password dialogue, a cookie store. Some
 * of these cannot be switched off for one connection. Here a certificate is checked against the trust store of the virtual
 * machine (javax.net.ssl.trustStore is honoured) and must name the host, and nothing of the application is sent. The proxy
 * settings of the virtual machine are followed. A proxy that asks for a password is not supported.
 */
final class Http {
    private Http() {}

    private static final int MAX_HEAD = 65536;

    static final class Answer {
        int status;
        byte[] body = new byte[0];
        long date; // the Date header in milliseconds, 0 when there is none
        String signature = "";
        String otherSignature = "";
        String retryAfter = "";
    }

    /** Who makes a call; the tests put their own in place of the network. */
    interface Caller {
        /** headers: name, value, name, value ... Header values and the body of the answer are bytes. */
        Answer call(String method, String url, byte[] body, int timeoutMs, int maxBytes, String... headers) throws IOException;
    }

    /** The answer is longer than allowed. */
    static final class TooLarge extends IOException {
        private static final long serialVersionUID = 1L;

        TooLarge() {
            super("response too large");
        }
    }

    /** The network. close() ends the calls that are under way, and there are none after it. */
    static final class Net implements Caller {
        private final Set<Socket> open = new HashSet<Socket>(); // guarded by itself, as is closed
        private boolean closed;
        private volatile SSLSocketFactory tls;

        @Override
        public Answer call(String method, String url, byte[] body, int timeoutMs, int maxBytes, String... headers) throws IOException {
            long end = System.nanoTime() + timeoutMs * 1000000L;
            try {
                return ask(method, new URL(url), body, end, maxBytes, headers);
            } catch (MalformedURLException e) {
                throw new IOException("not an address");
            } catch (RuntimeException e) {
                throw new IOException("the request could not be made");
            }
        }

        void close() {
            List<Socket> all;
            synchronized (open) {
                closed = true;
                all = new ArrayList<Socket>(open);
            }
            for (Socket s : all) {
                drop(s);
            }
        }

        private Socket socket(Proxy way) throws IOException {
            Socket s = new Socket(way);
            synchronized (open) {
                if (!closed) {
                    open.add(s);
                    return s;
                }
            }
            s.close();
            throw new IOException("closed");
        }

        private void drop(Socket s) {
            synchronized (open) {
                open.remove(s);
            }
            try {
                s.close();
            } catch (IOException e) {
                return; // it is gone either way
            }
        }

        private Answer ask(String method, URL u, byte[] body, long end, int max, String[] headers) throws IOException {
            boolean secure = u.getProtocol().equals("https");
            if (!secure && !u.getProtocol().equals("http")) {
                throw new IOException("http and https only");
            }
            String host = u.getHost();
            int port = u.getPort() < 0 ? u.getDefaultPort() : u.getPort();
            String target = u.getFile().isEmpty() ? "/" : u.getFile().startsWith("/") ? u.getFile() : "/" + u.getFile();
            String name = u.getPort() < 0 || u.getPort() == u.getDefaultPort() ? host : host + ":" + port;
            if (host.isEmpty() || port < 1 || port > 65535 || !plain(host) || !plain(target)) {
                throw new IOException("not an address");
            }
            IOException last = null;
            for (Proxy way : ways(u)) {
                boolean http = way.type() == Proxy.Type.HTTP;
                Socket s;
                try {
                    s = http ? connect(Proxy.NO_PROXY, (InetSocketAddress) way.address(), end) : connect(way, InetSocketAddress.createUnresolved(bare(host), port), end);
                } catch (IOException e) {
                    last = e; // the next way, if there is one
                    continue;
                }
                try {
                    Socket t = s;
                    if (secure) {
                        if (http) {
                            tunnel(s, host + ":" + port, end);
                        }
                        t = encrypt(s, bare(host), port, end);
                    }
                    send(t, method, http && !secure ? "http://" + name + target : target, name, body, headers);
                    return read(new BufferedInputStream(new Timed(t, end), 8192), max);
                } finally {
                    drop(s);
                }
            }
            throw last == null ? new IOException("no way to the address") : last;
        }

        /** What the virtual machine says about proxies for this address (https.proxyHost, http.nonProxyHosts ...). */
        private static List<Proxy> ways(URL u) {
            ProxySelector p = ProxySelector.getDefault();
            try {
                List<Proxy> l = p == null ? null : p.select(u.toURI());
                return l == null || l.isEmpty() ? Collections.singletonList(Proxy.NO_PROXY) : l;
            } catch (URISyntaxException e) {
                return Collections.singletonList(Proxy.NO_PROXY);
            }
        }

        private Socket connect(Proxy way, InetSocketAddress to, long end) throws IOException {
            List<InetSocketAddress> all = new ArrayList<InetSocketAddress>();
            if (way.type() == Proxy.Type.SOCKS) {
                all.add(to); // the proxy looks the name up
            } else {
                for (InetAddress a : InetAddress.getAllByName(to.getHostString())) {
                    if (all.size() < 4) {
                        all.add(new InetSocketAddress(a, to.getPort()));
                    }
                }
            }
            IOException last = new UnknownHostException(to.getHostString());
            for (int i = 0; i < all.size(); i++) {
                Socket s = socket(way);
                boolean done = false;
                try {
                    s.connect(all.get(i), Math.max(1, left(end) / (all.size() - i)));
                    s.setTcpNoDelay(true);
                    done = true;
                    return s;
                } catch (IOException e) {
                    last = e;
                } finally {
                    if (!done) {
                        drop(s);
                    }
                }
            }
            throw last;
        }

        private static void tunnel(Socket s, String to, long end) throws IOException {
            s.getOutputStream().write(B.bytes("CONNECT " + to + " HTTP/1.1\r\nHost: " + to + "\r\n\r\n"));
            Map<String, String> head = new HashMap<String, String>();
            // Read byte by byte from the socket: what follows the head belongs to the encrypted connection.
            int status = head(new Timed(s, end), head);
            if (status < 200 || status > 299) {
                throw new IOException("the proxy answered HTTP " + status);
            }
        }

        private Socket encrypt(Socket s, String host, int port, long end) throws IOException {
            SSLSocket t = (SSLSocket) trust().createSocket(s, host, port, true);
            SSLParameters p = t.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("HTTPS"); // the certificate must be one of this host
            t.setSSLParameters(p);
            t.setSoTimeout(left(end));
            t.startHandshake();
            return t;
        }

        /** Trusts whom the virtual machine trusts, not whom the application has told its own connections to trust. */
        private SSLSocketFactory trust() throws IOException {
            SSLSocketFactory f = tls;
            if (f == null) {
                try {
                    TrustManagerFactory m;
                    try {
                        m = TrustManagerFactory.getInstance("PKIX");
                    } catch (NoSuchAlgorithmException e) {
                        m = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                    }
                    m.init((KeyStore) null);
                    SSLContext c = SSLContext.getInstance("TLS");
                    c.init(null, m.getTrustManagers(), null);
                    f = c.getSocketFactory();
                } catch (GeneralSecurityException e) {
                    throw new IOException("the trust store of the virtual machine could not be read");
                }
                tls = f;
            }
            return f;
        }
    }

    /** Reads until the time of the whole call is over, however slowly the bytes arrive. */
    private static final class Timed extends InputStream {
        private final Socket s;
        private final InputStream in;
        private final long end;

        Timed(Socket s, long end) throws IOException {
            this.s = s;
            this.end = end;
            in = s.getInputStream();
        }

        @Override
        public int read() throws IOException {
            s.setSoTimeout(left(end));
            return in.read();
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            s.setSoTimeout(left(end));
            return in.read(b, off, len);
        }
    }

    private static int left(long end) throws IOException {
        long ms = (end - System.nanoTime()) / 1000000;
        if (ms <= 0) {
            throw new SocketTimeoutException("timeout");
        }
        return (int) ms;
    }

    /** An IPv6 address without its brackets. */
    private static String bare(String host) {
        return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
    }

    private static boolean plain(String v) {
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) <= ' ' || v.charAt(i) >= 0x7f) {
                return false;
            }
        }
        return true;
    }

    private static void send(Socket s, String method, String target, String host, byte[] body, String[] headers) throws IOException {
        StringBuilder b = new StringBuilder(512);
        b.append(method).append(' ').append(target).append(" HTTP/1.1\r\nHost: ").append(host).append("\r\nConnection: close\r\n");
        boolean accept = false;
        for (int i = 0; i + 1 < headers.length; i += 2) {
            for (int k = 0; k < headers[i + 1].length(); k++) {
                char c = headers[i + 1].charAt(k);
                if (c < ' ' && c != '\t' || c == 0x7f) {
                    throw new IOException("a value that cannot be sent in a header");
                }
            }
            accept |= headers[i].equalsIgnoreCase("Accept");
            b.append(headers[i]).append(": ").append(headers[i + 1]).append("\r\n");
        }
        b.append(accept ? "" : "Accept: */*\r\n");
        if (body != null) {
            b.append("Content-Length: ").append(body.length).append("\r\n");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(B.bytes(b.append("\r\n").toString()));
        if (body != null) {
            out.write(body);
        }
        s.getOutputStream().write(out.toByteArray());
        s.getOutputStream().flush();
    }

    private static String line(InputStream in, int max) throws IOException {
        StringBuilder b = new StringBuilder();
        for (int c = in.read(); c != '\n'; c = in.read()) {
            if (c < 0 || b.length() >= max) {
                throw new IOException("not an HTTP answer");
            }
            b.append((char) c);
        }
        int n = b.length();
        return n > 0 && b.charAt(n - 1) == '\r' ? b.substring(0, n - 1) : b.toString();
    }

    /** Reads a status line and the headers after it. Of a header that comes twice the last one counts. */
    private static int head(InputStream in, Map<String, String> into) throws IOException {
        String first = line(in, 4096);
        int status = 0;
        for (int i = 9; i < 12 && first.length() >= 12 && first.startsWith("HTTP/1."); i++) {
            int d = first.charAt(i) - '0';
            status = d < 0 || d > 9 ? -1000 : status * 10 + d;
        }
        if (status < 100) {
            throw new IOException("not an HTTP answer");
        }
        int room = MAX_HEAD;
        for (String l = line(in, room); !l.isEmpty(); l = line(in, room)) {
            room = Math.max(0, room - l.length() - 2);
            int colon = l.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = B.lower(l.substring(0, colon));
            String value = B.trim(l.substring(colon + 1));
            String had = into.put(name, value);
            if (had != null && name.equals("content-length") && !had.equals(value)) {
                throw new IOException("an answer with two lengths");
            }
        }
        return status;
    }

    private static String or(String v) {
        return v == null ? "" : v;
    }

    private static Answer read(InputStream in, int max) throws IOException {
        Answer a = new Answer();
        Map<String, String> h = new HashMap<String, String>();
        a.status = head(in, h);
        for (int i = 0; a.status < 200; i++) { // "100 Continue" and the like come before the answer
            if (i >= 8 || a.status == 101) {
                throw new IOException("not an HTTP answer");
            }
            h.clear();
            a.status = head(in, h);
        }
        a.signature = or(h.get("x-shield-resp-sig"));
        a.otherSignature = or(h.get("x-shield-sig"));
        a.retryAfter = or(h.get("retry-after"));
        try {
            a.date = ZonedDateTime.parse(or(h.get("date")), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
        } catch (DateTimeException e) {
            a.date = 0;
        }
        if (a.status == 204 || a.status == 304) {
            return a;
        }
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        String coding = B.lower(or(h.get("transfer-encoding")));
        if (coding.equals("chunked")) {
            for (long n = size(line(in, 1024)); n > 0; n = size(line(in, 1024))) {
                take(in, b, n, max);
                if (!line(in, 2).isEmpty()) {
                    throw new IOException("not an HTTP answer");
                }
            }
        } else if (!coding.isEmpty()) {
            throw new IOException("an answer in a form nobody asked for");
        } else if (h.containsKey("content-length")) {
            take(in, b, number(h.get("content-length"), 10), max);
        } else {
            take(in, b, -1, max);
        }
        a.body = b.toByteArray();
        return a;
    }

    private static long size(String line) throws IOException {
        int end = line.indexOf(';');
        return number(B.trim(end < 0 ? line : line.substring(0, end)), 16);
    }

    private static long number(String v, int radix) throws IOException {
        for (int i = 0; i < v.length(); i++) {
            if (Character.digit(v.charAt(i), radix) < 0) {
                throw new IOException("not an HTTP answer");
            }
        }
        if (v.isEmpty() || v.length() > 15) {
            throw new IOException("not an HTTP answer");
        }
        return Long.parseLong(v, radix);
    }

    /** Copies n bytes, all of them or none count; n below 0: until the end. */
    private static void take(InputStream in, ByteArrayOutputStream b, long n, int max) throws IOException {
        if (n > max - b.size()) {
            throw new TooLarge();
        }
        byte[] buf = new byte[16384];
        for (long left = n; left != 0; ) {
            int got = in.read(buf, 0, n < 0 ? buf.length : (int) Math.min(left, buf.length));
            if (got < 0) {
                if (n < 0) {
                    return;
                }
                throw new IOException("the answer ended early");
            }
            b.write(buf, 0, got);
            if (b.size() > max) {
                throw new TooLarge();
            }
            left -= n < 0 ? 0 : got;
        }
    }
}
