package ai.redme.shield;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/** The proxy trust boundary: which address the rules apply to, and what a forwarded address may do. */
final class ClientIp {
    private static final int MAX_XFF = 1024;
    private static final String[] CDN_MARKERS = Rules.words("cdnMarkerHeaders");

    /** The address rules apply to and, when it may be a shared intermediary, the forwarded client behind it. */
    static final class Client {
        /** null when the peer address could not be read. */
        final Ip ip;
        /** Not null: an undeclared proxy or CDN. A quarantine then covers only that forwarded client. */
        final Ip scope;

        Client(Ip ip, Ip scope) {
            this.ip = ip;
            this.scope = scope;
        }

        String text() {
            return ip == null ? "" : ip.toString();
        }
    }

    private final Shield s;
    private final AtomicLong single = new AtomicLong();
    private volatile boolean chain;
    private volatile boolean cdn;
    private volatile boolean done;
    private volatile long firstAt = -1;
    private volatile int distinctN;
    private final Set<Ip> distinct = new HashSet<Ip>(); // guarded by itself
    private final Map<Ip, Set<Ip>> proxySeen = new HashMap<Ip, Set<Ip>>(); // guarded by itself

    ClientIp(Shield s) {
        this.s = s;
    }

    /** Takes the entries of a comma-separated list from its right end. */
    private static final class Right {
        private String rest;

        Right(String rest) {
            this.rest = rest;
        }

        boolean more() {
            return !rest.isEmpty();
        }

        Ip next() {
            int i = rest.lastIndexOf(',');
            Ip a = Ip.parse(rest.substring(i + 1));
            rest = i < 0 ? "" : rest.substring(0, i);
            return a;
        }
    }

    /**
     * The address of the header the operator named. When it holds several values (a second header line, or a proxy that
     * appends), the last one is the one the nearest proxy wrote; anything before it came with the request.
     */
    private Ip fromHeader(ShieldRequest r) {
        List<String> vs = r.headers(s.clientIpHeader);
        if (vs.isEmpty()) {
            return null;
        }
        String v = B.wire(vs.get(vs.size() - 1));
        v = v.length() > MAX_XFF ? v.substring(v.length() - MAX_XFF) : v;
        Ip hdr = Ip.parse(v.substring(v.lastIndexOf(',') + 1));
        if (hdr == null || s.trustedProxies == null || s.trustedProxies.size() == 0 || !s.trustedProxies.has(hdr)) {
            return hdr;
        }
        // With proxy ranges declared, a value that names one of those proxies is not the client: a proxy that appends to the
        // header wrote it. The client is the right-most value that is none of them; when there is none, the header counts as
        // absent.
        hdr = null;
        Right rest = new Right(Headers.tail(vs, MAX_XFF));
        for (int n = 0; rest.more() && n < 17; n++) {
            Ip c = rest.next();
            if (c == null) {
                break; // a value that is no address: what is left of it says nothing
            }
            if (!s.trustedProxies.has(c)) {
                hdr = c;
                break;
            }
        }
        s.logOnce("warn", "header_proxy", "The last value of " + s.clientIpHeader + " was the address of one of the proxies declared in TrustedProxies, so the header names the proxies a request passed, not only the client. The right-most value that is not a declared proxy is taken as the client. Name a header that the first proxy sets to the client address alone if there is one.");
        return hdr;
    }

    Client resolve(ShieldRequest r) {
        Ip peer = Ip.parse(r.remoteAddr());
        if (!s.trustProxy) {
            return new Client(peer, null);
        }
        String xff = "";
        if (r.has("X-Forwarded-For")) {
            xff = Headers.tail(r.headers("X-Forwarded-For"), MAX_XFF);
        } else if (s.clientIpHeader.isEmpty()) {
            return new Client(peer, null);
        }
        boolean peerTrusted = s.trustedProxies != null && s.trustedProxies.has(peer) || s.trustPrivatePeers && Ip.isProtected(peer);
        Ip hdr = s.clientIpHeader.isEmpty() ? null : fromHeader(r);
        if (!peerTrusted) {
            // Direct client, or a proxy we were not told about. Forwarded values are claims, never identities.
            Ip claimed = hdr != null || xff.isEmpty() ? hdr : new Right(xff).next();
            if (claimed != null && !claimed.equals(peer)) {
                noteProxy(peer, claimed);
                // Declared topology: this peer is not one of the operator's proxies, so its headers are ignored outright.
                if (!s.explicitProxy()) {
                    return new Client(peer, claimed);
                }
            }
            return new Client(peer, null);
        }
        if (hdr != null) {
            // With proxy ranges declared, the client header counts only when the hop that handed it to our own (private)
            // infrastructure is inside those ranges. Otherwise anyone who can reach the load balancer directly could name an
            // arbitrary victim in the header. Without ranges, the header is taken from any trusted peer: only safe when the
            // proxy overwrites it and the app is reachable through that proxy alone.
            if (s.trustedProxies == null || s.trustedProxies.size() == 0) {
                return new Client(hdr, null);
            }
            Ip edge = peer != null && !Ip.isProtected(peer) ? peer : null;
            Right rest = new Right(xff);
            for (int n = 0; edge == null && rest.more() && n < 16; n++) {
                Ip c = rest.next();
                if (c != null && !Ip.isProtected(c)) {
                    edge = c;
                }
            }
            if (edge != null && s.trustedProxies.has(edge)) {
                return new Client(hdr, null);
            }
            s.logOnce("warn", "header_untrusted_hop", "A request carried " + s.clientIpHeader + " but did not arrive through a declared proxy range; the header was ignored for it. If this is your CDN, its ranges are missing from TrustedProxies; if not, someone is reaching the origin directly — restrict the origin to the CDN ranges.");
        }
        if (xff.isEmpty()) {
            return new Client(peer, null);
        }
        if (!s.explicitProxy()) {
            return undeclared(r, peer, xff);
        }
        List<Ip> parts = new ArrayList<Ip>();
        for (String p : B.split(xff, ',')) {
            Ip c = Ip.parse(p);
            if (c != null) {
                parts.add(c);
            }
        }
        if (parts.isEmpty()) {
            return new Client(peer, null);
        }
        if (s.trustedProxies != null) {
            int i = parts.size() - 1;
            for (int hops = 1; i > 0 && hops < 16 && (s.trustedProxies.has(parts.get(i)) || s.trustPrivatePeers && Ip.isProtected(parts.get(i))); hops++) {
                i--;
            }
            return checked(parts.get(i));
        }
        int idx = parts.size() - Math.max(1, s.trustProxyHops);
        if (idx < 0) {
            s.logOnce("warn", "xff_short", "X-Forwarded-For carries fewer entries than TrustProxyHops=" + s.trustProxyHops + "; a request reached the app without passing every declared proxy. Falling back to the socket address for such requests.");
            return new Client(peer, null);
        }
        return checked(parts.get(idx));
    }

    /**
     * Undeclared topology. Only the right-most entry was certainly appended by the proxy that connected to us; it is the
     * address rules apply to, even when it is private (behind SNAT a proxy appends a private address, and skipping it would
     * promote the client-written entry to its left to an attested one). If another entry precedes it, the right-most address
     * may itself be a CDN edge, so the preceding entry narrows the scope.
     */
    private Client undeclared(ShieldRequest r, Ip peer, String xff) {
        Ip last = null;
        Ip prev = null;
        Right rest = new Right(xff);
        for (int n = 0; rest.more() && n < 32; n++) {
            Ip c = rest.next();
            if (c == null) {
                continue;
            }
            if (last != null) {
                prev = c;
                break;
            }
            last = c;
        }
        if (last == null) {
            return new Client(peer, null);
        }
        if (prev != null && !prev.equals(last)) {
            chain = true;
            s.logOnce("info", "xff_chain", "X-Forwarded-For shows more than one hop. Until TrustedProxies / TrustProxyHops is set, IP quarantine is scoped to each forwarded client so users behind a shared proxy or CDN edge are never locked out together. If the extra hops are your own private-address proxies that each append the address they saw, set REDME_SHIELD_TRUSTED_PROXIES=private. Run `java -jar redme-shield.jar doctor` for the exact setting.");
            return new Client(last, prev);
        }
        if (!done) {
            observeSingleHop(last, r);
        }
        return new Client(last, null);
    }

    /**
     * Gives advice only, never applies it. The advice is given only when nothing suggests a CDN or a second proxy: no
     * multi-hop request ever, no CDN marker header ever, at least 20 different client addresses, over 10 minutes. (Someone
     * sending requests straight to the origin of a CDN-fronted site must not be able to talk the operator into one declared
     * hop, which would quarantine whole CDN edges.)
     */
    private void observeSingleHop(Ip a, ShieldRequest r) {
        if (!cdn) {
            for (String h : CDN_MARKERS) {
                if (r.has(h)) {
                    cdn = true;
                    break;
                }
            }
        }
        if (distinctN < 20 || firstAt < 0) {
            synchronized (distinct) {
                if (firstAt < 0) {
                    firstAt = s.now();
                }
                if (distinct.size() < 20 && !Ip.isProtected(a)) {
                    distinct.add(a);
                    distinctN = distinct.size();
                }
            }
        }
        long n = single.incrementAndGet();
        if ((n & 255) != 0 || n < 512) {
            return;
        }
        if (cdn) {
            done = true;
            s.logOnce("info", "cdn_hint", "Requests carry CDN headers, so the app appears to sit behind a CDN. Do NOT set TrustProxyHops=1 here. For strict per-address quarantine declare the CDN ranges in TrustedProxies (plus \"private\" if a load balancer sits in between) together with ClientIPHeader, and let only the CDN reach the origin.");
        } else if (chain) {
            done = true;
        } else if (distinctN >= 20 && s.now() - firstAt >= 600000) {
            done = true;
            s.logOnce("info", "proxy_hint", "Traffic so far looks like exactly one proxy in front of the app (private peer, one X-Forwarded-For entry, many different clients). ONLY IF no CDN or other proxy sits in front of that proxy, set REDME_SHIELD_TRUST_PROXY_HOPS=1 for strict per-address quarantine; without it a prober can escape the local quarantine by adding a forged X-Forwarded-For entry. If a CDN is in front, do not set it — declare TrustedProxies + ClientIPHeader instead.");
        }
    }

    private Client checked(Ip a) {
        if (Ip.isProtected(a)) {
            s.logOnce("warn", "client_private", "The declared proxy settings resolve client addresses to private/loopback ranges, so IP rules cannot apply. TrustProxyHops is probably too high, or TrustedProxies lists an address that is not a proxy.");
        }
        return new Client(a, null);
    }

    private void noteProxy(Ip peer, Ip claimed) {
        if (s.warned("untrusted_proxy")) {
            return;
        }
        int n;
        synchronized (proxySeen) {
            Set<Ip> seen = proxySeen.get(peer);
            if (seen == null) {
                if (proxySeen.size() >= 64) {
                    proxySeen.clear();
                }
                seen = new HashSet<Ip>();
                proxySeen.put(peer, seen);
            }
            seen.add(claimed);
            n = seen.size();
            if (n >= 3) {
                proxySeen.clear();
            }
        }
        if (n >= 3) {
            s.logOnce("warn", "untrusted_proxy", "Requests from " + s.shownIp(String.valueOf(peer)) + " carry forwarding headers for several different clients, so it looks like a reverse proxy or CDN that is not declared. Client addresses are not trusted from it (quarantine stays scoped per forwarded client). Declare it with TrustedProxies / REDME_SHIELD_TRUSTED_PROXIES, plus ClientIPHeader if your CDN sets one.");
        }
    }
}
