package ai.redme.shield;

import java.util.Base64;
import java.util.List;

/** What the headers of a request say: where a canary stands in them, and what kind of program put them together. */
final class Headers {
    private Headers() {}

    private static final int MAX_HEADERS = 64;
    private static final String[] READER_WORDS = Rules.words("readerWords");
    private static final String[] NOT_READER_WORDS = Rules.words("notReaderWords");

    /** A canary found in a request. */
    static final class Hit {
        static final Hit NONE = new Hit("", "");
        final String nonce;
        /** "credential", "browser", "header", "referer", "url" or "cookie". */
        final String where;

        Hit(String nonce, String where) {
            this.nonce = nonce;
            this.where = where;
        }
    }

    /** Every line of a header as one comma-separated list, cut to its first max bytes. What lies beyond is not joined. */
    static String all(ShieldRequest r, String name, int max) {
        String first = r.header(name);
        if (first == null) {
            return "";
        }
        if (first.length() >= max) {
            return B.cut(B.wire(first), max);
        }
        StringBuilder b = null;
        int k = 0;
        List<String> vs = r.headers(name);
        if (vs.size() <= 1) {
            return B.cut(B.wire(first), max);
        }
        for (String v : vs) {
            if (b == null) {
                b = new StringBuilder(B.wire(v));
            } else if (b.length() < max) {
                b.append(", ").append(B.wire(v));
            } else {
                break;
            }
            k++;
        }
        return B.cut(b.toString(), max);
    }

    /** The last max bytes of the lines of a header joined with a comma, without joining what lies before them. */
    static String tail(List<String> vs, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = vs.size() - 1; i >= 0 && b.length() < max; i--) {
            String v = B.wire(vs.get(i));
            if (v.length() > max) {
                v = v.substring(v.length() - max);
            }
            if (i < vs.size() - 1) {
                b.insert(0, ',');
            }
            b.insert(0, v);
        }
        return b.length() > max ? b.substring(b.length() - max) : b.toString();
    }

    /** s starts with the ASCII text p (given in lower case), in any case. */
    static boolean foldPrefix(String s, String p) {
        return s.regionMatches(true, 0, p, 0, p.length()) && B.ascii(B.cut(s, p.length()));
    }

    /**
     * Every credential of an Authorization header (its lines, and the parts of a line divided by commas) is a Basic
     * credential. At most 2048 bytes and eight credentials are read; more than that is not what a page load sends.
     */
    private static boolean onlyBasic(List<String> vs) {
        int n = 0;
        int size = 0;
        for (String line : vs) {
            String v = B.wire(line);
            size += v.length() + 2;
            if (size > 2050) {
                return false;
            }
            for (String part : B.split(v, ',')) {
                if (++n > 8 || !foldPrefix(B.trim(part), "basic ")) {
                    return false;
                }
            }
        }
        return n > 0;
    }

    private static String basic(String v, Canary c, Canary.Budget budget) {
        String rest = v;
        for (int i = 0; i < 8 && !rest.isEmpty(); i++) {
            String part = rest;
            int comma = rest.indexOf(',');
            if (comma >= 0) {
                part = rest.substring(0, comma);
                rest = rest.substring(comma + 1);
            } else {
                rest = "";
            }
            part = B.trim(part);
            if (!foldPrefix(part, "basic ")) {
                continue;
            }
            byte[] dec;
            try {
                dec = Base64.getDecoder().decode(B.trimRight(B.trim(part.substring(6)), "="));
            } catch (IllegalArgumentException e) {
                continue;
            }
            String hit = c.look(B.of(dec), budget);
            if (!hit.isEmpty()) {
                return hit;
            }
        }
        return "";
    }

    /**
     * Where a replayed canary can arrive, and what it proves.
     *
     * <p>"credential": a header a client fills on purpose (Authorization, Proxy-Authorization, X-Api-Key and other headers
     * whose name says key, token, secret, auth, password or credential). Only this quarantines the caller. The URL, Referer,
     * another header, or a credential header in a request a browser assembled ({@link #sentByBrowser}) can be filled by a page
     * on another site through a visitor's browser (an image link is enough), so the caller may be a victim: the request is
     * refused and reported, the address is not quarantined. A canary in a Cookie is reported and nothing else: a cookie can
     * be planted in a visitor's browser and would then be sent with every request, so refusing it would lock that visitor out
     * until the cookie is gone.
     *
     * <p>The work for one request is bounded: of the headers whose name does not say that they hold a credential only the
     * first {@link #MAX_HEADERS} are looked at; the headers that do are always looked at, so that a real canary cannot be
     * pushed out of sight with a row of other headers.
     */
    static Hit findCanary(ShieldRequest r, String pl, String rawQuery, Canary c) {
        Canary.Budget budget = Canary.Budget.request();
        Hit weak = null;
        String cookieHit = "";
        int n = 0;
        for (String name : r.headerNames()) {
            // Past the first headers only those that hold a credential are still looked at.
            if (name.equalsIgnoreCase("host") || ++n > MAX_HEADERS && !credentialHeader(name)) {
                continue;
            }
            // The values of a header are looked at as the one list they are (cut at the scan limit, as a joined value is).
            int used = 0;
            List<String> vs = r.headers(name);
            for (String line : vs) {
                if (used >= Canary.SCAN_BYTES) {
                    break;
                }
                String v = B.cut(B.wire(line), Canary.SCAN_BYTES - used);
                used += v.length() + 2;
                if (v.length() < 37) {
                    continue;
                }
                String hit = c.look(v, budget);
                // An Authorization header can come as several credentials: several lines, or one line divided by commas.
                boolean auth = name.equalsIgnoreCase("Authorization") || name.equalsIgnoreCase("Proxy-Authorization");
                if (hit.isEmpty() && auth && v.length() <= 2048) {
                    hit = basic(v, c, budget);
                }
                if (hit.isEmpty()) {
                    continue;
                }
                boolean cookie = name.equalsIgnoreCase("Cookie");
                if (!cookie && !name.equalsIgnoreCase("Set-Cookie") && credentialHeader(name)) {
                    // Upgrade-Insecure-Requests counts for a Basic credential only: a header that holds anything besides
                    // Basic credentials was not written by a page load.
                    boolean basic = auth && onlyBasic(vs);
                    return new Hit(hit, sentByBrowser(r, basic) || basic && readerProgram(r) ? "browser" : "credential");
                }
                if (cookie) {
                    cookieHit = hit;
                } else if (weak == null) {
                    weak = new Hit(hit, name.equalsIgnoreCase("Referer") ? "referer" : "header");
                }
            }
        }
        if (weak != null) {
            return weak;
        }
        String hit = c.look(rawQuery, budget);
        if (hit.isEmpty()) {
            hit = c.look(pl, budget);
        }
        if (!hit.isEmpty()) {
            return new Hit(hit, "url");
        }
        return cookieHit.isEmpty() ? Hit.NONE : new Hit(cookieHit, "cookie");
    }

    /**
     * A few words that say how a request was put together, for a report: the kind of Accept it carries (ac:html, ac:json,
     * ac:any, ac:other), whether it has Accept-Language (al), fetch metadata of a browser (sf, or sf:xsite for a request from
     * another site or for a part of a page), client hints (ch), and whether an Authorization (au) or a Cookie header (ck) is
     * present. The words come from this fixed list. No value of a header is part of it.
     */
    static String shape(ShieldRequest r) {
        StringBuilder b = new StringBuilder();
        String accept = r.get("Accept");
        if (!accept.isEmpty()) {
            String ac = B.lower(B.cut(accept, 512));
            b.append(ac.contains("text/html") ? "|ac:html" : ac.contains("application/json") ? "|ac:json" : ac.contains("*/*") ? "|ac:any" : "|ac:other");
        }
        if (r.has("Accept-Language")) {
            b.append("|al");
        }
        String site = r.header("Sec-Fetch-Site");
        String dest = r.header("Sec-Fetch-Dest");
        if (site != null || dest != null || r.has("Sec-Fetch-Mode") || r.has("Sec-Fetch-User")) {
            boolean xsite = site != null && B.trim(B.wire(site)).equalsIgnoreCase("cross-site");
            if (!xsite && dest != null) {
                switch (B.lower(B.trim(B.wire(dest)))) {
                    case "image": case "img": case "script": case "style": case "font": case "audio": case "video":
                    case "track": case "embed": case "object":
                        xsite = true;
                        break;
                    default:
                }
            }
            b.append(xsite ? "|sf:xsite" : "|sf");
        }
        if (r.has("Sec-Ch-Ua") || r.has("Sec-Ch-Ua-Mobile") || r.has("Sec-Ch-Ua-Platform")) {
            b.append("|ch");
        }
        if (r.has("Authorization")) {
            b.append("|au");
        }
        if (r.has("Cookie")) {
            b.append("|ck");
        }
        return b.length() == 0 ? "" : b.substring(1);
    }

    /**
     * The request was assembled by a web browser. It carries Sec-Fetch-Site or Origin in the form a browser writes them, or
     * (pageLoad) Upgrade-Insecure-Requests: 1, which a browser sends with a page load, also to plain-http sites, where
     * Sec-Fetch-Site is left out. A page - another site's, or the application's own script copying a value out of a link -
     * can make a browser ask for any path and put a value into a URL, a cookie or a Basic credential, so such a request does
     * not prove who wanted it. Requests from tools carry none of these headers (or none in this form). The first line of a
     * repeated header counts.
     *
     * <p>pageLoad is false where a page load cannot be the cause: a page cannot make a browser load a page with a credential
     * header of its own choosing (other than Basic, through the address).
     */
    static boolean sentByBrowser(ShieldRequest r, boolean pageLoad) {
        String v = r.header("Sec-Fetch-Site");
        if (v != null && fetchSiteForm(browserTrim(B.wire(v)))) {
            return true;
        }
        v = r.header("Origin");
        if (v != null && B.wire(v).length() <= 300 && originForm(browserTrim(B.wire(v)))) {
            return true;
        }
        v = pageLoad ? r.header("Upgrade-Insecure-Requests") : null;
        return v != null && browserTrim(B.wire(v)).equals("1");
    }

    /**
     * A program that opens what it was sent and has none of the headers above: a mail program, the preview a chat application
     * makes on the phone, the browser inside an app, a browser from before Sec-Fetch-Site. Somebody else's message or page
     * chose the address, so the request proves as little as a browser's. Not taken for one: a tool that goes by its own name,
     * a robot that calls from servers, and a desktop Chrome or Firefox of today without Accept-Language, which the real ones
     * always send. Of the ones that only have a browser's name, the request must also ask for what a browser asks for when it
     * shows a page or an image: scanners take such names from a list. (A desktop Chrome or Firefox that loads a page has the
     * headers above, so without them only an image counts.) Only the first 512 characters of each header are read.
     */
    static boolean readerProgram(ShieldRequest r) {
        String ua = start(r, "User-Agent");
        if (ua.isEmpty()) {
            return false;
        }
        if (Rules.containsAny(ua, READER_WORDS)) {
            return true;
        }
        if (!ua.startsWith("mozilla/") || !(ua.contains("applewebkit/") || ua.contains("gecko/") || ua.contains("trident/"))) {
            return false;
        }
        String accept = start(r, "Accept");
        if (!accept.contains("text/html") && !accept.contains("image/")) {
            return false;
        }
        boolean msie = ua.contains("compatible; msie ") && ua.contains("trident/7.");
        for (String w : NOT_READER_WORDS) {
            if (ua.contains(w) && !(msie && w.equals("compatible;"))) {
                return false;
            }
        }
        if (ua.contains("mobile") || ua.contains("android")) {
            return true;
        }
        for (String name : new String[] {"chrome/", "firefox/"}) {
            int i = ua.indexOf(name);
            if (i < 0) {
                continue;
            }
            if (accept.contains("text/html")) {
                return false;
            }
            int version = 0;
            int from = i + name.length();
            for (int j = from; j < ua.length() && j < from + 3 && ua.charAt(j) >= '0' && ua.charAt(j) <= '9'; j++) {
                version = version * 10 + ua.charAt(j) - '0';
            }
            if (version >= 90) {
                return !r.get("Accept-Language").isEmpty();
            }
        }
        return true;
    }

    /** The first 512 bytes of the first line of a header, its ASCII letters (and no others) in lower case. */
    private static String start(ShieldRequest r, String name) {
        char[] c = B.cut(r.get(name), 512).toCharArray();
        for (int i = 0; i < c.length; i++) {
            if (c[i] >= 'A' && c[i] <= 'Z') {
                c[i] += 32;
            }
        }
        return new String(c);
    }

    /** The request may have been made for somebody who did not choose its address: it is reported, nobody is quarantined. */
    static boolean chosenByOthers(ShieldRequest r) {
        return sentByBrowser(r, true) || readerProgram(r);
    }

    /** White space of a header value: HT, LF, VT, FF, CR, space and the no-break space byte 0xA0. */
    private static boolean browserSpace(char c) {
        return c >= 9 && c <= 13 || c == ' ' || c == 0xa0;
    }

    private static String browserTrim(String s) {
        int i = 0;
        int j = s.length();
        while (i < j && browserSpace(s.charAt(i))) {
            i++;
        }
        while (j > i && browserSpace(s.charAt(j - 1))) {
            j--;
        }
        return s.substring(i, j);
    }

    /** One of the four values a browser sends (any case). */
    private static boolean fetchSiteForm(String v) {
        String l = B.ascii(v) && v.length() <= 11 ? B.lower(v) : "";
        return l.equals("none") || l.equals("same-site") || l.equals("cross-site") || l.equals("same-origin");
    }

    private static boolean letter(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z';
    }

    /** `null`, or scheme://host[:port] with nothing after the host: the form of an Origin header. */
    private static boolean originForm(String v) {
        if (v.length() == 4 && foldPrefix(v, "null")) {
            return true;
        }
        if (v.isEmpty() || !letter(v.charAt(0))) {
            return false;
        }
        int i = 1;
        while (i < v.length() && (letter(v.charAt(i)) || v.charAt(i) >= '0' && v.charAt(i) <= '9' || "+.-".indexOf(v.charAt(i)) >= 0)) {
            i++;
        }
        if (i - 1 > 31 || v.length() - i < 4 || !v.startsWith("://", i)) {
            return false;
        }
        String host = v.substring(i + 3);
        if (host.length() > 255) {
            return false;
        }
        for (int k = 0; k < host.length(); k++) {
            if (host.charAt(k) == '/' || browserSpace(host.charAt(k))) {
                return false;
            }
        }
        return true;
    }

    private static final String[] CREDENTIAL_WORDS = {"auth", "key", "token", "secret", "passw", "credential"};

    /** The name of a header says that it holds a credential. Asked of every header name, so it makes no copy of the name. */
    static boolean credentialHeader(String name) {
        for (int i = 0; i < name.length(); i++) {
            for (String w : CREDENTIAL_WORDS) {
                if ((name.charAt(i) | 0x20) == w.charAt(0) && name.regionMatches(true, i, w, 0, w.length())) {
                    return true;
                }
            }
        }
        return false;
    }
}
