package ai.redme.shield;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Canaries: made-up credentials only this installation can derive and recognise.
 *
 * <p>A canary is "&lt;prefix&gt;_&lt;nonce&gt;&lt;mac&gt;". The prefix and the MAC key come from the seed (different for every installation),
 * the nonce from the requester and the path (so each requester gets its own stable value, and the token says nothing about
 * when it was issued). A planted canary is one followed by its own name in hex, so every worker that shares the seed can
 * say which one came back, without a table.
 */
final class Canary {
    static final int SCAN_BYTES = 65536;
    static final int MAX_WINDOWS = 32;
    /** Candidates verified per request, over all headers, query and path together. */
    static final int MAX_CHECKS = 8;
    /**
     * Places per request where the canary prefix stands with no canary after it. The two budgets keep a request that is
     * filled with look-alikes at a fixed cost.
     */
    static final int MAX_PREFIXES = 256;
    /** Stands for the nonce when a request was filled with look-alike tokens (see {@link #look}). */
    static final String STUFFED = "000000000000";
    /** The kinds of a planted canary, one letter each: an API key, a bearer token, a session token, a reset token. */
    private static final String PLANTED_KINDS = "kbsr";

    /** What one request may spend on looking for a canary. */
    static final class Budget {
        int n; // candidates in the exact form of a canary (each costs keyed hashes)
        int w; // places where only the prefix stands (each costs a comparison)
        boolean split; // without it, n counts every occurrence of the prefix and w is not used

        Budget(int n) {
            this.n = n;
        }

        static Budget request() {
            Budget b = new Budget(MAX_CHECKS);
            b.w = MAX_PREFIXES;
            b.split = true;
            return b;
        }
    }

    final byte[] key;
    final String prefix;
    final String prefixU;
    private final boolean stable; // every worker derives the same key
    /** Which address a canary was handed to, for as long as this process remembers. */
    final Map<String, String> issued = new LinkedHashMap<String, String>();

    Canary(String seed, String secret) {
        boolean seeded = seed.length() >= 16;
        String base = seeded ? seed : secret;
        stable = !base.isEmpty();
        // With a seed (or a pairing secret) every process of the installation derives the same key, so a canary handed out
        // by one worker is recognised by all of them and after a restart. Without either, the key is random per process.
        key = stable ? B.hmac(B.bytes(base), "redme-shield/v1/canary") : B.random(32);
        byte[] b = B.hmac(key, "prefix");
        String az = "abcdefghijklmnopqrstuvwxyz";
        String an = az + "0123456789";
        prefix = "" + az.charAt((b[0] & 0xff) % 26) + an.charAt((b[1] & 0xff) % 36) + an.charAt((b[2] & 0xff) % 36) + an.charAt((b[3] & 0xff) % 36);
        prefixU = prefix + "_";
    }

    /** The canaries are known to every worker of the installation, and after a restart. */
    boolean stable() {
        return stable;
    }

    String h(String label) {
        return B.hex(B.hmac(key, label));
    }

    String token(String ip, String path) {
        String nonce = h("n|" + ip + "|" + path).substring(0, 12);
        if (!ip.isEmpty()) {
            synchronized (issued) {
                if (issued.size() >= 4096) {
                    Iterator<String> it = issued.keySet().iterator();
                    it.next();
                    it.remove();
                }
                issued.put(nonce, ip);
            }
        }
        String label = "m|";
        return prefixU + nonce + h(label + nonce).substring(0, 20);
    }

    String holder(String nonce) {
        synchronized (issued) {
            String ip = issued.get(nonce);
            return ip == null ? "" : ip;
        }
    }

    static boolean labelOk(String l) {
        if (l.isEmpty() || l.length() > 24) {
            return false;
        }
        for (int i = 0; i < l.length(); i++) {
            char c = l.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && (c == '_' || c == '.' || c == '-'))) {
                return false;
            }
        }
        return true;
    }

    String plant(String label, String kind) {
        String k = "key".equals(kind) ? "k" : "bearer".equals(kind) ? "b" : "session".equals(kind) ? "s" : "reset".equals(kind) ? "r" : "";
        if (label == null || !labelOk(label)) {
            throw new IllegalArgumentException("redme-shield: plantCanary: the label must be 1 to 24 characters of a-z, 0-9, \"_\", \".\" and \"-\", starting with a letter or a digit");
        }
        if (k.isEmpty()) {
            throw new IllegalArgumentException("redme-shield: plantCanary: the kind must be one of key, bearer, session, reset");
        }
        if (!stable) {
            // Without a seed (or a pairing secret) the key is random per process: no other worker would know the value.
            throw new IllegalStateException("redme-shield: plantCanary: REDME_SHIELD_SEED is not set, so a planted canary would not be recognised by another worker or after a restart. Set the seed first");
        }
        byte[] plain = B.bytes(k + label);
        String nonce = h("pn|" + k + label).substring(0, 12);
        // The name is not readable in the value: it is mixed with bytes only this installation can derive.
        byte[] pad = B.hmac(key, "px|" + nonce);
        for (int i = 0; i < plain.length; i++) {
            plain[i] ^= pad[i];
        }
        return (k.equals("k") ? "sk_" : "") + prefixU + nonce + h("mp|" + nonce).substring(0, 20) + B.hex(plain);
    }

    /** The label of a planted canary from what follows it; "" when that is not the name it was made with. */
    private String plantedLabel(String nonce, String rest) {
        int n = 0;
        while (n < rest.length() && n < 50 && lowerHex(rest.charAt(n))) {
            n++;
        }
        n -= n % 2;
        if (n < 4) {
            return "";
        }
        byte[] raw = B.unhex(rest.substring(0, n));
        byte[] pad = B.hmac(key, "px|" + nonce);
        for (int i = 0; i < raw.length; i++) {
            raw[i] ^= pad[i];
        }
        String text = B.of(raw);
        if (PLANTED_KINDS.indexOf(text.charAt(0)) < 0 || !labelOk(text.substring(1)) || !B.same(h("pn|" + text).substring(0, 12), nonce)) {
            return "";
        }
        return text.substring(1);
    }

    static boolean lowerHex(char c) {
        return c >= '0' && c <= '9' || c >= 'a' && c <= 'f';
    }

    /** 32 characters of 0-9 and a-f stand at that place. */
    private static boolean hex32(String t, int at) {
        if (at + 32 > t.length()) {
            return false;
        }
        for (int i = at; i < at + 32; i++) {
            if (!lowerHex(t.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Searches by position: every "&lt;prefix&gt;_" within the first {@link #SCAN_BYTES}, as far as the budget goes. Returns the
     * nonce of a valid token, or "". The nonce has 12 characters and may be followed by one more: "t" a planted canary,
     * followed by its label when the label is intact.
     */
    String scan(String text, Budget b) {
        String t = B.cut(text, SCAN_BYTES);
        int off = 0;
        while (b.n > 0) {
            int i = t.indexOf(prefixU, off);
            if (i < 0) {
                return "";
            }
            // A request has one budget for candidates in the form of a canary and one for places where only the prefix
            // stands.
            boolean shaped = hex32(t, i + 5);
            if (shaped || !b.split) {
                b.n--;
            } else if (--b.w <= 0) {
                return "";
            }
            if (shaped) {
                String nonce = t.substring(i + 5, i + 17);
                String mac = t.substring(i + 17, i + 37);
                if (signed(mac, "m|", nonce)) {
                    return nonce;
                }
                if (signed(mac, "mp|", nonce)) {
                    return nonce + "t" + plantedLabel(nonce, B.cut(t.substring(i + 37), 50));
                }
            }
            off = i + 5;
        }
        return "";
    }

    private boolean signed(String mac, String label, String nonce) {
        return B.same(mac, h(label + nonce).substring(0, 20));
    }

    boolean verify(String blob) {
        return !scan(blob, new Budget(MAX_WINDOWS)).isEmpty();
    }

    /** Reads an encoded underscore (%5f, %5F) as the character itself; a value without one is returned as it is. */
    static String pct5f(String v) {
        return v.contains("%5") ? v.replace("%5f", "_").replace("%5F", "_") : v;
    }

    /**
     * The canary a value carries, "" when it carries none. A value of a request that spent the budget of the request counts
     * as a canary ({@link #STUFFED}): the request holds eight values in the exact form of this installation's canaries that
     * are none, or its canary prefix hundreds of times, and nothing ordinary looks like that. Filling a request with
     * look-alikes must not hide a real canary behind them.
     */
    String look(String value, Budget b) {
        String v = B.cut(value, SCAN_BYTES);
        if (!v.contains(prefix)) {
            return "";
        }
        // The budget was spent on an earlier value: this one counts only when it holds a value in the whole form of a
        // canary. The prefix alone, four characters that any text may contain, says nothing.
        boolean spent = b.n <= 0 || b.w <= 0;
        String hit = scan(v, b);
        if (hit.isEmpty() && b.n > 0 && v.contains("%5")) {
            hit = scan(pct5f(v), b);
        }
        if (hit.isEmpty() && (b.n <= 0 || b.w <= 0)) {
            if (spent && !shaped(v) && !(v.contains("%5") && shaped(pct5f(v)))) {
                return "";
            }
            hit = STUFFED;
        }
        return hit;
    }

    /**
     * The text holds the prefix, "_" and 32 characters in the form of a canary's body. No keyed hash is computed; the first
     * places where the prefix stands are looked at.
     */
    private boolean shaped(String t) {
        int off = 0;
        for (int k = 0; k < MAX_PREFIXES; k++) {
            int i = t.indexOf(prefixU, off);
            if (i < 0) {
                return false;
            }
            if (hex32(t, i + 5)) {
                return true;
            }
            off = i + 5;
        }
        return false;
    }
}
