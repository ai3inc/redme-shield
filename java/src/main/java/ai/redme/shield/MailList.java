package ai.redme.shield;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Throw-away mailbox providers. The names are the rule server's (one host name a line). The rules document says which list
 * is current: the first 20 hex digits of its SHA-256. The text is fetched when that changes and used only if it is that
 * text. Read by isDisposable and signupRisk, never by the filter.
 */
final class MailList {
    static final String PATH = "/v1/lists/disposable_domains.txt";
    private static final long RETRY = 600000;
    private static final int MAX = 50000;

    private volatile Set<String> hosts = Collections.emptySet();
    // Guarded by this.
    private String sha = "";
    private String want = "";
    private long next;

    synchronized void want(String w) {
        want = w.length() == 20 && hex(w) ? w : "";
    }

    private static boolean hex(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (!Canary.lowerHex(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /** The list to fetch now, or "". Asking counts as an attempt: the next one is made after ten minutes. */
    synchronized String due(long now) {
        if (want.isEmpty() || want.equals(sha) || now < next) {
            return "";
        }
        next = now + RETRY;
        return want;
    }

    synchronized void take(byte[] raw, String wanted) {
        Set<String> h = read(raw, wanted);
        if (h != null) {
            hosts = h;
            sha = wanted;
            next = 0;
        }
    }

    synchronized String current() {
        return sha;
    }

    int size() {
        return hosts.size();
    }

    /** The host names of a mail list, or null when the text is not the one sha names. */
    static Set<String> read(byte[] raw, String sha) {
        if (!B.hex(B.sha256(raw)).substring(0, 20).equals(sha)) {
            return null;
        }
        Set<String> out = new HashSet<String>();
        for (String line : B.split(B.of(raw), '\n')) {
            String h = B.lower(B.trim(line));
            if (h.length() <= 253 && out.size() < MAX && host(h)) {
                out.add(h);
            }
        }
        return out;
    }

    /** Two to nine labels of 1 to 63 characters of a-z, 0-9, "_" and "-". */
    private static boolean host(String h) {
        int labels = 0;
        int len = 0;
        for (int i = 0; i <= h.length(); i++) {
            char c = i < h.length() ? h.charAt(i) : '.';
            if (c == '.') {
                if (len < 1 || len > 63) {
                    return false;
                }
                labels++;
                len = 0;
            } else if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
                len++;
            } else {
                return false;
            }
        }
        return labels >= 2 && labels <= 9;
    }

    boolean has(String email) {
        Set<String> known = hosts;
        if (known.isEmpty() || email.length() > Signup.MAX_EMAIL * 4) {
            return false;
        }
        String e = text(email);
        int at = e.lastIndexOf('@');
        if (at < 0) {
            return false;
        }
        List<String> parts = B.split(B.trimRight(B.trimLeft(e.substring(at + 1), "."), "."), '.');
        if (parts.size() > 8) {
            parts = parts.subList(parts.size() - 8, parts.size());
        }
        for (int i = 0; i < parts.size() - 1; i++) {
            if (known.contains(B.join(parts.subList(i, parts.size()), "."))) {
                return true;
            }
        }
        return false;
    }

    /**
     * An address the way the other engines read it: full-width forms as ASCII, characters that look like a full stop as one,
     * no white space, lower case, cut to the characters that are looked at.
     */
    private static String text(String s) {
        StringBuilder b = new StringBuilder(s.length());
        int n = 0;
        for (int i = 0; i < s.length() && n < Signup.MAX_EMAIL; ) {
            int r = B.rune(s, i);
            int cp = r >>> 3;
            i += r & 7;
            switch (cp) {
                case 0x3002: case 0xff61: case 0x2027: case 0x00b7: case 0x30fb: case 0xff65: case 0x0701: case 0x0702:
                case 0x2024: case 0xfe52:
                    cp = '.';
                    break;
                case 0xfe6b:
                    cp = '@';
                    break;
                case 0xfeff:
                    continue;
                default:
                    cp = cp >= 0xff01 && cp <= 0xff5e ? cp - 0xfee0 : cp;
            }
            if (!B.space(cp)) {
                b.append(B.rune(Character.toLowerCase(cp)));
                n++;
            }
        }
        return b.toString();
    }
}
