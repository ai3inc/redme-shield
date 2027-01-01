package ai.redme.shield;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Text and hashing helpers.
 *
 * <p>Inside the engine every string that came from a request or from the rule server is a "byte string": one char per
 * byte, 0 to 255 (what a servlet container hands out for headers, too). Lengths, cuts and searches then mean the same
 * as in the other engines, which work on bytes. {@link #in} and {@link #out} convert at the edges.
 */
final class B {
    private B() {}

    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();
    static final String BAD_RUNE = "\u00ef\u00bf\u00bd"; // U+FFFD as bytes

    /** Ordinary text to a byte string (its UTF-8 bytes). Never null. */
    static String in(String s) {
        if (s == null) {
            return "";
        }
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) {
                return new String(s.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
            }
        }
        return s;
    }

    /** A string of the servlet container as a byte string: containers hand out one char per byte, or decoded text. */
    static String wire(String s) {
        if (s == null) {
            return "";
        }
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0xff) {
                return in(s);
            }
        }
        return s;
    }

    /** A byte string to ordinary text; bytes that are not UTF-8 become U+FFFD. */
    static String out(String s) {
        if (s == null) {
            return "";
        }
        return ascii(s) ? s : new String(s.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8);
    }

    static boolean ascii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) > 0x7f) {
                return false;
            }
        }
        return true;
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    static String of(byte[] b) {
        return new String(b, StandardCharsets.ISO_8859_1);
    }

    static String of(byte[] b, int off, int len) {
        return new String(b, off, len, StandardCharsets.ISO_8859_1);
    }

    static boolean validUtf8(String s) {
        if (ascii(s)) {
            return true;
        }
        try {
            StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes(s)));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }

    static String cut(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }

    /**
     * The UTF-8 character that starts at {@code i}: code point in the high part, its length in the low three bits. A byte
     * that starts none counts as U+FFFD of length 1.
     */
    static int rune(String s, int i) {
        int n = s.length();
        int c = s.charAt(i);
        if (c < 0x80) {
            return c << 3 | 1;
        }
        int need;
        int cp;
        int min;
        if (c >= 0xc2 && c <= 0xdf) {
            need = 1;
            cp = c & 0x1f;
            min = 0x80;
        } else if (c >= 0xe0 && c <= 0xef) {
            need = 2;
            cp = c & 0x0f;
            min = 0x800;
        } else if (c >= 0xf0 && c <= 0xf4) {
            need = 3;
            cp = c & 0x07;
            min = 0x10000;
        } else {
            return 0xfffd << 3 | 1;
        }
        if (i + need > n - 1) {
            return 0xfffd << 3 | 1;
        }
        for (int k = 1; k <= need; k++) {
            int d = s.charAt(i + k);
            if (d < 0x80 || d > 0xbf) {
                return 0xfffd << 3 | 1;
            }
            cp = cp << 6 | d & 0x3f;
        }
        if (cp < min || cp > 0x10ffff || cp >= 0xd800 && cp <= 0xdfff) {
            return 0xfffd << 3 | 1;
        }
        return cp << 3 | need + 1;
    }

    static int runeCount(String s) {
        int n = 0;
        for (int i = 0; i < s.length(); n++) {
            i += rune(s, i) & 7;
        }
        return n;
    }

    private static void putRune(StringBuilder b, int cp) {
        if (cp < 0x80) {
            b.append((char) cp);
        } else if (cp < 0x800) {
            b.append((char) (0xc0 | cp >> 6)).append((char) (0x80 | cp & 0x3f));
        } else if (cp < 0x10000) {
            b.append((char) (0xe0 | cp >> 12)).append((char) (0x80 | cp >> 6 & 0x3f)).append((char) (0x80 | cp & 0x3f));
        } else {
            b.append((char) (0xf0 | cp >> 18)).append((char) (0x80 | cp >> 12 & 0x3f)).append((char) (0x80 | cp >> 6 & 0x3f)).append((char) (0x80 | cp & 0x3f));
        }
    }

    static String rune(int cp) {
        StringBuilder b = new StringBuilder(4);
        putRune(b, cp);
        return b.toString();
    }

    /** Lower case by character, as the other engines do it. ASCII text without capitals is returned as it is. */
    static String lower(String s) {
        int n = s.length();
        boolean upper = false;
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            if (c > 0x7f) {
                return lowerRunes(s);
            }
            upper |= c >= 'A' && c <= 'Z';
        }
        if (!upper) {
            return s;
        }
        char[] out = new char[n];
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            out[i] = c >= 'A' && c <= 'Z' ? (char) (c + 32) : c;
        }
        return new String(out);
    }

    private static String lowerRunes(String s) {
        StringBuilder b = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); ) {
            int r = rune(s, i);
            putRune(b, Character.toLowerCase(r >>> 3));
            i += r & 7;
        }
        return b.toString();
    }

    static boolean space(int cp) {
        return cp == ' ' || cp >= 9 && cp <= 13 || cp == 0x85 || cp == 0xa0 || cp == 0x1680 || cp >= 0x2000 && cp <= 0x200a
            || cp == 0x2028 || cp == 0x2029 || cp == 0x202f || cp == 0x205f || cp == 0x3000;
    }

    static String trim(String s) {
        int a = 0;
        int z = s.length();
        while (a < z) {
            int r = rune(s, a);
            if (!space(r >>> 3)) {
                break;
            }
            a += r & 7;
        }
        while (z > a) {
            int at = z - 1;
            while (at > a && z - at < 4 && s.charAt(at) >= 0x80 && s.charAt(at) < 0xc0) {
                at--;
            }
            int r = rune(s, at);
            if ((r & 7) != z - at) {
                r = rune(s, z - 1);
            }
            if (!space(r >>> 3)) {
                break;
            }
            z -= r & 7;
        }
        return s.substring(a, z);
    }

    static String trimRight(String s, String set) {
        int z = s.length();
        while (z > 0 && set.indexOf(s.charAt(z - 1)) >= 0) {
            z--;
        }
        return s.substring(0, z);
    }

    static String trimLeft(String s, String set) {
        int a = 0;
        while (a < s.length() && set.indexOf(s.charAt(a)) >= 0) {
            a++;
        }
        return s.substring(a);
    }

    /** Splits on one character and keeps empty parts (java.lang.String.split drops the last ones). */
    static List<String> split(String s, char sep) {
        List<String> out = new ArrayList<String>();
        int at = 0;
        for (int i = s.indexOf(sep); i >= 0; i = s.indexOf(sep, at)) {
            out.add(s.substring(at, i));
            at = i + 1;
        }
        out.add(s.substring(at));
        return out;
    }

    /** The parts between runs of white space. */
    static List<String> fields(String s) {
        List<String> out = new ArrayList<String>();
        for (String p : split(s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' '), ' ')) {
            if (!p.isEmpty()) {
                out.add(p);
            }
        }
        return out;
    }

    static String join(List<String> parts, String sep) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            if (i > 0) {
                b.append(sep);
            }
            b.append(parts.get(i));
        }
        return b.toString();
    }

    static boolean digits(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return !s.isEmpty();
    }

    /** Every byte outside printable ASCII becomes a space; cut to max first. */
    static String printable(String s, int max) {
        String t = cut(s, max);
        StringBuilder b = null;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                if (b == null) {
                    b = new StringBuilder(t);
                }
                b.setCharAt(i, ' ');
            }
        }
        return trim(b == null ? t : b.toString());
    }

    static int hexVal(int c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    /** Percent-decodes to bytes; null when an escape is malformed. */
    static String unescape(String s, boolean plus) {
        if (s.indexOf('%') < 0 && !(plus && s.indexOf('+') >= 0)) {
            return s;
        }
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') {
                int hi = i + 2 < s.length() ? hexVal(s.charAt(i + 1)) : -1;
                int lo = i + 2 < s.length() ? hexVal(s.charAt(i + 2)) : -1;
                if (hi < 0 || lo < 0) {
                    return null;
                }
                b.append((char) (hi << 4 | lo));
                i += 2;
            } else {
                b.append(plus && c == '+' ? ' ' : c);
            }
        }
        return b.toString();
    }

    static String hex(byte[] b) {
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[2 * i] = HEX[(b[i] & 0xf0) >> 4];
            out[2 * i + 1] = HEX[b[i] & 0x0f];
        }
        return new String(out);
    }

    /** null when the text is not hexadecimal. */
    static byte[] unhex(String s) {
        if ((s.length() & 1) != 0) {
            return null;
        }
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = hexVal(s.charAt(2 * i));
            int lo = hexVal(s.charAt(2 * i + 1));
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) (hi << 4 | lo);
        }
        return out;
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e); // every Java platform has it
        }
    }

    static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac m = Mac.getInstance("HmacSHA256");
            m.init(new SecretKeySpec(key, "HmacSHA256"));
            return m.doFinal(data);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e); // every Java platform has it
        }
    }

    static byte[] hmac(byte[] key, String data) {
        return hmac(key, bytes(data));
    }

    /** Compares in a time that does not depend on where the two differ. */
    static boolean same(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    static boolean same(String a, String b) {
        return MessageDigest.isEqual(bytes(a), bytes(b));
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }
}
