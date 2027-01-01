package ai.redme.shield;

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small JSON reader and writer, so that the engine needs no library. Input is a byte string (see {@link B}) and so are
 * the strings that come out. The size of the input is limited by the caller; depth and number of values are limited here.
 *
 * <p>Values: Map (in order), List, String, Long (a whole number written as one), Double, Boolean, null.
 */
final class Json {
    /** The text is not JSON, or goes beyond a limit of this reader. */
    static final class Bad extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Bad(String why) {
            super(why, null, false, false);
        }
    }

    private static final int MAX_DEPTH = 64;
    private static final int MAX_VALUES = 1000000;

    private final String s;
    private int at;
    private int values;

    private Json(String s) {
        this.s = s;
    }

    static Object parse(String text) {
        Json j = new Json(text);
        Object v = j.value(0, true);
        j.end();
        return v;
    }

    /** null instead of an exception. */
    static Object parseOr(String text, Object dflt) {
        try {
            return parse(text);
        } catch (Bad e) {
            return dflt;
        }
    }

    /** The members of an object as the text they were written with; null when the (valid) text holds no object. */
    static Map<String, String> fields(String text) {
        Json j = new Json(text);
        j.space();
        if (j.peek() != '{') {
            j.value(0, false);
            j.end();
            return null;
        }
        Map<String, String> out = new LinkedHashMap<String, String>();
        j.at++;
        j.space();
        if (j.peek() == '}') {
            j.at++;
        } else {
            while (true) {
                j.space();
                String k = j.string(true);
                j.space();
                j.expect(':');
                j.space();
                int from = j.at;
                j.value(1, false);
                out.remove(k);
                out.put(k, text.substring(from, j.at));
                j.space();
                if (j.peek() == ',') {
                    j.at++;
                    continue;
                }
                j.expect('}');
                break;
            }
        }
        j.end();
        return out;
    }

    private void end() {
        space();
        if (at != s.length()) {
            throw new Bad("text after the value");
        }
    }

    private int peek() {
        return at < s.length() ? s.charAt(at) : -1;
    }

    private void space() {
        while (at < s.length()) {
            char c = s.charAt(at);
            if (c != ' ' && c != '\n' && c != '\r' && c != '\t') {
                return;
            }
            at++;
        }
    }

    private void expect(char c) {
        if (peek() != c) {
            throw new Bad("unexpected character");
        }
        at++;
    }

    private Object word(String w, Object v) {
        if (!s.startsWith(w, at)) {
            throw new Bad("unexpected character");
        }
        at += w.length();
        return v;
    }

    /** Reads one value; with keep false it is only checked. */
    private Object value(int depth, boolean keep) {
        if (depth > MAX_DEPTH || ++values > MAX_VALUES) {
            throw new Bad("too deep or too many values");
        }
        space();
        int c = peek();
        switch (c) {
            case '{': {
                Map<String, Object> m = keep ? new LinkedHashMap<String, Object>() : null;
                at++;
                space();
                if (peek() == '}') {
                    at++;
                    return m;
                }
                while (true) {
                    space();
                    String k = string(keep);
                    space();
                    expect(':');
                    Object v = value(depth + 1, keep);
                    if (keep) {
                        m.put(k, v);
                    }
                    space();
                    if (peek() == ',') {
                        at++;
                        continue;
                    }
                    expect('}');
                    return m;
                }
            }
            case '[': {
                List<Object> l = keep ? new ArrayList<Object>() : null;
                at++;
                space();
                if (peek() == ']') {
                    at++;
                    return l;
                }
                while (true) {
                    Object v = value(depth + 1, keep);
                    if (keep) {
                        l.add(v);
                    }
                    space();
                    if (peek() == ',') {
                        at++;
                        continue;
                    }
                    expect(']');
                    return l;
                }
            }
            case '"':
                return string(keep);
            case 't':
                return word("true", Boolean.TRUE);
            case 'f':
                return word("false", Boolean.FALSE);
            case 'n':
                return word("null", null);
            default:
                return number();
        }
    }

    private int digitRun() {
        int from = at;
        while (at < s.length() && s.charAt(at) >= '0' && s.charAt(at) <= '9') {
            at++;
        }
        return at - from;
    }

    private Object number() {
        int from = at;
        if (peek() == '-') {
            at++;
        }
        if (peek() == '0') {
            at++;
        } else if (digitRun() == 0) {
            throw new Bad("unexpected character");
        }
        boolean whole = true;
        if (peek() == '.') {
            whole = false;
            at++;
            if (digitRun() == 0) {
                throw new Bad("malformed number");
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            whole = false;
            at++;
            if (peek() == '+' || peek() == '-') {
                at++;
            }
            if (digitRun() == 0) {
                throw new Bad("malformed number");
            }
        }
        if (at - from > 1024) {
            throw new Bad("malformed number");
        }
        String t = s.substring(from, at);
        if (whole && t.length() <= 18 && !t.equals("-0")) {
            return Long.valueOf(t);
        }
        double d = Double.parseDouble(t);
        if (Double.isInfinite(d)) {
            throw new Bad("number out of range");
        }
        return d;
    }

    private int hex4() {
        if (at + 4 > s.length()) {
            throw new Bad("malformed escape");
        }
        int v = 0;
        for (int i = 0; i < 4; i++) {
            int d = B.hexVal(s.charAt(at++));
            if (d < 0) {
                throw new Bad("malformed escape");
            }
            v = v << 4 | d;
        }
        return v;
    }

    private String string(boolean keep) {
        expect('"');
        int from = at;
        int n = s.length();
        while (at < n) {
            char c = s.charAt(at);
            if (c == '"') {
                return keep ? s.substring(from, at++) : skip();
            }
            if (c == '\\' || c > 0x7e) {
                break;
            }
            if (c < 0x20) {
                throw new Bad("control character in a string");
            }
            at++;
        }
        StringBuilder b = new StringBuilder();
        b.append(s, from, Math.min(at, n));
        while (at < n) {
            char c = s.charAt(at);
            if (c == '"') {
                at++;
                return b.toString();
            }
            if (c < 0x20) {
                throw new Bad("control character in a string");
            }
            if (c == '\\') {
                if (++at >= n) {
                    break;
                }
                char e = s.charAt(at++);
                switch (e) {
                    case '"': case '\\': case '/': b.append(e); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u': {
                        int cp = hex4();
                        if (cp >= 0xd800 && cp <= 0xdfff) {
                            int pair = 0xfffd;
                            if (cp <= 0xdbff && at + 6 <= n && s.charAt(at) == '\\' && s.charAt(at + 1) == 'u') {
                                int back = at;
                                at += 2;
                                int lo = hex4();
                                if (lo >= 0xdc00 && lo <= 0xdfff) {
                                    pair = 0x10000 + (cp - 0xd800 << 10) + (lo - 0xdc00);
                                } else {
                                    at = back;
                                }
                            }
                            cp = pair;
                        }
                        b.append(B.rune(cp));
                        break;
                    }
                    default:
                        throw new Bad("malformed escape");
                }
                continue;
            }
            if (c < 0x80) {
                b.append(c);
                at++;
                continue;
            }
            int r = B.rune(s, at);
            b.append(B.rune(r >>> 3)); // a byte that is not UTF-8 becomes U+FFFD
            at += r & 7;
        }
        throw new Bad("unterminated string");
    }

    private String skip() {
        at++;
        return "";
    }

    // ---- values, read leniently ----

    @SuppressWarnings("unchecked")
    static Map<String, Object> map(Object v) {
        return v instanceof Map ? (Map<String, Object>) v : null;
    }

    @SuppressWarnings("unchecked")
    static List<Object> list(Object v) {
        return v instanceof List ? (List<Object>) v : null;
    }

    static String str(Object v) {
        return v instanceof String ? (String) v : "";
    }

    /** The strings of a list; other members are left out. null when the value is no list. */
    static List<String> strings(Object v) {
        if (!(v instanceof List)) {
            return null;
        }
        List<String> out = new ArrayList<String>();
        for (Object x : (List<?>) v) {
            if (x instanceof String) {
                out.add((String) x);
            }
        }
        return out;
    }

    // ---- writing ----

    /** Compact text of a value made of Map, Iterable, String (byte string), Number, Boolean and null. */
    static String write(Object v) {
        StringBuilder b = new StringBuilder(128);
        write(b, v, null, 0);
        return b.toString();
    }

    static String pretty(Object v) {
        StringBuilder b = new StringBuilder(1024);
        write(b, v, "  ", 0);
        return b.toString();
    }

    private static void line(StringBuilder b, String indent, int depth) {
        if (indent != null) {
            b.append('\n');
            for (int i = 0; i < depth; i++) {
                b.append(indent);
            }
        }
    }

    private static void write(StringBuilder b, Object v, String indent, int depth) {
        if (depth > MAX_DEPTH) {
            throw new Bad("too deep");
        }
        if (v == null || v instanceof Boolean) {
            b.append(v);
        } else if (v instanceof Number) {
            number(b, (Number) v);
        } else if (v instanceof Map) {
            boolean first = true;
            b.append('{');
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) {
                    b.append(',');
                }
                first = false;
                line(b, indent, depth + 1);
                quote(b, String.valueOf(e.getKey()));
                b.append(indent == null ? ":" : ": ");
                write(b, e.getValue(), indent, depth + 1);
            }
            if (!first) {
                line(b, indent, depth);
            }
            b.append('}');
        } else if (v instanceof Iterable) {
            boolean first = true;
            b.append('[');
            for (Object x : (Iterable<?>) v) {
                if (!first) {
                    b.append(',');
                }
                first = false;
                line(b, indent, depth + 1);
                write(b, x, indent, depth + 1);
            }
            if (!first) {
                line(b, indent, depth);
            }
            b.append(']');
        } else {
            quote(b, String.valueOf(v));
        }
    }

    private static void number(StringBuilder b, Number n) {
        if (!(n instanceof Double || n instanceof Float)) {
            b.append(n);
            return;
        }
        double d = n.doubleValue();
        if (Double.isNaN(d) || Double.isInfinite(d)) {
            b.append("null");
        } else if (d == Math.rint(d) && Math.abs(d) < 1e15) {
            b.append((long) d);
        } else {
            String t = Double.toString(d);
            double abs = Math.abs(d);
            b.append(abs >= 1e-6 && abs < 1e21 ? new BigDecimal(t).toPlainString() : t.replace("E", "e"));
        }
    }

    static void quote(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); ) {
            char c = s.charAt(i);
            if (c < 0x80) {
                i++;
                if (c == '"' || c == '\\') {
                    b.append('\\').append(c);
                } else if (c == '\n') {
                    b.append("\\n");
                } else if (c == '\r') {
                    b.append("\\r");
                } else if (c == '\t') {
                    b.append("\\t");
                } else if (c < 0x20) {
                    b.append("\\u00").append(Character.forDigit(c >> 4, 16)).append(Character.forDigit(c & 15, 16));
                } else {
                    b.append(c);
                }
                continue;
            }
            int r = B.rune(s, i);
            int cp = r >>> 3;
            i += r & 7;
            if (cp == 0x2028 || cp == 0x2029) {
                b.append("\\u").append(Integer.toHexString(cp));
            } else {
                b.append(B.rune(cp));
            }
        }
        b.append('"');
    }
}
