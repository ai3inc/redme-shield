package ai.redme.shield;

/**
 * An IP address: IPv4, or IPv6 without a zone. Text is read here and never handed to a resolver, so no input can start a
 * DNS lookup.
 */
final class Ip implements Comparable<Ip> {
    final boolean v4;
    final long hi;
    final long lo; // an IPv4 address is held in the low 32 bits

    private Ip(boolean v4, long hi, long lo) {
        this.v4 = v4;
        this.hi = hi;
        this.lo = lo;
    }

    static Ip v4(long n) {
        return new Ip(true, 0, n & 0xffffffffL);
    }

    static Ip v6(long hi, long lo) {
        return new Ip(false, hi, lo);
    }

    /** An address as a client or a proxy writes it: the first of a list, with or without a port or brackets. */
    static Ip parse(String raw) {
        if (raw == null) {
            return null;
        }
        String s = B.cut(raw, 256);
        int comma = s.indexOf(',');
        if (comma >= 0) {
            s = s.substring(0, comma);
        }
        s = B.trim(s);
        if (s.isEmpty()) {
            return null;
        }
        Ip a = strict(s);
        if (a != null) {
            return a.unmap();
        }
        String h = host(s);
        if (h != null) {
            s = h;
        }
        a = strict(B.trimLeft(B.trimRight(s, "[]"), "[]"));
        return a == null ? null : a.unmap();
    }

    /** The host of "host:port"; null when the text has another form. */
    private static String host(String s) {
        int i = s.lastIndexOf(':');
        if (i < 0) {
            return null;
        }
        String h;
        int j = 0;
        int k = 0;
        if (s.charAt(0) == '[') {
            int end = s.indexOf(']');
            if (end < 0 || end + 1 != i) {
                return null;
            }
            h = s.substring(1, end);
            j = 1;
            k = end + 1;
        } else {
            h = s.substring(0, i);
            if (h.indexOf(':') >= 0) {
                return null;
            }
        }
        return s.indexOf('[', j) >= 0 || s.indexOf(']', k) >= 0 ? null : h;
    }

    /** The address and nothing else; a zone is read and dropped. */
    static Ip strict(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '.') {
                long n = parse4(s, 0, s.length());
                return n < 0 ? null : v4(n);
            }
            if (c == ':') {
                return parse6(s);
            }
            if (c == '%') {
                return null;
            }
        }
        return null;
    }

    private static long parse4(String s, int from, int to) {
        long out = 0;
        int part = 0;
        int val = 0;
        int len = 0;
        for (int i = from; i < to; i++) {
            char c = s.charAt(i);
            if (c >= '0' && c <= '9') {
                if (len == 1 && val == 0) {
                    return -1; // a leading zero
                }
                val = val * 10 + c - '0';
                len++;
                if (val > 255) {
                    return -1;
                }
            } else if (c == '.') {
                if (len == 0 || part == 3) {
                    return -1;
                }
                out = out << 8 | val;
                part++;
                val = 0;
                len = 0;
            } else {
                return -1;
            }
        }
        return part != 3 || len == 0 ? -1 : out << 8 | val;
    }

    private static Ip parse6(String in) {
        String s = in;
        int z = s.indexOf('%');
        if (z >= 0) {
            if (z == s.length() - 1) {
                return null;
            }
            s = s.substring(0, z);
        }
        int[] g = new int[8];
        int n = 0;
        int ellipsis = -1;
        int at = 0;
        int len = s.length();
        if (len >= 2 && s.charAt(0) == ':' && s.charAt(1) == ':') {
            ellipsis = 0;
            at = 2;
            if (at == len) {
                return v6(0, 0);
            }
        }
        while (n < 8) {
            int off = at;
            int acc = 0;
            for (; off < len; off++) {
                int d = B.hexVal(s.charAt(off));
                if (d < 0) {
                    break;
                }
                if (off - at > 3) {
                    return null;
                }
                acc = acc << 4 | d;
            }
            if (off == at) {
                return null;
            }
            if (off < len && s.charAt(off) == '.') {
                if (ellipsis < 0 && n != 6 || n > 6) {
                    return null;
                }
                long q = parse4(s, at, len);
                if (q < 0) {
                    return null;
                }
                g[n++] = (int) (q >> 16);
                g[n++] = (int) (q & 0xffff);
                at = len;
                break;
            }
            g[n++] = acc;
            at = off;
            if (at == len) {
                break;
            }
            if (s.charAt(at) != ':' || at + 1 == len) {
                return null;
            }
            at++;
            if (s.charAt(at) == ':') {
                if (ellipsis >= 0) {
                    return null;
                }
                ellipsis = n;
                at++;
                if (at == len) {
                    break;
                }
            }
        }
        if (at != len) {
            return null;
        }
        if (n < 8) {
            if (ellipsis < 0) {
                return null;
            }
            int[] full = new int[8];
            System.arraycopy(g, 0, full, 0, ellipsis);
            System.arraycopy(g, ellipsis, full, 8 - (n - ellipsis), n - ellipsis);
            g = full;
        } else if (ellipsis >= 0) {
            return null;
        }
        long hi = 0;
        long lo = 0;
        for (int i = 0; i < 4; i++) {
            hi = hi << 16 | g[i];
            lo = lo << 16 | g[i + 4];
        }
        return v6(hi, lo);
    }

    /** An IPv4 address written as IPv6 (::ffff:a.b.c.d) is that IPv4 address. */
    Ip unmap() {
        return !v4 && hi == 0 && lo >>> 32 == 0xffffL ? v4(lo) : this;
    }

    int width() {
        return v4 ? 32 : 128;
    }

    /** The address with everything after the first {@code bits} bits cleared. */
    Ip masked(int bits) {
        if (v4) {
            return bits <= 0 ? v4(0) : v4(lo & 0xffffffffL << 32 - bits);
        }
        if (bits <= 0) {
            return v6(0, 0);
        }
        if (bits <= 64) {
            return v6(bits == 64 ? hi : hi & -1L << 64 - bits, 0);
        }
        return v6(hi, bits >= 128 ? lo : lo & -1L << 128 - bits);
    }

    /** The last address of the range of that length this address lies in. */
    Ip last(int bits) {
        Ip m = masked(bits);
        if (v4) {
            return bits <= 0 ? v4(0xffffffffL) : v4(m.lo | 0xffffffffL >>> bits);
        }
        if (bits <= 64) {
            return v6(bits <= 0 ? -1L : bits == 64 ? m.hi : m.hi | -1L >>> bits, -1L);
        }
        return v6(m.hi, bits >= 128 ? m.lo : m.lo | -1L >>> bits - 64);
    }

    Ip next() {
        return v4 ? v4(lo + 1) : v6(lo == -1L ? hi + 1 : hi, lo + 1);
    }

    /** Not a client on the internet: loopback, private, link-local, carrier NAT, multicast, or no address at all. */
    static boolean isProtected(Ip a) {
        if (a == null) {
            return true;
        }
        if (a.v4) {
            int b0 = (int) (a.lo >> 24);
            int b1 = (int) (a.lo >> 16 & 0xff);
            return a.lo == 0 || b0 == 127 || b0 == 10 || b0 == 172 && b1 >= 16 && b1 <= 31 || b0 == 192 && b1 == 168
                || b0 == 169 && b1 == 254 || b0 >= 224 && b0 <= 239 || b0 == 100 && b1 >= 64 && b1 <= 127;
        }
        int h = (int) (a.hi >>> 48);
        return a.hi == 0 && (a.lo == 0 || a.lo == 1) || (h & 0xfe00) == 0xfc00 || (h & 0xffc0) == 0xfe80 || (h & 0xff00) == 0xff00;
    }

    boolean loopback() {
        return v4 ? lo >> 24 == 127 : hi == 0 && lo == 1;
    }

    @Override
    public int compareTo(Ip o) {
        if (v4 != o.v4) {
            return v4 ? -1 : 1;
        }
        int c = Long.compareUnsigned(hi, o.hi);
        return c != 0 ? c : Long.compareUnsigned(lo, o.lo);
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Ip && ((Ip) o).v4 == v4 && ((Ip) o).hi == hi && ((Ip) o).lo == lo;
    }

    @Override
    public int hashCode() {
        long h = hi * 0x9e3779b97f4a7c15L ^ lo;
        h = (h ^ h >>> 32) * 0xd6e8feb86659fd93L;
        return (int) (h ^ h >>> 32) + (v4 ? 1 : 0);
    }

    @Override
    public String toString() {
        if (v4) {
            return (lo >> 24) + "." + (lo >> 16 & 0xff) + "." + (lo >> 8 & 0xff) + "." + (lo & 0xff);
        }
        int[] g = new int[8];
        for (int i = 0; i < 4; i++) {
            g[i] = (int) (hi >>> 48 - 16 * i & 0xffff);
            g[i + 4] = (int) (lo >>> 48 - 16 * i & 0xffff);
        }
        int from = -1;
        int run = 1; // a single zero group is written out
        for (int i = 0; i < 8; i++) {
            int j = i;
            while (j < 8 && g[j] == 0) {
                j++;
            }
            if (j - i > run) {
                from = i;
                run = j - i;
            }
            i = Math.max(i, j - 1);
        }
        StringBuilder b = new StringBuilder(39);
        for (int i = 0; i < 8; i++) {
            if (i == from) {
                b.append("::");
                i += run - 1;
                continue;
            }
            if (b.length() > 0 && b.charAt(b.length() - 1) != ':') {
                b.append(':');
            }
            b.append(Integer.toHexString(g[i]));
        }
        return b.toString();
    }

    /** A range: its first address and the number of leading bits all its addresses share. */
    static final class Net {
        final Ip addr;
        final int bits;

        Net(Ip addr, int bits) {
            this.addr = addr.masked(bits);
            this.bits = bits;
        }

        /** "address/bits"; null when malformed. The address is kept as written in {@code raw[0]} when given. */
        static Net parse(String s, Ip[] raw) {
            int i = s.lastIndexOf('/');
            if (i < 0 || s.indexOf('%') >= 0) {
                return null;
            }
            Ip a = strict(s.substring(0, i));
            String b = s.substring(i + 1);
            if (a == null || b.isEmpty() || b.length() > 3 || !B.digits(b) || b.length() > 1 && b.charAt(0) == '0') {
                return null;
            }
            int bits = Integer.parseInt(b);
            if (bits > a.width()) {
                return null;
            }
            if (raw != null) {
                raw[0] = a;
            }
            return new Net(a, bits);
        }

        boolean has(Ip a) {
            return a.v4 == addr.v4 && a.masked(bits).equals(addr);
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Net && ((Net) o).bits == bits && ((Net) o).addr.equals(addr);
        }

        @Override
        public int hashCode() {
            return addr.hashCode() * 31 + bits;
        }

        @Override
        public String toString() {
            return addr + "/" + bits;
        }
    }
}
