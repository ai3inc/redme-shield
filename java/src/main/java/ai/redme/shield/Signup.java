package ai.redme.shield;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Does a registration look like a script that is testing the application? The same rules, in the same order, in every
 * engine. Text is looked at as ASCII characters, one at a time, so the work is bounded by the lengths below. What is
 * remembered is kept in this process, as keyed hashes only.
 */
final class Signup {
    static final int MAX_EMAIL = 320; // characters of an e-mail address that are looked at
    private static final int MAX_TEXT = 200; // characters of a name or an organisation that are looked at
    private static final int MAX_ENTRIES = 4096; // networks, and counters, remembered at a time; the oldest goes first
    private static final long WINDOW = 86400; // seconds a sign-up is remembered
    private static final long STAMP = 6 * 3600; // a time this close to now is a stamp made for this sign-up
    private static final long OLD_STAMP = 30 * 86400; // further away, a number of 10 or 13 digits is not read as a time
    private static final int MAX_COUNTERS = 4; // counters of one mailbox that are looked at

    /**
     * What is being tested, said in a word. Left out on purpose, because people and organisations are called so or write so:
     * test, tester, qa, demo, hacker, exploit, pentest and its forms, and every short form that is also somebody's initials.
     */
    private static final String WORD = "privesc";
    /** An expression that a database, a template or a page would run, in a name. It never makes "high". */
    private static final Pattern PAYLOAD = Rules.rx("signupPayloadRx");

    private static final class Seen {
        final String who;
        final long at;

        Seen(String who, long at) {
            this.who = who;
            this.at = at;
        }
    }

    /** The latest mailboxes by network, or by counter; the entry used last stands last. */
    private static final class Table {
        private final Map<String, List<Seen>> at = new LinkedHashMap<String, List<Seen>>();

        private static boolean live(long at, long now) {
            return Math.abs(now - at) < WINDOW;
        }

        /**
         * Notes that the mailbox was seen under the key, and returns how many other mailboxes were within the window (keep is
         * the number of latest mailboxes that are kept).
         */
        int others(String key, String me, long now, int keep) {
            List<Seen> seen = new ArrayList<Seen>(keep);
            seen.add(new Seen(me, now));
            int n = 0;
            List<Seen> had = at.remove(key);
            if (had != null) {
                for (Seen e : had) {
                    if (!e.who.equals(me) && live(e.at, now)) {
                        n++;
                        if (seen.size() < keep) {
                            seen.add(e);
                        }
                    }
                }
            }
            for (Iterator<List<Seen>> it = at.values().iterator(); it.hasNext(); ) {
                List<Seen> old = it.next();
                if (at.size() < MAX_ENTRIES && live(old.get(0).at, now)) {
                    break;
                }
                it.remove();
            }
            at.put(key, seen);
            return n;
        }
    }

    private final Table nets = new Table(); // guarded by this
    private final Table counters = new Table(); // guarded by this

    private static boolean digit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean upper(char c) {
        return c >= 'A' && c <= 'Z';
    }

    private static boolean lower(char c) {
        return c >= 'a' && c <= 'z';
    }

    private static boolean letter(char c) {
        return upper(c) || lower(c);
    }

    /** A to Z only: the same in every engine. */
    private static String asciiLower(String s) {
        char[] b = s.toCharArray();
        for (int i = 0; i < b.length; i++) {
            if (upper(b[i])) {
                b[i] += 32;
            }
        }
        return new String(b);
    }

    /**
     * The first characters as ASCII: a Latin letter with a mark (U+00C0 to U+023F) becomes "z", so that it still belongs to
     * its word, and any other character a space. The second value is the text those characters take up.
     */
    private static String[] text(String v, int limit) {
        StringBuilder b = new StringBuilder();
        int i = 0;
        while (i < v.length() && b.length() < limit) {
            int r = B.rune(v, i);
            int cp = r >>> 3;
            b.append(cp < 0x80 ? (char) cp : cp >= 0xc0 && cp <= 0x23f ? 'z' : ' ');
            i += r & 7;
        }
        return new String[] {b.toString(), v.substring(0, i)};
    }

    /** Every run of digits, whole. */
    private static List<String> runs(String t) {
        List<String> out = new ArrayList<String>();
        int start = -1;
        for (int i = 0; i <= t.length(); i++) {
            if (i < t.length() && digit(t.charAt(i))) {
                start = start < 0 ? i : start;
            } else if (start >= 0) {
                out.add(t.substring(start, i));
                start = -1;
            }
        }
        return out;
    }

    private static boolean between(String x, String lo, String hi) {
        return x.compareTo(lo) >= 0 && x.compareTo(hi) <= 0;
    }

    private static boolean month(String x) {
        return between(x, "01", "12");
    }

    private static boolean day(String x) {
        return between(x, "01", "31");
    }

    private static boolean year(String x) {
        return x.equals("19") || x.equals("20");
    }

    /**
     * A run of 5 to 8 digits that people write for other reasons than counting: a repeated group (88888, 2525, 606606), a
     * sequence (23456, 87654, 90123), a date in any common order, or a number that starts with a year.
     */
    private static boolean ordinary(String d) {
        int n = d.length();
        for (int p = 1; p <= n / 2; p++) {
            if (d.startsWith(d.substring(p))) {
                return true;
            }
        }
        int first = (d.charAt(1) - d.charAt(0) + 10) % 10;
        if (first == 1 || first == 9) {
            int i = 2;
            while (i < n && (d.charAt(i) - d.charAt(i - 1) + 10) % 10 == first) {
                i++;
            }
            if (i == n) {
                return true;
            }
        }
        String a = d.substring(0, 2);
        String b = d.substring(2, 4);
        if (n == 6) {
            String c = d.substring(4);
            return month(b) && (day(c) || day(a)) || month(a) && day(b) || year(a) && month(c);
        }
        if (n >= 7 && year(a)) {
            return true;
        }
        return n == 8 && year(d.substring(4, 6)) && (month(a) && day(b) || day(a) && month(b));
    }

    /** The letters and digits only, in lower case. */
    private static String plain(String t) {
        StringBuilder b = new StringBuilder(t.length());
        for (int i = 0; i < t.length(); i++) {
            if (letter(t.charAt(i)) || digit(t.charAt(i))) {
                b.append(t.charAt(i));
            }
        }
        return asciiLower(b.toString());
    }

    /** Cuts the characters U+0000 to U+0020 off both ends. */
    private static String edge(String s) {
        int a = 0;
        int z = s.length();
        while (a < z && s.charAt(a) <= ' ') {
            a++;
        }
        while (z > a && s.charAt(z - 1) <= ' ') {
            z--;
        }
        return s.substring(a, z);
    }

    private static String before(String s, char c) {
        int i = s.indexOf(c);
        return i < 0 ? s : s.substring(0, i);
    }

    /** One person's spellings of one mailbox (A to Z in either case, dots, +tag, spaces around it) as one text. */
    static String mailbox(String raw) {
        String typed = edge(raw);
        int at = typed.lastIndexOf('@');
        return asciiLower(before(typed.substring(0, at), '+').replace(".", "") + typed.substring(at));
    }

    /** The network of an address (IPv4 /24, IPv6 /64), or "" when there is none to count by. */
    private static String net(String raw) {
        String ip = edge(B.cut(raw, 256));
        for (int i = 0; i < ip.length(); i++) {
            if (ip.charAt(i) < ' ' || ip.charAt(i) > '~') {
                return "";
            }
        }
        ip = B.trimRight(B.trimLeft(before(ip, ','), " "), " ");
        int end = ip.indexOf(']');
        if (end > 0 && ip.charAt(0) == '[') {
            ip = ip.substring(1, end);
        } else if (ip.indexOf(':') >= 0 && ip.indexOf(':') == ip.lastIndexOf(':') && ip.indexOf('.') >= 0) {
            ip = before(ip, ':');
        }
        if (ip.indexOf(':') >= 0) {
            ip = before(ip, '%'); // a zone identifier exists only on IPv6 addresses
        }
        Ip a = Ip.strict(ip);
        a = a == null ? null : a.unmap();
        return Ip.isProtected(a) ? "" : new Ip.Net(a, a.v4 ? 24 : 64).toString();
    }

    /**
     * Adds what in the text is test wording: "" for the word above, the number for a role with a number. A whole word counts.
     * A word ends where the letters end, or where a new one starts inside them (MOSSPrivEsc is MOSS, Priv, Esc); two such
     * parts are also read together (PrivEsc).
     */
    private static void wording(String t, Set<String> out) {
        int n = t.length();
        for (int i = 0; i < n; ) {
            if (!letter(t.charAt(i))) {
                i++;
                continue;
            }
            List<Integer> cuts = new ArrayList<Integer>();
            cuts.add(i);
            int e = i + 1;
            for (; e < n && letter(t.charAt(e)); e++) {
                if (upper(t.charAt(e)) && (lower(t.charAt(e - 1)) || e + 1 < n && lower(t.charAt(e + 1)))) {
                    cuts.add(e);
                }
            }
            cuts.add(e);
            int at = e < n && !digit(t.charAt(e)) ? e + 1 : e;
            String number = at < n && digit(t.charAt(at)) ? runs(t.substring(at)).get(0) : "";
            word(t.substring(i, e), number, out);
            for (int k = 0; k + 1 < cuts.size(); k++) {
                int to = cuts.get(k + 1);
                word(t.substring(cuts.get(k), to), to == e ? number : "", out);
                if (k + 2 < cuts.size()) {
                    to = cuts.get(k + 2);
                    word(t.substring(cuts.get(k), to), to == e ? number : "", out);
                }
            }
            i = e;
        }
    }

    private static void word(String raw, String number, Set<String> out) {
        String part = asciiLower(raw);
        if (part.equals(WORD)) {
            out.add("");
        } else if (!number.isEmpty() && (part.equals("victim") || part.equals("attacker"))) {
            out.add(number);
        }
    }

    /** Byte strings in; now in Unix seconds. */
    SignupRisk risk(String email, String rawName, String rawOrg, String ip, long now, Canary c, MailList list) {
        String[] m = text(email, MAX_EMAIL);
        String name = text(rawName, MAX_TEXT)[0];
        String org = text(rawOrg, MAX_TEXT)[0];
        int sign = m[0].lastIndexOf('@');
        String local = sign > 0 ? m[0].substring(0, sign) : "";

        boolean fresh = false;
        boolean old = false;
        List<String> numbers = new ArrayList<String>();
        Set<String> box = new HashSet<String>(); // the numbers behind the reasons of the mailbox
        for (String run : runs(local)) {
            int len = run.length();
            if (len == 10 || len == 13) {
                long away = Math.abs(now - Long.parseLong(run.substring(0, 10)));
                fresh |= away <= STAMP;
                if (away <= OLD_STAMP) {
                    old = true;
                    box.add(run);
                }
            } else if (len >= 5 && len <= 8 && numbers.size() < MAX_COUNTERS && !numbers.contains(run) && !ordinary(run)) {
                numbers.add(run);
            }
        }
        old &= !fresh;

        // A name that is simply the mailbox's own name (a nickname, or a form that fills it in) repeats nothing.
        String ownLocal = plain(local);
        String ownBase = plain(before(local, '+'));
        boolean echo = false;
        for (String f : new String[] {name, org}) {
            String p = plain(f);
            if (p.equals(ownLocal) || p.equals(ownBase)) {
                continue;
            }
            for (String run : runs(f)) {
                if (numbers.contains(run)) {
                    echo = true;
                    box.add(run);
                }
            }
        }

        boolean shared = false;
        boolean burst = false;
        if (!local.isEmpty()) {
            String me = c.h("su|m|" + mailbox(m[1])).substring(0, 24);
            String net = net(ip);
            synchronized (this) {
                for (String run : numbers) {
                    if (counters.others(c.h("su|c|" + run).substring(0, 24), me, now, 2) >= 1) {
                        shared = true;
                        box.add(run);
                    }
                }
                burst = !net.isEmpty() && nets.others(c.h("su|n|" + net).substring(0, 24), me, now, 3) >= 2;
            }
        }
        Set<String> words = new HashSet<String>();
        boolean payload = false;
        for (String t : new String[] {name, org, local}) {
            wording(t, words);
            payload |= PAYLOAD.matcher(asciiLower(t)).find();
        }

        List<String> reasons = new ArrayList<String>();
        add(reasons, fresh, "timestamped_mailbox");
        add(reasons, old, "timestamped_mailbox_old");
        add(reasons, echo, "counter_echo");
        add(reasons, shared, "counter_shared");
        add(reasons, !words.isEmpty(), "test_wording");
        add(reasons, burst, "address_burst");
        add(reasons, payload, "injection_payload");
        add(reasons, list.has(email), "disposable_mailbox");
        // Two families make high. Not a shared number and a burst alone: the same few people are behind both. And not a role
        // and the mailbox when both reasons are the same number ("victim" and its own number, repeated).
        boolean two = false;
        for (String w : words) {
            two |= box.size() > 1 || box.size() == 1 && !box.contains(w);
        }
        boolean high = fresh || two || burst && (!words.isEmpty() || old || echo);
        return new SignupRisk(high ? "high" : reasons.isEmpty() ? "none" : "review", reasons);
    }

    private static void add(List<String> reasons, boolean hit, String name) {
        if (hit) {
            reasons.add(name);
        }
    }
}
