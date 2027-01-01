package ai.redme.shield;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The tables every engine shares: decoys, paths nobody asks an application for, and the names no pushed rule may cover.
 * They are read from the jar; java/tools/sync_spec.py writes them there from the Go engine.
 */
final class Rules {
    private Rules() {}

    /** Content type and bodies of one kind of decoy. */
    static final class Kind {
        final String contentType;
        final List<String> variants;

        Kind(String contentType, List<String> variants) {
            this.contentType = contentType;
            this.variants = variants;
        }
    }

    private static final class File {
        final String kind;
        final Pattern rx;

        File(String kind, Pattern rx) {
            this.kind = kind;
            this.rx = rx;
        }
    }

    /** Path to kind: paths that public scanner wordlists probe and that an application has no reason to serve. */
    static final Map<String, String> DECOYS = new HashMap<String, String>();
    static final Map<String, Kind> KINDS = new HashMap<String, Kind>();
    /** The lists from which an installation takes the made-up names its decoys agree on. */
    static final List<List<String>> WORLD = new ArrayList<List<String>>();

    static final Map<String, String> LEGACY_KINDS = new HashMap<String, String>();
    static final Map<String, String> NOTICE_PREFIX = new HashMap<String, String>();

    static final String[] SCANNER_UAS;
    static final String[] HEADLESS_UAS;

    private static final String[] BENIGN_UAS;
    private static final String[] BENIGN_UAS_FOLDED;
    private static final String[] BENIGN_PATHS;
    /** Folders nearly every application serves from: a path rule inside one must name at least four characters more. */
    private static final List<String> BENIGN_DIRS = new ArrayList<String>();
    private static final Set<String> BENIGN_BARE = new HashSet<String>();

    // Paths nobody who uses an application asks for, besides the exact ones in the decoy table: a copy of a secret file
    // under another name or in another folder, a path that climbs out of the web root, a system file, the cloud metadata
    // address. A request a browser assembled is left to the application (an image link on any page can make a browser
    // ask), and so are the pages of a file browser or a code host, which show such files on purpose, and a published
    // template (.env.example).
    private static final Pattern NEVER_SHOWN;
    private static final Pattern NEVER_ANYWHERE;
    static final Pattern NEVER_PAYLOAD;
    /** What can follow a quote, a digit, a bracket or a semicolon there. */
    private static final String[] PAYLOAD_WORDS = {"or", "and", "union", "select", "pg_sleep", "benchmark", "extractvalue", "updatexml", "waitfor"};
    private static final Pattern NEVER_TWICE;
    private static final Pattern NEVER_SYSTEM;
    private static final Pattern NEVER_CLIMB;
    private static final List<File> NEVER_FILES = new ArrayList<File>();
    private static final String[] NEVER_WORDS;
    /** Every pattern above needs one of these; looking for them is cheaper. The first four have no dot. */
    private static final String[] NEVER_HINTS;
    /** Link previews and search engines fetch whatever address somebody posted. */
    static final Pattern NEVER_PREVIEW;
    static final Map<String, Object> RAW;

    static {
        LEGACY_KINDS.put("git", "git_config");
        LEGACY_KINDS.put("aws", "aws_credentials");
        LEGACY_KINDS.put("backup", "env");
        LEGACY_KINDS.put("actuator", "actuator_env");
        NOTICE_PREFIX.put("env", "# ");
        NOTICE_PREFIX.put("aws_credentials", "# ");
        NOTICE_PREFIX.put("php", "// ");
        NOTICE_PREFIX.put("sql", "-- ");

        Map<String, Object> d = Json.map(Json.parse(resource("decoys.json")));
        for (Map.Entry<String, Object> e : Json.map(d.get("paths")).entrySet()) {
            DECOYS.put(e.getKey(), (String) e.getValue());
        }
        for (Map.Entry<String, Object> e : Json.map(d.get("kinds")).entrySet()) {
            List<Object> row = Json.list(e.getValue());
            KINDS.put(e.getKey(), new Kind((String) row.get(0), Json.strings(row.get(1))));
        }
        for (Object l : Json.list(d.get("world"))) {
            WORLD.add(Json.strings(l));
        }

        RAW = Json.map(Json.parse(resource("rules.json")));
        SCANNER_UAS = words("scannerUAs");
        HEADLESS_UAS = words("headlessUAs");
        BENIGN_UAS = words("benignUAs");
        BENIGN_PATHS = words("benignPaths");
        BENIGN_UAS_FOLDED = new String[BENIGN_UAS.length];
        for (int i = 0; i < BENIGN_UAS.length; i++) {
            BENIGN_UAS_FOLDED[i] = foldDigits(BENIGN_UAS[i]);
        }
        for (String p : BENIGN_PATHS) {
            if (p.length() > 1 && p.endsWith("/")) {
                BENIGN_DIRS.add(p);
                p = p.substring(0, p.length() - 1);
            }
            BENIGN_BARE.add(p);
        }
        NEVER_SHOWN = rx("neverShownRx");
        NEVER_ANYWHERE = rx("neverAnywhereRx");
        NEVER_PAYLOAD = rx("neverPayloadRx");
        NEVER_TWICE = rx("neverTwiceRx");
        NEVER_SYSTEM = rx("neverSystemRx");
        NEVER_CLIMB = rx("neverClimbRx");
        NEVER_PREVIEW = rx("neverPreviewRx");
        NEVER_WORDS = words("neverWords");
        NEVER_HINTS = words("neverHints");
        for (Object o : Json.list(RAW.get("neverFiles"))) {
            List<String> row = Json.strings(o);
            NEVER_FILES.add(new File(row.get(0), compile(row.get(1))));
        }
    }

    static String resource(String name) {
        InputStream in = Rules.class.getResourceAsStream(name);
        if (in == null) {
            throw new IllegalStateException("redme-shield: " + name + " is missing from the jar");
        }
        try {
            try {
                ByteArrayOutputStream b = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                for (int n = in.read(buf); n >= 0; n = in.read(buf)) {
                    b.write(buf, 0, n);
                }
                return B.of(b.toByteArray());
            } finally {
                in.close();
            }
        } catch (IOException e) {
            throw new IllegalStateException("redme-shield: " + name + " cannot be read", e);
        }
    }

    static String[] words(String name) {
        List<String> l = Json.strings(RAW.get(name));
        return l.toArray(new String[0]);
    }

    static Pattern rx(String name) {
        return compile((String) RAW.get(name));
    }

    /**
     * An expression of the shared tables for java.util.regex. Two things differ from the engines it was written for: "$"
     * there is the very end of the text (here it would also match before a final line break), and matching there never
     * goes back. A repeated group goes back, and one step of the stack deeper for every round; what follows each of
     * these groups cannot begin inside it, so giving nothing back changes no answer.
     */
    static Pattern compile(String go) {
        String j = go.replace("(?:%20|\\+|[ \\t])*", "(?:%20|\\+|[ \\t])*+")
            .replace("(?:%20|\\+|[ \\t])+", "(?:%20|\\+|[ \\t])++")
            .replace("(?:%20|[ \\t])*", "(?:%20|[ \\t])*+")
            .replace("(?:[0-9:.]|%3a)+", "(?:[0-9:.]|%3a)++")
            .replace("(?:[^/.][^/]*/)*", "(?:[^/.][^/]*+/)*+");
        StringBuilder b = new StringBuilder(j.length() + 16);
        boolean set = false;
        for (int i = 0; i < j.length(); i++) {
            char c = j.charAt(i);
            if (c == '\\') {
                b.append(c).append(j.charAt(++i));
            } else if (c == '$' && !set) {
                b.append("\\z");
            } else {
                set = c == '[' || set && c != ']';
                b.append(c);
            }
        }
        return Pattern.compile(b.toString());
    }

    static boolean containsAny(String s, String[] words) {
        for (String w : words) {
            if (s.contains(w)) {
                return true;
            }
        }
        return false;
    }

    static String firstIn(String s, String[] words) {
        for (String w : words) {
            if (s.contains(w)) {
                return w;
            }
        }
        return "";
    }

    /**
     * The ".." of a path lead above the web root. A ".." that stays inside it can come from a client that joins URLs badly.
     */
    static boolean climbsOut(String pl) {
        if (!pl.contains("..")) {
            return false;
        }
        int depth = 0;
        for (String s : B.split(pl.replace("\\", "/").replace("%2f", "/").replace("%5c", "/"), '/')) {
            if (s.equals("..")) {
                if (--depth < 0) {
                    return true;
                }
            } else if (!s.isEmpty() && !s.equals(".")) {
                depth++;
            }
        }
        return false;
    }

    /**
     * NEVER_PAYLOAD finds something in the text. The expression has nine parts, and at a quote, a digit or a bracket most of them
     * have to be tried: a millisecond for a path that is nothing but quotes. So a look at the few characters every part begins
     * with comes first, and the expression is tried only where they stand. This changes no answer (a test compares the two).
     */
    static boolean payload(String s) {
        Matcher m = null;
        for (int i = 0, n = s.length(); i < n; i++) {
            if (begins(s, i, n)) {
                m = m == null ? NEVER_PAYLOAD.matcher(s) : m;
                if (m.region(i, n).lookingAt()) {
                    return true;
                }
            }
        }
        return false;
    }

    static boolean begins(String s, int i, int n) {
        switch (s.charAt(i)) {
            case '0': case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9':
                // One to four spaces follow a digit there. Without this limit "%20%20%20" would be read over and over.
                return startsWithOne(s, spaces(s, i + 1, 4), PAYLOAD_WORDS);
            case '\'': case ')': case ';':
                return startsWithOne(s, spaces(s, i + 1, n), PAYLOAD_WORDS);
            case '|':
                return s.startsWith("||", i) && startsWithOne(s, spaces(s, i + 2, n), PAYLOAD_WORDS);
            case '{':
                return s.startsWith("{{", i) && digit(s, spaces(s, i + 2, n));
            case '$':
                return brace(s, i + 1, n);
            case '%':
                if (s.startsWith("%7b%7b", i)) {
                    return digit(s, spaces(s, i + 6, n));
                }
                if (s.startsWith("%24", i)) {
                    return brace(s, i + 3, n);
                }
                int at = s.startsWith("%7c%7c", i) ? i + 6 : s.startsWith("%27", i) || s.startsWith("%29", i) || s.startsWith("%3b", i) ? i + 3 : -1;
                return at > 0 && startsWithOne(s, spaces(s, at, n), PAYLOAD_WORDS);
            default:
                return false;
        }
    }

    /** Where the spaces that start at a position end, at most so many of them. */
    private static int spaces(String s, int at, int max) {
        for (int left = max; left > 0 && at < s.length(); left--) {
            char b = s.charAt(at);
            if (b == ' ' || b == '\t' || b == '+') {
                at++;
            } else if (b == '%' && s.startsWith("%20", at)) {
                at += 3;
            } else {
                break;
            }
        }
        return at;
    }

    private static boolean digit(String s, int at) {
        return at < s.length() && s.charAt(at) >= '0' && s.charAt(at) <= '9';
    }

    private static boolean brace(String s, int at, int n) {
        int in = s.startsWith("{", at) ? at + 1 : s.startsWith("%7b", at) ? at + 3 : -1;
        return in > 0 && s.startsWith("jndi", spaces(s, in, n));
    }

    private static boolean startsWithOne(String s, int at, String[] words) {
        for (String w : words) {
            if (s.startsWith(w, at)) {
                return true;
            }
        }
        return false;
    }

    static boolean neverMethod(String m) {
        return m.isEmpty() || m.equalsIgnoreCase("GET") || m.equalsIgnoreCase("HEAD") || m.equalsIgnoreCase("POST");
    }

    /** The kind of decoy for a path nobody asks an application for, "" for any other. Takes the path in lower case. */
    static String neverPath(String pl) {
        boolean sign = false;
        boolean dot = false;
        for (int i = 0; i < pl.length(); i++) {
            switch (pl.charAt(i)) {
                case ' ': case '\t': case '\'': case '%': case '+': case '(': case '{':
                    sign = true;
                    break;
                case '.':
                    dot = true;
                    break;
                default:
            }
        }
        if (sign && containsAny(pl, NEVER_WORDS) && payload(pl) && !NEVER_SHOWN.matcher(pl).find()) {
            return "env";
        }
        return never(pl, dot);
    }

    private static String never(String pl, boolean dot) {
        boolean hint = false;
        for (int i = 0; i < (dot ? NEVER_HINTS.length : 4) && !hint; i++) {
            hint = pl.contains(NEVER_HINTS[i]);
        }
        if (!hint) {
            return "";
        }
        if (NEVER_ANYWHERE.matcher(pl).find() || NEVER_CLIMB.matcher(pl).find() && climbsOut(pl)
            || NEVER_TWICE.matcher(pl).find() && NEVER_SYSTEM.matcher(pl).find() && !NEVER_SHOWN.matcher(pl).find()) {
            return "env";
        }
        for (File f : NEVER_FILES) {
            if (f.rx.matcher(pl).find()) {
                return NEVER_SHOWN.matcher(pl).find() ? "" : f.kind;
            }
        }
        return "";
    }

    /** Every run of digits as one "0". */
    private static String foldDigits(String s) {
        StringBuilder b = new StringBuilder(s.length());
        boolean run = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean digit = c >= '0' && c <= '9';
            if (!digit) {
                b.append(c);
            } else if (!run) {
                b.append('0');
            }
            run = digit;
        }
        return b.toString();
    }

    /** The path lies in one of those folders and names less than four characters beyond it (or only a common route). */
    private static boolean underBenignDir(String v) {
        for (String d : BENIGN_DIRS) {
            if (!v.startsWith(d)) {
                continue;
            }
            String rest = v.substring(d.length());
            // one level of a version or language folder (`/api/v1/`, `/docs/en/`) is still the same folder
            int i = rest.indexOf('/');
            if (i >= 0 && B.runeCount(rest.substring(0, i)) <= 3) {
                rest = rest.substring(i + 1);
            }
            rest = B.trimRight(rest, "/");
            // ... and so is a common route below it (`/api/login`, `/app/settings`)
            if (B.runeCount(rest) < 4 || BENIGN_BARE.contains("/" + rest)) {
                return true;
            }
        }
        return false;
    }

    /** Whether a pushed rule ("ua", "prefix" or "decoy") would match ordinary traffic. */
    static boolean tooBroad(String kind, String value) {
        String v = B.lower(value);
        if (kind.equals("ua")) {
            if (v.length() < 4 || v.length() > 128) {
                return true;
            }
            for (String u : BENIGN_UAS) {
                if (u.contains(v)) {
                    return true;
                }
            }
            // The same test with every run of digits folded to one: a rule that names a browser by a version number
            // (`chrome/14`) matches ordinary traffic as much as one that names the browser.
            String folded = foldDigits(v);
            for (String u : BENIGN_UAS_FOLDED) {
                if (u.contains(folded)) {
                    return true;
                }
            }
            return false;
        }
        if (kind.equals("prefix")) {
            if (v.length() < 4 || v.length() > 256 || !v.startsWith("/")) {
                return true;
            }
            for (String p : BENIGN_PATHS) {
                if (p.startsWith(v)) {
                    return true;
                }
            }
            return underBenignDir(v);
        }
        if (kind.equals("decoy")) {
            if (v.length() < 2 || v.length() > 256 || !v.startsWith("/")) {
                return true;
            }
            for (String p : BENIGN_PATHS) {
                if (p.equals(v)) {
                    return true;
                }
            }
            return BENIGN_BARE.contains(v.endsWith("/") ? v.substring(0, v.length() - 1) : v) || underBenignDir(v);
        }
        return true;
    }

    static Map<String, String> newMap() {
        return new LinkedHashMap<String, String>();
    }
}
