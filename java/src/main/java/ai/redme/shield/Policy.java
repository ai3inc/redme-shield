package ai.redme.shield;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The signed policy. A paired rule server may add two keys to the rules document: `ent` (the plan of the workspace, for
 * display) and `policy` (settings for optional features, one section per feature). Both are read only from a response whose
 * signature was verified with the pairing secret, whatever allowUnsignedLists says. A policy is data: numbers, short strings
 * and fixed choices. Nothing in it is a pattern, a URL or code. Each section is checked in full before it is used, and a
 * section that fails any check is dropped as a whole, so the feature it configures stays off. There is no option that relaxes
 * these checks.
 */
final class Policy {
    static final String CAP = "p2";
    static final long MAX_INT = (1L << 53) - 1;
    private static final int MAX_BYTES = 256 * 1024; // the whole policy, as compact JSON
    private static final int MAX_DEPTH = 8;
    private static final int MAX_NODES = 50000; // values in one section
    private static final int MAX_STRING = 4096; // UTF-8 bytes in one string
    private static final int REFRESH_MIN = 15;
    private static final int REFRESH_MAX = 300;

    /** A section that did not pass a check, with the reason code that is reported. */
    static final class Fault extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Fault(String reason) {
            super(reason, null, false, false);
        }
    }

    /** A policy section this engine can enforce. It is the only code that reads its section. */
    abstract static class Section {
        final String name;
        /** What the engine tells the rule server it understands (sent as X-Shield-Caps). */
        final String cap;
        /** Strings of this section may contain line breaks and tabs. */
        final boolean text;

        Section(String name, String cap, boolean text) {
            this.name = name;
            this.cap = cap;
            this.text = text;
        }

        /** The local switch. A section that is off is neither announced nor applied. */
        abstract boolean enabled(Shield s);

        /** The checked value of the section, or a {@link Fault}. Pure, and all or nothing. now in Unix seconds. */
        abstract Object validate(Map<String, Object> sec, long now);

        abstract void apply(Shield s, Object value);

        /** Back to the behaviour without the section. */
        abstract void clear(Shield s);

        /** Counters for the usage report, reset by the call; null when there is nothing to report. */
        Map<String, Object> usage(Shield s) {
            return null;
        }
    }

    /** A section name that is not here is ignored without being looked at. */
    static final List<Section> SECTIONS = new ArrayList<Section>();

    static {
    }

    /** The plan of the paired workspace, for display and for the refresh interval, never to decide what a request gets. */
    static final class Ent {
        String plan = "";
        List<String> features = Collections.emptyList();
        final Map<String, Long> limits = new TreeMap<String, Long>();
        List<String> over = Collections.emptyList();
        int refreshS; // suggested seconds between rule updates; 0 = none
    }

    /**
     * What a rules document says about plan and policy, and which parts of it pass the checks. state is "none" (no plan or
     * policy in the document), "unsigned" (present but ignored), "absent" (plan only), "ok", or the reason the whole policy
     * was refused: "bad_type", "too_large", "bad_rev" or "rev_rollback".
     */
    static final class Inspection {
        String state = "none";
        Ent ent;
        long rev = -1;
        final Map<String, Object> sections = new TreeMap<String, Object>();
        final Map<String, String> rejected = new TreeMap<String, String>();
    }

    /** v as a whole number in [lo, hi], else -1 (lo is never negative). JSON has one number type: 30 and 30.0 are equal. */
    static long whole(Object v, long lo, long hi) {
        if (!(v instanceof Number)) {
            return -1;
        }
        double d = ((Number) v).doubleValue();
        return d != Math.rint(d) || Double.isInfinite(d) || d < lo || d > hi ? -1 : (long) d;
    }

    static boolean name(String s) {
        if (s.isEmpty() || s.length() > 24 || s.charAt(0) < 'a' || s.charAt(0) > 'z') {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_')) {
                return false;
            }
        }
        return true;
    }

    /** 1 to max characters of A-Z, a-z, 0-9, "_", "." and "-". */
    static boolean word(String s, int max) {
        if (s.isEmpty() || s.length() > max) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (!(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-')) {
                return false;
            }
        }
        return true;
    }

    /**
     * Control characters, the Unicode line and paragraph separators, the replacement character (which is also what invalid
     * UTF-8 and lone surrogates decode to), or too many bytes.
     */
    private static boolean badString(String v, boolean text) {
        if (v.length() > MAX_STRING) {
            return true;
        }
        for (int i = 0; i < v.length(); ) {
            int r = B.rune(v, i);
            int c = r >>> 3;
            i += r & 7;
            if (c < 0x20 && !(text && (c == '\n' || c == '\t')) || c >= 0x7f && c <= 0x9f || c == 0x2028 || c == 0x2029 || c == 0xfffd) {
                return true;
            }
        }
        return false;
    }

    /** Throws when a value in a section is not well formed. */
    static void checkShape(Object root, boolean text) {
        walk(root, 0, text, new int[1]);
    }

    private static void walk(Object v, int depth, boolean text, int[] nodes) {
        if (++nodes[0] > MAX_NODES) {
            throw new Fault("too_many");
        }
        if (v instanceof String) {
            if (badString((String) v, text)) {
                throw new Fault("bad_string");
            }
        } else if (v instanceof List || v instanceof Map) {
            if (depth >= MAX_DEPTH) {
                throw new Fault("too_deep");
            }
            if (v instanceof List) {
                for (Object x : (List<?>) v) {
                    walk(x, depth + 1, text, nodes);
                }
            } else {
                for (Map.Entry<String, Object> e : Json.map(v).entrySet()) {
                    if (!word(e.getKey(), 64)) {
                        throw new Fault("bad_key");
                    }
                    walk(e.getValue(), depth + 1, text, nodes);
                }
            }
        }
    }

    private static List<String> names(Object v, int max) {
        List<String> out = new ArrayList<String>();
        List<Object> items = Json.list(v);
        for (int i = 0; items != null && i < items.size() && i < max; i++) {
            if (items.get(i) instanceof String && name((String) items.get(i))) {
                out.add((String) items.get(i));
            }
        }
        return out;
    }

    private static Ent ent(Object v) {
        Map<String, Object> m = Json.map(v);
        if (m == null) {
            throw new Fault("bad_type");
        }
        checkShape(v, false);
        Ent e = new Ent();
        e.features = names(m.get("features"), 32);
        e.over = names(m.get("over"), 16);
        String plan = Json.str(m.get("plan"));
        e.plan = name(plan) ? plan : "";
        Map<String, Object> lim = Json.map(m.get("limits"));
        int n = 0;
        for (String k : lim == null ? new TreeSet<String>() : new TreeSet<String>(lim.keySet())) {
            if (n++ >= 16) {
                break;
            }
            long x = whole(lim.get(k), 0, MAX_INT);
            if (x >= 0 && name(k)) {
                e.limits.put(k, x);
            }
        }
        Object rs = m.get("refresh_s");
        if (rs instanceof Number && ((Number) rs).doubleValue() > 0) {
            e.refreshS = Math.max(REFRESH_MIN, (int) Math.min(REFRESH_MAX, ((Number) rs).doubleValue()));
        }
        return e;
    }

    /**
     * Checks the plan and policy keys of a rules document the way the engine does. Pure: nothing is applied.
     *
     * @param rev the policy revision already in use (-1 = none; a lower one is refused)
     * @param enabled the section names to look at (null = all known)
     */
    static Inspection inspect(String doc, boolean signed, long now, long rev, List<String> enabled) {
        Inspection out = new Inspection();
        Map<String, Object> keys = Json.map(Json.parseOr(doc, null));
        Object pv = keys == null ? null : keys.get("policy");
        Object ev = keys == null ? null : keys.get("ent");
        // A key that holds null is there: it is of the wrong type.
        boolean hasPolicy = keys != null && keys.containsKey("policy");
        boolean hasEnt = keys != null && keys.containsKey("ent");
        if (!hasPolicy && !hasEnt) {
            return out;
        }
        if (!signed) {
            out.state = "unsigned";
            return out;
        }
        if (hasEnt) {
            try {
                out.ent = ent(ev);
            } catch (Fault f) {
                out.rejected.put("ent", f.getMessage());
            }
        }
        if (!hasPolicy) {
            out.state = "absent";
            return out;
        }
        Map<String, Object> policy = Json.map(pv);
        if (policy == null) {
            out.state = "bad_type";
            return out;
        }
        if (Json.write(policy).length() > MAX_BYTES) {
            out.state = "too_large";
            return out;
        }
        long got = whole(policy.get("rev"), 0, MAX_INT);
        if (got < 0) {
            out.state = "bad_rev";
            return out;
        }
        if (rev >= 0 && got < rev) {
            out.state = "rev_rollback";
            return out;
        }
        out.state = "ok";
        out.rev = got;
        for (Section h : SECTIONS) {
            if (!policy.containsKey(h.name) || enabled != null && !enabled.contains(h.name)) {
                continue;
            }
            try {
                Object sec = policy.get(h.name);
                checkShape(sec, h.text);
                if (Json.map(sec) == null) {
                    throw new Fault("bad_type");
                }
                out.sections.put(h.name, h.validate(Json.map(sec), now));
            } catch (Fault f) {
                out.rejected.put(h.name, B.cut(f.getMessage(), 32));
            } catch (RuntimeException e) {
                out.rejected.put(h.name, "error");
            }
        }
        return out;
    }

    /** What an engine of this release announces when nothing is switched off, without the usage report. */
    static String allCaps() {
        StringBuilder b = new StringBuilder(CAP);
        for (Section h : SECTIONS) {
            b.append(';').append(h.cap);
        }
        return b.toString();
    }

    // ---- what is in force for one engine ----

    private final Shield s;
    final boolean on;
    final List<Section> enabled = new ArrayList<Section>();
    // Guarded by this.
    private long rev = -1;
    private long seq = -1;
    private long okAt;
    private boolean confirmable;
    private Ent ent;
    private List<String> applied = Collections.emptyList();
    private Map<String, String> rejected = new TreeMap<String, String>();

    Policy(Shield s, boolean on) {
        this.s = s;
        this.on = on;
    }

    /** Called once the features have read their local switches. */
    void start() {
        for (Section h : SECTIONS) {
            if (on && h.enabled(s)) {
                enabled.add(h);
            }
        }
    }

    /** Forgets plan and policy: every optional feature a policy configured is off, the built-in rules go on. */
    synchronized void drop() {
        for (Section h : enabled) {
            h.clear(s);
        }
        rev = -1;
        seq = -1;
        ent = null;
        applied = Collections.emptyList();
        rejected = new TreeMap<String, String>();
        confirmable = false;
    }

    /** Nobody confirmed what is in force for longer than that. */
    synchronized boolean olderThan(long ms) {
        return (rev >= 0 || ent != null) && s.now() - okAt > ms;
    }

    /** "Not modified": the policy in force is still the server's. */
    synchronized void confirm(boolean signed) {
        if (signed || confirmable) {
            okAt = s.now();
        }
    }

    /**
     * Whether a rules document is older than the one in use; such a document is refused as a whole. `seq` rises with every
     * document the rule server builds. The mark is taken from signed documents only and is forgotten with the lists.
     */
    synchronized boolean stale(Object v, boolean signed) {
        long n = whole(v, 0, MAX_INT);
        if (n < 0) {
            return false;
        }
        if (seq >= 0 && n < seq) {
            return true;
        }
        if (signed) {
            seq = n;
        }
        return false;
    }

    /** Milliseconds between rule updates the server asked for, 0 for none. */
    synchronized long refreshMs() {
        return ent == null ? 0 : ent.refreshS * 1000L;
    }

    /**
     * Takes plan and policy from a rules document. Only a document whose response signature was verified can add, change or
     * confirm them. An unsigned policy body may mean the server's policy changed, so it does not confirm the old one. A
     * document without policy data, when unsigned lists are allowed, leaves it confirmable by "not modified".
     */
    void accept(String doc, boolean signed) {
        if (!on) {
            return;
        }
        Map<String, String> fresh;
        Inspection r;
        synchronized (this) {
            List<String> names = new ArrayList<String>();
            for (Section h : enabled) {
                names.add(h.name);
            }
            r = inspect(doc, signed, System.currentTimeMillis() / 1000, rev, names);
            if (r.state.equals("unsigned") || r.state.equals("none") && !signed) {
                confirmable = r.state.equals("none") && !s.requireSigned;
                if (r.state.equals("unsigned")) {
                    s.logOnce("info", "policy_unsigned", "The rule server sent plan or policy data in a response without a valid signature; it was ignored.");
                }
                return;
            }
            ent = r.ent;
            if (r.state.equals("rev_rollback")) {
                // An older policy than the one in force: not applied, and it does not confirm the one in force either.
                r.rejected.put("policy", r.state);
                confirmable = false;
            } else {
                if (r.state.equals("ok")) {
                    rev = r.rev;
                } else if (!r.state.equals("none") && !r.state.equals("absent")) {
                    r.rejected.put("policy", r.state);
                }
                put(r);
                okAt = s.now();
                confirmable = true;
            }
            fresh = new TreeMap<String, String>(r.rejected);
            fresh.entrySet().removeAll(rejected.entrySet());
            rejected = r.rejected;
        }
        // Told after the lock was released, so that a callback may ask for the statistics.
        if (!r.state.equals("rev_rollback") && r.ent != null && (r.ent.plan.equals("pro") || r.ent.plan.equals("ultra"))) {
            s.logOnce("warn", "pro_engine_plan", "The plan of the workspace (" + r.ent.plan + ") has features that this open-source engine does not have. Run `java -jar redme-shield.jar init` to get the Redme Shield Pro engine; your code stays the same.");
        }
        if (r.ent != null && !r.ent.over.isEmpty()) {
            s.logOnce("info", "plan_over", "The workspace is over a limit of its plan (" + B.join(r.ent.over, ", ") + "). Protection is not affected.");
        }
        for (Map.Entry<String, String> f : fresh.entrySet()) {
            ShieldEvent e = new ShieldEvent("policy_rejected");
            e.section = f.getKey();
            e.reason = f.getValue();
            s.notify(e);
            s.logOnce("info", "policy_rejected", "A policy section from the rule server did not pass the local checks and was not applied (" + f.getKey() + ": " + f.getValue() + "). The feature it configures stays off; everything else works as before.");
        }
    }

    private void put(Inspection r) {
        List<String> done = new ArrayList<String>();
        for (Section h : enabled) {
            try {
                if (r.sections.containsKey(h.name)) {
                    h.apply(s, r.sections.get(h.name));
                    done.add(h.name);
                } else {
                    h.clear(s);
                }
            } catch (RuntimeException e) {
                h.clear(s);
                r.rejected.put(h.name, "error");
            }
        }
        applied = done;
    }

    /** What failed a check, for the usage report: at most eight. */
    synchronized List<Object> refusals() {
        List<Object> out = new ArrayList<Object>();
        for (Map.Entry<String, String> e : rejected.entrySet()) {
            if (out.size() < 8) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("s", e.getKey());
                m.put("r", e.getValue());
                out.add(m);
            }
        }
        return out;
    }

    synchronized Map<String, Object> stats() {
        Ent e = ent == null ? new Ent() : ent;
        Map<String, Object> st = new LinkedHashMap<String, Object>();
        st.put("enabled", on);
        st.put("caps", s.caps);
        st.put("plan", e.plan);
        st.put("features", new ArrayList<String>(e.features));
        st.put("limits", new TreeMap<String, Long>(e.limits));
        st.put("over", new ArrayList<String>(e.over));
        st.put("refresh_s", e.refreshS);
        st.put("rev", rev);
        st.put("sections", new ArrayList<String>(applied));
        st.put("rejected", new TreeMap<String, String>(rejected));
        return st;
    }
}
