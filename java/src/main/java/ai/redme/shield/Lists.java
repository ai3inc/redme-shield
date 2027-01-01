package ai.redme.shield;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The rules of a paired rule server, checked and ready for use. An instance is never changed after it was made; an update
 * puts another one in its place.
 */
final class Lists {
    static final Lists EMPTY = new Lists();

    final IpSet block = new IpSet();
    final Map<String, String> decoys = new HashMap<String, String>();
    final List<String> prefixes = new ArrayList<String>();
    final List<String> agents = new ArrayList<String>();
    String version = "";
    String notice = "";
    /** Which list of throw-away mailbox providers is current. */
    String mailSha = "";
    Object seq;
    int rejected;
    int rejectedRanges;

    private Lists() {}

    private static List<String> strings(Object v) {
        List<String> l = Json.strings(v);
        return l == null ? Collections.<String>emptyList() : l;
    }

    /**
     * Reads a rules document leniently, the way the other engines do: a field that arrives in a form this engine does not
     * use is read as empty. One such field must not cost the whole update. Throws {@link Json.Bad} when the text is no JSON
     * object.
     */
    static Lists read(String text, boolean more) {
        Map<String, Object> d = Json.map(Json.parse(text));
        if (d == null) {
            throw new Json.Bad("a rules document is a JSON object");
        }
        Lists out = new Lists();
        out.version = Json.str(d.get("version"));
        out.mailSha = Json.str(d.get("disposable_sha"));
        out.seq = d.get("seq");
        // One printable line only: the notice is embedded in decoy bodies.
        out.notice = B.printable(Json.str(d.get("server_notice")), 400);
        int n = 0;
        for (String raw : strings(d.get("ip"))) {
            if (n++ >= 50000) {
                break;
            }
            // As for a range: an IPv6 address of a block list lies in global unicast space (2000::/3).
            Ip a = Ip.parse(raw);
            if (!Ip.isProtected(a) && (a.v4 || a.hi >>> 61 == 1)) {
                out.block.exact.add(a);
            }
        }
        // Blast-radius guard: private ranges and anything broader than /20 (IPv4) or /48 (IPv6) are ignored.
        n = 0;
        for (String raw : strings(d.get("cidr"))) {
            if (n++ >= 10000) {
                break;
            }
            if (!out.block.add(raw, 20, 48, true)) {
                out.rejected++;
            }
        }
        out.rejectedRanges = out.rejected;
        Map<String, Object> dd = Json.map(d.get("dynamic_decoys"));
        n = 0;
        for (Map.Entry<String, Object> e : (dd == null ? Collections.<String, Object>emptyMap() : dd).entrySet()) {
            if (n++ >= 256) {
                break;
            }
            if (!e.getKey().startsWith("/")) {
                continue;
            }
            if (Rules.tooBroad("decoy", e.getKey())) {
                out.rejected++;
                continue;
            }
            String kind = Json.str(e.getValue()); // a value that is not text: the usual kind of decoy
            out.decoys.put(B.lower(e.getKey()), kind.isEmpty() ? "env" : B.cut(kind, 16));
        }
        n = 0;
        for (String p : strings(d.get("dynamic_prefixes"))) {
            if (n++ >= 128) {
                break;
            }
            if (!p.startsWith("/") || p.length() < 3) {
                continue;
            }
            if (Rules.tooBroad("prefix", p)) {
                out.rejected++;
                continue;
            }
            out.prefixes.add(B.lower(p));
        }
        n = 0;
        for (String u : strings(d.get("dynamic_uas"))) {
            if (n++ >= 128) {
                break;
            }
            if (u.length() < 4) {
                continue;
            }
            if (Rules.tooBroad("ua", u)) {
                out.rejected++;
                continue;
            }
            out.agents.add(B.lower(u));
        }
        return out;
    }
}
