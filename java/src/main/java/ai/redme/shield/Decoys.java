package ai.redme.shield;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

/**
 * The made-up files. The facts every decoy of this installation agrees on (the name of the database host, its user and
 * database, where the repository lives, who deploys, the branch, the moment the repository was cloned) are derived from the
 * seed, so a client that reads several decoys finds the same server behind all of them, on every worker and after a restart.
 */
final class Decoys {
    static final DateTimeFormatter HTTP_DATE = DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US).withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter SQL_DATE = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss", Locale.US).withZone(ZoneOffset.UTC);

    private final Canary c;
    private final String notice;
    final List<String> words = new ArrayList<String>();
    private final long cloned;
    private final String commit;

    Decoys(Canary c, String notice) {
        this.c = c;
        this.notice = notice;
        for (int i = 0; i < Rules.WORLD.size(); i++) {
            List<String> l = Rules.WORLD.get(i);
            words.add(l.get(Integer.parseInt(c.h("w|" + i).substring(0, 2), 16) % l.size()));
        }
        cloned = 1700000000L + Integer.parseInt(c.h("w|t").substring(0, 6), 16) % 34560000;
        commit = c.h("h|#git").substring(0, 40);
    }

    static String kind(String kind) {
        if (Rules.KINDS.containsKey(kind)) {
            return kind;
        }
        String k = Rules.LEGACY_KINDS.get(kind);
        return k == null ? "env" : k;
    }

    /** The decoy of a kind for one requester. more is put after the body ("" for nothing). */
    Decision render(String kind, String ip, String path, String more) {
        String k = kind(kind);
        Rules.Kind dk = Rules.KINDS.get(k);
        // One form per kind, and one secret per kind and requester: a copy of a file ("/.env.bak" beside "/.env") reads like
        // the file, and the password of the database is the same wherever a decoy names it.
        String body = dk.variants.get(Integer.parseInt(c.h("tpl|" + k).substring(0, 2), 16) % dk.variants.size());
        // The files of a clone carry its date; any other file was changed later, at a time that is its own.
        long at = cloned;
        if (!k.startsWith("git_")) {
            at += 3600 + Integer.parseInt(c.h("lm|" + path).substring(0, 6), 16) % 7772400;
        }
        if (body.contains("{T2}")) {
            body = body.replace("{T2}", c.token(ip, "#" + k + "2"));
        }
        if (body.contains("{T}")) {
            body = body.replace("{T}", c.token(ip, "#" + k));
        }
        if (body.contains("{P}")) {
            body = body.replace("{P}", c.token(ip, "#db"));
        }
        if (body.contains("{G}")) {
            body = body.replace("{G}", c.token(ip, "#git"));
        }
        if (body.contains("{")) {
            if (body.contains("{B}")) {
                body = body.replace("{B}", Base64.getEncoder().encodeToString((words.get(5) + ":" + c.token(ip, "#" + k)).getBytes(StandardCharsets.ISO_8859_1)));
            }
            body = body.replace("{H}", commit);
            for (int i = 0; i < words.size(); i++) {
                body = body.replace("{W" + i + "}", words.get(i));
            }
            body = body.replace("{TS}", Long.toString(cloned)).replace("{DT}", SQL_DATE.format(Instant.ofEpochSecond(at)));
            // Last, so that nothing in the operator's notice is taken for a placeholder.
            String prefix = Rules.NOTICE_PREFIX.get(k);
            body = body.replace("{N}", notice.isEmpty() || prefix == null ? "" : prefix + notice + "\n");
        }
        body += more;
        // Served the way a static file is: a validator made from the body and a modification date (the same on every request
        // and on every instance that shares the seed). "private" keeps shared caches and CDNs from storing it.
        return new Decision(200, dk.contentType, B.bytes(body))
            .header("ETag", "\"" + Integer.toHexString(body.length()) + "-" + c.h("e|" + body).substring(0, 16) + "\"")
            .header("Last-Modified", HTTP_DATE.format(Instant.ofEpochSecond(at)))
            .header("Cache-Control", "private, no-cache")
            .header("X-Robots-Tag", "noindex, nofollow");
    }

    /**
     * Whether a GET or HEAD request for a decoy says it already holds this very file: its If-None-Match names the validator
     * (in a list, or as a weak one, or `*`), or, without If-None-Match, its If-Modified-Since is the date of the file as it
     * was sent. A static file server answers such a request with 304.
     */
    static boolean held(ShieldRequest r, String etag, String lastModified) {
        if (etag.isEmpty() || !"GET".equals(r.method()) && !"HEAD".equals(r.method())) {
            return false;
        }
        String inm = Headers.all(r, "If-None-Match", 1025);
        if (!inm.isEmpty()) {
            if (inm.length() > 1024) {
                return false;
            }
            int n = 0;
            for (String part : B.split(inm, ',')) {
                if (n++ >= 16) {
                    break;
                }
                String v = B.trim(part);
                if (v.equals("*") || (v.startsWith("W/") ? v.substring(2) : v).equals(etag)) {
                    return true;
                }
            }
            return false;
        }
        String ims = r.get("If-Modified-Since");
        return !ims.isEmpty() && B.trim(ims).equals(lastModified);
    }
}
