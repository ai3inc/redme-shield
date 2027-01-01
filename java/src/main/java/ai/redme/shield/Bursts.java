package ai.redme.shield;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Counts 404 and 401 answers per address. Default: observe and report. Quarantine is opt-in, because a shared address or a
 * page with broken asset links can produce the same pattern.
 */
final class Bursts {
    private static final class State {
        long t;
        int n;
        boolean told;
        int tool; // of n: the requests no browser assembled; only these lead to a quarantine
        boolean held; // the quarantine for this minute was asked for
    }

    private final Shield s;
    private final Map<Ip, State> states = new LinkedHashMap<Ip, State>(); // guarded by itself

    Bursts(Shield s) {
        this.s = s;
    }

    void note(int status, ClientIp.Client c, String path, boolean browser) {
        if (status != 404 && status != 401 || s.burstMode.equals("off") || Ip.isProtected(c.ip)) {
            return;
        }
        Ip key = Quarantine.key(c.ip); // counted the way a quarantine names the client
        long now = s.now();
        boolean fire;
        boolean hold;
        synchronized (states) {
            State b = states.get(key);
            if (b == null || now - b.t > 60000) {
                if (b == null && states.size() >= 4096) {
                    Iterator<Ip> it = states.keySet().iterator();
                    it.next();
                    it.remove();
                }
                b = new State();
                b.t = now;
                states.put(key, b);
            }
            b.n++;
            fire = b.n >= s.burstLimit && !b.told;
            b.told |= fire;
            // A request a browser assembled is counted and reported, and leads to no quarantine: a page on another site can
            // make a visitor's browser ask for any number of paths that do not exist.
            b.tool += browser ? 0 : 1;
            hold = s.burstMode.equals("quarantine") && b.tool >= s.burstLimit && !b.held;
            b.held |= hold;
        }
        if (!fire && !hold) {
            return;
        }
        String ip = c.text();
        String id = s.crawlers.of(c.ip, true);
        if (!id.isEmpty()) {
            s.crawlers.pass(id, "burst", ip, path);
            return;
        }
        if (fire) {
            s.nBursts.increment();
            s.report.seen("burst", ip, path, "burst");
        }
        if (hold && s.enforce && !s.allowIPs.has(c.ip) && s.quarantine.set(c.ip, c.scope, "", s.quarantineTtl)) {
            s.report.seen("quarantine", ip, path, "burst");
        }
    }
}
