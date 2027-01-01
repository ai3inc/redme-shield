package ai.redme.shield;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Answers "is this address listed" at a cost that does not grow with the list: exact addresses in a set, IPv4 ranges
 * bucketed by prefix length (at most 33 lookups however many ranges are loaded), IPv6 ranges in a short list.
 */
final class IpSet {
    final Set<Ip> exact = new HashSet<Ip>();
    private final Map<Integer, Set<Integer>> v4 = new HashMap<Integer, Set<Integer>>();
    private final List<Ip.Net> v6 = new ArrayList<Ip.Net>();
    private int cidrs;

    int size() {
        return exact.size() + cidrs;
    }

    boolean add(String spec, int minV4, int minV6, boolean skipProtected) {
        String raw = B.trim(spec);
        if (raw.isEmpty() || raw.length() > 64) {
            return false;
        }
        if (raw.indexOf('/') < 0) {
            Ip a = Ip.parse(raw);
            if (a == null || skipProtected && Ip.isProtected(a)) {
                return false;
            }
            exact.add(a);
            return true;
        }
        Ip[] as = new Ip[1];
        Ip.Net p = Ip.Net.parse(raw, as);
        if (p == null) {
            return false;
        }
        Ip a = as[0];
        if (a.unmap().v4 != a.v4 || skipProtected && Ip.isProtected(a)) {
            return false;
        }
        if (a.v4) {
            if (p.bits < minV4) {
                return false;
            }
            int shift = 32 - p.bits;
            Set<Integer> b = v4.get(shift);
            if (b == null) {
                b = new HashSet<Integer>();
                v4.put(shift, b);
            }
            b.add((int) (a.lo >>> shift));
        } else {
            // A range of a block list lies in global unicast space (2000::/3): nothing else is a client on the internet.
            if (p.bits < minV6 || skipProtected && a.hi >>> 61 != 1) {
                return false;
            }
            v6.add(p);
        }
        cidrs++;
        return true;
    }

    boolean has(Ip a) {
        if (a == null) {
            return false;
        }
        if (!exact.isEmpty() && exact.contains(a)) {
            return true;
        }
        if (cidrs == 0) {
            return false;
        }
        if (a.v4) {
            for (Map.Entry<Integer, Set<Integer>> e : v4.entrySet()) {
                if (e.getValue().contains((int) (a.lo >>> e.getKey()))) {
                    return true;
                }
            }
            return false;
        }
        for (Ip.Net p : v6) {
            if (p.has(a)) {
                return true;
            }
        }
        return false;
    }

    static IpSet of(Iterable<String> items) {
        IpSet s = new IpSet();
        int n = 0;
        for (String it : items) {
            if (n++ >= 4096) {
                break;
            }
            s.add(it, 0, 0, false);
        }
        return s;
    }
}
