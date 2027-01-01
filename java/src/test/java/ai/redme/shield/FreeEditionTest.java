package ai.redme.shield;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.junit.Test;

/**
 * The open-source edition only: what it says about settings it does not act on, and that a policy section it does not know
 * changes nothing. In the private repository this file stands outside the Java module; the tool that generates the public tree
 * puts it beside the other tests.
 */
public class FreeEditionTest {
    private static Map<String, Object> plan(String plan, int rev) {
        return T.m("version", plan + "-" + rev, "seq", 1000 + rev, "ent", T.m("plan", plan, "refresh_s", 30), "policy", T.m("rev", rev));
    }

    private static Map<String, Object> policy(Shield s) {
        return T.map(T.map(s.stats().get("cloud")).get("policy"));
    }

    @Test
    public void aSettingOfTheProEngineIsSaidToDoNothing() {
        assertEquals("oss", Shield.EDITION);
        Object[][] cases = {{"", "", false}, {"off", "0", false}, {" OFF ", "no", false}, {"false", "", false}, {"swap", "", true}, {"", "observe", true}, {"detect", "on", true}, {"nonsense", "off", true}};
        for (final Object[] c : cases) {
            T.Events ev = new T.Events();
            Shield s = T.shield(ShieldOptions.from(n -> n.equals("REDME_SHIELD_QUIET") ? "1" : n.equals("REDME_SHIELD_DLP") ? (String) c[0] : n.equals("REDME_SHIELD_MAZE") ? (String) c[1] : null).seed(T.SEED).onEvent(ev));
            assertEquals(c[0] + " " + c[1], c[2], s.stats().get("warnings").toString().contains("pro_engine"));
            assertEquals((Boolean) c[2] ? 1 : 0, ev.codes("pro_engine").size());
            for (String k : new String[] {"fleet", "dlp", "maze", "chain"}) {
                assertFalse(k, s.stats().containsKey(k));
            }
        }
    }

    @Test
    public void anyOtherSettingItDoesNotHaveIsNamed() {
        Map<String, String> env = new java.util.HashMap<String, String>();
        env.put("REDME_SHIELD_MOED", "1");
        env.put("REDME_SHIELD_NO_SUCH", "off");
        env.put("REDME_SHIELD_DLP", "on");
        env.put("REDME_SHIELD_MODE", "observe");
        assertEquals(Collections.singletonList("REDME_SHIELD_MOED"), Shield.unknownSettings(env));
    }

    @Test
    public void aPlanWithMoreThanThisEngineHasIsSaidOnce() {
        Object[][] cases = {{"pro", true, 1}, {"ultra", true, 1}, {"free", true, 0}, {"pro", false, 0}};
        for (Object[] c : cases) {
            T.RuleServer h = new T.RuleServer(T.seeded().allowUnsignedLists(true));
            h.sign = (Boolean) c[1];
            h.doc = plan((String) c[0], 1);
            assertTrue(h.s.refreshNow() && h.s.refreshNow());
            assertEquals(c[0] + " " + c[1], c[2], h.events.codes("pro_engine_plan").size());
        }
    }

    @Test
    public void sectionsItDoesNotHaveChangeNothing() {
        T.RuleServer h = new T.RuleServer(T.seeded());
        h.doc = plan("pro", 1);
        h.doc.put("policy", T.m("rev", 1, "later1", T.m("names", Arrays.asList("45.1.2.3")), "later2", T.m("mode", "on"), "later3", Collections.emptyList()));
        h.doc.put("later4", T.m("paths", Arrays.asList("/made-up/zz.bak")));
        assertTrue(h.s.refreshNow());
        assertEquals(0, T.code(h.s, "45.1.2.3", "/account"));
        assertEquals(0, T.code(h.s, "45.1.2.3", "/made-up/zz.bak"));
        Map<String, Object> p = policy(h.s);
        assertEquals("pro", p.get("plan"));
        assertEquals(1, T.num(p.get("rev")));
        assertTrue(T.list(p.get("sections")).isEmpty() && T.map(p.get("rejected")).isEmpty());
        assertEquals("p2;usage1", h.lists.get(0).h.get("x-shield-caps"));
        assertEquals("p2", Policy.allCaps());
    }

    @Test
    public void whatIsAnnouncedFollowsTheLocalSwitches() {
        Object[][] cases = {{T.seeded(), "p2;usage1"}, {T.seeded().usage("off"), "p2"}, {T.seeded().policy("off"), "usage1"}, {T.seeded().quarantineScope("ip+ua"), "p2;usage1"}, {T.seeded().policy("off").usage("off"), null}};
        for (Object[] c : cases) {
            T.RuleServer h = new T.RuleServer((ShieldOptions) c[0]);
            h.s.refreshNow();
            assertEquals(c[1], h.lists.get(0).h.get("x-shield-caps"));
        }
    }

    @Test
    public void aPolicyRunsOutAndAnOlderOneIsRefused() {
        T.RuleServer h = new T.RuleServer(T.seeded().listsMaxStaleMs(60000));
        h.doc = plan("pro", 4);
        h.s.refreshNow();
        h.s.testShiftMs += 120000;
        h.s.cloud.expireIfStale();
        assertEquals(-1, T.num(policy(h.s).get("rev")));
        h.s.refreshNow();
        assertEquals(4, T.num(policy(h.s).get("rev")));
        h.doc = plan("pro", 3);
        h.doc.put("seq", 2000);
        h.s.refreshNow();
        assertEquals("rev_rollback", T.map(policy(h.s).get("rejected")).get("policy"));
        assertEquals(4, T.num(policy(h.s).get("rev")));
    }

    @Test
    public void theUsageReportHasTotalsOnly() {
        T.RuleServer h = new T.RuleServer(T.seeded());
        T.code(h.s, "45.1.2.9", "/", "Host", "shop.example.com");
        assertTrue(h.s.usage.flush());
        Set<String> keys = new HashSet<String>(T.map(Json.parse(h.other.get(0).body)).keySet());
        assertEquals(new HashSet<String>(Arrays.asList("from", "hosts", "inst", "policy_rejected", "req", "to")), keys);
        assertFalse(h.other.get(0).body.contains("example.com"));
    }
}
