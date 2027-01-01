package ai.redme.shield;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/** An event as an Elastic Common Schema (ECS 8.11.0) document with a Wazuh level. */
final class Ecs {
    private Ecs() {}

    private static final class Kind {
        final int severity;
        final String category;
        final String kind;

        Kind(int severity, String category, String kind) {
            this.severity = severity;
            this.category = category;
            this.kind = kind;
        }
    }

    /**
     * What each event becomes in a SIEM. Categories and types are pairs that the schema allows together. An event that is not
     * listed is a notice (3, configuration, info).
     */
    private static final Map<String, Kind> KINDS = new HashMap<String, Kind>();

    private static void put(int severity, String category, String kind, String... names) {
        for (String n : names) {
            KINDS.put(n, new Kind(severity, category, kind));
        }
    }

    static {
        put(12, "intrusion_detection", "info", "canary_trip");
        put(10, "intrusion_detection", "info", "quarantine", "quarantine_evicted");
        put(8, "intrusion_detection", "info", "decoy_hit", "canary_seen", "burst");
        put(6, "intrusion_detection", "denied", "refused");
        put(6, "intrusion_detection", "info", "scanner_ua", "headless_ua", "protected_hit");
        put(6, "configuration", "info", "policy_rejected", "lists_expired", "cloud_degraded");
        put(3, "web", "access", "crawler_pass", "crawler_verified");
    }

    /** The first max characters, safe to show, without spaces around them. */
    private static String text(String s, int max) {
        int i = 0;
        for (int n = 0; i < s.length() && n < max; n++) {
            i += B.rune(s, i) & 7;
        }
        return B.trimRight(B.trimLeft(Report.plain(s.substring(0, i)), " "), " ");
    }

    private static Map<String, Object> one(String k, Object v) {
        Map<String, Object> m = new LinkedHashMap<String, Object>();
        m.put(k, v);
        return m;
    }

    private static void named(Map<String, Object> doc, String field, String key, String value) {
        if (!value.isEmpty()) {
            doc.put(field, one(key, value));
        }
    }

    /** Byte strings in and out. */
    static Map<String, Object> format(ShieldEvent ev, String host, String service, String time) {
        StringBuilder b = new StringBuilder();
        String type = B.lower(text(B.in(ev.type), 64));
        for (int i = 0; i < type.length(); i++) {
            char c = type.charAt(i);
            if (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
                b.append(c);
            }
        }
        String action = b.length() == 0 ? "log" : b.toString();
        Kind k = KINDS.get(action);
        if (k == null) {
            k = new Kind(3, "configuration", "info");
        }
        String at = text(time, 64);
        Map<String, Object> own = new LinkedHashMap<String, Object>();
        own.put("edition", Shield.EDITION);
        own.put("sdk_version", Shield.SDK_VERSION);
        Map<String, Object> event = new LinkedHashMap<String, Object>();
        event.put("kind", k.category.equals("intrusion_detection") ? "alert" : "event");
        event.put("category", Collections.singletonList(k.category));
        event.put("type", Collections.singletonList(k.kind));
        event.put("module", "redme_shield");
        event.put("dataset", "redme_shield.event");
        event.put("action", action);
        event.put("severity", k.severity);
        String rule = text(ev.rule, 120);
        if (rule.isEmpty()) {
            rule = text(ev.code, 120);
        }
        Map<String, Object> ruleDoc = one("id", rule.isEmpty() ? action : rule);
        ruleDoc.put("ruleset", "redme-shield");
        Map<String, Object> doc = new LinkedHashMap<String, Object>();
        doc.put("@timestamp", at.isEmpty() ? Shield.iso(System.currentTimeMillis()) : at);
        doc.put("ecs", one("version", "8.11.0"));
        doc.put("event", event);
        doc.put("rule", ruleDoc);
        doc.put("redme_shield", own);
        doc.put("wazuh_rule_level", k.severity);
        doc.put("tags", Arrays.asList("redme-shield", "redme-shield-" + action));
        // source.ip only takes an address; a masked one (maskIPs) goes to source.address alone.
        String address = text(ev.ip, 64);
        if (!address.isEmpty()) {
            Map<String, Object> source = one("address", address);
            if (address.indexOf('%') < 0 && Ip.strict(address) != null) {
                source.put("ip", address);
            }
            doc.put("source", source);
        }
        named(doc, "url", "path", text(ev.path, 120));
        named(doc, "host", "name", text(host, 128));
        named(doc, "service", "name", text(service, 128));
        String message = text(ev.message, 240);
        if (!message.isEmpty()) {
            doc.put("message", message);
        }
        if (ev.count > 0) {
            own.put("count", ev.count);
        }
        own(own, "crawler", text(ev.crawler, 64));
        own(own, "table", text(ev.table, 32));
        own(own, "section", text(ev.section, 64));
        own(own, "reason", text(ev.reason, 120));
        return doc;
    }

    private static void own(Map<String, Object> own, String k, String v) {
        if (!v.isEmpty()) {
            own.put(k, v);
        }
    }
}
