package ai.redme.shield;

/**
 * What {@link ShieldOptions#onEvent} is told: detections, "crawler_pass", "crawler_verified", "cloud_degraded",
 * "cloud_recovered", "cloud_paused", "lists_expired", "policy_rejected", "protected_hit", "quarantine_evicted" or "log".
 * Text that does not apply to a type is "".
 */
public final class ShieldEvent {
    String type;
    String level = "";
    String code = "";
    String message = "";
    String rule = "";
    String ip = "";
    String path = "";
    String reason = "";
    String crawler = "";
    String section = "";
    int count;
    String table = "";

    ShieldEvent(String type) {
        this.type = type;
    }

    /** The kind of event. */
    public String type() {
        return type;
    }

    /** log: "info", "warn" or "error". */
    public String level() {
        return level;
    }

    /** log: a fixed word for the message. */
    public String code() {
        return code;
    }

    /** log: the message. */
    public String message() {
        return message;
    }

    /** The rule that matched. */
    public String rule() {
        return rule;
    }

    /** The client address (masked with {@link ShieldOptions#maskIPs}). */
    public String ip() {
        return ip;
    }

    /** The path, cut to 120 characters. */
    public String path() {
        return B.out(path);
    }

    /** Why, for the types that have a reason. */
    public String reason() {
        return reason;
    }

    /** crawler_pass, crawler_verified: the operator id. */
    public String crawler() {
        return crawler;
    }

    /** policy_rejected: the policy section that did not pass the local checks ({@link #reason} says why). */
    public String section() {
        return section;
    }

    /** quarantine_evicted: how many quarantines were given up before their time. */
    public int count() {
        return count;
    }

    /** quarantine_evicted: the table that was full ("ips", "scoped" or "wide"). */
    public String table() {
        return table;
    }


    @Override
    public String toString() {
        StringBuilder b = new StringBuilder(type);
        String[][] f = {{"level", level}, {"code", code}, {"rule", rule}, {"ip", ip}, {"path", path()}, {"reason", reason}, {"crawler", crawler}, {"section", section}, {"table", table}, {"message", message}};
        for (String[] kv : f) {
            if (!kv[1].isEmpty()) {
                b.append(' ').append(kv[0]).append('=').append(kv[1]);
            }
        }
        return b.toString();
    }
}
