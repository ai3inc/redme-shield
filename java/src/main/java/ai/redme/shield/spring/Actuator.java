package ai.redme.shield.spring;

import java.util.Collections;
import java.util.Set;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;

/**
 * Whether the application itself answers at the path of the actuator's env endpoint, which is a decoy path otherwise. Read
 * from the settings, not from the beans of the actuator: the filter is made before those, and must not make them early.
 */
final class Actuator {
    private static final String ENDPOINT = "org.springframework.boot.actuate.env.EnvironmentEndpoint";

    private Actuator() {}

    /** The path of the endpoint on the port of the application, or null when it is not exposed there. */
    static String envPath(Environment env) {
        if (!ClassUtils.isPresent(ENDPOINT, Actuator.class.getClassLoader())) {
            return null;
        }
        Binder b = Binder.get(env);
        // On a port of its own the endpoint is served by another web server, which this filter is not in front of.
        Integer port = b.bind("server.port", Integer.class).orElse(null);
        Integer own = b.bind("management.server.port", Integer.class).orElse(null);
        boolean same = own == null || port == null && own == 8080 || own != 0 && own.equals(port);
        if (!same || !available(b) || !named(b, "include") || named(b, "exclude")) {
            return null;
        }
        String base = text(b, "management.endpoints.web.base-path", "/actuator");
        String mapped = text(b, "management.endpoints.web.path-mapping.env", "env");
        return part(text(b, "server.servlet.context-path", "")) + part(text(b, "spring.mvc.servlet.path", "")) + part(base) + part(mapped);
    }

    private static String text(Binder b, String name, String dflt) {
        return b.bind(name, String.class).orElse(dflt).trim();
    }

    /** "/x" for "x", "/x" and "/x/"; nothing for "" and "/". */
    private static String part(String p) {
        String v = p.startsWith("/") ? p : "/" + p;
        while (v.endsWith("/")) {
            v = v.substring(0, v.length() - 1);
        }
        return v;
    }

    /** The endpoint is switched on: "enabled" up to Spring Boot 3.3, "access" after it. */
    private static boolean available(Binder b) {
        if (text(b, "management.endpoints.access.max-permitted", "").equalsIgnoreCase("none")) {
            return false;
        }
        String access = text(b, "management.endpoint.env.access", "");
        String enabled = text(b, "management.endpoint.env.enabled", "");
        if (access.isEmpty() && enabled.isEmpty()) {
            access = text(b, "management.endpoints.access.default", "");
            enabled = text(b, "management.endpoints.enabled-by-default", "");
        }
        return !access.equalsIgnoreCase("none") && !enabled.equalsIgnoreCase("false");
    }

    private static boolean named(Binder b, String list) {
        Set<String> all = b.bind("management.endpoints.web.exposure." + list, Bindable.setOf(String.class)).orElse(Collections.<String>emptySet());
        for (String v : all) {
            String id = v.trim().replace("-", "").replace(".", "");
            if (id.equals("*") || id.equalsIgnoreCase("env")) {
                return true;
            }
        }
        return false;
    }
}
