package ai.redme.shield;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The command line: java -jar redme-shield.jar init. The pairing protocol, the way .env is written and the messages are the
 * same as in the other command lines (npx redme-shield, python -m redme_shield). Secrets are written to .env and never printed.
 */
public final class Cli {
    private static final String BASE = "https://redme.ai";
    private static final String COORDINATES = "ai.redme:redme-shield";
    private static final String FAILED = "Could not write .env; the new key was not stored. Create a key in the console and set it yourself.";
    private static final String PRO_DIR = "redme-shield-pro";
    private static final int PRO_MAX = 8 * 1024 * 1024;
    private static final String LOAD = "The engine reads REDME_SHIELD_* from the process environment, not from .env: load the file before starting (`set -a; . ./.env; set +a`, systemd EnvironmentFile=, docker run --env-file with the quotes removed), or set the same names on your platform.";
    private static final String TAGLINE = "open-source AI hacking shield";
    private static final String OFFLINE = "Redme Shield (MIT Open-Source Edge)";

    private static final List<String> COMMANDS = Arrays.asList("init", "status", "doctor", "selfcheck", "selftest", "crawlers", "canary");
    private static final List<String> KEYS = Arrays.asList("REDME_SHIELD_URL", "REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED", "REDME_SHIELD_MODE", "REDME_SHIELD_MIRAGE", "REDME_SHIELD_DISABLED",
            "REDME_SHIELD_TRUSTED_PROXIES", "REDME_SHIELD_CLIENT_IP_HEADER", "REDME_SHIELD_TRUST_PROXY", "REDME_SHIELD_TRUST_PROXY_HOPS", "REDME_SHIELD_ALLOW_PATHS", "REDME_SHIELD_ALLOW_IPS", "REDME_SHIELD_SBOM", "REDME_SHIELD_TEST_TOKEN",
            "REDME_SHIELD_LISTS_MAX_STALE_MS", "REDME_SHIELD_REQUIRE_SIGNED_LISTS", "REDME_SHIELD_CRAWLERS", "REDME_SHIELD_CRAWLERS_FILE", "REDME_SHIELD_CRAWLER_DOMAINS", "REDME_SHIELD_QUARANTINE_WIDEN",
            "REDME_SHIELD_POLICY", "REDME_SHIELD_DLP", "REDME_SHIELD_MAZE", "REDME_SHIELD_FLEET", "REDME_SHIELD_QUARANTINE_SCOPE");
    private static final String[] PROXIES = {
        "No proxy (clients connect straight to the app): nothing to set. The socket address is used.",
        "Exactly one reverse proxy / load balancer on a private address that appends X-Forwarded-For (nginx, AWS ALB, a Kubernetes ingress) and NO CDN or other proxy in front of it: REDME_SHIELD_TRUST_PROXY_HOPS=1",
        "Two or more of your own private-address proxies in a row, each appending the address it saw, with no CDN and nothing in front that rewrites source addresses (SNAT, Docker bridge, externalTrafficPolicy: Cluster): REDME_SHIELD_TRUSTED_PROXIES=private",
        "Cloudflare straight to the app: REDME_SHIELD_TRUSTED_PROXIES=<ranges from https://www.cloudflare.com/ips/> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip",
        "Cloudflare in front of a load balancer (ALB, nginx): REDME_SHIELD_TRUSTED_PROXIES=private,<Cloudflare ranges> and REDME_SHIELD_CLIENT_IP_HEADER=cf-connecting-ip (the header is then taken only from requests that came through those ranges)",
        "Managed platforms that hand the app one client-address header (see the platform docs for its name): REDME_SHIELD_CLIENT_IP_HEADER=<that header>. Then check shield.stats().warnings in the running app.",
        "In every case: let only your CDN / proxy reach the origin (firewall or security group), and make the proxy append to or overwrite X-Forwarded-For (nginx: proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;). A client-address header declared without proxy ranges, and REDME_SHIELD_TRUST_PROXY_HOPS of 2 or more, trust whoever can connect to the proxy in front of the app \u2014 someone who reaches it directly can name any address as the client.",
    };

    private static final Pattern SLUG = Pattern.compile("^[a-z0-9][a-z0-9-]{1,38}\\z");
    private static final Pattern KEY_ID = Pattern.compile("^[A-Za-z0-9_-]{4,128}\\z");
    private static final Pattern SECRET = Pattern.compile("^[A-Za-z0-9_-]{16,256}\\z");
    private static final Pattern KEY_SHAPE = Pattern.compile("^sk_[a-z0-9-]{2,40}_[0-9a-f]{12}\\z");
    private static final Pattern FILE = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._+-]{0,119}\\z");
    private static final Pattern IN_MAVEN = Pattern.compile("<artifactId>\\s*+redme-shield\\s*+</artifactId>\\s*+(?:<version>\\s*+([0-9]++\\.[0-9]++\\.[0-9]++))?+");
    private static final Pattern IN_GRADLE = Pattern.compile("ai\\.redme:redme-shield:([0-9]++\\.[0-9]++\\.[0-9]++)");

    /** What a command touches outside the file system; the tests put their own in its place. */
    static class World {
        PrintStream out;
        PrintStream err;
        Http.Caller net = new Http.Net();

        String env(String name) {
            String v = System.getenv(name);
            return v == null ? "" : B.in(v);
        }

        void sleep(long ms) throws InterruptedException {
            Thread.sleep(ms);
        }

        long now() {
            return System.currentTimeMillis();
        }

        boolean browse(String address) {
            try {
                List<String> cmd = browser(System.getProperty("os.name", ""), address, System.getenv("SystemRoot"));
                new ProcessBuilder(cmd).redirectErrorStream(true).redirectOutput(cmd.get(0).contains("\\") ? new File("NUL") : new File("/dev/null")).start();
                return true;
            } catch (IOException e) {
                return false;
            }
        }
    }

    /** Why a command ended; the text is shown to the person. */
    private static final class Stop extends Exception {
        private static final long serialVersionUID = 1;

        Stop(String why) {
            super(why);
        }
    }

    private final World w;
    private final Path cwd;
    private final String self;
    // the command line
    private String cmd = "";
    private String app = "";
    private String url;
    private String kind = "key";
    private String out = "";
    private boolean urlGiven;
    private boolean offline;
    private boolean browser = true;
    private boolean json;
    private boolean dns;
    private boolean help;
    private boolean version;
    private String bad = "";
    private final List<String> rest = new ArrayList<String>();

    private Cli(World w, Path cwd, String self) {
        this.w = w;
        this.cwd = cwd;
        this.self = self;
    }

    /** Runs a command and ends the virtual machine with its exit code: 0 done, 1 something is wrong, 2 not a command. */
    public static void main(String[] args) throws IOException {
        World w = new World();
        w.out = new PrintStream(System.out, true, "UTF-8");
        w.err = new PrintStream(System.err, true, "UTF-8");
        int code = run(w, args, Paths.get("").toAbsolutePath());
        w.out.flush();
        System.exit(code);
    }

    static int run(World w, String[] args, Path cwd) {
        Cli c = new Cli(w, cwd, "java -jar " + jar());
        try {
            c.parse(args);
            return c.dispatch(args.length);
        } catch (Stop e) {
            w.err.println("\n\u2717 " + e.getMessage());
        } catch (InterruptedException e) {
            w.err.println("\n\u2717 Interrupted.");
        }
        return 1;
    }

    /** The jar this class was started from, so that a line that says what to run can be copied. */
    private static String jar() {
        try {
            String p = new File(Cli.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getPath();
            Path here = Paths.get("").toAbsolutePath();
            if (p.endsWith(".jar") && p.matches("[A-Za-z0-9._/:\\\\+-]+")) {
                return Paths.get(p).startsWith(here) ? here.relativize(Paths.get(p)).toString() : p;
            }
        } catch (URISyntaxException e) {
            return "redme-shield.jar";
        } catch (RuntimeException e) {
            return "redme-shield.jar";
        }
        return "redme-shield.jar";
    }

    /** One line of ordinary text: what comes from outside went through printable() before, or is JSON of byte strings (B.out). */
    private void say(String line) {
        w.out.println(line);
    }

    private void parse(String[] args) {
        url = w.env("REDME_SHIELD_URL");
        url = url.isEmpty() ? BASE : url;
        for (int i = 0; i < args.length; i++) {
            String a = B.in(args[i]);
            String next = i + 1 < args.length ? B.in(args[i + 1]) : "";
            if (!a.startsWith("-") && i == 0) {
                cmd = a;
            } else if (a.equals("--standalone") || a.equals("--offline")) {
                offline = true;
            } else if (a.equals("--no-browser")) {
                browser = false;
            } else if (a.equals("--json")) {
                json = true;
            } else if (a.equals("--dns")) {
                dns = true;
            } else if (a.equals("--app") || a.equals("--url") || a.equals("--out") || a.equals("--kind")) {
                i++;
                if (next.isEmpty()) {
                    refuse("Option " + a + " needs a value.");
                } else if (a.equals("--kind")) {
                    kind = next;
                } else if (a.equals("--app")) {
                    app = B.lower(next);
                } else if (a.equals("--url")) {
                    url = next;
                    urlGiven = true;
                } else {
                    out = next;
                }
            } else if (a.equals("-h") || a.equals("--help")) {
                help = true;
            } else if (a.equals("-v") || a.equals("-V") || a.equals("--version")) {
                version = true;
            } else if (a.startsWith("-")) {
                refuse("Unknown option: " + printable(a, 40) + ".");
            } else {
                rest.add(a);
            }
        }
        help |= cmd.equals("help");
        version |= cmd.equals("version");
        url = B.trimRight(url, "/");
    }

    private void refuse(String why) {
        if (bad.isEmpty()) {
            bad = why;
        }
    }

    /**
     * Help and version answer first, whatever else was typed. Everything that is not a command of this tool is refused before a
     * file is written or a connection is made.
     */
    private int dispatch(int argc) throws Stop, InterruptedException {
        if (version && !help) {
            say(Shield.SDK_VERSION);
            return 0;
        }
        if (bad.isEmpty() && cmd.isEmpty() && argc > 0) {
            bad = "No command given: the command comes first.";
        } else if (bad.isEmpty() && !cmd.isEmpty() && !COMMANDS.contains(cmd)) {
            bad = "Unknown command: " + printable(cmd, 40) + ".";
        }
        if (!bad.isEmpty() && !help) {
            w.err.println(bad + " Run `" + self + " --help`.");
            return 2;
        }
        if (help || cmd.isEmpty()) {
            return help();
        }
        switch (cmd) {
            case "init": return init();
            case "status": return status();
            case "selftest": return selftest();
            case "crawlers": return crawlers();
            case "canary": return canary();
            default: return doctor();
        }
    }

    /** Text from outside as it may appear on a terminal: printable ASCII only, at most max characters. */
    static String printable(String s, int max) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length() && b.length() < max; i++) {
            if (s.charAt(i) >= 0x20 && s.charAt(i) <= 0x7e) {
                b.append(s.charAt(i));
            }
        }
        return b.toString();
    }

    // ---- pieces with shared vectors (tests/cli_vectors.json) ----

    static String slug(String raw) {
        String s = B.lower(raw.isEmpty() ? "web-app" : raw).replaceFirst("^@[^/]++/", "").replaceAll("[^a-z0-9-]++", "-").replaceAll("^-++|-++\\z", "");
        s = B.cut(s, 38);
        return SLUG.matcher(s).find() && !s.startsWith("e2e") ? s : "web-app";
    }

    /** The pairing server is https, or http on this machine only (used by tests). Returns the origin. */
    static String origin(String raw) throws Stop {
        URI u = null;
        try {
            u = new URI(raw);
        } catch (URISyntaxException e) {
            u = null; // said below
        }
        if (u == null || u.getScheme() == null || u.getHost() == null) {
            throw new Stop("The server URL is not a URL.");
        }
        String scheme = B.lower(u.getScheme());
        String host = B.lower(u.getHost());
        boolean local = host.equals("127.0.0.1") || host.equals("localhost") || host.equals("[::1]");
        if (!scheme.equals("https") && !(scheme.equals("http") && local)) {
            throw new Stop("The server URL must start with https:// (http:// is accepted for localhost only).");
        }
        if (u.getRawUserInfo() != null) {
            throw new Stop("The server URL must not contain credentials.");
        }
        int port = u.getPort() == (scheme.equals("https") ? 443 : 80) ? -1 : u.getPort();
        return scheme + "://" + host + (port < 0 ? "" : ":" + port);
    }

    private static boolean sameOrigin(String a, String b) {
        try {
            return origin(a).equals(origin(b));
        } catch (Stop e) {
            return false;
        }
    }

    /** The URL written to .env stays on the origin the pairing was started with. */
    static String lock(String base, String paired) {
        try {
            return !paired.isEmpty() && sameOrigin(base, paired) ? origin(base) : base;
        } catch (Stop e) {
            return base;
        }
    }

    /** An address the server sent, when it is plain text on the origin of the pairing server; "" otherwise. */
    static String approval(String raw, String base) {
        for (int i = 0; i < raw.length(); i++) {
            if (raw.charAt(i) < 0x21 || raw.charAt(i) > 0x7e) {
                return "";
            }
        }
        return raw.length() <= 2048 && sameOrigin(raw, base) ? raw : "";
    }

    /** The command that opens an address, by its full path where the system would look in the current folder first. */
    static List<String> browser(String os, String address, String systemRoot) {
        String o = os.toLowerCase(Locale.ROOT);
        if (o.startsWith("mac")) {
            return Arrays.asList("/usr/bin/open", address);
        }
        if (o.startsWith("windows")) {
            return Arrays.asList((systemRoot == null || systemRoot.isEmpty() ? "C:\\Windows" : systemRoot).replaceAll("[\\\\/]++\\z", "") + "\\System32\\rundll32.exe", "url.dll,FileProtocolHandler", address);
        }
        return Arrays.asList("xdg-open", address);
    }

    /** A number of seconds from a server answer: in (0, max], else the default. */
    static double seconds(Object v, double dflt, double max) {
        double f = -1;
        if (v instanceof Number) {
            f = ((Number) v).doubleValue();
        } else if (v instanceof String && ((String) v).length() < 32) {
            try {
                f = Double.parseDouble(B.trim((String) v));
            } catch (NumberFormatException e) {
                f = -1;
            }
        }
        return f > 0 && f < Double.POSITIVE_INFINITY ? Math.min(f, max) : dflt;
    }

    private static String tier(String raw) {
        String t = B.lower(raw);
        if (t.contains("ultra") || t.contains("plus")) {
            return "Redme Shield Ultra (traces attackers and sends takedown reports)";
        }
        if (t.contains("enterprise")) {
            return "Redme Shield Ultra / Enterprise";
        }
        if (t.contains("pro") || t.contains("cloud")) {
            return "Redme Shield Pro (live rule updates and leak protection)";
        }
        // Any other plan is shown as the rule server names it: a workspace that has not paid is not called Pro.
        return t.equals("free") ? "Free (connected; Shield Pro and Shield Ultra add the paid features)" : t.isEmpty() ? "not reported by the rule server" : raw;
    }

    // ---- the project ----

    private static final class Project {
        String framework = "Java (servlet)";
        boolean boot;
        boolean jakarta;
        String slug;
        String file = ""; // the build file, "" when there is none
        String engine; // null: not named there; "": without a version
    }

    private static String first(Pattern p, String text) {
        Matcher m = p.matcher(text);
        return !m.find() ? null : m.group(1) == null ? "" : m.group(1);
    }

    private Project project() {
        Project p = new Project();
        p.slug = B.in(String.valueOf(cwd.toAbsolutePath().normalize().getFileName()));
        String text = "";
        for (String f : new String[] {"pom.xml", "build.gradle", "build.gradle.kts"}) {
            text = EnvFile.small(cwd.resolve(f), 1024 * 1024);
            if (!text.isEmpty()) {
                p.file = f;
                break;
            }
        }
        if (p.file.isEmpty()) {
            return p;
        }
        boolean maven = p.file.equals("pom.xml");
        String name;
        if (maven) {
            int parent = text.indexOf("</parent>");
            name = first(Pattern.compile("<artifactId>\\s*+([^<\\s]++)"), text.substring(parent < 0 ? 0 : parent));
        } else {
            name = first(Pattern.compile("rootProject\\.name\\s*+=\\s*+[\"']([^\"']++)"), EnvFile.small(cwd.resolve("settings.gradle"), 262144) + "\n" + EnvFile.small(cwd.resolve("settings.gradle.kts"), 262144));
        }
        p.slug = name == null || name.isEmpty() ? p.slug : name;
        p.engine = first(maven ? IN_MAVEN : IN_GRADLE, text);
        if (p.engine == null && text.contains("redme-shield")) {
            p.engine = "";
        }
        p.boot = text.contains("org.springframework.boot");
        String boot = first(maven ? Pattern.compile("<artifactId>\\s*+spring-boot-(?:starter-parent|dependencies)\\s*+</artifactId>\\s*+<version>\\s*+([0-9]++)") : Pattern.compile("org\\.springframework\\.boot[\"']\\)?+\\s*+version\\s*+[\"']([0-9]++)"), text);
        p.jakarta = text.contains("jakarta.servlet") || boot != null && !boot.isEmpty() && Integer.parseInt(B.cut(boot, 6)) >= 3;
        p.framework = p.boot ? "Java (Spring Boot" + (boot == null || boot.isEmpty() ? "" : " " + boot) + ")" : text.contains("spring-webmvc") ? "Java (Spring MVC)" : p.framework;
        return p;
    }

    private static List<String> dependency(Project p) {
        if (p.file.startsWith("build.gradle")) {
            return Collections.singletonList("implementation(\"" + COORDINATES + ":" + Shield.SDK_VERSION + "\")");
        }
        return Collections.singletonList("<dependency><groupId>ai.redme</groupId><artifactId>redme-shield</artifactId><version>" + Shield.SDK_VERSION + "</version></dependency>");
    }

    /** What to add, and where. Nothing in the project is edited. */
    private void guide(Project p) {
        List<String> lines = new ArrayList<String>();
        String where;
        if (p.boot) {
            where = "Spring Boot: the dependency is enough, the filter is registered by itself";
            lines.addAll(dependency(p));
        } else {
            where = "WEB-INF/web.xml: as the first filter, with the jar in WEB-INF/lib" + (p.jakarta ? "" : " (Tomcat 10 and later, or another container of jakarta.servlet: JakartaShieldFilter)");
            lines.add("<filter>");
            lines.add("  <filter-name>redme-shield</filter-name>");
            lines.add("  <filter-class>ai.redme.shield." + (p.jakarta ? "Jakarta" : "Javax") + "ShieldFilter</filter-class>");
            lines.add("  <async-supported>true</async-supported>");
            lines.add("</filter>");
            lines.add("<filter-mapping>");
            lines.add("  <filter-name>redme-shield</filter-name><url-pattern>/*</url-pattern>");
            lines.add("  <dispatcher>REQUEST</dispatcher><dispatcher>ASYNC</dispatcher><dispatcher>ERROR</dispatcher>");
            lines.add("</filter-mapping>");
        }
        say("\nAdd this to your application \u2014 " + where + ":");
        for (String l : lines) {
            say("  " + l);
        }
        say("  " + LOAD + "\n");
    }

    private void banner() {
        say("\n[Redme] Redme Shield v" + Shield.SDK_VERSION + " \u2014 " + TAGLINE);
        say("   Forged across 748,000+ weekly live AI hacking attempts \u00b7 Open source \u2192 Shield Pro \u2192 Shield Ultra\n");
    }

    // ---- commands ----

    private int help() {
        say("Redme Shield CLI v" + Shield.SDK_VERSION + " \u2014 " + TAGLINE + "\n");
        say("Plans:");
        say("  Open source   $0, free forever                       Stopping common scans");
        say("  Shield Pro    $49/mo \u00b7 $490/yr (2 months free)       Live services that handle customer data");
        say("  Shield Ultra  $199/mo \u00b7 $1,990/yr (2 months free)    Attacks that keep coming back");
        say("  Latest prices: https://redme.ai");
        say("\nCommands (prefix each with: " + self + "):");
        say("  init                        Write a seed to .env + pair Shield Pro / Ultra in the browser");
        say("  init --offline              The engine only (100% offline, 0 keys)");
        say("  status                      Check the engine & .env Shield Pro / Ultra status");
        say("  doctor [--json] [--offline] Check install, client-IP trust, secrets, clock, rule server & overhead");
        say("  selftest                    Show decoy, quarantine and crawler pass-through on the engine, in-process");
        say("  crawlers                    List the known-crawler operators built into the engine (offline)");
        say("  crawlers check <ip> [--dns] Which known crawler an address belongs to (--dns: also reverse DNS)");
        say("  canary <label> [--kind k]   A canary to plant in your own data: key (default), bearer, session or reset");
        say("\nCloud connection: see https://redme.ai");
        return 0;
    }

    private Http.Answer post(String target, String... fields) throws IOException {
        Map<String, Object> doc = new LinkedHashMap<String, Object>();
        for (int i = 0; i < fields.length; i += 2) {
            doc.put(fields[i], fields[i + 1]);
        }
        return w.net.call("POST", target, B.bytes(Json.write(doc)), 10000, 1024 * 1024, "Content-Type", "application/json", "User-Agent", "redme-shield-cli/" + Shield.SDK_VERSION);
    }

    private static Map<String, Object> doc(Http.Answer a) {
        Map<String, Object> m = Json.map(Json.parseOr(B.of(a.body), null));
        return m == null ? Collections.<String, Object>emptyMap() : m;
    }

    /** Names a network failure without repeating the address (which the user typed) or anything that was sent. */
    private static String why(IOException e) {
        String what = e.getClass().getSimpleName().replaceAll("(?<=[a-z])(?=[A-Z])", " ").replace(" Exception", "").toLowerCase(Locale.ROOT);
        String more = e.getMessage() == null || e instanceof java.net.UnknownHostException ? "" : ": " + e.getMessage();
        return printable((what.equals("ioexception") ? "network error" : what) + more, 80);
    }

    private int init() throws Stop, InterruptedException {
        Project p = project();
        String slug = slug(app.isEmpty() ? p.slug : app);
        Path env = cwd.resolve(".env");
        banner();
        if (!offline) {
            url = origin(url);
        }
        say("  \u2713 Detected stack : " + p.framework + " (app: " + slug + ")");
        if (p.engine != null) {
            say("  \u2713 Installed Edge : " + COORDINATES + " (named in " + p.file + ", 0 dependencies)");
        } else if (!p.file.isEmpty()) {
            say("  ! " + p.file + " does not require the engine yet. Add: " + dependency(p).get(0));
        } else {
            say("  ! No pom.xml or build.gradle here: run this in the directory of your project.");
        }
        // Pairing issues a key that has to be stored in .env: that is checked now, before anything is started, so that a key
        // which was issued is never lost to a write error afterwards.
        String can = offline ? "ok" : EnvFile.writable(env);
        if (can.equals("symlink")) {
            say("  ! " + EnvFile.SYMLINK);
            say("  ! Pairing was not started: a key would have nowhere to go. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET in the file the link points to, or run this command where the real file is.");
            return 1;
        }
        if (!can.equals("ok")) {
            say("  \u2717 .env cannot be updated here (" + can + "). Pairing was not started, so no key was issued. Fix the permissions of .env or of this folder, then run init again.");
            return 1;
        }
        List<String> notes = new ArrayList<String>();
        switch (EnvFile.ensureSeed(env, w.env("REDME_SHIELD_SEED"), notes)) {
            case "created": say("  \u2713 Installation seed : REDME_SHIELD_SEED written to .env \u2014 keep it secret, use the same value on every instance"); break;
            case "symlink": say("  ! " + EnvFile.SYMLINK + " REDME_SHIELD_SEED: 32+ random characters, the same on every instance."); break;
            case "failed": say("  ! Could not write REDME_SHIELD_SEED to .env \u2014 set it yourself (32+ random characters, same on every instance)."); break;
            default: break;
        }
        for (String n : notes) {
            say("  ! " + n);
        }
        if (offline) {
            say("\n\u2713 " + OFFLINE + " is ready \u2014 100% Offline Mode.");
            say("  Connect to Redme Cloud anytime: " + self + " init (plans and prices: https://redme.ai)");
            guide(p);
            return 0;
        }
        Map<String, Object> paired = pair(slug);
        String safe = lock(url, Json.str(paired.get("url")));
        String id = Json.str(paired.get("key_id"));
        Map<String, String> keys = new LinkedHashMap<String, String>();
        keys.put("REDME_SHIELD_URL", safe);
        keys.put("REDME_SHIELD_KEY_ID", id);
        keys.put("REDME_SHIELD_SECRET", Json.str(paired.get("secret")));
        List<String> more = new ArrayList<String>();
        try {
            if (EnvFile.write(env, keys, more).equals("symlink")) {
                say("\n  ! " + EnvFile.SYMLINK);
                say("    REDME_SHIELD_URL=" + safe + "  REDME_SHIELD_KEY_ID=" + id + "  REDME_SHIELD_SECRET=<create a new key in the console; this one was not stored>");
                return 1;
            }
        } catch (IOException e) {
            throw new Stop(FAILED);
        }
        more.removeAll(notes);
        for (String n : more) {
            say("  ! " + n);
        }
        say("\n[Redme] Paired with Redme Cloud \u2014 Zero Copy-Paste");
        say("  \u2022 Active Plan : " + tier(printable(Json.str(paired.get("brain_tier")), 40)));
        say("  \u2022 Key ID     : " + printable(id, 80));
        say("  \u2022 Secret     : written to .env (not shown)");
        say("  \u2022 Live SOC   : " + safe + "/app?tab=shield");
        offer(paired.get("pro_engine"), p);
        guide(p);
        return 0;
    }

    private Map<String, Object> pair(String slug) throws Stop, InterruptedException {
        Http.Answer a;
        try {
            a = post(url + "/api/shield/cli/start", "product", slug, "stack", "java");
        } catch (IOException e) {
            throw new Stop("Could not start CLI pairing (" + why(e) + ")");
        }
        if (a.status < 200 || a.status > 299) {
            throw new Stop("Could not start CLI pairing (HTTP " + a.status + ")");
        }
        Map<String, Object> sess = doc(a);
        String device = Json.str(sess.get("device_code"));
        String poll = Json.str(sess.get("poll_secret"));
        String address = Json.str(sess.get("authorize_url"));
        if (device.isEmpty() || poll.isEmpty() || address.isEmpty()) {
            throw new Stop("Could not start CLI pairing (unexpected answer from the server).");
        }
        say("\n  -> Pair with Redme Shield Pro / Ultra (Zero Copy-Paste Browser OAuth)");
        say("     Verification Code : " + printable(Json.str(sess.get("user_code")), 40));
        say("     Authorization URL : " + printable(address, 600));
        if (browser) {
            if (approval(address, url).isEmpty()) {
                say("     ! The approval address is not on " + url + ", so your browser was not opened. Open it only if you trust it.");
            } else if (w.browse(address)) {
                say("     Opened your browser automatically \u2014 click \"Authorize\" once to finish.");
            }
        }
        long end = w.now() + (long) (seconds(sess.get("expires_in"), 600, 1800) * 1000);
        long interval = Math.max(1500, (long) (seconds(sess.get("interval"), 2, 60) * 1000));
        w.out.print("     Waiting for browser approval ");
        w.out.flush();
        try {
            while (w.now() < end) {
                w.sleep(interval);
                try {
                    a = post(url + "/api/shield/cli/poll", "device_code", device, "poll_secret", poll);
                } catch (IOException e) {
                    throw new Stop("Pairing was interrupted (" + why(e) + ")");
                }
                if (a.status == 404 || a.status == 410) {
                    throw new Stop("CLI pairing session expired.");
                }
                if (a.status >= 300 && a.status < 400) {
                    throw new Stop("The server answered the pairing request with a redirect, which is not followed (HTTP " + a.status + ").");
                }
                Map<String, Object> got = doc(a);
                String id = Json.str(got.get("key_id"));
                String secret = Json.str(got.get("secret"));
                if (Json.str(got.get("status")).equals("approved") && !id.isEmpty() && !secret.isEmpty()) {
                    // What the server may hand out as a key is letters, digits, "_" and "-" within a sensible length.
                    if (!KEY_ID.matcher(id).find() || !SECRET.matcher(secret).find()) {
                        throw new Stop("The server sent a key in a format this release does not accept, so nothing was written. Create a key in the console and set REDME_SHIELD_KEY_ID and REDME_SHIELD_SECRET yourself.");
                    }
                    return got;
                }
                w.out.print(".");
                w.out.flush();
            }
        } finally {
            w.out.println();
        }
        throw new Stop("Timed out waiting for browser authorization.");
    }

    // ---- the Pro engine of a workspace on a paid plan ----

    /**
     * Gives a workspace on a paid plan the engine that has the features of the plan. Nothing here undoes the pairing: when it
     * does not work out, the open-source engine goes on protecting the application and the reason is printed.
     */
    private void offer(Object offer, Project p) {
        if (offer == null) {
            return;
        }
        String again = "Get it in the console (" + url + "/app?tab=shield), or run " + self + " init again.";
        Map<String, Object> doc = Json.map(offer);
        Map<String, Object> files = doc == null ? null : Json.map(doc.get("files"));
        Map<String, Object> f = files == null ? null : Json.map(files.get("java"));
        String version = doc == null ? "" : Json.str(doc.get("version"));
        String name = f == null ? "" : Json.str(f.get("name"));
        String address = f == null ? "" : approval(Json.str(f.get("url")), url);
        String sum = f == null ? "" : Json.str(f.get("sha256"));
        long size = f == null ? -1 : Policy.whole(f.get("size"), 1, PRO_MAX);
        // A plain file name, an address on the pairing server itself, a size and a SHA-256: anything else is not taken.
        if (!version.matches("[0-9]{1,6}\\.[0-9]{1,6}\\.[0-9]{1,6}") || !FILE.matcher(name).find() || !name.endsWith(".jar") || address.isEmpty() || !sum.matches("[0-9a-f]{64}") || size < 1) {
            say("\n  ! Your plan includes the Redme Shield Pro engine, but its download was not described in a form this release accepts. " + again);
            return;
        }
        try {
            fetch(address, name, (int) size, sum);
        } catch (Stop e) {
            say("\n  ! The Redme Shield Pro engine was not downloaded (" + printable(e.getMessage(), 120) + "). The features of your plan are not active yet. " + again);
            return;
        }
        String rel = PRO_DIR + "/" + name;
        say("\n  \u2713 Redme Shield Pro engine " + version + " : " + rel + " (" + (size + 512) / 1024 + " KB, SHA-256 checked)");
        say("    Commit this file, and copy the folder " + PRO_DIR + "/ in your Dockerfile before the build. It replaces the open-source package; your code stays the same.");
        say("    Install it (in place of " + COORDINATES + ":" + Shield.SDK_VERSION + "):");
        if (p.file.startsWith("build.gradle")) {
            say("      implementation(files(\"" + rel + "\"))");
        } else {
            say("      mvn install:install-file -Dfile=" + rel + " -DgroupId=ai.redme -DartifactId=redme-shield -Dversion=" + version + "-pro -Dpackaging=jar");
            say("      <dependency><groupId>ai.redme</groupId><artifactId>redme-shield</artifactId><version>" + version + "-pro</version></dependency>");
        }
    }

    private void fetch(String address, String name, int size, String sum) throws Stop {
        Http.Answer a;
        try {
            a = w.net.call("GET", address, null, 60000, size, "User-Agent", "redme-shield-cli/" + Shield.SDK_VERSION);
        } catch (Http.TooLarge e) {
            throw new Stop("the file is larger than announced");
        } catch (IOException e) {
            throw new Stop(why(e));
        }
        if (a.status != 200) {
            throw new Stop("HTTP " + a.status);
        }
        if (a.body.length != size || !B.hex(B.sha256(a.body)).equals(sum)) {
            throw new Stop("the file does not match its SHA-256");
        }
        Path dir = cwd.resolve(PRO_DIR);
        try {
            if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
                Files.createDirectory(dir);
            }
        } catch (IOException e) {
            throw new Stop("the folder " + PRO_DIR + " cannot be created");
        }
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            throw new Stop(PRO_DIR + " is not a folder");
        }
        try {
            Path dest = dir.resolve(name);
            EnvFile.replace(dest, a.body, "rw-r--r--", Files.exists(dest, LinkOption.NOFOLLOW_LINKS) ? EnvFile.read(dest, false, 4 * PRO_MAX) : null);
        } catch (IOException e) {
            throw new Stop("the file cannot be written");
        }
    }

    private int status() {
        Project p = project();
        banner();
        String text = EnvFile.small(cwd.resolve(".env"), 1024 * 1024);
        boolean key = Pattern.compile("(?m)^REDME_SHIELD_KEY_ID=").matcher(text).find() && Pattern.compile("(?m)^REDME_SHIELD_SECRET=").matcher(text).find();
        say("  Stack       : " + p.framework);
        say("  Edge Engine : " + (p.engine != null ? "\u2713 Installed (named in " + p.file + ")" : "Not installed yet"));
        say(key ? "  Pro / Ultra : \u2713 Paired in .env\n" : "  Pro / Ultra : Offline MIT mode (run '" + self + " init' to pair Shield Pro / Ultra)\n");
        return 0;
    }

    // ---- the engine, in this process (no socket) ----

    private static final class Probe extends ShieldRequest {
        private final String path;
        private final String ip;
        private final Map<String, String> h = new LinkedHashMap<String, String>();

        Probe(String path, String ip, String... headers) {
            this.path = path;
            this.ip = ip;
            h.put("host", "app.example.com");
            for (int i = 0; i < headers.length; i += 2) {
                h.put(B.lower(headers[i]), headers[i + 1]);
            }
        }

        @Override
        public String method() {
            return "GET";
        }

        @Override
        public String rawPath() {
            return path.indexOf('?') < 0 ? path : path.substring(0, path.indexOf('?'));
        }

        @Override
        public String rawQuery() {
            return path.indexOf('?') < 0 ? null : path.substring(path.indexOf('?') + 1);
        }

        @Override
        public String remoteAddr() {
            return ip;
        }

        @Override
        public String header(String name) {
            return h.get(B.lower(name));
        }

        @Override
        public List<String> headers(String name) {
            String v = header(name);
            return v == null ? Collections.<String>emptyList() : Collections.singletonList(v);
        }

        @Override
        public List<String> headerNames() {
            return new ArrayList<String>(h.keySet());
        }
    }

    /** Settings that do not depend on REDME_SHIELD_* of the machine; nothing is written to the console. */
    private static ShieldOptions plain() {
        return ShieldOptions.from(new Function<String, String>() {
            @Override
            public String apply(String name) {
                return name.equals("REDME_SHIELD_QUIET") ? "1" : null;
            }
        });
    }

    private static Decision ask(Shield s, String path, String ip, String... headers) {
        return s.handle(new Probe(path, ip, headers)).decision;
    }

    private static boolean decoy(Shield s, Decision d) {
        return d.code == 200 && s.verifyCanary(B.of(d.body));
    }

    private int fails;

    private void step(int n, String what, String want, boolean ok) {
        fails += ok ? 0 : 1;
        say(String.format("  %s %d. %-44s -> %s", ok ? "[ ok ]" : "[FAIL]", n, what, want));
    }

    private int selftest() {
        say("Redme Shield selftest (Java engine " + Shield.SDK_VERSION + ", in-process: no socket, no network, your application is not touched)\n");
        Shield s = new Shield(plain());
        step(1, "GET /.env   from 203.0.113.10", "200, a decoy carrying a canary", decoy(s, ask(s, "/.env", "203.0.113.10")));
        step(2, "GET /       from 203.0.113.10", "403, refused: the address is quarantined", ask(s, "/", "203.0.113.10").code == 403);
        step(3, "GET /       from 198.51.100.7", "reaches the application", ask(s, "/", "198.51.100.7").code == 0);
        step(4, "GET /.env   from 66.249.66.1 (Googlebot range)", "reaches the application: known crawlers are never given a decoy", ask(s, "/.env", "66.249.66.1").code == 0 && ask(s, "/", "66.249.66.1").code == 0);
        step(5, "GET /.env   from 127.0.0.1, then GET /", "decoy, then the application: loopback and private addresses are never refused", ask(s, "/.env", "127.0.0.1").code == 200 && ask(s, "/", "127.0.0.1").code == 0);
        s.close();
        if (fails > 0) {
            say("\n" + fails + " step(s) failed.");
            return 1;
        }
        say("\nAll steps behaved as designed.");
        say("Against your running application, curl from the same machine shows step 5 (a decoy every time, no 403). To see steps 1 and 2,");
        say("name a documentation address in the header a local proxy would add:");
        say("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8080/.env    # 200 decoy");
        say("  curl -i -H 'X-Forwarded-For: 203.0.113.10' http://localhost:8080/        # 403");
        return 0;
    }

    /** Microseconds the engine takes for an ordinary request: {calls, p50, p99}. */
    static double[] overhead(Shield s, int warm, int n) {
        Probe[] r = new Probe[512];
        for (int i = 0; i < r.length; i++) {
            r[i] = new Probe("/api/orders?id=" + i, "198.51." + (i >> 8) + "." + (i & 255), "User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "Cookie", "sid=abc");
        }
        for (int i = 0; i < warm; i++) {
            s.handle(r[i & 511]);
        }
        long[] t = new long[n];
        for (int i = 0; i < n; i++) {
            long t0 = System.nanoTime();
            s.handle(r[i & 511]);
            t[i] = System.nanoTime() - t0;
        }
        Arrays.sort(t);
        return new double[] {n, Math.round(t[n / 2] / 10.0) / 100.0, Math.round(t[(int) (n * 0.99)] / 10.0) / 100.0};
    }

    // ---- doctor ----

    private final List<Map<String, Object>> rows = new ArrayList<Map<String, Object>>();
    private final Map<String, String[]> set = new HashMap<String, String[]>(); // name -> value, where it was found
    private EnvFile.Old file;

    private void row(String level, String area, String msg, String fix) {
        Map<String, Object> r = new LinkedHashMap<String, Object>();
        r.put("level", level);
        r.put("area", area);
        r.put("msg", msg);
        r.put("fix", fix);
        rows.add(r);
    }

    private String get(String k) {
        return set.containsKey(k) ? set.get(k)[0] : "";
    }

    private String from(String k) {
        return set.containsKey(k) ? set.get(k)[1] : "";
    }

    private String word(String k) {
        return B.lower(B.trim(get(k)));
    }

    private void settings() {
        try {
            file = EnvFile.read(cwd.resolve(".env"), false, 1024 * 1024);
        } catch (IOException e) {
            file = null;
        }
        for (String ln : B.split(file == null ? "" : B.of(file.data).replace("\r\n", "\n"), '\n')) {
            int eq = ln.indexOf('=');
            String k = eq < 1 ? "" : B.trim(ln.substring(0, eq)).replaceFirst("^export[ \\t]++", "");
            if (!KEYS.contains(k)) {
                continue;
            }
            String v = B.trim(ln.substring(eq + 1));
            if (v.length() >= 2 && (v.charAt(0) == '"' || v.charAt(0) == '\'') && v.charAt(v.length() - 1) == v.charAt(0)) {
                v = v.substring(1, v.length() - 1);
            }
            set.put(k, new String[] {v, ".env"});
        }
        for (String k : KEYS) {
            if (!w.env(k).isEmpty()) {
                set.put(k, new String[] {w.env(k), "environment"});
            }
        }
    }

    private String platform() {
        String[][] all = {{"VERCEL", "vercel"}, {"FLY_APP_NAME", "fly"}, {"DYNO", "heroku"}, {"K_SERVICE", "cloudrun"}, {"AWS_EXECUTION_ENV", "aws"}, {"ECS_CONTAINER_METADATA_URI_V4", "aws"}, {"KUBERNETES_SERVICE_HOST", "kubernetes"}};
        for (String[] p : all) {
            if (!w.env(p[0]).isEmpty()) {
                return p[1];
            }
        }
        return "";
    }

    private static boolean older(String a, String b) {
        List<String> x = B.split(a, '.');
        List<String> y = B.split(b, '.');
        for (int i = 0; i < 3; i++) {
            int d = Integer.parseInt(B.cut(x.get(i), 6)) - Integer.parseInt(B.cut(y.get(i), 6));
            if (d != 0) {
                return d < 0;
            }
        }
        return false;
    }

    private int doctor() {
        settings();
        // 1. Runtime & install
        row("ok", "runtime", "Java " + printable(System.getProperty("java.version", "?"), 40), "");
        Project p = project();
        if (p.engine == null) {
            row("warn", "install", "No Redme Shield engine found for this Java project.", "Add the dependency: " + dependency(p).get(0));
        } else if (!p.engine.isEmpty() && older(p.engine, Shield.SDK_VERSION)) {
            row("warn", "install", "Engine " + p.engine + " (" + p.file + ")", "This CLI ships " + Shield.SDK_VERSION + ". Upgrade the engine.");
        } else {
            row("ok", "install", "Engine " + (p.engine.isEmpty() ? "named" : p.engine) + " (" + p.file + ")", "");
        }
        boolean paired = !get("REDME_SHIELD_KEY_ID").isEmpty() && !get("REDME_SHIELD_SECRET").isEmpty();
        secrets(paired);
        modes();
        topology();
        if (paired && !offline) {
            cloud();
        } else if (paired) {
            row("info", "cloud", "Skipped (--offline).", "");
        }
        features();
        double[] took = engine();

        int failed = 0;
        int warns = 0;
        for (Map<String, Object> r : rows) {
            failed += r.get("level").equals("fail") ? 1 : 0;
            warns += r.get("level").equals("warn") ? 1 : 0;
        }
        if (json) {
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("ok", failed == 0);
            d.put("cli", Shield.SDK_VERSION);
            d.put("stack", "java");
            d.put("fails", failed);
            d.put("warns", warns);
            d.put("checks", rows);
            Map<String, Object> o = new LinkedHashMap<String, Object>();
            o.put("p50Us", took[1]);
            o.put("p99Us", took[2]);
            o.put("n", (int) took[0]);
            d.put("overhead", o);
            say(Json.pretty(d));
        } else {
            say("Redme Shield doctor (CLI " + Shield.SDK_VERSION + ", java)\n");
            for (Map<String, Object> r : rows) {
                String l = (String) r.get("level");
                say(String.format("%s %-14s ", l.equals("ok") ? "[ ok ]" : l.equals("fail") ? "[FAIL]" : "[" + l + "]", r.get("area")) + r.get("msg"));
                if (!r.get("fix").equals("")) {
                    say("                      -> " + r.get("fix"));
                }
            }
            say("\n" + failed + " failed, " + warns + " warning(s). " + (failed > 0 ? "Fix the failed checks above." : "No blocking problem found."));
        }
        return failed > 0 ? 1 : 0;
    }

    private void secrets(boolean paired) {
        if (file != null) {
            // A warning, not a failure: init leaves the mode of an existing .env as it was, and an application that runs as
            // another account may need to read it.
            boolean loose = !file.mode().isEmpty() && !file.mode().endsWith("00");
            row(loose ? "warn" : "ok", "secrets", ".env permissions " + (file.mode().isEmpty() ? "are not shown by this system" : file.mode()), loose ? "chmod 600 .env (or chmod 640 and the application's group, if it runs as another account)" : "");
            if (Pattern.compile("(?m)^\\s*+/?+\\.env\\*?+\\s*$").matcher(EnvFile.small(cwd.resolve(".gitignore"), 256 * 1024)).find()) {
                row("ok", "secrets", ".env is git-ignored", "");
            } else {
                row("warn", "secrets", ".env is not listed in .gitignore", "Add `.env` to .gitignore.");
            }
        }
        if (paired) {
            row("info", "pairing", "Paired (key id from " + from("REDME_SHIELD_KEY_ID") + "; secret present, not shown)", "");
        } else {
            row("info", "pairing", "Not paired: running as the offline open-source engine (no network calls).", "");
        }
        if (!get("REDME_SHIELD_KEY_ID").isEmpty() && !KEY_SHAPE.matcher(get("REDME_SHIELD_KEY_ID")).find()) {
            row("warn", "pairing", "REDME_SHIELD_KEY_ID does not look like a key id (sk_<app>_<12 hex>).", "Re-run `" + self + " init`.");
        }
        List<String> only = new ArrayList<String>();
        for (String k : new String[] {"REDME_SHIELD_KEY_ID", "REDME_SHIELD_SECRET", "REDME_SHIELD_SEED"}) {
            if (from(k).equals(".env")) {
                only.add(k);
            }
        }
        if (!only.isEmpty()) {
            row("warn", "env-load", B.join(only, ", ") + ": set in .env but not in the environment this command runs in. The engine reads the process environment only \u2014 an application started the same way runs without these values (not paired, no seed).", LOAD);
        }
        int n = get("REDME_SHIELD_SEED").length();
        if (n >= 16) {
            row("ok", "seed", "Installation seed present (from " + from("REDME_SHIELD_SEED") + "; not shown): canaries survive restarts and are shared by every worker that has the same value. Planted canaries are derived from it too: to check that the running application recognises one, send it once in an Authorization header together with the QA token (REDME_SHIELD_TEST_TOKEN) and expect 403 (enforce mode; nobody is blocked for that request).", "");
        } else if (paired) {
            row("info", "seed", "No REDME_SHIELD_SEED: canaries are derived from the pairing secret (shared by every instance of this key).", "");
        } else {
            row("warn", "seed", n > 0 ? "REDME_SHIELD_SEED is shorter than 16 characters and is ignored." : "No REDME_SHIELD_SEED: canary tokens are tied to one process (lost on restart, not shared between workers).", "Run `" + self + " init --offline` (writes a seed to .env) or set REDME_SHIELD_SEED to 32+ random characters, identical on every instance.");
        }
    }

    private void modes() {
        String mode = B.lower(get("REDME_SHIELD_MODE"));
        String mirage = B.lower(get("REDME_SHIELD_MIRAGE"));
        if (Arrays.asList("1", "true", "on", "yes").contains(B.lower(get("REDME_SHIELD_DISABLED")))) {
            row("warn", "mode", "REDME_SHIELD_DISABLED is set: the middleware passes every request through.", "Unset it to re-enable protection.");
        } else {
            row("info", "mode", "mode=" + printable(mode.isEmpty() ? "enforce" : mode, 20) + ", mirage=" + printable(mirage.isEmpty() ? "deceive" : mirage, 20) + (mode.equals("observe") ? " \u2014 nothing is refused; read shield.stats().observe before switching to enforce." : ""), "");
        }
        // How far a quarantine of an IPv6 client reaches when the client holds more than a /64: named when it is not the default.
        switch (word("REDME_SHIELD_QUARANTINE_WIDEN")) {
            case "": case "56": break;
            case "48": row("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=48: once 64 IPv6 /64s of one /48 are quarantined, the whole /48 is quarantined for the time of a quarantine, and every other client of that /48 is refused with it. The default (56) stops at the /56.", ""); break;
            case "off": row("info", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=off: every IPv6 /64 is quarantined on its own, at most 64 in one /48. The default (56) quarantines the whole /56 once 8 of its /64s are quarantined.", ""); break;
            default: row("warn", "quarantine", "REDME_SHIELD_QUARANTINE_WIDEN=" + printable(get("REDME_SHIELD_QUARANTINE_WIDEN"), 20) + " is not one of 48, 56 or off: the default (56) is in effect.", "Set it to 48, 56 or off, or remove it.");
        }
        row("info", "rollback", "One-line rollback: REDME_SHIELD_MODE=observe (stop refusing) or REDME_SHIELD_DISABLED=1 (pass-through), then restart.", "");
    }

    private void topology() {
        String hops = get("REDME_SHIELD_TRUST_PROXY_HOPS");
        String proxies = get("REDME_SHIELD_TRUSTED_PROXIES");
        String header = get("REDME_SHIELD_CLIENT_IP_HEADER");
        if (Shield.off(get("REDME_SHIELD_TRUST_PROXY"))) {
            row("ok", "client-ip", "REDME_SHIELD_TRUST_PROXY is off: forwarding headers (X-Forwarded-For and the like) are ignored and the client is the address that connected. That is right when nothing between the visitor and the application writes the client address; behind a proxy or CDN every visitor would share the address of the proxy.", "");
            if (!hops.isEmpty() || !proxies.isEmpty() || !header.isEmpty()) {
                row("warn", "client-ip", "REDME_SHIELD_TRUST_PROXY is off, so REDME_SHIELD_TRUST_PROXY_HOPS, REDME_SHIELD_TRUSTED_PROXIES and REDME_SHIELD_CLIENT_IP_HEADER have no effect.", "Remove REDME_SHIELD_TRUST_PROXY if a proxy or CDN is in front of the app, or remove the other three.");
            }
            return;
        }
        if (hops.isEmpty() && proxies.isEmpty() && header.isEmpty()) {
            row("warn", "client-ip", "Proxy topology not declared. Default in effect: the socket address is used for direct clients; behind a private-address peer, the right-most X-Forwarded-For entry (the one that proxy appended) is used; and whenever that address could be a shared proxy or CDN edge, quarantine is narrowed to the individual forwarded client so nobody else behind it is locked out. Known limit of this default: a prober can escape the LOCAL quarantine by adding a forged X-Forwarded-For entry (decoys, canary detection and paired blocklists still apply).",
                    "Declare the topology for strict per-address quarantine \u2014 with exactly one proxy and no CDN in front of it, REDME_SHIELD_TRUST_PROXY_HOPS=1 restores the 6.0 behaviour. A running app logs a one-time \"proxy_hint\" (or \"cdn_hint\" when it sees CDN headers) once it has observed enough traffic." + (platform().isEmpty() ? "" : " Detected platform: " + platform() + "."));
            if (!get("REDME_SHIELD_ALLOW_IPS").isEmpty()) {
                row("warn", "client-ip", "REDME_SHIELD_ALLOW_IPS is matched only against the socket address or an address attested by your own proxy hops \u2014 never against an address a client wrote into a header. Behind an undeclared CDN the allow-list will therefore not match its clients.", "Declare the topology so allow-listed clients are recognised.");
            }
            for (String l : PROXIES) {
                row("info", "client-ip", l, "");
            }
            return;
        }
        List<String> parts = new ArrayList<String>();
        if (!hops.isEmpty()) {
            parts.add("hops=" + printable(hops, 20));
        }
        if (!proxies.isEmpty()) {
            int n = B.split(proxies, ',').size();
            parts.add("trusted proxies=" + n + (n == 1 ? " entry" : " entries"));
        }
        if (!header.isEmpty()) {
            parts.add("header=" + printable(header, 64));
        }
        row("ok", "client-ip", "Proxy topology declared (" + B.join(parts, ", ") + "): forwarded addresses are trusted only from those proxies; quarantine is strict per client.", "");
        if (hops.matches("[0-9]{1,9}") && Integer.parseInt(hops) >= 2) {
            row("warn", "client-ip", "REDME_SHIELD_TRUST_PROXY_HOPS=" + hops + " assumes every request passed all " + hops + " proxies. Anyone who can connect to the last proxy directly can forge the client address (and get a third party quarantined).", "Restrict the origin to your CDN ranges, or declare REDME_SHIELD_TRUSTED_PROXIES with those ranges instead.");
        }
        if (!header.isEmpty() && proxies.isEmpty()) {
            row("warn", "client-ip", "REDME_SHIELD_CLIENT_IP_HEADER=" + printable(header, 64) + " is honoured from any private-address peer. That is safe only if the proxy overwrites this header and nothing else can reach the app.", "Also set REDME_SHIELD_TRUSTED_PROXIES so only your CDN can supply it.");
        }
        if (!hops.isEmpty() && !hops.matches("[1-9][0-9]?")) {
            row("fail", "client-ip", "REDME_SHIELD_TRUST_PROXY_HOPS must be a number from 1 to 16.", "Set it to the number of proxies in front of the app.");
        }
    }

    private static int count(Map<String, Object> doc, String k) {
        Object v = doc.get(k);
        return v instanceof List ? ((List<?>) v).size() : v instanceof Map ? ((Map<?, ?>) v).size() : 0;
    }

    /** Asks the rule server once. Returns the names of the policy sections the engine would apply; null when not known. */
    private List<String> cloud() {
        // A key is signed for the address that was set in the same place as the key: a .env in a checkout must not choose where
        // a key from the environment goes (and the other way round). --url is the person's own choice.
        String keyFrom = from("REDME_SHIELD_KEY_ID").equals(from("REDME_SHIELD_SECRET")) ? from("REDME_SHIELD_SECRET") : "";
        String base = url;
        if (!urlGiven) {
            boolean here = !from("REDME_SHIELD_URL").isEmpty();
            base = here && from("REDME_SHIELD_URL").equals(keyFrom) ? get("REDME_SHIELD_URL") : BASE;
            if (here && !from("REDME_SHIELD_URL").equals(keyFrom)) {
                String where = keyFrom.equals(".env") ? "in the .env file" : keyFrom.isEmpty() ? "split between the environment and .env" : "in the environment";
                row("warn", "cloud", "REDME_SHIELD_URL is set in " + from("REDME_SHIELD_URL") + ", but the key is " + where + ": this check used " + base + ". A key is only sent to an address that is set in the same place as the key.", "Set the address and the key in the same place, or pass --url.");
            }
        }
        try {
            base = origin(B.trimRight(base, "/"));
        } catch (Stop e) {
            row("warn", "cloud", "Rule server address refused: " + printable(e.getMessage(), 200) + " Nothing was sent.", "");
            return null;
        }
        byte[] secret = B.bytes(get("REDME_SHIELD_SECRET"));
        String ts = Long.toString(System.currentTimeMillis() / 1000);
        String nonce = B.hex(B.random(16));
        long t0 = System.nanoTime();
        Http.Answer a;
        try {
            a = w.net.call("GET", base + "/v1/lists", null, 6000, 4 * 1024 * 1024, "x-shield-key", get("REDME_SHIELD_KEY_ID"), "x-shield-ts", ts, "x-shield-nonce", nonce, "x-shield-sig", Cloud.sign(secret, ts, nonce, "GET", "/v1/lists", new byte[0]),
                    "User-Agent", "redme-shield-cli-doctor", "x-shield-caps", Policy.allCaps());
        } catch (IOException e) {
            row("warn", "cloud", "Rule server unreachable (" + why(e) + "). Local rules stay enforced; the engine retries with backoff.", "");
            return null;
        }
        long ms = (System.nanoTime() - t0) / 1000000;
        if (a.date != 0) {
            long skew = Math.round((System.currentTimeMillis() - a.date) / 1000.0);
            boolean off = Math.abs(skew) > 120;
            row(off ? "fail" : "ok", "clock", "Clock differs from the server by " + skew + "s", off ? "Fix NTP on this host: signed requests are rejected when the clock is off." : "");
        }
        if (a.status == 429) {
            row("warn", "cloud", "Rule server answered 429 (rate limited" + (a.retryAfter.isEmpty() ? "" : ", retry after " + printable(a.retryAfter, 12) + "s") + "). This is not an outage: local rules stay enforced and the engine waits.", "");
            return null;
        }
        if (a.status == 401 || a.status == 403) {
            row("fail", "cloud", "Rule server rejected the credentials (HTTP " + a.status + ").", "Check the key pair (or the clock, above); re-run `" + self + " init` to re-pair.");
            return null;
        }
        if (a.status != 200) {
            row("warn", "cloud", "Rule server answered HTTP " + a.status + " in " + ms + " ms. Local rules stay enforced.", "");
            return null;
        }
        Map<String, Object> d = doc(a);
        row("ok", "cloud", "Rule server reachable in " + ms + " ms (HTTP 200): " + count(d, "ip") + " addresses, " + count(d, "cidr") + " ranges, " + (count(d, "dynamic_decoys") + count(d, "dynamic_prefixes")) + " decoy rules, " + count(d, "dynamic_uas") + " agent signatures.", "");
        boolean signed = !a.signature.isEmpty() && B.same(a.signature, Cloud.signAnswer(secret, nonce, 200, a.body));
        if (signed) {
            row("ok", "rule-signature", "Rule update carries a valid response signature.", "");
        } else if (!a.signature.isEmpty()) {
            row("fail", "rule-signature", "Rule update carries an INVALID response signature.", "");
        } else {
            row("warn", "rule-signature", "The rule update carried no response signature this release can check (HMAC, x-shield-resp-sig); without it the engine cannot tell who wrote the rules."
                    + (a.otherSignature.isEmpty() ? "" : " The server did send an x-shield-sig header; this release does not verify that format.") + " The engine does not apply such an update unless REDME_SHIELD_REQUIRE_SIGNED_LISTS=0 is set.", "");
        }
        return plan(B.of(a.body), signed);
    }

    /** What the rule server reports about the plan of the workspace and its optional policy, checked the way the engine does. */
    private List<String> plan(String text, boolean signed) {
        Policy.Inspection r = Policy.inspect(text, signed, System.currentTimeMillis() / 1000, -1, null);
        if (r.state.equals("none")) {
            return signed ? Collections.<String>emptyList() : null;
        }
        if (r.state.equals("unsigned")) {
            row("warn", "plan", "The rule server sent plan or policy data, but the response carried no valid signature: the engine ignores it.", "");
            return null;
        }
        List<String> not = new ArrayList<String>();
        for (Map.Entry<String, String> e : r.rejected.entrySet()) {
            not.add(e.getKey() + " (" + e.getValue() + ")");
        }
        if (!r.state.equals("ok") && !r.state.equals("absent")) {
            not.add("policy (" + r.state + ")");
            Collections.sort(not);
        }
        List<String> got = new ArrayList<String>(r.sections.keySet());
        row(not.isEmpty() ? "info" : "warn", "plan", "Plan: " + (r.ent == null || r.ent.plan.isEmpty() ? "not named" : printable(r.ent.plan, 40)) + ". Policy sections received: " + (got.isEmpty() ? "none" : B.join(got, ", ")) + "." + (not.isEmpty() ? "" : " Not applied (failed a local check): " + printable(B.join(not, ", "), 400) + "."), "");
        return got;
    }

    /** Settings of the commercial engine do nothing in this one, so they are said out loud. */
    private void features() {
        List<String> on = new ArrayList<String>();
        for (String k : new String[] {"REDME_SHIELD_DLP", "REDME_SHIELD_MAZE"}) {
            if (!word(k).isEmpty() && !Shield.off(word(k))) {
                on.add(k);
            }
        }
        if (!on.isEmpty()) {
            row("warn", "features", B.join(on, ", ") + " is set, but this is the open-source engine, which does not have that feature.", "Run `" + self + " init` to install the Redme Shield Pro engine (Pro and Ultra plans), or remove the setting.");
        }
    }
    
    /** Overhead and a functional check of the engine of this command, and what is known about crawlers. */
    private double[] engine() {
        Shield s = new Shield(plain());
        double[] took = overhead(s, 20000, 50000);
        String canary = s.mintCanary("198.51.100.8", "env");
        Object[][] checks = {
            {"decoy path answers with a canary", decoy(s, ask(s, "/.env", "203.0.113.10"))},
            {"ordinary request passes", ask(s, "/api/orders", "198.51.100.7").code == 0},
            {"prober is refused afterwards", ask(s, "/api/orders", "203.0.113.10").code == 403},
            {"forged canary is ignored", ask(s, "/api", "198.51.100.8", "Authorization", "Bearer " + canary.substring(0, canary.length() - 4) + "0000").code == 0},
        };
        s.close();
        for (Object[] c : checks) {
            row((Boolean) c[1] ? "ok" : "fail", "self-test", (String) c[0], "");
        }
        row("ok", "overhead", "Java engine " + Shield.SDK_VERSION + ": p50 " + took[1] + " \u00b5s, p99 " + took[2] + " \u00b5s added per ordinary request on this machine (" + (int) took[0] + " in-process calls). A running app reports its own numbers through shield.stats().overhead.", "");
        List<String> domains = new ArrayList<String>();
        for (String d : B.split(get("REDME_SHIELD_CRAWLER_DOMAINS"), ',')) {
            if (!B.trim(d).isEmpty()) {
                domains.add(B.trim(d));
            }
        }
        if (!domains.isEmpty()) {
            Shield t = new Shield(plain().crawlerDns(true).allowCrawlerDomains(domains.toArray(new String[0])));
            List<String> refused = t.crawlers.refusedDomains();
            t.close();
            if (!refused.isEmpty()) {
                row("warn", "crawlers", "REDME_SHIELD_CRAWLER_DOMAINS: ignored " + printable(B.join(refused, "; "), 400) + ". No crawler is recognised through an ignored entry.", "Use a domain you control, or the domain of a crawler operator that documents its host names.");
            }
        }
        long days = ChronoUnit.DAYS.between(LocalDate.parse(Crawlers.SNAPSHOT), LocalDate.now(ZoneOffset.UTC));
        String ranges = get("REDME_SHIELD_CRAWLERS_FILE");
        if (Shield.off(get("REDME_SHIELD_CRAWLERS"))) {
            row("info", "crawlers", "Known crawlers are switched off (REDME_SHIELD_CRAWLERS=off): search engines, link previews and AI crawlers are treated like any other client.", "");
        } else if (days > 180 && ranges.isEmpty()) {
            row("warn", "crawlers", "The built-in crawler ranges are " + days + " days old (snapshot of " + Crawlers.SNAPSHOT + "). A crawler that moved to new addresses since then is treated like any other client.", "Upgrade the package, or run `npx redme-shield crawlers update` and set REDME_SHIELD_CRAWLERS_FILE.");
        } else {
            row("info", "crawlers", "Known crawlers: " + Crawlers.IDS.size() + " operators recognised by source address (snapshot of " + Crawlers.SNAPSHOT + (ranges.isEmpty() ? "" : ", plus REDME_SHIELD_CRAWLERS_FILE") + "). They are never refused, quarantined or given a decoy; `" + self + " crawlers` lists them.", "");
        }
        return took;
    }

    // ---- crawlers, canary ----

    private int crawlers() {
        String sub = rest.isEmpty() ? "list" : rest.get(0);
        if (sub.equals("list")) {
            List<Object> ops = new ArrayList<Object>();
            for (String id : Crawlers.IDS) {
                Map<String, Object> o = new LinkedHashMap<String, Object>();
                o.put("id", id);
                o.put("url", Crawlers.SOURCES.containsKey(id) ? Crawlers.SOURCES.get(id) : "");
                o.put("entries", Crawlers.PUBLISHED.get(id));
                ops.add(o);
            }
            if (json) {
                Map<String, Object> d = new LinkedHashMap<String, Object>();
                d.put("snapshot", Crawlers.SNAPSHOT);
                d.put("operators", ops);
                say(Json.pretty(d));
                return 0;
            }
            say("Known crawlers \u2014 built-in snapshot of " + Crawlers.SNAPSHOT + " (recognised by source address, never by User-Agent)\n");
            for (Object x : ops) {
                Map<String, Object> o = Json.map(x);
                say(String.format("  %-16s %5d published entries   %s", o.get("id"), o.get("entries"), o.get("url").equals("") ? "(snapshot only: no list file is published)" : o.get("url")));
            }
            say("\nSwitch off: REDME_SHIELD_CRAWLERS=off \u00b7 leave one out: REDME_SHIELD_CRAWLERS_EXCLUDE=<id,\u2026> \u00b7 newer ranges: `npx redme-shield crawlers update`.");
            return 0;
        }
        if (!sub.equals("check")) {
            w.err.println("Usage: redme-shield crawlers [list | check <ip> [--dns]]   (ranges update: npx redme-shield crawlers update, or python -m redme_shield crawlers update)");
            return 2;
        }
        String ip = rest.size() > 1 ? rest.get(1) : "";
        Shield s = new Shield(plain().crawlerDns(dns).crawlersFile(B.out(out.isEmpty() ? w.env("REDME_SHIELD_CRAWLERS_FILE") : out)));
        String id = dns ? s.verifyCrawler(ip) : s.crawlerOf(ip);
        s.close();
        if (json) {
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("ip", B.out(ip));
            d.put("crawler", id.isEmpty() ? null : id);
            d.put("dns", dns);
            d.put("snapshot", Crawlers.SNAPSHOT);
            d.put("source", s.crawlers.stats().get("source"));
            say(Json.pretty(d));
        } else {
            String shown = printable(ip, 64) + ": ";
            say(!id.isEmpty() ? shown + "known crawler \"" + id + "\"" : shown + "not a known crawler (published ranges" + (dns ? " and reverse DNS)" : "; add --dns to also try reverse DNS)"));
        }
        return id.isEmpty() ? 1 : 0;
    }

    /**
     * Prints a canary to plant in your own data (a made-up admin row, an unused entry of a secret store). It is derived from the
     * installation seed and the label, so nothing is stored, written or sent. The value goes to standard output, the notes to
     * standard error.
     */
    private int canary() {
        String label = rest.size() == 1 ? rest.get(0) : "";
        Map<String, String> kinds = new HashMap<String, String>();
        kinds.put("key", "an API key");
        kinds.put("bearer", "a bearer token");
        kinds.put("session", "a session token");
        kinds.put("reset", "a reset token");
        if (!Canary.labelOk(label) || !kinds.containsKey(kind)) {
            w.err.println("Usage: redme-shield canary <label> [--kind key|bearer|session|reset] [--json]\n  <label>: the name you will see when it comes back, 1 to 24 characters of a-z, 0-9, \"_\", \".\" and \"-\".");
            return 2;
        }
        settings();
        // Without a seed the engines derive their canary key from the pairing secret.
        String source = B.trim(get("REDME_SHIELD_SEED")).length() >= 16 ? "REDME_SHIELD_SEED" : "REDME_SHIELD_SECRET";
        String value = B.trim(get(source));
        if (value.isEmpty()) {
            w.err.println("No REDME_SHIELD_SEED in the environment or in .env: without it an engine would not recognise the value after a restart.\nRun `" + self + " init --offline` first (it writes the seed), or set REDME_SHIELD_SEED (32 or more random characters).");
            return 1;
        }
        String place = from(source).equals("environment") ? "the environment" : from(source);
        boolean seed = source.equals("REDME_SHIELD_SEED");
        String token = new Canary(seed ? value : "", seed ? "" : value).plant(label, kind);
        if (json) {
            Map<String, Object> d = new LinkedHashMap<String, Object>();
            d.put("label", label);
            d.put("kind", kind);
            d.put("value", token);
            d.put("derived_from", source);
            d.put("read_from", place);
            say(Json.write(d));
            return 0;
        }
        say(token);
        w.err.println("\nA canary to plant: \"" + label + "\" (" + kinds.get(kind) + "), derived from " + source + " (" + place + "). Nothing was stored or sent.");
        w.err.println("  \u2022 Put it where no honest client reads a credential from: a made-up admin row, an unused entry of your secret store, a config value nothing uses.");
        w.err.println("  \u2022 Not where your sign-in could hand it to a real user: whoever sends it in a credential header is quarantined.");
        w.err.println("  \u2022 When it comes back you are told `planted:" + label + "` (onEvent, stats().recent, the log). The value itself is never logged or reported.");
        w.err.println("  \u2022 The engines must run with the same seed. A new seed makes every planted value an ordinary string: plant them again.");
        w.err.println("  \u2022 To check that the running application recognises it: send the value once in an Authorization header together with your QA token (REDME_SHIELD_TEST_TOKEN). The answer is 403 and nobody is blocked.");
        return 0;
    }
}
