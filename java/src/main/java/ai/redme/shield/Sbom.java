package ai.redme.shield;

import java.io.IOException;
import java.io.InputStream;
import java.net.JarURLConnection;
import java.net.URL;
import java.net.URLConnection;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The libraries this application runs with: names and versions, so that a paired console can say which of them have known
 * flaws. Read from the jars on the class path: the coordinates Maven leaves in a jar, or the name of the file. No path of
 * the machine is part of it.
 */
final class Sbom {
    private Sbom() {}

    private static final int MAX_PACKAGES = 600;
    private static final Pattern FILE_NAME = Pattern.compile("^([A-Za-z0-9_.-]{1,120}?)-([0-9][A-Za-z0-9_.+-]{0,63})\\.jar\\z");
    /** Groups of well-known libraries that leave no coordinates in their jars; the longest beginning comes first. */
    private static final String[][] GROUPS = {{"spring-boot", "org.springframework.boot"}, {"spring-security-", "org.springframework.security"}, {"spring-", "org.springframework"}, {"tomcat-embed-", "org.apache.tomcat.embed"}};

    static Map<String, Object> collect(ClassLoader loader) {
        Map<String, Object> packages = new LinkedHashMap<String, Object>();
        try {
            ClassLoader from = loader == null ? Sbom.class.getClassLoader() : loader;
            Enumeration<URL> urls = from.getResources("META-INF/MANIFEST.MF");
            for (int n = 0; urls.hasMoreElements() && n < 2000 && packages.size() < MAX_PACKAGES; n++) {
                try {
                    jar(urls.nextElement(), packages);
                } catch (IOException e) {
                    continue; // one jar that cannot be read does not cost the rest
                } catch (RuntimeException e) {
                    continue;
                }
            }
        } catch (IOException e) {
            packages.size(); // no class path to be read: the inventory stays empty
        }
        long uid = uid();
        Map<String, Object> info = new LinkedHashMap<String, Object>();
        info.put("sdk", Shield.SDK);
        info.put("runtime", "java " + System.getProperty("java.version", ""));
        info.put("uid", uid);
        Map<String, Object> out = new LinkedHashMap<String, Object>();
        out.put("running_as_root", uid == 0);
        out.put("runtime_info", info);
        out.put("packages", new ArrayList<Object>(packages.values()));
        return out;
    }

    private static void add(Map<String, Object> packages, String name, String version) {
        if (name.isEmpty() || version.isEmpty() || name.length() > 200 || version.length() > 64 || packages.size() >= MAX_PACKAGES) {
            return;
        }
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        row.put("ecosystem", "Maven");
        row.put("name", B.printable(B.in(name), 200));
        row.put("version", B.printable(B.in(version), 64));
        packages.put(name + "@" + version, row);
    }

    private static void jar(URL manifest, Map<String, Object> packages) throws IOException {
        URLConnection c = manifest.openConnection();
        if (!(c instanceof JarURLConnection)) {
            return;
        }
        c.setUseCaches(false);
        JarFile jar = ((JarURLConnection) c).getJarFile();
        boolean found = false;
        try {
            List<JarEntry> poms = new ArrayList<JarEntry>();
            Enumeration<JarEntry> all = jar.entries();
            for (int n = 0; all.hasMoreElements() && n < 100000 && poms.size() < 100; n++) {
                JarEntry e = all.nextElement();
                if (e.getName().startsWith("META-INF/maven/") && e.getName().endsWith("/pom.properties") && e.getSize() < 65536) {
                    poms.add(e);
                }
            }
            for (JarEntry e : poms) {
                Properties p = new Properties();
                InputStream in = jar.getInputStream(e);
                try {
                    p.load(in);
                } finally {
                    in.close();
                }
                String group = p.getProperty("groupId", "").trim();
                String artifact = p.getProperty("artifactId", "").trim();
                if (!group.isEmpty() && !artifact.isEmpty()) {
                    add(packages, group + ":" + artifact, p.getProperty("version", "").trim());
                    found = true;
                }
            }
        } finally {
            jar.close();
        }
        if (found) {
            return;
        }
        String url = manifest.toString();
        int end = url.lastIndexOf("!/");
        String file = end < 0 ? "" : url.substring(url.lastIndexOf('/', end - 1) + 1, end);
        Matcher m = FILE_NAME.matcher(file);
        if (m.find()) {
            String name = m.group(1);
            for (String[] g : GROUPS) {
                if (name.startsWith(g[0])) {
                    name = g[1] + ":" + name;
                    break;
                }
            }
            add(packages, name, m.group(2));
        }
    }

    /** The user the process runs as, -1 when the platform does not say. */
    static long uid() {
        try {
            Object v = Files.getAttribute(Paths.get("/proc/self"), "unix:uid");
            return v instanceof Number ? ((Number) v).longValue() : -1;
        } catch (Exception e) {
            return "root".equals(System.getProperty("user.name")) ? 0 : -1;
        }
    }
}
