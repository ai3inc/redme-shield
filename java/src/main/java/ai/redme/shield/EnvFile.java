package ai.redme.shield;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The .env file the command line writes: the same content in every language (tests/cli_vectors.json), never through a link,
 * and a failure half-way does not lose what the file held. Text is a byte string, so a line in any encoding is kept.
 */
final class EnvFile {
    static final String SYMLINK = ".env is a symbolic link and was left untouched. Set the values in the file it points to.";
    private static final Pattern LINE = Pattern.compile("^[ \\t]*+([A-Z0-9_]++)[ \\t]*+=");
    private static final Pattern KEY = Pattern.compile("^[A-Z0-9_]++\\z");
    private static final Pattern SEED = Pattern.compile("(?m)^[ \\t]*+(?:export[ \\t]++)?+REDME_SHIELD_SEED[ \\t]*+=[ \\t]*+[^ \\t\\r\\n]");
    private static final int MAX = 16 * 1024 * 1024;

    private EnvFile() {}

    /** A regular file as it was when it was read. */
    static final class Old {
        byte[] data;
        BasicFileAttributes at;
        PosixFileAttributes posix; // null where the system has no such thing
        int links = 1;

        boolean readableByOthers() {
            return posix != null && (posix.permissions().contains(PosixFilePermission.GROUP_READ) || posix.permissions().contains(PosixFilePermission.OTHERS_READ));
        }

        /** The mode as three octal digits, "" where there is none. */
        String mode() {
            if (posix == null) {
                return "";
            }
            int m = 0;
            for (PosixFilePermission p : posix.permissions()) {
                m |= 256 >> p.ordinal(); // in the order of the letters rwxrwxrwx
            }
            return String.format("%03o", m);
        }
    }

    private static final class Problem extends IOException {
        private static final long serialVersionUID = 1;

        Problem(String why) {
            super(why);
        }
    }

    private static BasicFileAttributes attributes(Path p, LinkOption... how) throws IOException {
        return Files.readAttributes(p, BasicFileAttributes.class, how);
    }

    private static boolean sameFile(BasicFileAttributes a, BasicFileAttributes b) {
        return a.fileKey() == null || a.fileKey().equals(b.fileKey());
    }

    /** Reads a regular file. A pipe or a device is refused, a larger file than max too, and a link unless follow is set. */
    static Old read(Path p, boolean follow, int max) throws IOException {
        LinkOption[] how = follow ? new LinkOption[0] : new LinkOption[] {LinkOption.NOFOLLOW_LINKS};
        Old o = new Old();
        o.at = attributes(p, how);
        if (!o.at.isRegularFile()) {
            throw new Problem(p.getFileName() + " is not a regular file");
        }
        Set<OpenOption> open = new HashSet<OpenOption>(Arrays.<OpenOption>asList(how));
        open.add(StandardOpenOption.READ);
        try (SeekableByteChannel c = Files.newByteChannel(p, open)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteBuffer b = ByteBuffer.allocate(8192);
            while (c.read(b) >= 0) {
                out.write(b.array(), 0, b.position());
                b.clear();
                if (out.size() > max) {
                    throw new Problem(p.getFileName() + " is larger than " + max + " bytes");
                }
            }
            o.data = out.toByteArray();
        }
        PosixFileAttributeView v = Files.getFileAttributeView(p, PosixFileAttributeView.class, how);
        if (v != null) {
            o.posix = v.readAttributes();
            try {
                o.links = ((Number) Files.getAttribute(p, "unix:nlink", how)).intValue();
            } catch (UnsupportedOperationException e) {
                o.links = 1;
            } catch (IllegalArgumentException e) {
                o.links = 1;
            }
        }
        if (!sameFile(o.at, attributes(p, how))) {
            throw new Problem(p.getFileName() + " was replaced while it was read");
        }
        return o;
    }

    /** The text of a small file, "" when it is not there or is not one. */
    static String small(Path p, int max) {
        try {
            return B.of(read(p, false, max).data);
        } catch (IOException e) {
            return "";
        }
    }

    private static FileAttribute<?>[] mode(Path dir, String letters) {
        if (Files.getFileAttributeView(dir, PosixFileAttributeView.class) == null) {
            return new FileAttribute<?>[0];
        }
        return new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(letters))};
    }

    private static Path beside(Path dest) {
        return dest.resolveSibling(dest.getFileName() + ".tmp." + B.hex(B.random(6)));
    }

    private static void writeAll(FileChannel c, byte[] data, int from, long at) throws IOException {
        ByteBuffer b = ByteBuffer.wrap(data, from, data.length - from);
        while (b.hasRemaining()) {
            at += c.write(b, at);
        }
    }

    /**
     * Replaces a regular file (or creates it) with data. The content goes to a temporary file in the same folder that is
     * renamed over the old one. A new file gets the mode given; an existing one keeps its mode, owner and group, and where that
     * is not possible by a rename (another owner, a second name, a single file mounted into a container, a folder this user
     * may not write to) it is rewritten in place. old is the file the new content was made from, null when there was none.
     */
    static void replace(Path dest, byte[] data, String newMode, Old old) throws IOException {
        Path tmp = beside(dest);
        Set<OpenOption> how = new HashSet<OpenOption>(Arrays.<OpenOption>asList(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE));
        boolean inPlace = false;
        try (FileChannel c = FileChannel.open(tmp, how, mode(dest.toAbsolutePath().getParent(), newMode))) {
            writeAll(c, data, 0, 0);
            c.force(true);
        } catch (AccessDeniedException e) {
            inPlace = old != null;
            if (!inPlace) {
                throw e;
            }
        } catch (java.nio.file.FileSystemException e) {
            Files.deleteIfExists(tmp);
            inPlace = old != null && String.valueOf(e.getReason()).toLowerCase(java.util.Locale.ROOT).contains("read-only");
            if (!inPlace) {
                throw e;
            }
        } catch (IOException e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
        if (!inPlace) {
            try {
                inPlace = old != null && !dress(tmp, old) && Files.isWritable(dest);
                if (!inPlace) {
                    move(tmp, dest, old);
                    return;
                }
            } catch (Problem e) {
                throw e;
            } catch (IOException e) {
                inPlace = old != null;
                if (!inPlace) {
                    throw e;
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
        }
        rewrite(dest, data, old);
    }

    private static void move(Path tmp, Path dest, Old old) throws IOException {
        if (old == null) {
            if (Files.exists(dest, LinkOption.NOFOLLOW_LINKS)) {
                throw new Problem(dest.getFileName() + " was created while it was written");
            }
        } else if (!sameFile(old.at, attributes(dest, LinkOption.NOFOLLOW_LINKS))) {
            throw new Problem(dest.getFileName() + " was replaced while it was updated");
        }
        Files.move(tmp, dest, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }

    /** Gives the new file the owner, group and mode of the old one. False when it could not, or the old one has other names. */
    private static boolean dress(Path tmp, Old old) throws IOException {
        if (old.posix == null) {
            return true;
        }
        PosixFileAttributeView v = Files.getFileAttributeView(tmp, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        PosixFileAttributes now = v.readAttributes();
        try {
            if (!now.group().equals(old.posix.group())) {
                v.setGroup(old.posix.group());
            }
            if (!now.owner().equals(old.posix.owner())) {
                v.setOwner(old.posix.owner());
            }
        } catch (IOException e) {
            return false; // a user who may not hand the file to its owner
        }
        v.setPermissions(old.posix.permissions());
        return old.links <= 1;
    }

    /** Writes over an existing file without cutting it first; a failure puts the old bytes back. */
    private static void rewrite(Path dest, byte[] data, Old old) throws IOException {
        Set<OpenOption> how = new HashSet<OpenOption>(Arrays.<OpenOption>asList(StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS));
        BasicFileAttributes at = attributes(dest, LinkOption.NOFOLLOW_LINKS);
        if (!at.isRegularFile() || !sameFile(old.at, at)) {
            throw new Problem(dest.getFileName() + " was replaced while it was updated");
        }
        int same = 0;
        while (same < data.length && same < old.data.length && data[same] == old.data[same]) {
            same++;
        }
        try (FileChannel c = FileChannel.open(dest, how)) {
            try {
                writeAll(c, data, same, same);
                c.truncate(data.length);
                c.force(true);
            } catch (IOException e) {
                writeAll(c, old.data, same, same);
                c.truncate(old.data.length);
                throw e;
            }
        }
    }

    // ---- .env ----

    static String clean(String v) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < v.length(); i++) {
            if ("\r\n\0\"$\\`".indexOf(v.charAt(i)) < 0) {
                b.append(v.charAt(i));
            }
        }
        return B.trim(b.toString());
    }

    private static boolean blank(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (" \t\r\f\u000b".indexOf(s.charAt(i)) < 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * The new content: lines that set one of the keys are replaced, the other keys are appended under a "# Redme Shield"
     * comment, everything else is kept as it was. text is null when there is no .env yet.
     */
    static String upsert(String text, Map<String, String> pairs) {
        List<String> out = new ArrayList<String>();
        Map<String, String> rest = new LinkedHashMap<String, String>();
        for (Map.Entry<String, String> e : pairs.entrySet()) {
            if (KEY.matcher(e.getKey()).find()) {
                rest.put(e.getKey(), e.getValue());
            }
        }
        for (String ln : text == null ? new ArrayList<String>() : B.split(text.replace("\r\n", "\n"), '\n')) {
            Matcher m = LINE.matcher(ln);
            String k = m.find() ? m.group(1) : "";
            if (rest.containsKey(k)) {
                out.add(k + "=\"" + clean(rest.remove(k)) + "\"");
            } else {
                out.add(ln);
            }
        }
        if (!rest.isEmpty()) {
            if (!out.isEmpty() && !blank(out.get(out.size() - 1))) {
                out.add("");
            }
            out.add("# Redme Shield");
            for (Map.Entry<String, String> e : rest.entrySet()) {
                out.add(e.getKey() + "=\"" + clean(e.getValue()) + "\"");
            }
        }
        return B.trimRight(B.join(out, "\n"), "\n") + "\n";
    }

    static boolean hasSeed(String text) {
        return SEED.matcher(text).find();
    }

    static boolean ignored(Path env) {
        try {
            for (String r : B.split(B.of(read(env.toAbsolutePath().resolveSibling(".gitignore"), true, MAX).data).replace("\r\n", "\n"), '\n')) {
                if (Arrays.asList(".env", "/.env", ".env*", "/.env*", "*.env", ".env.*").contains(B.trim(r))) {
                    return true;
                }
            }
        } catch (IOException e) {
            return false;
        }
        return false;
    }

    /** Whether .env can be updated here, asked before anything is issued: "ok", "symlink", or the reason why not. */
    static String writable(Path env) {
        boolean exists = Files.exists(env, LinkOption.NOFOLLOW_LINKS);
        if (Files.isSymbolicLink(env)) {
            return "symlink";
        }
        if (exists && !Files.isRegularFile(env, LinkOption.NOFOLLOW_LINKS)) {
            return "not a regular file";
        }
        if (exists && !Files.isReadable(env)) {
            return "cannot be read";
        }
        Path probe = beside(env);
        try {
            Files.newByteChannel(probe, EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)).close();
            Files.delete(probe);
            return "ok";
        } catch (IOException e) {
            return exists && Files.isWritable(env) ? "ok" : "cannot be written";
        }
    }

    /** Writes keys into .env; "written" or "symlink" (left untouched). What the operator should know is added to notes. */
    static String write(Path env, Map<String, String> pairs, List<String> notes) throws IOException {
        if (Files.isSymbolicLink(env)) {
            return "symlink";
        }
        Old old = null;
        try {
            old = read(env, false, MAX);
        } catch (NoSuchFileException e) {
            old = null;
        }
        try {
            replace(env, B.bytes(upsert(old == null ? null : B.of(old.data), pairs)), "rw-------", old);
        } catch (FileAlreadyExistsException e) {
            throw new Problem("the temporary file exists already");
        }
        if (old != null && old.readableByOthers()) {
            notes.add(".env can be read by other users on this machine (mode " + old.mode().replaceFirst("^0+", "") + "); its mode was left as it was. Consider chmod 600 .env.");
        }
        if (!ignored(env)) {
            notes.add(".env is not listed in .gitignore here. Add it before you commit (this tool does not edit .gitignore).");
        }
        return "written";
    }

    /** Writes REDME_SHIELD_SEED once; an existing value is never replaced or printed. */
    static String ensureSeed(Path env, String fromEnvironment, List<String> notes) {
        if (!fromEnvironment.isEmpty()) {
            return "environment";
        }
        try {
            if (hasSeed(B.of(read(env, true, MAX).data))) {
                return "present";
            }
        } catch (IOException e) {
            // no file yet, or one that write() says more about
            notes.clear();
        }
        try {
            Map<String, String> m = new LinkedHashMap<String, String>();
            m.put("REDME_SHIELD_SEED", B.hex(B.random(32)));
            return write(env, m, notes).equals("symlink") ? "symlink" : "created";
        } catch (IOException e) {
            return "failed";
        }
    }
}
