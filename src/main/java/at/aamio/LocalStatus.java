package at.aamio;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.LongSupplier;

/** Unsigned local observations. Never use these to authorise a retry or confirm delivery. */
public final class LocalStatus {
    private static final int LIMIT = 4096;
    private static final long SAFE = 9_007_199_254_740_991L;
    private static final Set<String> BASE = Set.of("version", "observed_at", "steady_s",
            "generation", "sequence", "valid_for_s", "owner", "listeners", "presence",
            "pokes", "outbox", "transports", "carry", "wake");
    private static final Map<String, Set<String>> GROUPS = Map.of(
            "pokes", Set.of("live", "unanswered"), "outbox", Set.of("pending", "unknown"),
            "transports", Set.of("up", "down"), "carry", Set.of("awaiting_receipt", "unknown"),
            "wake", Set.of("active", "uncertain"));
    private static final Set<String> MEDIA = Set.of("lan", "tcp", "serial", "bt", "ble",
            "sim-radio", "earshot", "qrcast", "other");
    private static final Set<String> SEND = Set.of("confirmed", "queued", "handed_over",
            "unknown", "bytes", "confirmed_ms");

    private LocalStatus() {}

    // Every reading is the same kind of map: in the order it was made, and not to be changed.
    // Map.of threw on a look-up of null and LinkedHashMap could be written to (a review of 14 December 2026).
    private static Map<String, Object> unknown(String reason) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("state", "unknown");
        m.put("reason", reason);
        return Collections.unmodifiableMap(m);
    }

    private static Object frozen(Object value) {
        if (!(value instanceof Map<?, ?> m)) return value;
        Map<String, Object> copy = new LinkedHashMap<>();
        m.forEach((key, inner) -> copy.put((String) key, frozen(inner)));
        return Collections.unmodifiableMap(copy);
    }

    /**
     * The clock a host can give to {@link #read(Path, LongSupplier)}: whole seconds of
     * {@code System.nanoTime()}. On HotSpot that is QueryPerformanceCounter on Windows and
     * CLOCK_MONOTONIC on Linux, which is the clock the owners write: measured on Windows against
     * Python and Node owners on 14 December 2026. The Java specification promises no origin for
     * nanoTime, so on another runtime try it against a running owner before trusting it. On any
     * other system this answers -1, and a running owner then reads clock_changed.
     *
     * <p>Never give a clock made from the wall clock, or from how long this process has run. The
     * first shows old counts as current after the wall clock is set back; the second never matches.
     */
    public static LongSupplier nanoTimeSeconds() {
        String system = System.getProperty("os.name", "");
        boolean named = system.startsWith("Windows") || system.equals("Linux");
        return () -> named ? Math.floorDiv(System.nanoTime(), 1_000_000_000L) : -1L;
    }

    /** Without a clock from the host the counts of a running owner are withheld: it reads clock_changed. */
    public static Map<String, Object> read(Path home) {
        return read(home, () -> -1L);
    }

    /**
     * Read one file in a trusted local directory. Supply whole monotonic seconds
     * in the writer's clock domain: {@link #nanoTimeSeconds()} names the one a host has.
     */
    public static Map<String, Object> read(Path home, LongSupplier sharedSteadySeconds) {
        if (home == null || home.toString().isEmpty()) return unknown("unreadable");
        byte[] raw;
        try {
            Path file = home.resolve("local-status.json");
            // A home on a share is refused here, before anything is opened.
            if (file.getFileSystem() != FileSystems.getDefault()
                    || file.toAbsolutePath().toString().startsWith("\\\\")) return unknown("unreadable");
            raw = readBytes(file);
        } catch (NoSuchFileException missing) {
            return unknown("no_snapshot");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return unknown("unreadable");
        } catch (FileSystemException failure) {
            // Where Windows says the path is not found, POSIX says "not a directory" for a file on the way.
            return unknown(fileOnTheWay(home) ? "no_snapshot" : "unreadable");
        } catch (IOException | SecurityException | UnsupportedOperationException failure) {
            return unknown("unreadable");
        }
        long steady;
        try {
            steady = sharedSteadySeconds.getAsLong();
        } catch (RuntimeException unavailable) {
            steady = -1L;
        }
        return evaluate(raw, Instant.now().getEpochSecond(), steady);
    }

    private static byte[] readBytes(Path file) throws IOException, InterruptedException {
        for (int attempt = 0; ; attempt++) {
            try {
                var attr = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
                if (!ordinary(file, attr) || attr.size() > LIMIT) throw new IOException("invalid file");
                try (var in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                    return in.readNBytes(LIMIT + 1);
                }
            } catch (FileSystemException busy) {
                if (busy instanceof NoSuchFileException || java.io.File.separatorChar != '\\'
                        || attempt >= 6) throw busy;
                Thread.sleep(20);
            }
        }
    }

    // A link, a directory, a device and a pipe are not a snapshot, and a link is never followed. A file kept
    // by a sync client is a Windows reparse point that is no link: the JDK calls it "other", and it is a file.
    private static boolean ordinary(Path file, BasicFileAttributes attr) throws IOException {
        if (attr.isRegularFile()) return true;
        if (attr.isSymbolicLink() || attr.isDirectory() || java.io.File.separatorChar != '\\') return false;
        return Files.getAttribute(file, "dos:attributes", LinkOption.NOFOLLOW_LINKS) instanceof Integer bits
                && keptBySyncClient(bits);
    }

    // FILE_ATTRIBUTE_REPARSE_POINT, and neither FILE_ATTRIBUTE_DIRECTORY nor FILE_ATTRIBUTE_DEVICE.
    static boolean keptBySyncClient(int dosAttributes) {
        return (dosAttributes & 0x400) != 0 && (dosAttributes & (0x10 | 0x40)) == 0;
    }

    // POSIX answers "not a directory" when something on the way to the name is a file.
    static boolean fileOnTheWay(Path home) {
        try {
            for (Path way = home.toAbsolutePath(); way != null; way = way.getParent()) {
                if (Files.isDirectory(way)) return false;
                if (Files.exists(way)) return true;
            }
        } catch (RuntimeException | java.io.IOError ignored) {
            // Not a reason to answer anything but unreadable.
        }
        return false;
    }

    private static boolean count(Object value, long ceiling) {
        return value instanceof Long n && n >= 0 && n <= ceiling;
    }

    private static boolean counters(Object value, Set<String> fields, long ceiling) {
        return value instanceof Map<?, ?> m && m.keySet().equals(fields)
                && m.values().stream().allMatch(n -> count(n, ceiling));
    }

    private static boolean member(Object value, String... options) {
        return value instanceof String text && Set.of(options).contains(text);
    }

    private static boolean valid(Map<?, ?> m) {
        if (!m.keySet().containsAll(BASE)) return false;
        if (Long.valueOf(1).equals(m.get("version"))) {
            if (m.size() != BASE.size()) return false;
        } else if (Long.valueOf(2).equals(m.get("version"))) {
            if (m.size() != BASE.size() + 1 || !(m.get("sends") instanceof Map<?, ?> sends)
                    || sends.isEmpty() || !MEDIA.containsAll(sends.keySet())) return false;
            for (Object value : sends.values()) {
                if (!counters(value, SEND, Long.MAX_VALUE)) return false;
            }
        } else {
            return false;
        }
        if (!(m.get("generation") instanceof String id) || !id.matches("[0-9a-f]{16}")
                || !count(m.get("sequence"), SAFE) || !count(m.get("observed_at"), SAFE)
                || !count(m.get("steady_s"), SAFE) || !Long.valueOf(30).equals(m.get("valid_for_s"))
                || !member(m.get("owner"), "running", "stopped")
                || !member(m.get("presence"), "off", "published", "failed", "unknown")
                || !(m.get("listeners") instanceof Map<?, ?> l) || l.size() != 2
                || !member(l.get("board"), "off", "listening", "retrying")
                || !member(l.get("lan"), "off", "requested")) return false;
        for (var group : GROUPS.entrySet()) {
            Object value = m.get(group.getKey());
            if (value != null && !"error".equals(value)
                    && !counters(value, group.getValue(), SAFE)) return false;
        }
        return true;
    }

    /** Deterministic evaluation for a sample and two clocks. Null input denotes a missing file. */
    public static Map<String, Object> evaluate(byte[] raw, long wallSeconds, long steadySeconds) {
        if (raw == null) return unknown("no_snapshot");
        if (raw.length > LIMIT) return unknown("unreadable");
        Object parsed;
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(raw)).toString();
            parsed = Json.parse(text, true);
        } catch (IOException | IllegalArgumentException badInput) {
            return unknown("unreadable");
        }
        if (!(parsed instanceof Map<?, ?> m) || !valid(m)) return unknown("unreadable");
        Map<String, Object> result = new LinkedHashMap<>();
        for (String key : new String[]{"observed_at", "generation", "sequence"}) {
            result.put(key, m.get(key));
        }
        long observed = (Long) m.get("observed_at");
        long steady = (Long) m.get("steady_s");
        if ("stopped".equals(m.get("owner"))) {
            result.put("state", "stopped");
        } else if (wallSeconds < observed || steadySeconds < steady
                || Math.abs((wallSeconds - observed) - (steadySeconds - steady)) > 2L) {
            result.putAll(unknown("clock_changed"));
        } else if (Math.max(wallSeconds - observed, steadySeconds - steady) >= 30L) {
            result.putAll(unknown("stale"));
        } else {
            m.forEach((key, value) -> result.put((String) key, frozen(value)));
            result.put("state", "current");
        }
        return Collections.unmodifiableMap(result);
    }
}
