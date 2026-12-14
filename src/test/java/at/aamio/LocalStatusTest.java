package at.aamio;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

/** Offline conformance suite and a separate-process probe for the local test controller. */
public final class LocalStatusTest {
    private static final int READER_CASES = 168;
    private static final Map<String, Object> UNREADABLE = Map.of("state", "unknown", "reason", "unreadable");
    private static final Map<String, Object> ABSENT = Map.of("state", "unknown", "reason", "no_snapshot");
    private static int checks;

    private LocalStatusTest() {}

    private static byte[] input(Map<?, ?> v) {
        if (Boolean.TRUE.equals(v.get("missing"))) return null;
        byte[] raw = v.get("input_hex") instanceof String hex ? HexFormat.of().parseHex(hex)
                : ((String) v.get("input_utf8")).getBytes(StandardCharsets.UTF_8);
        if (v.get("pad_to_bytes") instanceof Long size) {
            int oldLength = raw.length;
            raw = Arrays.copyOf(raw, Math.toIntExact(size));
            Arrays.fill(raw, oldLength, raw.length, (byte) ' ');
        }
        return raw;
    }

    // A vector's clock may be a fraction of a second. The reader takes whole seconds, rounded down.
    private static long seconds(Object value) {
        return value instanceof Long whole ? whole : (long) Math.floor(((Number) value).doubleValue());
    }

    private static Map<String, Object> reading(Map<?, ?> v) {
        return LocalStatus.evaluate(input(v), seconds(v.get("wall_s")), seconds(v.get("steady_s")));
    }

    private static void check(boolean ok, Object id) {
        if (!ok) throw new AssertionError(id);
        checks++;
    }

    private static String said(Map<String, Object> reading) {
        return reading.get("state") + (reading.containsKey("reason") ? "/" + reading.get("reason") : "");
    }

    public static void main(String[] args) throws Exception {
        if (args.length >= 2 && "--read".equals(args[0])) {
            Path home = Path.of(args[1]);
            if (args.length > 2 && "--clock-stdin".equals(args[2])) {
                System.out.println("ready");
                System.out.flush();
                args[2] = new java.io.BufferedReader(new java.io.InputStreamReader(
                        System.in, StandardCharsets.US_ASCII)).readLine();
            }
            var result = args.length == 2 ? LocalStatus.read(home)
                    : LocalStatus.read(home, () -> Long.parseLong(args[2]));
            System.out.println(Json.write(result));
            return;
        }
        var vectors = (Map<?, ?>) Json.parse(Files.readString(Path.of(args[0])));
        check("aamio-local-status-vectors/1".equals(vectors.get("format")), "format");
        List<?> cases = (List<?>) vectors.get("reader");
        check(cases.size() == READER_CASES, "vector count");
        checks = 0;
        String example = null;
        for (Object item : cases) {
            var v = (Map<?, ?>) item;
            check(reading(v).equals(Json.parse((String) v.get("expected_utf8"))), v.get("id"));
            if ("v1_current".equals(v.get("id"))) example = (String) v.get("input_utf8");
        }
        int vectorChecks = checks;
        check(example != null, "v1_current");

        checks = 0;
        for (String invalid : List.of(example.replace(":4,", ":04,"),
                example.replace("\"version\"", "\"\\u+076ersion\""),
                example.replace("\"carry\":null", "\"carry\":null,\"c\\u0061rry\":null"))) {
            var got = LocalStatus.evaluate(invalid.getBytes(StandardCharsets.UTF_8), 1800000000, 87000);
            check(got.equals(UNREADABLE), "strict lexical form");
        }
        check(Json.parse("{\"x\":1,\"x\":2}").equals(Map.of("x", 2L)), "ordinary JSON unchanged");
        check(Json.parse("-0").equals(0L) && Json.parse("[".repeat(128) + "]".repeat(128)) != null,
                "ordinary JSON keeps its minus sign and its 128 levels");
        // Deep nesting on a thread with little stack was a StackOverflowError out of evaluate (a review of 14 December 2026).
        for (Object item : cases) {
            var v = (Map<?, ?>) item;
            if (!String.valueOf(v.get("id")).startsWith("nested_")) continue;
            Object[] got = new Object[1];
            Thread small = new Thread(null, () -> {
                try {
                    got[0] = reading(v);
                } catch (Throwable thrown) {
                    got[0] = thrown;
                }
            }, "little-stack", 16 * 1024);
            small.start();
            small.join();
            check(UNREADABLE.equals(got[0]), v.get("id") + " on a small stack: " + got[0]);
        }
        // One kind of result, whatever the outcome (a review of 14 December 2026).
        byte[] live = example.getBytes(StandardCharsets.UTF_8);
        for (Map<String, Object> reading : List.of(LocalStatus.evaluate(null, 0, 0), LocalStatus.evaluate(new byte[0], 0, 0),
                LocalStatus.evaluate(live, 1800000000, 87000), LocalStatus.evaluate(live, 1800000040, 87040),
                LocalStatus.evaluate(live, 1800000000, 87040),
                LocalStatus.evaluate(example.replace("running", "stopped").getBytes(StandardCharsets.UTF_8), 0, 0))) {
            boolean refused = false;
            try {
                reading.put("x", 1L);
            } catch (UnsupportedOperationException expected) {
                refused = true;
            }
            if (reading.get("pokes") instanceof Map<?, ?> inner) {
                try {
                    inner.clear();
                    refused = false;
                } catch (UnsupportedOperationException expected) {
                    // The counts inside a reading are no more to be changed than the reading.
                }
            }
            boolean asksNothing;
            try {
                asksNothing = reading.get(null) == null && !reading.containsKey(null);
            } catch (NullPointerException thrown) {
                asksNothing = false;
            }
            check(refused && asksNothing, "one kind of result: " + said(reading));
        }
        int lexicalChecks = checks;

        checks = 0;
        check(LocalStatus.read(Path.of("")).equals(UNREADABLE), "empty home");
        Path temp = Files.createTempDirectory("status-jvm-");
        Path home = temp.resolve("home");
        Path file = home.resolve("local-status.json");
        Path plain = temp.resolve("a-file");
        Path linked = temp.resolve("linked");
        boolean windows = java.io.File.separatorChar == '\\';
        try {
            // What is missing and what is unreadable (the decisions of 14 December 2026).
            check(LocalStatus.read(home).equals(ABSENT) && !Files.exists(home), "missing home stays absent");
            Files.createDirectory(home);
            check(LocalStatus.read(home).equals(ABSENT) && isEmpty(home), "no lock or snapshot created");
            Files.writeString(plain, "x");
            check(LocalStatus.read(plain).equals(ABSENT) && LocalStatus.read(plain.resolve("deeper")).equals(ABSENT),
                    "a home that is a file is no snapshot");
            check(LocalStatus.fileOnTheWay(plain.resolve("deeper")) && !LocalStatus.fileOnTheWay(home)
                    && !LocalStatus.fileOnTheWay(home.resolve("missing")), "a file on the way is told from a missing directory");
            Files.createDirectory(file);
            check(LocalStatus.read(home).equals(UNREADABLE), "a directory in place of the snapshot");
            Files.delete(file);
            String goodbye = example.replace("running", "stopped");
            Files.writeString(file, goodbye);
            Files.createDirectory(linked);
            try {
                Files.createSymbolicLink(linked.resolve("local-status.json"), file);
                check(LocalStatus.read(linked).equals(UNREADABLE), "a link in place of the snapshot is not followed");
            } catch (IOException | UnsupportedOperationException noLinks) {
                System.out.println("  (no symbolic link can be made here; the rule itself is the next check)");
            }
            check(LocalStatus.keptBySyncClient(0x420) && !LocalStatus.keptBySyncClient(0x20) && !LocalStatus.keptBySyncClient(0x410)
                    && !LocalStatus.keptBySyncClient(0x440), "a file kept by a sync client is a file; a directory and a device are not");
            if (windows) {
                check("stopped".equals(LocalStatus.read(Path.of("\\\\?\\" + home.toAbsolutePath())).get("state")),
                        "a \\\\?\\ path to a local home is read");
                long began = System.nanoTime();
                check(LocalStatus.read(Path.of("\\\\aamio.invalid\\share\\home")).equals(UNREADABLE)
                        && System.nanoTime() - began < 1_000_000_000L, "a home on a share is refused without going there");
            } else {
                check("stopped".equals(LocalStatus.read(Path.of("/" + home.toAbsolutePath())).get("state")),
                        "a home written with two leading slashes is read");
            }

            // The clocks. Nothing asked the disk reader for "current" (a review of 14 December 2026).
            long[] host = {5000};
            LongSupplier given = () -> host[0];
            String mine = example.replace("\"steady_s\":87000", "\"steady_s\":5000");
            Files.writeString(file, mine.replace("1800000000", Long.toString(Instant.now().getEpochSecond())));
            check("current".equals(said(LocalStatus.read(home, given))), "a clock from the host that matches: current");
            check("unknown/clock_changed".equals(said(LocalStatus.read(home))), "no clock: the counts of a running owner are withheld");
            check("unknown/clock_changed".equals(said(LocalStatus.read(home, () -> {
                throw new IllegalStateException();
            }))), "clock unavailable");
            host[0] = 5040;
            check("unknown/clock_changed".equals(said(LocalStatus.read(home, given))), "the host's clock 40 s ahead of the wall clock");
            Files.writeString(file, mine.replace("1800000000", Long.toString(Instant.now().getEpochSecond() - 40)));
            check("unknown/stale".equals(said(LocalStatus.read(home, given))), "40 s old by both clocks: stale");
            // The named clock: whole seconds of nanoTime where the owners' clock is named, -1 elsewhere.
            LongSupplier named = LocalStatus.nanoTimeSeconds();
            String system = System.getProperty("os.name", "");
            if (system.startsWith("Windows") || system.equals("Linux")) {
                long now = named.getAsLong();
                check(Math.abs(now - Math.floorDiv(System.nanoTime(), 1_000_000_000L)) <= 1, "the named clock is nanoTime in whole seconds");
                Files.writeString(file, example.replace("\"steady_s\":87000", "\"steady_s\":" + now)
                        .replace("1800000000", Long.toString(Instant.now().getEpochSecond())));
                check("current".equals(said(LocalStatus.read(home, named))), "the named clock reads its own second as current");
                check("unknown/clock_changed".equals(said(LocalStatus.read(home))), "and without it the counts are still withheld");
            } else {
                check(named.getAsLong() == -1L, "no clock is named on this system");
            }
            Files.writeString(file, goodbye);
            check("stopped".equals(LocalStatus.read(home).get("state")), "stopped without clock");
            Files.writeString(file, " ".repeat(4097));
            check(LocalStatus.read(home).equals(UNREADABLE), "oversize on disk");
        } finally {
            Files.deleteIfExists(linked.resolve("local-status.json"));
            Files.deleteIfExists(linked);
            Files.deleteIfExists(plain);
            Files.deleteIfExists(file);
            Files.deleteIfExists(home);
            Files.delete(temp);
        }
        System.out.println("Local status: " + vectorChecks + " vectors, " + lexicalChecks + " lexical/compatibility checks, "
                + checks + " file checks passed");
    }

    private static boolean isEmpty(Path directory) throws IOException {
        try (var entries = Files.list(directory)) {
            return entries.findAny().isEmpty();
        }
    }
}
