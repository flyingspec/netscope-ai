package com.packetanalyzer.cli;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Deterministic regression checks for partial worker-startup failures in DpiMtMain. */
public final class MtStartupFailureTests {
    private MtStartupFailureTests() {}

    public static int run(Path fixture) throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-startup-mt-");
        try {
            byte[] sentinel = "EXISTING_MT_OUTPUT_SENTINEL".getBytes(StandardCharsets.US_ASCII);
            Path output = dir.resolve("existing-mt-output.pcap");
            Files.write(output, sentinel);

            for (String failTarget : List.of("DPI-MT-FP-1", "DPI-MT-LB-1")) {
                List<Thread> seen = new ArrayList<>();
                DpiMtMain engine = new DpiMtMain(2, 2, thread -> {
                    seen.add(thread);
                    if (failTarget.equals(thread.getName())) {
                        throw new IllegalStateException("Injected startup failure on " + failTarget);
                    }
                    thread.start();
                });

                boolean ok = engine.process(fixture.toString(), output.toString());
                assertTrue(!ok, "DpiMtMain.process must fail on " + failTarget);
                assertions++;
                assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                        "Existing output preserved on " + failTarget);
                assertions++;
                assertTrue(engine.getStats().allRecordsAccountedFor(),
                        "Packet accounting reconciled on " + failTarget);
                assertions++;
                assertTrue(engine.allQueuesShutdown(), "All queues shut down on " + failTarget);
                assertions++;

                for (Thread t : seen) {
                    assertTrue(!t.isAlive(), "Worker thread leaked after " + failTarget + ": " + t.getName());
                    assertions++;
                }
            }

            for (int bad : List.of(0, -1)) {
                assertThrowsIllegalArg(() -> new DpiMtMain(bad, 1), "DpiMtMain numLbs=" + bad);
                assertions++;
                assertThrowsIllegalArg(() -> new DpiMtMain(1, bad), "DpiMtMain fpsPerLb=" + bad);
                assertions++;
            }
            assertThrowsIllegalArg(() -> new DpiMtMain(2, Integer.MAX_VALUE), "DpiMtMain worker overflow");
            assertions++;
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static void assertThrowsIllegalArg(Runnable action, String label) {
        boolean threw = false;
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        assertTrue(threw, "Expected IllegalArgumentException for " + label);
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    public static void main(String[] args) throws Exception {
        int count = run(Path.of(args.length > 0 ? args[0] : "src/test/resources/offline.pcap"));
        System.out.println("DPI MT STARTUP FAILURE TESTS PASSED (" + count + " assertions)");
    }
}
