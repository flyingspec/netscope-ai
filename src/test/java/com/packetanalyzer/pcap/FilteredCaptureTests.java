package com.packetanalyzer.pcap;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/** Deterministic regression tests for atomic output publication and temporary-file cleanup. */
public final class FilteredCaptureTests {
    private FilteredCaptureTests() {}

    public static int run(Path fixture) throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-filtered-capture-");
        try {
            byte[] sentinel = "EXISTING_DESTINATION_BYTES_DO_NOT_MODIFY".getBytes(StandardCharsets.US_ASCII);
            Path existingDest = dir.resolve("existing.pcap");
            Files.write(existingDest, sentinel);

            // 1. AtomicMoveNotSupportedException must fail publication (no non-atomic fallback),
            //    clean up the temp file, and leave existing destination byte-for-byte unchanged.
            boolean okUnsupported = FilteredCapture.process(
                    fixture.toString(),
                    existingDest.toString(),
                    FilteredCaptureTests::copyAllPackets,
                    (temp, dest) -> {
                        assertTrue(Files.exists(temp), "Temporary file exists before publication");
                        throw new AtomicMoveNotSupportedException(temp.toString(), dest.toString(),
                                "Simulated unsupported atomic move");
                    });
            assertTrue(!okUnsupported, "Publication must fail when ATOMIC_MOVE is unsupported");
            assertions++;
            assertTrue(Arrays.equals(sentinel, Files.readAllBytes(existingDest)),
                    "Existing destination must remain byte-for-byte unchanged on AtomicMoveNotSupportedException");
            assertions++;
            assertTrue(tempFilesIn(dir).isEmpty(),
                    "Temporary file must be deleted after AtomicMoveNotSupportedException");
            assertions++;

            // 2. General IOException during final publication must also preserve existing destination
            //    byte-for-byte and delete the temporary file.
            boolean okIoError = FilteredCapture.process(
                    fixture.toString(),
                    existingDest.toString(),
                    FilteredCaptureTests::copyAllPackets,
                    (temp, dest) -> {
                        throw new AccessDeniedException(temp.toString(), dest.toString(),
                                "Simulated locked destination");
                    });
            assertTrue(!okIoError, "Publication must fail on final-step IOException");
            assertions++;
            assertTrue(Arrays.equals(sentinel, Files.readAllBytes(existingDest)),
                    "Existing destination must remain byte-for-byte unchanged on final-step IOException");
            assertions++;
            assertTrue(tempFilesIn(dir).isEmpty(),
                    "Temporary file must be deleted after final-step IOException");
            assertions++;

            // 3. Publication failure when destination did not previously exist must leave no destination
            //    and no leftover temporary file.
            Path absentDest = dir.resolve("absent.pcap");
            boolean okAbsent = FilteredCapture.process(
                    fixture.toString(),
                    absentDest.toString(),
                    FilteredCaptureTests::copyAllPackets,
                    (temp, dest) -> {
                        throw new AtomicMoveNotSupportedException(temp.toString(), dest.toString(),
                                "Simulated unsupported atomic move");
                    });
            assertTrue(!okAbsent && !Files.exists(absentDest) && tempFilesIn(dir).isEmpty(),
                    "Failed publication to new path leaves neither destination nor temp file");
            assertions++;

            // 4. Default atomic publication replaces existing destination and leaves no temporary file.
            boolean okSuccess = FilteredCapture.process(
                    fixture.toString(),
                    existingDest.toString(),
                    FilteredCaptureTests::copyAllPackets);
            assertTrue(okSuccess, "Default atomic publication succeeds");
            assertions++;
            assertTrue(!Arrays.equals(sentinel, Files.readAllBytes(existingDest)),
                    "Successful publication replaces existing destination");
            assertions++;
            assertTrue(tempFilesIn(dir).isEmpty(),
                    "No temporary file remains after successful publication");
            assertions++;
            try (PcapReader verify = new PcapReader()) {
                assertTrue(verify.open(existingDest.toString()), "Published PCAP is readable");
                int count = 0;
                while (verify.readNextPacket() != null) count++;
                assertTrue(count == 4, "Published PCAP contains all 4 packets");
                assertions += 2;
            }

            // 5. Null or blank input/output paths must fail cleanly without NullPointerException.
            assertTrue(!FilteredCapture.process(null, existingDest.toString(), FilteredCaptureTests::copyAllPackets),
                    "Null input path fails cleanly");
            assertions++;
            assertTrue(!FilteredCapture.process(fixture.toString(), null, FilteredCaptureTests::copyAllPackets),
                    "Null output path fails cleanly");
            assertions++;
            assertTrue(!FilteredCapture.process("  ", existingDest.toString(), FilteredCaptureTests::copyAllPackets),
                    "Blank input path fails cleanly");
            assertions++;
            assertTrue(!FilteredCapture.process(fixture.toString(), "  ", FilteredCaptureTests::copyAllPackets),
                    "Blank output path fails cleanly");
            assertions++;
            try (PcapWriter writer = new PcapWriter()) {
                assertTrue(!writer.open(null) && !writer.open("  "),
                        "PcapWriter.open rejects null and blank paths cleanly");
                assertions++;
            }
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static boolean copyAllPackets(PcapReader reader, PcapWriter writer) {
        RawPacket raw;
        while ((raw = reader.readNextPacket()) != null) {
            if (!writer.writePacket(raw.getHeader().getTsSec(), raw.getHeader().getTsUsec(),
                    raw.getData(), raw.getHeader().getOrigLen())) {
                return false;
            }
        }
        return true;
    }

    private static List<Path> tempFilesIn(Path dir) throws IOException {
        try (var files = Files.list(dir)) {
            return files.filter(p -> p.getFileName().toString().startsWith(".filtered-")).toList();
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    public static void main(String[] args) throws Exception {
        int count = run(Path.of(args.length > 0 ? args[0] : "src/test/resources/offline.pcap"));
        System.out.println("FILTERED CAPTURE PUBLICATION TESTS PASSED (" + count + " assertions)");
    }
}
