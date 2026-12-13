package com.packetanalyzer.pcap;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.function.BiPredicate;

/**
 * Publish a filtered capture only after the input, workers and buffered writer finish.
 *
 * <p>Uses {@link StandardCopyOption#ATOMIC_MOVE} with {@link StandardCopyOption#REPLACE_EXISTING}
 * from a temporary file in the destination's parent directory. Because Java 21 {@code Files.move}
 * delegates atomic replacement semantics to the underlying filesystem and OS, unsupported
 * filesystems or locked destinations fail publication rather than falling back to non-atomic
 * replacement, and directory fsync across power loss is not guaranteed by standard Java NIO APIs.
 */
public final class FilteredCapture {
    @FunctionalInterface
    interface Publisher {
        void publish(Path temporary, Path destination) throws IOException;
    }

    private FilteredCapture() {}

    public static boolean process(String input, String output, BiPredicate<PcapReader, PcapWriter> filter) {
        return process(input, output, filter, FilteredCapture::publishAtomically);
    }

    static boolean process(String input, String output, BiPredicate<PcapReader, PcapWriter> filter,
                           Publisher publisher) {
        if (input == null || output == null || input.isBlank() || output.isBlank()) {
            System.err.println("Input and output capture paths must not be empty");
            return false;
        }
        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(input)) {
                return false;
            }
            Path destination = Path.of(output).toAbsolutePath();
            if (Files.exists(destination) && (!Files.isRegularFile(destination)
                    || Files.isSameFile(Path.of(input), destination))) {
                System.err.println("Output must be a separate regular file");
                return false;
            }
            Path temporary = Files.createTempFile(destination.getParent(), ".filtered-", ".pcap");
            try {
                try (PcapWriter writer = new PcapWriter()) {
                    if (!writer.open(temporary.toString()) || !writer.writeGlobalHeader(reader.getGlobalHeader())
                            || !filter.test(reader, writer) || !writer.finish()) {
                        return false;
                    }
                }
                publisher.publish(temporary, destination);
                return true;
            } finally {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException cleanupError) {
                    System.err.println("Cannot delete temporary capture " + temporary + ": " + cleanupError.getMessage());
                }
            }
        } catch (IOException | InvalidPathException e) {
            System.err.println("Cannot process capture: " + e.getMessage());
            return false;
        }
    }

    private static void publishAtomically(Path temporary, Path destination) throws IOException {
        Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    }
}
