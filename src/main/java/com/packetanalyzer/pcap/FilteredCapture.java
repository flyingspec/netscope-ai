package com.packetanalyzer.pcap;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.function.BiPredicate;

/** Publish a filtered capture only after the input, workers and buffered writer finish. */
public final class FilteredCapture {
    private FilteredCapture() {}

    public static boolean process(String input, String output, BiPredicate<PcapReader, PcapWriter> filter) {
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
                try {
                    Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING);
                }
                return true;
            } finally {
                Files.deleteIfExists(temporary);
            }
        } catch (IOException | InvalidPathException e) {
            System.err.println("Cannot process capture: " + e.getMessage());
            return false;
        }
    }
}
