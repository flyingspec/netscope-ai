package com.packetanalyzer;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.zip.CRC32;

import static com.packetanalyzer.PacketAnalyzerTestSuite.check;

final class EthernetMetadataTests {
    private static final int REJECTED = -1;
    private record Variant(int network, ByteOrder order, boolean withFcs, int expectedForwarded) {}

    static void run(Path dir, byte[] fixture) throws Exception {
        ByteOrder little = ByteOrder.LITTLE_ENDIAN;
        List<Variant> variants = List.of(
                new Variant(0x04000001, little, false, 4), // FCS length present, zero words
                new Variant(0x24000001, ByteOrder.BIG_ENDIAN, true, 3), // two words
                new Variant(1, little, false, 4),
                new Variant(0x20000001, little, false, 4), // length unspecified when P is clear
                new Variant(0x04000065, little, false, 0), // LINKTYPE_RAW with metadata
                new Variant(0x00010001, little, false, REJECTED), // Reserved3
                new Variant(0x26000001, little, false, REJECTED), // high Reserved3 bit with FCS info
                new Variant(0x0c000001, little, false, REJECTED)); // R with P
        Path input = dir.resolve("linktype.pcap");
        Path output = dir.resolve("linktype-output.pcap");
        byte[] sentinel = {11, 22, 33};
        for (Variant variant : variants) {
            byte[] capture = generate(fixture, variant, variant.order(), false);
            Files.write(input, capture);
            // The writer emits little-endian PCAP. With the domain rule, record 3 is dropped.
            byte[] expected = switch (variant.expectedForwarded()) {
                case REJECTED -> sentinel;
                case 0 -> Arrays.copyOf(capture, 24); // unsupported little-endian input
                default -> generate(fixture, variant, little, variant.withFcs());
            };
            for (String cli : List.of("SimpleDpiMain", "DpiEngineMain", "DpiMtMain")) {
                Files.write(output, sentinel);
                String[] args = variant.withFcs()
                        ? new String[]{input.toString(), output.toString(), "--block-domain", "blocked.test"}
                        : new String[]{input.toString(), output.toString()};
                boolean rejected = variant.expectedForwarded() == REJECTED;
                String report = OfflineHardeningTests.runCli(dir, rejected ? 1 : 0, cli, args);
                byte[] actual = Files.readAllBytes(output);
                String context = cli + " link info 0x" + Integer.toHexString(variant.network());
                check(Arrays.equals(actual, expected),
                        context + " output bytes (actual length " + actual.length + ")");
                if (!rejected) {
                    OfflineHardeningTests.count(report, "Writer-accepted records", variant.expectedForwarded());
                    OfflineHardeningTests.count(report, "Skipped", variant.expectedForwarded() == 0 ? 4 : 0);
                }
            }
        }
    }

    private static byte[] generate(byte[] fixture, Variant variant, ByteOrder order,
                                   boolean omitBlocked) {
        ByteArrayOutputStream capture = new ByteArrayOutputStream();
        capture.writeBytes(ByteBuffer.allocate(24).order(order).putInt(0xa1b2c3d4)
                .putShort((short) 2).putShort((short) 4).putInt(0).putInt(0)
                .putInt(65535).putInt(variant.network()).array());
        ByteBuffer source = ByteBuffer.wrap(fixture).order(ByteOrder.LITTLE_ENDIAN);
        source.position(24);
        for (int i = 0; i < 4; i++) {
            int seconds = source.getInt();
            int micros = source.getInt();
            byte[] frame = new byte[source.getInt()];
            int wireLength = source.getInt();
            source.get(frame);
            if (omitBlocked && i == 2) continue;
            if (variant.network() == 0x04000065) {
                frame = Arrays.copyOfRange(frame, 14, frame.length);
                wireLength -= 14;
            }
            if (variant.withFcs()) {
                CRC32 crc = new CRC32();
                crc.update(frame);
                frame = Arrays.copyOf(frame, frame.length + 4);
                ByteBuffer.wrap(frame).order(ByteOrder.LITTLE_ENDIAN).putInt(frame.length - 4, (int) crc.getValue());
                wireLength += 4;
            }
            capture.writeBytes(ByteBuffer.allocate(16).order(order).putInt(seconds).putInt(micros)
                    .putInt(frame.length).putInt(wireLength).array());
            capture.writeBytes(frame);
        }
        return capture.toByteArray();
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("netscope-ethernet-");
        try {
            run(dir, Files.readAllBytes(Path.of("src/test/resources/offline.pcap")));
            System.out.println("Ethernet metadata tests passed");
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.delete(file);
            }
            Files.delete(dir);
        }
    }
}
