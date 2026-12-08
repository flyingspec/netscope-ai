package com.packetanalyzer;

import com.packetanalyzer.dpi.DpiEngine;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapPacketHeader;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static com.packetanalyzer.PacketAnalyzerTestSuite.check;

final class OfflineHardeningTests {
    private final Path dir;
    private final byte[] fixture;
    private final byte[] udp;
    private final byte[] tcp;

    private OfflineHardeningTests(Path dir, Path input) throws IOException {
        this.dir = dir;
        fixture = Files.readAllBytes(input);
        try (PcapReader reader = new PcapReader()) {
            check(reader.open(input.toString()), "Open test fixture");
            udp = reader.readNextPacket().getData();
            tcp = reader.readNextPacket().getData();
        }
    }

    static void run(Path input) throws Exception {
        Path dir = Files.createTempDirectory("netscope-hardening-");
        try {
            OfflineHardeningTests tests = new OfflineHardeningTests(dir, input);
            tests.readerBoundaries();
            tests.protocolBounds();
            tests.commandLines();
            tests.drainSmallQueues();
            tests.captureOrder();
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.delete(file);
            }
            Files.delete(dir);
        }
    }

    private static byte[] number(byte[] source, int offset, int value, ByteOrder order) {
        byte[] copy = source.clone();
        ByteBuffer.wrap(copy).order(order).putInt(offset, value);
        return copy;
    }

    private static byte[] networkShort(byte[] source, int offset, int value) {
        byte[] copy = source.clone();
        ByteBuffer.wrap(copy).putShort(offset, (short) value);
        return copy;
    }

    private Path save(String name, byte[] bytes) throws IOException {
        return Files.write(dir.resolve(name), bytes);
    }

    private void readerBoundaries() throws IOException {
        byte[] header = Arrays.copyOf(fixture, 24);
        try (PcapReader reader = new PcapReader()) {
            for (byte[] invalid : List.of(new byte[0], Arrays.copyOf(header, 23),
                    number(header, 0, 0, ByteOrder.LITTLE_ENDIAN),
                    number(header, 4, 3, ByteOrder.LITTLE_ENDIAN),
                    number(header, 16, 0, ByteOrder.LITTLE_ENDIAN))) {
                check(!reader.open(save("bad-header", invalid).toString()), "Reject invalid global header");
            }
            check(reader.open(save("empty", header).toString()), "Header-only capture is valid");
            check(reader.readNextPacket() == null, "Clean EOF at a record boundary");
            ByteBuffer big = ByteBuffer.allocate(40 + udp.length);
            big.putInt(0xa1b2c3d4).putShort((short) 2).putShort((short) 4);
            big.putInt(0).putInt(0).putInt(65535).putInt(1);
            big.putInt(5).putInt(6).putInt(udp.length).putInt(udp.length).put(udp);
            check(reader.open(save("big-endian", big.array()).toString()), "Open big-endian capture");
            RawPacket record = new RawPacket();
            check(reader.readNextPacket(record) && Arrays.equals(record.getData(), udp)
                    && record.getHeader().getTsUsec() == 6, "Read big-endian record");
            check(!reader.readNextPacket(record), "Target overload reports clean EOF");
            for (byte[] invalid : List.of(Arrays.copyOf(fixture, 25), Arrays.copyOf(fixture, 40),
                    Arrays.copyOf(fixture, 40 + udp.length - 1),
                    number(fixture, 36, udp.length - 1, ByteOrder.LITTLE_ENDIAN),
                    number(fixture, 16, udp.length - 1, ByteOrder.LITTLE_ENDIAN),
                    number(fixture, 28, 1_000_000, ByteOrder.LITTLE_ENDIAN))) {
                check(reader.open(save("bad-record", invalid).toString()), "Valid global header");
                try {
                    reader.readNextPacket(record);
                    throw new AssertionError("Invalid record reported as EOF or accepted");
                } catch (UncheckedIOException expected) {
                    check(!reader.isOpen(), "Stop reading after a record framing error");
                }
            }
        }
    }

    private static ParsedPacket parse(byte[] frame, int wireLength) {
        return PacketParser.parse(new RawPacket(new PcapPacketHeader(1, 0, frame.length, wireLength), frame));
    }

    private static ParsedPacket parse(byte[] frame) {
        return parse(frame, frame.length);
    }

    private byte[] icmp() {
        byte[] frame = networkShort(Arrays.copyOf(udp, 42), 16, 28);
        frame[23] = 1;
        frame[34] = 3;
        frame[35] = 1;
        return frame;
    }

    private void protocolBounds() {
        check(parse(new byte[13]) == null, "Short Ethernet header");
        check(parse(Arrays.copyOf(udp, 33)) == null, "Short IPv4 header");
        check(parse(networkShort(Arrays.copyOf(tcp, 53), 16, 39)) == null, "Short TCP header");
        check(parse(networkShort(Arrays.copyOf(udp, 41), 16, 27)) == null, "Short UDP header");
        check(parse(networkShort(icmp(), 16, 27)) == null, "Short ICMP header regardless of padding");
        check(parse(networkShort(tcp, 16, 19)) == null, "IPv4 total length below header");
        check(parse(networkShort(tcp, 16, tcp.length)) == null, "IPv4 length exceeds wire size");
        check(parse(networkShort(tcp, 16, 39)) == null, "Padding cannot complete a short TCP header");
        byte[] shortIhl = tcp.clone();
        shortIhl[14] = 0x44;
        check(parse(shortIhl) == null, "Reject IPv4 header length below minimum");
        byte[] options = tcp.clone();
        options[46] = (byte) 0xf0;
        check(parse(options) == null, "TCP data offset exceeds IPv4 datagram");
        check(parse(networkShort(udp, 38, 7)) == null, "UDP length below header size");
        check(parse(networkShort(udp, 38, udp.length)) == null, "UDP length exceeds IPv4 datagram");
        check(parse(networkShort(udp, 38, 10)).getPayloadLength() == 2, "Bound payload by UDP length");
        check(parse(Arrays.copyOf(tcp, tcp.length + 16)).getPayloadLength() == tcp.length - 54,
                "Exclude Ethernet padding from TCP payload");
        check(parse(Arrays.copyOf(udp, udp.length + 16)).getPayloadLength() == udp.length - 42,
                "Exclude Ethernet padding from UDP payload");
        check(parse(Arrays.copyOf(udp, 44), udp.length).getPayloadLength() == 2,
                "Bound valid snapshot-truncated UDP payload by captured bytes");
        ParsedPacket error = parse(icmp());
        check(error.getIcmpType() == 3 && error.getIcmpCode() == 1 && error.getPayloadLength() == 0,
                "Normalize ICMP type, code and payload");
        check(parse(udp).getIcmpType() == -1, "Absent ICMP fields are distinguishable from zero");
        for (int fragment : List.of(0x2000, 1)) {
            ParsedPacket packet = parse(networkShort(udp, 20, fragment));
            check(packet.isHasIp() && !packet.isHasUdp(), "Fragment is recognized without transport decoding");
        }
    }

    private static byte[] record(byte[] frame, int wireLength) {
        return ByteBuffer.allocate(16 + frame.length).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(1).putInt(0).putInt(frame.length).putInt(wireLength).put(frame).array();
    }

    private static byte[] concat(byte[]... chunks) {
        int length = 0;
        for (byte[] chunk : chunks) length += chunk.length;
        ByteBuffer bytes = ByteBuffer.allocate(length);
        for (byte[] chunk : chunks) bytes.put(chunk);
        return bytes.array();
    }

    private void commandLines() throws Exception {
        byte[] header = Arrays.copyOf(fixture, 24);
        byte[] arp = networkShort(new byte[42], 12, 0x0806);
        Path mixed = save("mixed.pcap", concat(header, record(new byte[13], 13), record(icmp(), 42),
                record(arp, arp.length), Arrays.copyOfRange(fixture, 24, fixture.length)));
        Path broken = save("truncated.pcap", Arrays.copyOf(fixture, fixture.length - 1));
        Path badHeader = save("invalid.pcap", new byte[23]);
        Path unsupported = save("non-ethernet.pcap", number(fixture, 20, 101, ByteOrder.LITTLE_ENDIAN));
        Path snapshot = save("snapshot.pcap", concat(header, record(Arrays.copyOf(udp, 44), udp.length)));
        Path output = dir.resolve("result.pcap");
        for (String cli : List.of("DpiMtMain", "DpiEngineMain")) {
            String report = runCli(0, cli, mixed.toString(), output.toString(), "--block-domain", "blocked.test");
            count(report, "Read", 7);
            count(report, "Parsed", 6);
            count(report, "Skipped", 2);
            count(report, "Errored", 1);
            count(report, "Forwarded", 3);
            count(report, cli.equals("DpiMtMain") ? "Dropped" : "Dropped/Blocked", 1);
            count(report, "Record read errors", 0);
            byte[] previous = Files.readAllBytes(output);
            report = runCli(1, cli, broken.toString(), output.toString());
            count(report, "Read", 3);
            count(report, "Record read errors", 1);
            check(Arrays.equals(previous, Files.readAllBytes(output)), "Preserve output after fatal record error");
            runCli(1, cli, dir.resolve("absent").toString(), output.toString());
            check(Arrays.equals(previous, Files.readAllBytes(output)), "Preserve output when input is missing");
            runCli(1, cli, badHeader.toString(), output.toString());
            check(Arrays.equals(previous, Files.readAllBytes(output)), "Preserve output after invalid file header");
            runCli(1, cli, mixed.toString(), mixed.toString());
            runCli(1, cli, mixed.toString(), dir.toString());
            runCli(1, cli, mixed.toString(), output.toString(), "--rules", dir.resolve("missing-rules").toString());
            runCli(2, cli, mixed.toString(), output.toString(), "--lbs", "0");
            runCli(2, cli, mixed.toString(), output.toString(), "--fps", "text");
            runCli(2, cli, mixed.toString(), output.toString(), "--block-domain");
            runCli(2, cli, mixed.toString(), output.toString(), "--unknown", "value");
            runCli(2, cli, mixed.toString(), output.toString(), "--block-ip", "999.1.1.1");
            runCli(2, cli, mixed.toString(), output.toString(), "--block-app", "no-such-app");
            runCli(2, cli);
            runCli(0, cli, "--help");
            report = runCli(0, cli, unsupported.toString(), output.toString());
            count(report, "Read", 4);
            count(report, "Parsed", 0);
            count(report, "Skipped", 4);
            count(report, "Errored", 0);
            check(Files.size(output) == 24, "Empty output for unsupported link type");
            runCli(0, cli, snapshot.toString(), output.toString());
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(output.toString()), "Open filtered snapshot");
                RawPacket packet = reader.readNextPacket();
                check(packet.getHeader().getOrigLen() == udp.length && packet.getData().length == 44,
                        "Preserve original and captured lengths in filtered output");
            }
        }
        String report = runCli(0, "PacketAnalyzerMain", mixed.toString());
        check(report.contains("Type: 3  Code: 1"), "Basic CLI prints ICMP type and code");
        count(report, "Parse errors", 1);
        count(runCli(0, "PacketAnalyzerMain", unsupported.toString()), "Skipped", 4);
        count(runCli(0, "SimpleDpiMain", mixed.toString(), output.toString()), "Errored", 1);
        count(runCli(1, "PacketAnalyzerMain", broken.toString()), "Record read errors", 1);
        count(runCli(1, "SimpleDpiMain", broken.toString(), output.toString()), "Record read errors", 1);
        runCli(1, "SimpleSniMain", broken.toString());
        runCli(0, "SimpleSniMain", unsupported.toString());
    }

    private void captureOrder() throws Exception {
        var input = new java.io.ByteArrayOutputStream();
        var expected = new java.io.ByteArrayOutputStream();
        input.write(fixture, 0, 24);
        expected.write(fixture, 0, 24);
        for (int pass = 0; pass < 256; pass++) {
            int offset = 24;
            for (int i = 0; i < 4; i++) {
                int size = ByteBuffer.wrap(fixture).order(ByteOrder.LITTLE_ENDIAN).getInt(offset + 8);
                byte[] bytes = Arrays.copyOfRange(fixture, offset, offset + 16 + size);
                // Nonmonotonic, unique timestamps distinguish input order from sorting by time.
                ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).putInt(4, 5000 - pass * 4 - i);
                input.write(bytes);
                if (i != 2) expected.write(bytes);
                offset += bytes.length;
            }
        }
        Path capture = save("interleaved.pcap", input.toByteArray());
        Path output = dir.resolve("ordered.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            for (String capacity : List.of("1", "32")) {
                String report = runCli(0, cli, capture.toString(), output.toString(), "--queue-size", capacity,
                        "--block-domain", "blocked.test", "--lbs", "2", "--fps", "2");
                count(report, "Forwarded", 768);
                check(Arrays.equals(expected.toByteArray(), Files.readAllBytes(output)), cli + " capture order");
            }
        }
        for (String stage : List.of("DPI-FP-0", "DPI-LB-0", "DPI-MT-FP-0", "DPI-MT-LB-0")) {
            byte[] previous = Files.readAllBytes(output);
            String report = runCli(1, "InterruptPipeline", stage, capture.toString(), output.toString(),
                    "--queue-size", "1", "--lbs", "1", "--fps", "1");
            check(report.contains("Offline pipeline failed") && !report.contains("Packet accounting mismatch"),
                    "Explicit failure with reconciled counts for " + stage);
            check(Arrays.equals(previous, Files.readAllBytes(output)), "Preserve existing output for " + stage);
        }
    }

    private void drainSmallQueues() throws IOException {
        int packets = 512;
        byte[] single = record(udp, udp.length);
        ByteBuffer capture = ByteBuffer.allocate(24 + packets * single.length);
        capture.put(fixture, 0, 24);
        for (int i = 0; i < packets; i++) capture.put(single);
        Path input = save("queued.pcap", capture.array());
        Path output = dir.resolve("drained.pcap");
        DpiEngine.Config config = new DpiEngine.Config();
        config.setQueueSize(1);
        DpiEngine engine = new DpiEngine(config);
        check(engine.processFile(input.toString(), output.toString()), "Drain bounded queues on EOF");
        check(engine.getStats().forwardedPackets.get() == packets, "Account for every queued packet");
        check(Arrays.equals(capture.array(), Files.readAllBytes(output)), "Persist every queued record");
    }

    static void count(String report, String field, int expected) {
        check(Pattern.compile(Pattern.quote(field + ":") + "\\h+" + expected + "\\b").matcher(report).find(),
                "Expected " + field + " = " + expected + " in " + report);
    }

    private String runCli(int expectedExit, String cls, String... args) throws Exception {
        return runCli(dir, expectedExit, cls, args);
    }

    static String runCli(Path dir, int expectedExit, String cls, String... args) throws Exception {
        List<String> command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), "com.packetanalyzer.cli." + cls));
        command.addAll(List.of(args));
        Path log = dir.resolve("cli.log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(20, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            throw new AssertionError(cls + " failed to terminate");
        }
        String output = new String(Files.readAllBytes(log), java.nio.charset.StandardCharsets.UTF_8);
        check(process.exitValue() == expectedExit, cls + " exit " + process.exitValue() + ": " + output);
        return output;
    }
}
