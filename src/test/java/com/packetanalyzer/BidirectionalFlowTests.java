package com.packetanalyzer;

import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionState;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapGlobalHeader;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.packetanalyzer.PacketAnalyzerTestSuite.check;

final class BidirectionalFlowTests {
    private static final int BLOCKED_IP = 0xc0000207;
    private static final int BLOCKED_PORT = 4040;
    private static final Pattern FLOW = Pattern.compile(
            "^Flow on FP(\\d+): (.+) forward=(\\d+/\\d+) reverse=(\\d+/\\d+) \\(packets/captured bytes\\)$",
            Pattern.MULTILINE);

    static void run(Path reference) throws Exception {
        FiveTuple tcp = new FiveTuple(BLOCKED_IP, 0x0a000001, 51000, 8080, 6);
        ConnectionTracker tracker = new ConnectionTracker(0, 1);
        Connection connection = tracker.getOrCreateConnection(tcp);
        check(tracker.getOrCreateConnection(tcp.reverse()) == connection, "Reverse insert at capacity reuses entry");
        check(tracker.getStats().totalConnectionsSeen() == 1, "Reverse insert does not evict or create");
        tracker.closeConnection(tcp.reverse());
        check(connection.getState() == ConnectionState.CLOSED, "Close by either direction");

        Path dir = Files.createTempDirectory("netscope-flows-");
        try {
            Path input = dir.resolve("flows.pcap");
            LifecycleTests.replay(dir);
            ProtocolTests.http(dir);
            ProtocolTests.httpFraming(dir);
            ProtocolTests.auditRegressions(dir);
            ProtocolTests.hostAndSniValidation(dir);
            ProtocolTests.tls(dir);
            ProtocolTests.dns(dir);
            ProtocolTests.split(dir);
            com.packetanalyzer.dpi.InspectionBudgetTest.run();
            writeSynthetic(input, tcp);
            Files.writeString(dir.resolve("rules.txt"), """
                    [BLOCKED_IPS]
                    192.0.2.7
                    [BLOCKED_PORTS]
                    4040
                    [BLOCKED_DOMAINS]
                    blocked.test
                    [BLOCKED_APPS]
                    YouTube
                    """);
            verifyCapture(dir, input, 8, 15, true);
            if (reference != null) {
                verifyCapture(dir, reference, 27, 43, false);
            }
        } finally {
            try (var paths = Files.list(dir)) {
                for (Path path : paths.toList()) Files.delete(path);
            }
            Files.delete(dir);
        }
    }

    private static void writeSynthetic(Path input, FiveTuple tcp) {
        FiveTuple udp = new FiveTuple(tcp.getSrcIp(), tcp.getDstIp(), tcp.getSrcPort(), tcp.getDstPort(), 17);
        FiveTuple sameIp = new FiveTuple(0x0a000003, 0x0a000003, 51001, BLOCKED_PORT, 6);
        FiveTuple reverseUdp = new FiveTuple(0x0a000004, 0x0a000005, 51002, BLOCKED_PORT, 17);
        FiveTuple sameEndpoints = new FiveTuple(1, 1, 9000, 9000, 17);
        FiveTuple reversedTcp = new FiveTuple(0x0a000006, BLOCKED_IP, 51003, 8080, 6);
        FiveTuple domainHttp = new FiveTuple(0x0a000006, 0x0a000007, 51004, 80, 6);
        FiveTuple appHttp = new FiveTuple(0x0a000006, 0x0a000007, 51005, 80, 6);
        // Interleave flows. Each starts with a different frame size from its reply.
        List<FiveTuple> firstPackets = List.of(tcp, udp, sameIp.reverse(), reverseUdp.reverse(),
                sameEndpoints, reversedTcp.reverse(), domainHttp.reverse(), appHttp.reverse());
        try (PcapWriter writer = new PcapWriter()) {
            check(writer.open(input.toString()), "Create bidirectional test capture");
            check(writer.writeGlobalHeader(new PcapGlobalHeader(PcapGlobalHeader.MAGIC_NATIVE,
                    2, 4, 0, 0, 65535, 1)), "Write Ethernet PCAP header");
            int id = 0;
            for (int pass = 0; pass < 3; pass++) {
                for (FiveTuple first : firstPackets) {
                    FiveTuple tuple = pass == 1 ? first.reverse() : first;
                    id++;
                    byte[] packet;
                    if (tuple.getDstPort() == 80) {
                        String host = tuple.equals(domainHttp) ? "blocked.test" : "www.youtube.com";
                        byte[] request = ("GET / HTTP/1.1\r\nHost: " + host + "\r\n\r\n")
                                .getBytes(StandardCharsets.US_ASCII);
                        packet = frame(tuple, request.length);
                        System.arraycopy(request, 0, packet, 54, request.length);
                    } else {
                        packet = frame(tuple, id);
                    }
                    check(writer.writePacket(1, id, packet, packet.length + 8), "Write unique captured record");
                }
            }
        }
    }

    static byte[] frame(FiveTuple tuple, int payloadLength) {
        boolean tcp = tuple.getProtocol() == 6;
        int transportLength = (tcp ? 20 : 8) + payloadLength;
        ByteBuffer frame = ByteBuffer.allocate(14 + 20 + transportLength);
        frame.putShort(12, (short) 0x0800);
        frame.put(14, (byte) 0x45);
        frame.putShort(16, (short) (20 + transportLength));
        frame.put(23, (byte) tuple.getProtocol());
        frame.putInt(26, tuple.getSrcIp()).putInt(30, tuple.getDstIp());
        frame.putShort(34, (short) tuple.getSrcPort()).putShort(36, (short) tuple.getDstPort());
        if (tcp) {
            frame.put(46, (byte) 0x50);
            frame.put(47, (byte) 0x10);
        } else {
            frame.putShort(38, (short) transportLength);
        }
        return frame.array();
    }

    private static final class Totals {
        int packets;
        long bytes;

        String counts() { return packets + "/" + bytes; }
    }

    private static void verifyCapture(Path dir, Path input, int flowCount, int tupleCount, boolean filter)
            throws Exception {
        // Independent oracle: count directed packets first, remembering the first direction of each pair.
        Map<FiveTuple, Totals> directed = new HashMap<>();
        Set<FiveTuple> firstObserved = new HashSet<>();
        List<String> forwarded = new ArrayList<>();
        int read = 0;
        try (PcapReader reader = new PcapReader()) {
            check(reader.open(input.toString()), "Read oracle input");
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket p = PacketParser.parse(raw);
                FiveTuple tuple = new FiveTuple(p.getSrcIpRaw(), p.getDestIpRaw(),
                        p.getSrcPort(), p.getDestPort(), p.getProtocol());
                if (!directed.containsKey(tuple.reverse())) firstObserved.add(tuple);
                Totals totals = directed.computeIfAbsent(tuple, k -> new Totals());
                totals.packets++;
                totals.bytes += raw.getData().length;
                read++;
                // Records 7/8 precede both HTTP requests. 15/16 reveal the two blocked hosts,
                // and 23/24 are replies after classification.
                boolean blocked = p.getSrcIp().equals("192.0.2.7") || p.getDestPort() == BLOCKED_PORT
                        || read == 15 || read == 16 || read == 23 || read == 24;
                if (!filter || !blocked) {
                    forwarded.add(recordId(raw));
                }
            }
        }
        check(firstObserved.size() == flowCount && directed.size() == tupleCount, "Independent flow/tuple counts");
        check(read == (filter ? 24 : 77), "Input record count");
        Collections.sort(forwarded);
        Map<String, String> expected = new HashMap<>();
        for (FiveTuple first : firstObserved) {
            FiveTuple reverse = first.reverse();
            Totals reply = first.equals(reverse) ? new Totals() : directed.getOrDefault(reverse, new Totals());
            expected.put(first.toString(), directed.get(first).counts() + " " + reply.counts());
        }
        Path output = dir.resolve("filtered.pcap");
        for (String cli : List.of("DpiMtMain", "DpiEngineMain")) {
            for (String workers : List.of("1", "2")) {
                List<String> args = new ArrayList<>(List.of(input.toString(), output.toString(),
                        "--lbs", workers, "--fps", workers, "--verbose"));
                if (filter) args.addAll(List.of("--rules", dir.resolve("rules.txt").toString()));
                String report = OfflineHardeningTests.runCli(dir, 0, cli, args.toArray(String[]::new));
                OfflineHardeningTests.count(report, "Active Connections", flowCount);
                OfflineHardeningTests.count(report, "Read", read);
                OfflineHardeningTests.count(report, "Writer-accepted records", forwarded.size());
                OfflineHardeningTests.count(report, cli.equals("DpiMtMain") ? "Dropped" : "Dropped/Blocked",
                        read - forwarded.size());
                Set<String> owners = new HashSet<>();
                Map<String, String> actual = new HashMap<>();
                Matcher entries = FLOW.matcher(report);
                while (entries.find()) {
                    owners.add(entries.group(1));
                    String old = actual.put(entries.group(2), entries.group(3) + " " + entries.group(4));
                    check(old == null, "Exactly one owner for " + entries.group(2));
                }
                check(actual.equals(expected), cli + " per-flow directions, packets and bytes: " + actual);
                check(workers.equals("1") ? owners.equals(Set.of("0")) : owners.size() > 1,
                        "Exercise configured workers");
                List<String> actualRecords = new ArrayList<>();
                try (PcapReader reader = new PcapReader()) {
                    check(reader.open(output.toString()), "Open output for " + cli);
                    RawPacket raw;
                    while ((raw = reader.readNextPacket()) != null) actualRecords.add(recordId(raw));
                }
                Collections.sort(actualRecords);
                check(forwarded.equals(actualRecords), cli + " forwarded the expected record multiset");
            }
        }
    }

    private static String recordId(RawPacket raw) {
        var header = raw.getHeader();
        return header.getTsSec() + "/" + header.getTsUsec() + "/" + header.getOrigLen() + "/"
                + HexFormat.of().formatHex(raw.getData());
    }
}
