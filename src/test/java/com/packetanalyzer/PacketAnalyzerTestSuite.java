package com.packetanalyzer;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionState;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.DnsExtractor;
import com.packetanalyzer.dpi.DpiEngine;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.cli.DpiMtMain;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.dpi.ThreadSafeQueue;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.util.IpUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Self-contained verification suite covering PCAP I/O, protocol parsing,
 * SNI/HTTP/DNS extraction, RuleManager, ConnectionTracker, ThreadSafeQueue,
 * and end-to-end filtering with the project-owned offline fixture.
 */
public final class PacketAnalyzerTestSuite {

    private static int passed = 0;

    static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
        passed++;
    }

    public static void main(String[] args) throws Exception {
        testIpUtils();
        testFiveTuple();
        testAppTypeLookup();
        testRuleManager();
        RuleManagerPolicyTests.domains();
        RuleManagerPolicyTests.snapshots();
        RuleManagerPolicyTests.ports();
        passed += com.packetanalyzer.dpi.EngineConfigurationTests.run();
        testHttpAndDnsExtractors();
        testThreadSafeQueue();
        testConnectionTracker();
        LifecycleTests.run();
        String fixture = "src/test/resources/offline.pcap";
        testPacketExtraction(fixture, 4, 2, 1, 1);
        testOfflineDomainFilter(fixture);
        OfflineHardeningTests.run(Path.of(fixture));
        BidirectionalFlowTests.run(args.length > 0 ? Path.of(args[0]) : null);
        if (args.length > 0) {
            // Optional parity check against the original 77-packet reference capture.
            testPacketExtraction(args[0], 77, 16, 2, 4);
            testEndToEndDpiEngine(args[0]);
        }

        System.out.println("ALL TESTS PASSED (" + passed + " assertions)");
    }

    private static void testIpUtils() {
        int packed = IpUtils.parseIp("192.168.1.50");
        check("192.168.1.50".equals(IpUtils.ipToString(packed)), "IP round-trip failed");
        check("00:11:22:33:44:55".equals(IpUtils.macToString(
                new byte[]{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}, 0)), "MAC formatting failed");
        check(AppType.sniToAppType("www.netflix.com") == AppType.NETFLIX, "Netflix SNI classification");
        check(AppType.sniToAppType("www.microsoft.com") == AppType.MICROSOFT, "Microsoft SNI classification");
        check(AppType.sniToAppType("twitter.com") == AppType.TWITTER, "Twitter SNI classification");
        check(AppType.sniToAppType("yt3.ggpht.com") == AppType.YOUTUBE, "YouTube yt3.ggpht SNI classification");
    }

    private static void testFiveTuple() {
        int src = IpUtils.parseIp("192.168.1.100");
        int dst = IpUtils.parseIp("142.250.185.110");
        FiveTuple fwd = new FiveTuple(src, dst, 54321, 443, 6);
        FiveTuple rev = fwd.reverse();
        check(rev.getSrcIp() == dst && rev.getDstIp() == src, "FiveTuple reverse IP mismatch");
        check(rev.getSrcPort() == 443 && rev.getDstPort() == 54321, "FiveTuple reverse port mismatch");
        check(fwd.equals(new FiveTuple(src, dst, 54321, 443, 6)), "FiveTuple equals failed");
        check(fwd.hashCode() == new FiveTuple(src, dst, 54321, 443, 6).hashCode(), "FiveTuple hashCode failed");
    }

    static void testAppTypeLookup() {
        for (String name : List.of("Twitter/X", "twitter/x", "TWITTER/X", "tWiTtEr/x", "TwItTeR/X")) {
            check(AppType.fromString(name).orElse(null) == AppType.TWITTER, "Resolve display name " + name);
        }
        check(AppType.fromString("tWiTtEr").orElse(null) == AppType.TWITTER, "Resolve Twitter enum name");
        check(AppType.fromString("YouTube").orElse(null) == AppType.YOUTUBE, "Resolve YouTube display name");
        check(AppType.fromString("gOoGlE").orElse(null) == AppType.GOOGLE, "Resolve mixed-case Google");
        check(AppType.fromString("iNsTaGrAm").orElse(null) == AppType.INSTAGRAM, "Resolve mixed-case Instagram");
        check(AppType.fromString("dns").orElse(null) == AppType.DNS, "Resolve lowercase DNS");
        check(AppType.fromString(null).isEmpty(), "Reject missing app name");
        check(AppType.fromString("").isEmpty(), "Reject empty app name");
        check(AppType.fromString(" \t").isEmpty(), "Reject blank app name");
    }

    private static void testRuleManager() throws IOException {
        RuleManager rm = new RuleManager();
        rm.blockIP("192.168.1.50");
        rm.blockApp(AppType.YOUTUBE);
        rm.blockDomain("*.facebook.com");
        rm.blockPort(23);

        check(rm.isIPBlocked(IpUtils.parseIp("192.168.1.50")), "IP should be blocked");
        check(rm.isAppBlocked(AppType.YOUTUBE), "App should be blocked");
        check(rm.isDomainBlocked("www.facebook.com"), "Subdomain should match wildcard");
        check(rm.isDomainBlocked("facebook.com"), "Bare domain should match wildcard");
        check(!rm.isDomainBlocked("www.google.com"), "Unblocked domain should pass");
        check(rm.isPortBlocked(23), "Port 23 should be blocked");

        Path tmp = Files.createTempFile("dpi_rules_", ".txt");
        try {
            check(rm.saveRules(tmp.toString()), "saveRules should succeed");
            RuleManager loaded = new RuleManager();
            check(loaded.loadRules(tmp.toString()), "loadRules should succeed");
            check(loaded.isIPBlocked(IpUtils.parseIp("192.168.1.50")), "Loaded IP rule missing");
            check(loaded.isAppBlocked(AppType.YOUTUBE), "Loaded App rule missing");
            check(loaded.isDomainBlocked("m.facebook.com"), "Loaded wildcard domain missing");
            check(loaded.isPortBlocked(23), "Loaded port rule missing");
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void testHttpAndDnsExtractors() {
        byte[] http = "GET /index.html HTTP/1.1\r\nHost: example.com:8080\r\n\r\n".getBytes();
        check(HttpHostExtractor.isHttpRequest(http, 0, http.length), "Should recognize HTTP request");
        check("example.com".equals(HttpHostExtractor.extract(http, 0, http.length).orElse("")),
                "Should extract HTTP Host without port");

        // Minimal DNS query for www.google.com
        byte[] dns = new byte[]{
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0,
                0x00, 0x01, 0x00, 0x01
        };
        check(DnsExtractor.isDnsQuery(dns, 0, dns.length), "Should recognize DNS query");
        check("www.google.com".equals(DnsExtractor.extractQuery(dns, 0, dns.length).orElse("")),
                "Should extract DNS domain");
    }

    private static void testThreadSafeQueue() {
        ThreadSafeQueue<Integer> q = new ThreadSafeQueue<>(2);
        check(q.tryPush(10), "First tryPush should succeed");
        check(q.tryPush(20), "Second tryPush should succeed");
        check(!q.tryPush(30), "Third tryPush should fail when full");
        check(q.pop().orElse(-1) == 10, "First pop should return 10");
        check(q.popWithTimeout(50).orElse(-1) == 20, "Second pop should return 20");
        check(q.popWithTimeout(20).isEmpty(), "Empty popWithTimeout should return empty");
        q.shutdown();
        check(q.isShutdown(), "Queue should be marked shutdown");
    }

    private static void testConnectionTracker() {
        ConnectionTracker tracker = new ConnectionTracker(0, 2);
        FiveTuple t1 = new FiveTuple(1, 2, 1000, 443, 6);
        FiveTuple t2 = new FiveTuple(1, 3, 1001, 443, 6);
        FiveTuple t3 = new FiveTuple(1, 4, 1002, 443, 6);

        Connection c1 = tracker.getOrCreateConnection(t1);
        tracker.classifyConnection(c1, AppType.YOUTUBE, "www.youtube.com");
        check(c1.getState() == ConnectionState.CLASSIFIED, "Connection should be CLASSIFIED");
        check(tracker.getConnection(t1.reverse()) == c1, "Reverse lookup should find connection");

        tracker.getOrCreateConnection(t2);
        tracker.getOrCreateConnection(t3);
        check(tracker.getActiveCount() == 2, "LRU eviction should cap connections at maxConnections");
    }

    private static void testPacketExtraction(String pcapPath, int packets, int snis, int http, int dns) {
        int total = 0;
        int sniCount = 0;
        int httpCount = 0;
        int dnsCount = 0;

        try (PcapReader reader = new PcapReader()) {
            check(reader.open(pcapPath), "Should open sample PCAP");
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                total++;
                ParsedPacket parsed = PacketParser.parse(raw);
                check(parsed != null, "Sample packet should parse cleanly");
                if (parsed.isHasTcp() && parsed.getDestPort() == 443 && parsed.getPayloadLength() > 0) {
                    Optional<String> sni = SniExtractor.extract(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                    if (sni.isPresent()) {
                        sniCount++;
                        List<Map.Entry<Integer, String>> exts = SniExtractor.extractExtensions(
                                parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                        check(!exts.isEmpty(), "Should extract TLS extensions alongside SNI");
                    }
                } else if (parsed.isHasTcp() && parsed.getDestPort() == 80 && parsed.getPayloadLength() > 0) {
                    if (HttpHostExtractor.extract(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength()).isPresent()) {
                        httpCount++;
                    }
                } else if (parsed.getDestPort() == 53 && parsed.getPayloadLength() > 0) {
                    if (DnsExtractor.extractQuery(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength()).isPresent()) {
                        dnsCount++;
                    }
                }
            }
        }

        check(total == packets, "Expected " + packets + " packets, got " + total);
        check(sniCount == snis, "Expected " + snis + " SNIs, got " + sniCount);
        check(httpCount == http, "Expected " + http + " HTTP requests, got " + httpCount);
        check(dnsCount == dns, "Expected " + dns + " DNS queries, got " + dnsCount);
    }

    private static void testOfflineDomainFilter(String fixture) throws IOException {
        List<RawPacket> input = readPackets(fixture);
        // DNS, HTTP and the allowed TLS hello survive. Both TLS flows use the same destination.
        List<RawPacket> expected = List.of(input.get(0), input.get(1), input.get(3));
        Path output = Files.createTempFile("domain_filter_", ".pcap");
        try {
            ByteArrayOutputStream log = new ByteArrayOutputStream();
            PrintStream original = System.out;
            try (PrintStream capture = new PrintStream(log, true, StandardCharsets.UTF_8)) {
                System.setOut(capture);
                DpiMtMain.main(new String[]{fixture, output.toString(), "--block-domain", "blocked.test"});
            } finally {
                System.setOut(original);
            }
            String report = log.toString(StandardCharsets.UTF_8);
            System.out.print(report);
            checkReportCount(report, "Total Packets", 4);
            checkReportCount(report, "TCP Packets", 3);
            checkReportCount(report, "UDP Packets", 1);
            checkReportCount(report, "Writer-accepted records", 3);
            checkReportCount(report, "Dropped", 1);
            check(report.contains("blocked.test -> HTTPS"), "Report should identify the blocked TLS hostname");
            check(report.contains("allowed.test -> HTTPS"), "Report should identify the allowed TLS hostname");
            check(report.contains("web.test -> HTTP"), "Report should identify the HTTP host");
            checkFilteredOutput(output, expected);

            DpiEngine engine = new DpiEngine(new DpiEngine.Config());
            check(engine.initialize(), "DpiEngine should initialize");
            engine.blockDomain("blocked.test");
            check(engine.processFile(fixture, output.toString()), "DpiEngine should process offline fixture");
            check(engine.getStats().droppedPackets.get() == 1, "DpiEngine should drop one TLS packet");
            checkFilteredOutput(output, expected);
        } finally {
            Files.deleteIfExists(output);
        }
    }

    private static void checkReportCount(String report, String label, int count) {
        String field = Pattern.quote(label + ":") + "\\h+" + count + "\\b";
        check(Pattern.compile(field).matcher(report).find(), "Expected report field " + label + " = " + count);
    }

    private static List<RawPacket> readPackets(String path) {
        List<RawPacket> packets = new ArrayList<>();
        try (PcapReader reader = new PcapReader()) {
            check(reader.open(path), "Should open " + path);
            RawPacket packet;
            while ((packet = reader.readNextPacket()) != null) {
                packets.add(packet);
            }
        }
        return packets;
    }

    private static void checkFilteredOutput(Path output, List<RawPacket> expected) throws IOException {
        List<RawPacket> actual = readPackets(output.toString());
        check(actual.size() == expected.size(), "Filtered output should contain exactly three records");
        long expectedSize = 24; // Classic PCAP file header
        for (RawPacket packet : expected) {
            expectedSize += 16 + packet.getData().length;
            check(actual.stream().anyMatch(candidate ->
                    candidate.getHeader().getTsSec() == packet.getHeader().getTsSec()
                    && candidate.getHeader().getTsUsec() == packet.getHeader().getTsUsec()
                    && candidate.getHeader().getOrigLen() == packet.getHeader().getOrigLen()
                    && Arrays.equals(candidate.getData(), packet.getData())),
                    "Missing or changed packet at microsecond " + packet.getHeader().getTsUsec());
        }
        check(Files.size(output) == expectedSize, "Output should end at the last complete PCAP record");
    }

    private static void testEndToEndDpiEngine(String pcapPath) throws IOException {
        Path outPcap = Files.createTempFile("dpi_out_", ".pcap");
        try {
            DpiEngine.Config cfg = new DpiEngine.Config();
            cfg.setNumLoadBalancers(2);
            cfg.setFpsPerLb(2);
            DpiEngine engine = new DpiEngine(cfg);
            check(engine.initialize(), "DpiEngine should initialize");
            engine.blockApp("YouTube");
            engine.blockIP("192.168.1.50");

            check(engine.processFile(pcapPath, outPcap.toString()), "DpiEngine should process sample PCAP");
            check(engine.getStats().totalPackets.get() == 77, "Engine should process 77 total packets");
            // 5 packets from 192.168.1.50 + 1 TLS Client Hello to www.youtube.com = 6 dropped packets
            // (SYN, SYN-ACK, ACK precede ClientHello before SNI is known, so 1 ClientHello packet is dropped)
            check(engine.getStats().droppedPackets.get() == 6,
                    "Expected 6 dropped packets, got " + engine.getStats().droppedPackets.get());
            check(engine.getStats().forwardedPackets.get() == 71,
                    "Expected 71 forwarded packets, got " + engine.getStats().forwardedPackets.get());

            // Verify output PCAP is readable and contains exactly 71 packets
            int outCount = 0;
            try (PcapReader verifyReader = new PcapReader()) {
                check(verifyReader.open(outPcap.toString()), "Output PCAP should be valid and readable");
                while (verifyReader.readNextPacket() != null) {
                    outCount++;
                }
            }
            check(outCount == 71, "Output PCAP should contain 71 packets, got " + outCount);
        } finally {
            Files.deleteIfExists(outPcap);
        }
    }
}
