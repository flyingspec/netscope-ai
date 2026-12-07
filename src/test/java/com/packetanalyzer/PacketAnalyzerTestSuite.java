package com.packetanalyzer;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionState;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.DnsExtractor;
import com.packetanalyzer.dpi.DpiEngine;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.dpi.ThreadSafeQueue;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.util.IpUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Self-contained verification suite covering PCAP I/O, protocol parsing,
 * SNI/HTTP/DNS extraction, RuleManager, ConnectionTracker, ThreadSafeQueue,
 * and end-to-end DpiEngine filtering against test_dpi.pcap.
 */
public final class PacketAnalyzerTestSuite {

    private static int passed = 0;

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
        passed++;
    }

    public static void main(String[] args) throws Exception {
        testIpUtils();
        testFiveTuple();
        testRuleManager();
        testHttpAndDnsExtractors();
        testThreadSafeQueue();
        testConnectionTracker();
        testPcapReaderAndSniAgainstSample(args.length > 0 ? args[0] : "test_dpi.pcap");
        testEndToEndDpiEngine(args.length > 0 ? args[0] : "test_dpi.pcap");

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

    private static void testPcapReaderAndSniAgainstSample(String pcapPath) {
        if (!Files.exists(Path.of(pcapPath))) {
            System.out.println("Skipping sample PCAP test (file not found: " + pcapPath + ")");
            return;
        }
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

        check(total == 77, "Expected 77 packets in test_dpi.pcap, got " + total);
        check(sniCount == 16, "Expected 16 SNIs in test_dpi.pcap, got " + sniCount);
        check(httpCount == 2, "Expected 2 HTTP requests in test_dpi.pcap, got " + httpCount);
        check(dnsCount == 4, "Expected 4 DNS queries in test_dpi.pcap, got " + dnsCount);
    }

    private static void testEndToEndDpiEngine(String pcapPath) throws IOException {
        if (!Files.exists(Path.of(pcapPath))) {
            return;
        }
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
