package com.packetanalyzer;

import com.packetanalyzer.dpi.*;
import com.packetanalyzer.pcap.*;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.packetanalyzer.PacketAnalyzerTestSuite.check;
import static com.packetanalyzer.parser.PacketParser.TcpFlags.*;

final class LifecycleTests {
    static PacketJob packet(FiveTuple tuple, int flags, long micros) {
        return new PacketJob(0, tuple, new byte[54], 0, 14, 34, 54, 0, flags,
                micros / 1_000_000, micros % 1_000_000);
    }

    static void run() {
        retention();
        FiveTuple tuple = new FiveTuple(1, 2, 1234, 443, 6);
        ConnectionTracker tracker = new ConnectionTracker(0);
        Connection c = tracker.observe(packet(tuple, SYN, 0));
        tracker.observe(packet(tuple, SYN, 1));
        tracker.observe(packet(tuple, SYN | ACK, 2));
        check(c.transport() == Connection.Transport.SYN_SENT, "Duplicate or wrong-direction SYN");
        tracker.observe(packet(tuple.reverse(), SYN | ACK, 3));
        tracker.observe(packet(tuple.reverse(), ACK, 4));
        check(c.transport() == Connection.Transport.SYN_ACK_SEEN, "Await initiator ACK");
        tracker.observe(packet(tuple, ACK, 5));
        check(c.transport() == Connection.Transport.ESTABLISHED, "Directional handshake");
        tracker.classifyConnection(c, AppType.YOUTUBE, "youtube.com");
        tracker.blockConnection(c);
        tracker.observe(packet(tuple.reverse(), FIN | ACK, 6));
        tracker.observe(packet(tuple.reverse(), FIN | ACK, 7));
        check(c.transport() == Connection.Transport.HALF_CLOSED, "Duplicate FIN keeps peer open");
        tracker.observe(packet(tuple, FIN | ACK, 8));
        check(c.transport() == Connection.Transport.CLOSED && c.classified()
                && c.getAction() == PacketAction.DROP, "Closure preserves evidence and policy");
        check(tracker.observe(packet(tuple, ACK, 9)) == c, "Trailing ACK stays on closed generation");
        check(tracker.observe(packet(tuple, SYN | FIN, 9)) == c && c.getAction() == PacketAction.DROP
                && c.transport() == Connection.Transport.CLOSED, "SYN+FIN must not reopen closed generation");
        Connection fresh = tracker.observe(packet(tuple, SYN, 10));
        check(fresh != c && !fresh.classified() && fresh.getAction() == PacketAction.FORWARD
                && fresh.getPacketsOut() == 1 && fresh.getBytesIn() == 0, "Fresh tuple generation");
        tracker.observe(packet(tuple.reverse(), RST, 11));
        check(fresh.transport() == Connection.Transport.CLOSED, "Reset closes immediately");
        tracker.clear();
        check(tracker.observe(packet(tuple.reverse(), ACK, 12)).transport() == Connection.Transport.MIDSTREAM,
                "Capture beginning midstream");
    }

    private static void retention() {
        for (int proto : List.of(6, 17)) {
            long limit = proto == 6 ? 300_000_000L : 60_000_000L;
            FiveTuple tuple = new FiveTuple(1, 2, 3, 4, proto);
            ConnectionTracker tracker = new ConnectionTracker(0, 2);
            Connection c = tracker.observe(packet(tuple, ACK, 0));
            tracker.advanceCaptureTime(limit - 1);
            check(tracker.getConnection(tuple) == c, "Retain just below timeout");
            tracker.advanceCaptureTime(limit);
            check(tracker.getConnection(tuple) == null, "Expire at timeout");
            tracker.observe(packet(tuple, ACK, 0));
            tracker.advanceCaptureTime(2 * limit + 1);
            check(tracker.getStats().expired() == 2, "Backward timestamp and above-boundary expiry");
        }
        ConnectionTracker tracker = new ConnectionTracker(0, 2);
        FiveTuple hot = new FiveTuple(1, 2, 1, 80, 6);
        tracker.observe(packet(hot, SYN, 1));
        for (int i = 1; i <= 1000; i++) {
            tracker.observe(packet(hot.reverse(), ACK, 1));
            tracker.observe(packet(new FiveTuple(1, 2, i, 53, 17), 0, 1));
        }
        check(tracker.getActiveCount() == 2 && tracker.getStats().evicted() == 999,
                "Enforce cap and count evictions during equal-time churn");
        check(tracker.getConnection(hot) != null && tracker.getConnection(new FiveTuple(1, 2, 1000, 53, 17)) != null,
                "Keep recently touched flows");
    }

    static void replay(Path dir) throws Exception {
        Path input = dir.resolve("lifecycle.pcap");
        Path output = dir.resolve("lifecycle-filtered.pcap");
        FiveTuple tcp = new FiveTuple(1, 2, 1200, 80, 6);
        FiveTuple udp = new FiveTuple(0x03030303, 0x04040404, 1234, 53, 17);
        // All three UDP keys deliberately choose the same worker in both tested topologies.
        List<FiveTuple> peers = new ArrayList<>();
        for (int port = 1235; peers.size() < 2; port++) {
            FiveTuple candidate = new FiveTuple(udp.getSrcIp(), udp.getDstIp(), port, 53, 17);
            if (((udp.conversationKey().hashCode() ^ candidate.conversationKey().hashCode()) & 0x10001) == 0)
                peers.add(candidate);
        }
        byte[] request = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        try (PcapWriter writer = new PcapWriter()) {
            check(writer.open(input.toString()) && writer.writeGlobalHeader(new PcapGlobalHeader(
                    PcapGlobalHeader.MAGIC_NATIVE, 2, 4, 0, 0, 65535, 1)), "Write lifecycle capture");
            byte[] frame = BidirectionalFlowTests.frame(tcp, request.length);
            System.arraycopy(request, 0, frame, 54, request.length);
            check(writer.writePacket(0, 1, frame), "Write classification evidence");
            frame = BidirectionalFlowTests.frame(tcp.reverse(), 0);
            frame[47] = RST;
            check(writer.writePacket(0, 2, frame), "Write blocked reset");
            frame = BidirectionalFlowTests.frame(tcp, 0);
            frame[47] = SYN;
            check(writer.writePacket(0, 3, frame), "Write fresh generation");
            // Jump beyond TCP timeout, then fill a two-entry worker and touch the oldest before insertion.
            int id = 4;
            for (FiveTuple flow : List.of(udp, peers.get(0), udp, peers.get(1))) {
                check(writer.writePacket(301, id++, BidirectionalFlowTests.frame(flow, 0)), "Write UDP churn");
            }
            check(writer.writePacket(361, 7, BidirectionalFlowTests.frame(udp, 0)), "Write exact UDP timeout");
            check(writer.writePacket(300, 9, BidirectionalFlowTests.frame(udp, 0)), "Write late arrival");
        }
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            for (String workers : List.of("1", "2")) {
                String report = OfflineHardeningTests.runCli(dir, 0, cli, input.toString(), output.toString(),
                        "--lbs", workers, "--fps", workers, "--flow-limit", "2", "--block-domain", "blocked.test", "--verbose");
                OfflineHardeningTests.count(report, "Reused flows", 1);
                OfflineHardeningTests.count(report, "Evicted flows", 1);
                OfflineHardeningTests.count(report, "Expired flows", 3);
                OfflineHardeningTests.count(report, "Active Connections", 1);
                check(report.contains(udp + " forward=2/84 reverse=0/0"), "Fresh counters at exact expiry");
                List<Long> ids = new ArrayList<>();
                try (PcapReader reader = new PcapReader()) {
                    check(reader.open(output.toString()), "Read retained records");
                    RawPacket record;
                    while ((record = reader.readNextPacket()) != null) ids.add(record.getHeader().getTsSec()
                            * 1_000_000L + record.getHeader().getTsUsec());
                }
                Collections.sort(ids);
                check(ids.equals(List.of(3L, 300000009L, 301000004L, 301000005L, 301000006L,
                        301000007L, 361000007L)), "Only classified request and its reset are dropped");
            }
        }
    }
}
