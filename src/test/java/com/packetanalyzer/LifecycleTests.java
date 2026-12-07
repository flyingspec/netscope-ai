package com.packetanalyzer;

import com.packetanalyzer.dpi.*;
import static com.packetanalyzer.PacketAnalyzerTestSuite.check;
import static com.packetanalyzer.parser.PacketParser.TcpFlags.*;

final class LifecycleTests {
    static PacketJob packet(FiveTuple tuple, int flags, long micros) {
        return new PacketJob(0, tuple, new byte[54], 0, 14, 34, 54, 0, flags,
                micros / 1_000_000, micros % 1_000_000);
    }

    static void run() {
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
        Connection fresh = tracker.observe(packet(tuple, SYN, 10));
        check(fresh != c && !fresh.classified() && fresh.getAction() == PacketAction.FORWARD
                && fresh.getPacketsOut() == 1 && fresh.getBytesIn() == 0, "Fresh tuple generation");
        tracker.observe(packet(tuple.reverse(), RST, 11));
        check(fresh.transport() == Connection.Transport.CLOSED, "Reset closes immediately");
        tracker.clear();
        check(tracker.observe(packet(tuple.reverse(), ACK, 12)).transport() == Connection.Transport.MIDSTREAM,
                "Capture beginning midstream");
    }
}
