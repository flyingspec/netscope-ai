package com.packetanalyzer;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.dpi.PacketAction;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.ProtocolInspector;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Arrays;
import com.packetanalyzer.pcap.*;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import static com.packetanalyzer.PacketAnalyzerTestSuite.check;

final class ProtocolTests {
    static void http(Path dir) throws Exception {
        String start = "OPTIONS * HTTP/1.1\r\n";
        String[] headers = {
            "X-Host: blocked.test\r\nX-Note: Host: blocked.test\r\n\r\n",
            "Content-Length: 20\r\n\r\nHost: blocked.test\r\n",
            "Host: blocked.test\r\n",
            "Host: blocked.test\r\nHost: duplicate.test\r\n\r\n",
            "hOsT:\t[2001:db8::1]:8080 \r\n\r\n",
            "Host: blocked.test:80\r\n\r\n"
        };
        Path input = dir.resolve("http.pcap");
        try (PcapWriter writer = writer(input)) {
            int seq = 0;
            for (int i = 0; i < headers.length; i++) {
                byte[] message = (start + headers[i]).getBytes(StandardCharsets.US_ASCII);
                String expected = i < 4 ? "" : i == 4 ? "[2001:db8::1]" : "blocked.test";
                check(HttpHostExtractor.extract(message, 0, message.length).orElse("").equals(expected),
                        "Host evidence for header case " + i);
                writeSegment(writer, i + 1, 80, 1234, seq, message);
                if (i != 2) seq += message.length;
                if (i == 5) write(writer, 7, 17, 80, 1234, message);
            }
        }
        verify(dir, input, "blocked.test", List.of(1L, 2L, 3L, 4L, 5L, 7L));
    }

    static byte[] hello() {
        return HexFormat.of().parseHex("1603030044010000400303000102030405060708090a0b0c0d0e0f101112131415"
                + "161718191a1b1c1d1e1f000002002f0100001500000011000f00000c626c6f636b65642e74657374");
    }

    static void tls(Path dir) throws Exception {
        Path input = dir.resolve("tls.pcap");
        byte[] valid = hello();
        try (PcapWriter writer = writer(input)) {
            int id = 0;
            for (int field : new int[]{4, 8, 43, 45, 48, 51, 55, 57, 60}) {
                byte[] invalid = valid.clone();
                invalid[field]--;
                check(SniExtractor.extract(invalid, 0, invalid.length).isEmpty(), "Invalid TLS length " + field);
                write(writer, ++id, 6, 443, id, invalid);
            }
            byte[] absent = valid.clone();
            absent[53] = 42; // Valid unknown extension in place of SNI.
            write(writer, 10, 6, 443, 10, absent);
            write(writer, 11, 6, 443, 10, valid);
            write(writer, 12, 17, 443, 10, valid);
        }
        verify(dir, input, "blocked.test", List.of(1L,2L,3L,4L,5L,6L,7L,8L,9L,10L,12L));
    }

    static byte[] question() {
        return HexFormat.of().parseHex("00010100000100000000000007626c6f636b656404746573740000010001");
    }

    static void dns(Path dir) throws Exception {
        dnsQuestionEvidence();
        Path input = dir.resolve("dns.pcap");
        byte[] valid = question();
        try (PcapWriter writer = writer(input)) {
            byte[] response = valid.clone();
            response[2] |= (byte)128;
            write(writer, 1, 17, 53, 123, response);
            write(writer, 2, 17, 53, 123, Arrays.copyOf(valid, valid.length - 1));
            byte[] earlier = valid.clone();
            earlier[13] = 'a';
            write(writer, 3, 17, 53, 123, earlier);
            write(writer, 4, 17, 53, 123, valid);
            write(writer, 5, 6, 53, 456, valid);
            byte[] framed = new byte[2 + valid.length];
            framed[1] = (byte)valid.length;
            System.arraycopy(valid, 0, framed, 2, valid.length);
            write(writer, 6, 6, 53, 456, framed);
            byte[] allowed = allowedDnsQuestions(2);
            write(writer, 7, 17, 53, 124, allowed);
            write(writer, 8, 6, 53, 457,
                    ByteBuffer.allocate(2 + allowed.length).putShort((short) allowed.length).put(allowed).array());
        }
        verify(dir, input, "blocked.test", List.of(1L,2L,3L,5L,7L,8L));
        dnsClassification(dir);
    }

    private static void dnsClassification(Path dir) throws Exception {
        Path input = dir.resolve("dns-classification.pcap");
        Path output = dir.resolve("dns-classification-output.pcap");
        byte[] tcpQuery = question();
        byte[] label = "charlie".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(label, 0, tcpQuery, 13, label.length);
        byte[] frame = ByteBuffer.allocate(2 + tcpQuery.length)
                .putShort((short) tcpQuery.length).put(tcpQuery).array();
        try (PcapWriter writer = writer(input)) {
            write(writer, 1, 17, 53, 123, allowedDnsQuestions(2));
            writeSegment(writer, 2, 53, 456, 0, Arrays.copyOf(frame, 1));
            writeSegment(writer, 3, 53, 456, 1, Arrays.copyOfRange(frame, 1, frame.length));
        }
        for (String cli : List.of("SimpleDpiMain", "DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, input.toString(), output.toString());
            if (cli.equals("SimpleDpiMain")) {
                check(report.contains("alpha.test -> DNS"), "SimpleDpiMain reports the UDP question");
                check(report.contains("charlie.test -> DNS"), "SimpleDpiMain reports the reassembled TCP question");
            }
            List<Long> ids = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(output.toString()), "Read DNS classification capture for " + cli);
                RawPacket packet;
                while ((packet = reader.readNextPacket()) != null) ids.add(packet.getHeader().getTsUsec());
            }
            check(ids.equals(List.of(1L, 2L, 3L)), cli + " preserves DNS capture order: " + ids);
            check(report.contains("Published records: 3"), cli + " publishes all three DNS records");
        }
    }

    private static byte[] allowedDnsQuestions(int count) {
        byte[] first = HexFormat.of().parseHex("05616c70686104746573740000010001");
        byte[] next = HexFormat.of().parseHex("0462657461047465737400001c0001");
        ByteBuffer query = ByteBuffer.allocate(12 + first.length + (count - 1) * next.length);
        query.putShort(4, (short) count);
        query.position(12);
        query.put(first);
        for (int i = 1; i < count; i++) {
            query.put(next);
        }
        return query.array();
    }

    private static void dnsQuestionEvidence() {
        byte[] query = allowedDnsQuestions(2);
        check(dnsHosts(query, query.length).equals(List.of("alpha.test", "beta.test")),
                "Record all DNS questions in wire order");

        byte[] many = allowedDnsQuestions(256);
        List<String> expected = new ArrayList<>();
        expected.add("alpha.test");
        expected.addAll(Collections.nCopies(255, "beta.test"));
        check(dnsHosts(many, many.length).equals(expected), "Record a large, bounded question section");
        check(dnsHosts(query, query.length - 1).isEmpty(), "Discard evidence from a truncated question section");

        for (int invalidLabel : new int[]{64, 255, 0xc0}) {
            byte[] malformed = query.clone();
            malformed[28] = (byte) invalidLabel;
            check(dnsHosts(malformed, malformed.length).isEmpty(), "Reject unsupported DNS label " + invalidLabel);
        }
        byte[] empty = new byte[12];
        check(dnsHosts(empty, empty.length).isEmpty(), "No evidence when QDCOUNT is zero");
    }

    private static List<String> dnsHosts(byte[] query, int length) {
        FiveTuple tuple = new FiveTuple(1, 2, 123, 53, 17);
        PacketJob packet = new PacketJob(1, tuple, query, 0, 0, 0, 0, length, 0, 0, 0);
        ConnectionTracker tracker = new ConnectionTracker(16);
        Connection flow = tracker.observe(packet);
        ProtocolInspector.inspect(packet, flow, tracker);
        return flow.consumePacketHosts();
    }

    static void split(Path dir) throws Exception {
        Path input = dir.resolve("split.pcap");
        byte[] dns = question();
        byte[] framed = ByteBuffer.allocate(2 + dns.length).putShort((short)dns.length).put(dns).array();
        byte[][] messages = {"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII),
                hello(), framed};
        int[] ports = {80, 443, 53};
        List<Long> forwarded = new ArrayList<>();
        try (PcapWriter writer = writer(input)) {
            int id = 0;
            for (int i = 0; i < ports.length; i++) {
                int cut = messages[i].length / 2;
                byte[] first = Arrays.copyOf(messages[i], cut);
                byte[] second = Arrays.copyOfRange(messages[i], cut, messages[i].length);
                for (int gap : List.of(0, 1, -1)) {
                    int source = 1234 + gap;
                    for (int copy = 0; copy < 2; copy++) {
                        writeSegment(writer, ++id, ports[i], source, -10, first);
                        forwarded.add((long)id);
                    }
                    writeSegment(writer, ++id, ports[i], source, -10 + cut + gap, second);
                    if (gap != 0) forwarded.add((long)id);
                }
            }
        }
        verify(dir, input, "blocked.test", forwarded);
    }

    private static void writeSegment(PcapWriter writer, int id, int port, int source, int seq, byte[] payload) {
        byte[] frame = BidirectionalFlowTests.frame(new FiveTuple(1, 2, source, port, 6), payload.length);
        ByteBuffer.wrap(frame).putInt(38, seq);
        System.arraycopy(payload, 0, frame, 54, payload.length);
        check(writer.writePacket(0, id, frame), "Write TCP segment");
    }

    static PcapWriter writer(Path path) {
        PcapWriter writer = new PcapWriter();
        check(writer.open(path.toString()) && writer.writeGlobalHeader(new PcapGlobalHeader(
                PcapGlobalHeader.MAGIC_NATIVE, 2, 4, 0, 0, 65535, 1)), "Open protocol fixture");
        return writer;
    }

    static void write(PcapWriter writer, int id, int protocol, int port, int source, byte[] message) {
        FiveTuple tuple = new FiveTuple(1, 2, source, port, protocol);
        byte[] frame = BidirectionalFlowTests.frame(tuple, message.length);
        System.arraycopy(message, 0, frame, frame.length - message.length, message.length);
        check(writer.writePacket(0, id, frame), "Write protocol fixture record");
    }

    static void verify(Path dir, Path input, String blocked, List<Long> expected) throws Exception {
        Path output = dir.resolve("protocol-output.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, input.toString(), output.toString(),
                    "--block-domain", blocked);
            check(report.contains(blocked), "Report for " + cli);
            List<Long> ids = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(output.toString()), "Read filtered protocol capture");
                RawPacket packet;
                while ((packet = reader.readNextPacket()) != null) ids.add(packet.getHeader().getTsUsec());
            }
            Collections.sort(ids);
            check(ids.equals(expected), cli + " forwarded " + ids);
        }
    }

    static void httpFraming(Path dir) throws Exception {
        httpFramingUnits();

        Path input = dir.resolve("http-framing.pcap");
        List<Long> expectedForwarded = new ArrayList<>();
        int id = 0;
        try (PcapWriter writer = writer(input)) {
            // Flow 1 (src 2001): Header and Content-Length body with request-shaped text in one segment.
            byte[] fakeReq = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            byte[] flow1 = ("POST /up HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: "
                    + fakeReq.length + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2001, 100, 0x18, concat(flow1, fakeReq));
            expectedForwarded.add((long) id);

            // Flow 2 (src 2002): Header + partial body, body with fake request + retransmission, remainder + 2nd valid request.
            byte[] f2s1 = "POST /up HTTP/1.1\r\nHost: allowed2.test\r\nContent-Length: 50\r\n\r\n123456"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] f2s3 = "789012".getBytes(StandardCharsets.US_ASCII);
            byte[] f2s4 = "GET /ok HTTP/1.1\r\nHost: allowed2b.test\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2002, 100, 0x18, f2s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2002, 100 + f2s1.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2002, 100 + f2s1.length, 0x18, fakeReq); // retransmit mid-body
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2002, 100 + f2s1.length + fakeReq.length, 0x18, f2s3);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2002, 100 + f2s1.length + fakeReq.length, 0x18, f2s3); // retransmit final body
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2002, 100 + f2s1.length + fakeReq.length + f2s3.length, 0x18, f2s4);
            expectedForwarded.add((long) id);

            // Flow 3 (src 2003): Split header across \r\n\r\n + body in 2nd segment, followed by real blocked request.
            byte[] f3s1 = "POST /up HTTP/1.1\r\nHost: allowed3.test\r\nContent-Length: 38\r\n\r"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] f3s2 = concat("\n".getBytes(StandardCharsets.US_ASCII), fakeReq);
            writeStream(writer, ++id, 2003, 500, 0x18, f3s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2003, 500 + f3s1.length, 0x18, f3s2);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2003, 500 + f3s1.length + f3s2.length, 0x18, fakeReq); // real 2nd req -> DROP

            // Flow 4 (src 2004): Split chunked body + trailers with Host, followed by real blocked request.
            byte[] f4s1 = "POST /ch HTTP/1.1\r\nHost: chunked.test\r\nTransfer-Encoding: chunked\r\n\r\n2"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] f4s2 = concat("6\r\n".getBytes(StandardCharsets.US_ASCII),
                    concat(fakeReq, "\r".getBytes(StandardCharsets.US_ASCII)));
            byte[] f4s3 = "\n0\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2004, 1000, 0x18, f4s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2004, 1000 + f4s1.length, 0x18, f4s2);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2004, 1000 + f4s1.length + f4s2.length, 0x18, f4s3);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2004, 1000 + f4s1.length + f4s2.length + f4s3.length, 0x18, fakeReq); // DROP

            // Flow 5 (src 2005): Valid request, then malformed Content-Length, then subsequent request (suspended).
            byte[] f5s1 = "GET /1 HTTP/1.1\r\nHost: preserved.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            byte[] f5s2 = "POST /2 HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: bad\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2005, 2000, 0x18, f5s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2005, 2000 + f5s1.length, 0x18, f5s2);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2005, 2000 + f5s1.length + f5s2.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);

            // Flow 6 (src 2006): Incomplete body followed by FIN with fake request inside body.
            byte[] f6s1 = "POST /inc HTTP/1.1\r\nHost: inc.test\r\nContent-Length: 100\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2006, 3000, 0x18, f6s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2006, 3000 + f6s1.length, 0x11, fakeReq); // FIN + body
            expectedForwarded.add((long) id);

            // Flow 7 (src 2007): Malformed chunked body suspends further Host updates.
            byte[] f7s1 = ("POST /badc HTTP/1.1\r\nHost: badchunk.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + "ZZ\r\nGET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2007, 4000, 0x18, f7s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2007, 4000 + f7s1.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);

            // Flow 8 (src 2008): Unsupported Transfer-Encoding must not create domain evidence and must suspend.
            byte[] f8s1 = "POST /gz HTTP/1.1\r\nHost: blocked.test\r\nTransfer-Encoding: gzip\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2008, 5000, 0x18, f8s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2008, 5000 + f8s1.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);

            // Flow 9 (src 2009): Partial chunk-size line with earlier-segment retransmit must not rewind httpNextSeq.
            byte[] f9s1 = "POST /rw HTTP/1.1\r\nHost: rewind.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] f9s2 = "00".getBytes(StandardCharsets.US_ASCII);
            byte[] f9s3 = "2".getBytes(StandardCharsets.US_ASCII);
            byte[] f9s4 = concat("6\r\n".getBytes(StandardCharsets.US_ASCII),
                    concat(fakeReq, "\r\n0\r\n\r\n".getBytes(StandardCharsets.US_ASCII)));
            byte[] f9s5 = "GET /ok HTTP/1.1\r\nHost: afterrewind.test\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            int f9seq = 0xFFFFFFE0; // Also exercises 32-bit sequence wraparound across segments.
            writeStream(writer, ++id, 2009, f9seq, 0x18, f9s1);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2009, f9seq + f9s1.length, 0x18, f9s2);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2009, f9seq + f9s1.length + f9s2.length, 0x18, f9s3);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2009, f9seq + f9s1.length, 0x18, f9s2); // retransmit earlier partial chunk line
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2009, f9seq + f9s1.length + f9s2.length + f9s3.length, 0x18, f9s4);
            expectedForwarded.add((long) id);
            writeStream(writer, ++id, 2009, f9seq + f9s1.length + f9s2.length + f9s3.length + f9s4.length, 0x18, f9s5);
            expectedForwarded.add((long) id);

            // Flow 10 (src 2010): Normal server response interleaved between split client request segments.
            byte[] f10c1 = "POST /sp HTTP/1.1\r\nHost: split".getBytes(StandardCharsets.US_ASCII);
            byte[] f10srv = "HTTP/1.1 200 OK\r\nContent-Length: 38\r\n\r\nGET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] f10c2 = "srv.test\r\nContent-Length: 38\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            FiveTuple f10Client = new FiveTuple(1, 2, 2010, 80, 6);
            writeTupleStream(writer, ++id, f10Client, 6000, 0x18, f10c1);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, f10Client.reverse(), 90000, 0x18, f10srv);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, f10Client, 6000 + f10c1.length, 0x18, f10c2);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, f10Client.reverse(), 90000 + f10srv.length, 0x18, f10srv);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, f10Client, 6000 + f10c1.length + f10c2.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);

            // Flow 11 (80 <-> 80): Symmetric port 80 traffic with server response & FIN interleaved.
            FiveTuple symClient = new FiveTuple(10, 20, 80, 80, 6);
            byte[] f11c1 = "POST /sym HTTP/1.1\r\nHost: sym".getBytes(StandardCharsets.US_ASCII);
            byte[] f11srv = "HTTP/1.1 200 OK\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            byte[] f11c2 = "80.test\r\nContent-Length: 38\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            writeTupleStream(writer, ++id, symClient, 7000, 0x18, f11c1);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, symClient.reverse(), 80000, 0x18, f11srv);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, symClient.reverse(), 80000 + f11srv.length, 0x11, new byte[0]); // server FIN
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, symClient, 7000 + f11c1.length, 0x18, f11c2);
            expectedForwarded.add((long) id);
            writeTupleStream(writer, ++id, symClient, 7000 + f11c1.length + f11c2.length, 0x18, fakeReq);
            expectedForwarded.add((long) id);

            // Flow 12 (src 2012): Multiple complete requests with blocked then allowed Host in one segment -> DROP.
            byte[] f12 = ("POST /1 HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: 5\r\n\r\nhello"
                    + "GET /2 HTTP/1.1\r\nHost: allowed.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2012, 8000, 0x18, f12); // DROP (must not allow allowed.test bypass)

            // Flow 13 (src 2013): Multiple complete requests with allowed then blocked Host in one segment -> DROP.
            byte[] f13 = ("POST /1 HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 5\r\n\r\nhello"
                    + "GET /2 HTTP/1.1\r\nHost: blocked.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2013, 8100, 0x18, f13); // DROP

            // Flow 14 (src 2014): Multiple complete requests with same Host in one segment -> FORWARD.
            byte[] f14 = ("POST /1 HTTP/1.1\r\nHost: samehost.test\r\nContent-Length: 5\r\n\r\nhello"
                    + "GET /2 HTTP/1.1\r\nHost: samehost.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2014, 8200, 0x18, f14);
            expectedForwarded.add((long) id);

            // Flow 15 (src 2015): Multiple requests with different allowed Hosts in one segment -> FORWARD.
            byte[] f15 = ("POST /1 HTTP/1.1\r\nHost: allowed-a.test\r\nContent-Length: 5\r\n\r\nhello"
                    + "GET /2 HTTP/1.1\r\nHost: allowed-b.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
            writeStream(writer, ++id, 2015, 8300, 0x18, f15);
            expectedForwarded.add((long) id);
        }

        Path output = dir.resolve("http-framing-output.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, input.toString(), output.toString(),
                    "--block-domain", "blocked.test", "--lbs", "2", "--fps", "2");
            if (cli.equals("DpiMtMain")) {
                for (String expectedHost : List.of("allowed.test", "allowed2b.test", "preserved.test",
                        "inc.test", "badchunk.test", "afterrewind.test", "splitsrv.test", "sym80.test",
                        "samehost.test", "allowed-b.test")) {
                    check(report.contains(expectedHost + " -> HTTP"),
                            cli + " missing preserved/updated host " + expectedHost);
                }
            }
            List<Long> actual = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(output.toString()), "Read filtered http framing capture");
                RawPacket packet;
                while ((packet = reader.readNextPacket()) != null) actual.add(packet.getHeader().getTsUsec());
            }
            Collections.sort(actual);
            check(actual.equals(expectedForwarded), cli + " HTTP framing forwarded " + actual);
        }
    }

    private static void httpFramingUnits() {
        for (String bad : List.of(
                "POST / HTTP/1.1\r\nHost: evil.test\r\nContent-Length: -5\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nContent-Length: abc\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nTransfer-Encoding: gzip\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: evil.test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n")) {
            byte[] bytes = bad.getBytes(StandardCharsets.US_ASCII);
            check(HttpHostExtractor.extract(bytes, 0, bytes.length).isEmpty(),
                    "Reject malformed/unsupported framing: " + bad);
        }
        byte[] validChunked = "POST / HTTP/1.1\r\nHost: chunk.test\r\nTransfer-Encoding: chunked\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII);
        check("chunk.test".equals(HttpHostExtractor.extract(validChunked, 0, validChunked.length).orElse("")),
                "Accept valid chunked Transfer-Encoding");

        // Header + body + second valid request with same Host in one segment, followed by incomplete request.
        ConnectionTracker tracker = new ConnectionTracker(0);
        FiveTuple tuple = new FiveTuple(1, 2, 9001, 80, 6);
        byte[] oneSeg = ("POST /1 HTTP/1.1\r\nHost: first.test\r\nContent-Length: 5\r\n\r\nhello"
                + "GET /2 HTTP/1.1\r\nHost: first.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        PacketJob job1 = streamJob(1, tuple, 100, 0x18, oneSeg);
        Connection flow = tracker.observe(job1);
        ProtocolInspector.inspect(job1, flow, tracker);
        check("first.test".equals(flow.getSni()) && flow.getAppType() == AppType.HTTP
                && flow.getAction() == PacketAction.FORWARD,
                "Header + body + second request with same Host in one segment");

        // Incomplete second request preserves last valid Host.
        byte[] incomplete = "GET /3 HTTP/1.1\r\nHost: third.test\r\n".getBytes(StandardCharsets.US_ASCII);
        PacketJob job2 = streamJob(2, tuple, 100 + oneSeg.length, 0x18, incomplete);
        tracker.observe(job2);
        ProtocolInspector.inspect(job2, flow, tracker);
        check("first.test".equals(flow.getSni()), "Incomplete second request preserves last valid Host");

        // Multi-request segment with differing Hosts must evaluate all Hosts against policy without unprompted drop.
        ConnectionTracker ambTracker = new ConnectionTracker(0);
        FiveTuple ambTuple = new FiveTuple(1, 2, 9003, 80, 6);
        byte[] ambSeg = ("POST /1 HTTP/1.1\r\nHost: blocked.test\r\nContent-Length: 5\r\n\r\nhello"
                + "GET /2 HTTP/1.1\r\nHost: allowed.test\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        PacketJob ambJob = streamJob(1, ambTuple, 100, 0x18, ambSeg);
        Connection ambFlow = ambTracker.observe(ambJob);
        ProtocolInspector.inspect(ambJob, ambFlow, ambTracker);
        check(ambFlow.getAction() == PacketAction.FORWARD,
                "Inspector must not drop multi-host segment without policy rule");
        RuleManager blockPolicy = new RuleManager();
        blockPolicy.blockDomain("blocked.test");
        RuleManager allowPolicy = new RuleManager();
        allowPolicy.blockDomain("other.test");
        Optional<RuleManager.BlockReason> matched = blockPolicy.shouldBlockPacket(
                ambTuple.getSrcIp(), ambTuple.getDstPort(), ambFlow.getAppType(), ambFlow.getSni(),
                List.of("blocked.test", "allowed.test"));
        check(matched.isPresent() && matched.get().getType() == RuleManager.BlockReason.Type.DOMAIN
                && "blocked.test".equals(matched.get().getDetail()),
                "Policy matches earlier blocked Host in multi-request segment");
        check(allowPolicy.shouldBlockPacket(ambTuple.getSrcIp(), ambTuple.getDstPort(),
                ambFlow.getAppType(), ambFlow.getSni(), List.of("allowed1.test", "allowed2.test")).isEmpty(),
                "Distinct allowed Hosts pass without matching rule");

        // Post-single-segment-request TCP sequence tracking stays active for body-only & completed-req retransmits.
        ConnectionTracker ssTracker = new ConnectionTracker(0);
        FiveTuple ssTuple = new FiveTuple(1, 2, 9005, 80, 6);
        byte[] ssBody = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] ssHdr = ("POST /1 HTTP/1.1\r\nHost: keep4.test\r\nContent-Length: " + ssBody.length + "\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] ssFull1 = concat(ssHdr, ssBody);
        byte[] ssReq2 = "GET /2 HTTP/1.1\r\nHost: keep4b.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        PacketJob ssJ1 = streamJob(1, ssTuple, 1000, 0x18, ssFull1);
        Connection ssFlow = ssTracker.observe(ssJ1);
        ProtocolInspector.inspect(ssJ1, ssFlow, ssTracker);
        ProtocolInspector.inspect(streamJob(2, ssTuple, 1000 + ssHdr.length, 0x18, ssBody), ssFlow, ssTracker);
        check("keep4.test".equals(ssFlow.getSni()), "Body-only retransmit after single-segment POST ignored");
        ProtocolInspector.inspect(streamJob(3, ssTuple, 1000 + ssFull1.length, 0x18, ssReq2), ssFlow, ssTracker);
        check("keep4b.test".equals(ssFlow.getSni()), "Second request after single-segment POST parsed");
        byte[] ssForged1 = "GET /1 HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        ProtocolInspector.inspect(streamJob(4, ssTuple, 1000, 0x18, ssForged1), ssFlow, ssTracker);
        check("keep4b.test".equals(ssFlow.getSni()), "Retransmitted earlier request ignored");

        // Split header sitting in READY with retransmission before completion preserves httpSeqActive and Host.
        ConnectionTracker srTracker = new ConnectionTracker(0);
        FiveTuple srTuple = new FiveTuple(1, 2, 9006, 80, 6);
        byte[] sr1 = "GET /s HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] sr2 = "Host: splitready.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        Connection srFlow = srTracker.observe(streamJob(1, srTuple, 2000, 0x18, sr1));
        ProtocolInspector.inspect(streamJob(1, srTuple, 2000, 0x18, sr1), srFlow, srTracker);
        ProtocolInspector.inspect(streamJob(2, srTuple, 2000, 0x18, sr1), srFlow, srTracker);
        ProtocolInspector.inspect(streamJob(3, srTuple, 2000 + sr1.length, 0x18, sr2), srFlow, srTracker);
        check("splitready.test".equals(srFlow.getSni()), "Split READY header tolerates retransmission");

        // Symmetric 80 <-> 80 response-first traffic does not claim response direction or suspend client request.
        ConnectionTracker symTracker = new ConnectionTracker(0);
        FiveTuple symCli = new FiveTuple(11, 22, 80, 80, 6);
        byte[] symSrv = "HTTP/1.1 200 OK\r\nHost: blocked.test\r\nContent-Length: 5\r\n\r\nhello"
                .getBytes(StandardCharsets.US_ASCII);
        byte[] symReq = ("POST /sym HTTP/1.1\r\nHost: sym80first.test\r\nContent-Length: " + ssBody.length
                + "\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        Connection symFlow = symTracker.observe(streamJob(1, symCli.reverse(), 500, 0x18, symSrv));
        ProtocolInspector.inspect(streamJob(1, symCli.reverse(), 500, 0x18, symSrv), symFlow, symTracker);
        ProtocolInspector.inspect(streamJob(2, symCli, 900, 0x18, concat(symReq, ssBody)), symFlow, symTracker);
        check("sym80first.test".equals(symFlow.getSni()),
                "80 <-> 80 response-first traffic still extracts client Host");

        // Whole vs split header with invalid control byte in unrelated header behave identically.
        byte[] ctrlWhole = "GET / HTTP/1.1\r\nHost: blocked.test\r\nX-Ctrl: a\u0001b\r\n\r\n"
                .getBytes(StandardCharsets.ISO_8859_1);
        check(HttpHostExtractor.extract(ctrlWhole, 0, ctrlWhole.length).isEmpty(),
                "Whole header with control byte in non-Host header must fail");
        ConnectionTracker cwTracker = new ConnectionTracker(0);
        FiveTuple cwTuple = new FiveTuple(1, 2, 9007, 80, 6);
        Connection cwFlow = cwTracker.observe(streamJob(1, cwTuple, 1, 0x18, ctrlWhole));
        ProtocolInspector.inspect(streamJob(1, cwTuple, 1, 0x18, ctrlWhole), cwFlow, cwTracker);
        check(cwFlow.getSni().isEmpty() && !cwFlow.classified(),
                "Single-segment inspect rejects control byte in non-Host header");
        ConnectionTracker csTracker = new ConnectionTracker(0);
        FiveTuple csTuple = new FiveTuple(1, 2, 9008, 80, 6);
        int ctrlCut = ctrlWhole.length - 10;
        byte[] cs1 = Arrays.copyOf(ctrlWhole, ctrlCut);
        byte[] cs2 = Arrays.copyOfRange(ctrlWhole, ctrlCut, ctrlWhole.length);
        Connection csFlow = csTracker.observe(streamJob(1, csTuple, 1, 0x18, cs1));
        ProtocolInspector.inspect(streamJob(1, csTuple, 1, 0x18, cs1), csFlow, csTracker);
        ProtocolInspector.inspect(streamJob(2, csTuple, 1 + ctrlCut, 0x18, cs2), csFlow, csTracker);
        check(csFlow.getSni().isEmpty() && !csFlow.classified(),
                "Split inspect also rejects control byte in non-Host header");

        // Post-multi-segment-body partial header with earlier-segment retransmission preserves httpNextSeq.
        ConnectionTracker rwTracker = new ConnectionTracker(0);
        FiveTuple rwTuple = new FiveTuple(1, 2, 9004, 80, 6);
        byte[] rw1 = "POST /1 HTTP/1.1\r\nHost: rw1.test\r\nContent-Length: 4\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] rw2 = "body".getBytes(StandardCharsets.US_ASCII);
        byte[] rw3 = "GET /2 HTTP/1.1\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] rw4 = "Host: rw2".getBytes(StandardCharsets.US_ASCII);
        byte[] rw5 = ".test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        int rwSeq = 500;
        Connection rwFlow = rwTracker.observe(streamJob(1, rwTuple, rwSeq, 0x18, rw1));
        ProtocolInspector.inspect(streamJob(1, rwTuple, rwSeq, 0x18, rw1), rwFlow, rwTracker);
        ProtocolInspector.inspect(streamJob(2, rwTuple, rwSeq + rw1.length, 0x18, rw2), rwFlow, rwTracker);
        int hdrBase = rwSeq + rw1.length + rw2.length;
        ProtocolInspector.inspect(streamJob(3, rwTuple, hdrBase, 0x18, rw3), rwFlow, rwTracker);
        ProtocolInspector.inspect(streamJob(4, rwTuple, hdrBase + rw3.length, 0x18, rw4), rwFlow, rwTracker);
        ProtocolInspector.inspect(streamJob(5, rwTuple, hdrBase, 0x18, rw3), rwFlow, rwTracker); // retransmit rw3
        ProtocolInspector.inspect(streamJob(6, rwTuple, hdrBase + rw3.length + rw4.length, 0x18, rw5), rwFlow, rwTracker);
        check("rw2.test".equals(rwFlow.getSni()), "Partial header retransmission must not rewind httpNextSeq");

        // TCP sequence gap during body suspends Host updates and preserves prior Host.
        ConnectionTracker gapTracker = new ConnectionTracker(0);
        FiveTuple gapTuple = new FiveTuple(1, 2, 9002, 80, 6);
        byte[] gapHead = "POST / HTTP/1.1\r\nHost: keep.test\r\nContent-Length: 20\r\n\r\n"
                .getBytes(StandardCharsets.US_ASCII);
        PacketJob g1 = streamJob(1, gapTuple, 10, 0x18, gapHead);
        Connection gFlow = gapTracker.observe(g1);
        ProtocolInspector.inspect(g1, gFlow, gapTracker);
        byte[] gapReq = "GET / HTTP/1.1\r\nHost: overwrite.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        PacketJob g2 = streamJob(2, gapTuple, 10 + gapHead.length + 5, 0x18, gapReq); // 5-byte seq gap
        gapTracker.observe(g2);
        ProtocolInspector.inspect(g2, gFlow, gapTracker);
        check("keep.test".equals(gFlow.getSni()), "TCP gap during body suspends and preserves prior Host");
    }

    private static PacketJob streamJob(long id, FiveTuple tuple, int seq, int flags, byte[] payload) {
        byte[] frame = BidirectionalFlowTests.frame(tuple, payload.length);
        ByteBuffer.wrap(frame).putInt(38, seq);
        frame[47] = (byte) flags;
        System.arraycopy(payload, 0, frame, 54, payload.length);
        return new PacketJob(id, tuple, frame, 0, 14, 34, 54, payload.length, flags, 0, id);
    }

    private static void writeStream(PcapWriter writer, int id, int source, int seq, int flags, byte[] payload) {
        writeTupleStream(writer, id, new FiveTuple(1, 2, source, 80, 6), seq, flags, payload);
    }

    private static void writeTupleStream(PcapWriter writer, int id, FiveTuple tuple, int seq, int flags, byte[] payload) {
        byte[] frame = BidirectionalFlowTests.frame(tuple, payload.length);
        ByteBuffer.wrap(frame).putInt(38, seq);
        frame[47] = (byte) flags;
        System.arraycopy(payload, 0, frame, 54, payload.length);
        check(writer.writePacket(0, id, frame), "Write HTTP framing segment");
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    static void hostAndSniValidation(Path dir) throws Exception {
        hostAndSniUnits();

        Path input = dir.resolve("host-sni-validation.pcap");
        List<Long> expectedForwarded = new ArrayList<>();
        int id = 0;
        try (PcapWriter writer = writer(input)) {
            int src = 3000;
            // Malformed HTTP Hosts containing "blocked.test" must NOT be classified or blocked.
            for (String badHost : List.of(
                    "bad..blocked.test",
                    ".blocked.test",
                    "blocked.test..",
                    "-blocked.test",
                    "blocked-.test",
                    "bad_blocked.test",
                    "[2001:db8::blocked]",
                    "[:::1]",
                    "999.0.0.1",
                    "blocked.test:99999")) {
                byte[] msg = ("GET / HTTP/1.1\r\nHost: " + badHost + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII);
                write(writer, ++id, 6, 80, ++src, msg);
                expectedForwarded.add((long) id);
            }

            // Valid HTTP Hosts (DNS, IPv4, bracketed IPv6) must classify and preserve; valid blocked.test drops.
            for (String okHost : List.of("valid-1.allowed.test", "192.0.2.10:8080", "[::ffff:192.0.2.10]:8080")) {
                byte[] msg = ("GET / HTTP/1.1\r\nHost: " + okHost + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII);
                write(writer, ++id, 6, 80, ++src, msg);
                expectedForwarded.add((long) id);
            }
            write(writer, ++id, 6, 80, ++src,
                    "GET / HTTP/1.1\r\nHost: blocked.test:80\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); // DROP

            // Malformed TLS SNIs containing "blocked.test" must NOT classify or trigger blocking.
            for (String badSni : List.of(
                    "bad..blocked.test",
                    ".blocked.test",
                    "blocked.test.",
                    "-blocked.test",
                    "blocked-.test",
                    "bad_blocked.test",
                    "a".repeat(64) + ".blocked.test")) {
                write(writer, ++id, 6, 443, ++src, clientHello(badSni));
                expectedForwarded.add((long) id);
            }

            // Valid TLS SNIs: allowed classifies; blocked drops.
            write(writer, ++id, 6, 443, ++src, clientHello("sub-1.allowed.test"));
            expectedForwarded.add((long) id);
            write(writer, ++id, 6, 443, ++src, clientHello("blocked.test")); // DROP
        }

        Path output = dir.resolve("host-sni-validation-output.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, input.toString(), output.toString(),
                    "--block-domain", "blocked.test", "--lbs", "2", "--fps", "2");
            if (cli.equals("DpiMtMain")) {
                check(report.contains("valid-1.allowed.test -> HTTP"), cli + " valid HTTP DNS host");
                check(report.contains("192.0.2.10 -> HTTP"), cli + " valid HTTP IPv4 host");
                check(report.contains("[::ffff:192.0.2.10] -> HTTP"), cli + " valid HTTP IPv6 host");
                check(report.contains("sub-1.allowed.test -> HTTPS"), cli + " valid TLS SNI");
                for (String bad : List.of("bad..blocked.test", "-blocked.test", "bad_blocked.test",
                        "[2001:db8::blocked]", "[:::1]", "999.0.0.1")) {
                    check(!report.contains(bad), cli + " must not report malformed domain " + bad);
                }
            }
            List<Long> actual = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(output.toString()), "Read filtered host/SNI capture");
                RawPacket packet;
                while ((packet = reader.readNextPacket()) != null) actual.add(packet.getHeader().getTsUsec());
            }
            Collections.sort(actual);
            check(actual.equals(expectedForwarded), cli + " host/SNI forwarded " + actual);
        }

        // Trailing DNS root dot normalization for valid HTTP Hostnames:
        // wildcard policy matching and suffix-based AppType classification work, while malformed hosts do not.
        check(AppType.sniToAppType("fb.com.") == AppType.FACEBOOK, "Trailing-dot fb.com. classifies as Facebook");
        check(AppType.sniToAppType("x.com.") == AppType.TWITTER, "Trailing-dot x.com. classifies as Twitter/X");
        check(AppType.sniToAppType("wa.me.") == AppType.WHATSAPP, "Trailing-dot wa.me. classifies as WhatsApp");
        check(AppType.sniToAppType("t.me.") == AppType.TELEGRAM, "Trailing-dot t.me. classifies as Telegram");
        check(AppType.sniToAppType("msn.com.") == AppType.MICROSOFT, "Trailing-dot msn.com. classifies as Microsoft");
        check(AppType.sniToAppType("fb.com..") == AppType.HTTPS, "Malformed double-dot fb.com.. must not match Facebook");
        check(AppType.sniToAppType(".fb.com.") == AppType.HTTPS, "Malformed leading-dot .fb.com. must not match Facebook");

        Path fqdnInput = dir.resolve("fqdn-trailing-dot.pcap");
        List<Long> fqdnExpected = new ArrayList<>();
        int fqdnId = 0;
        try (PcapWriter writer = writer(fqdnInput)) {
            int src = 3500;
            write(writer, ++fqdnId, 6, 80, ++src,
                    "GET / HTTP/1.1\r\nHost: sub.blocked.test.\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); // DROP
            write(writer, ++fqdnId, 6, 80, ++src,
                    "GET / HTTP/1.1\r\nHost: blocked.test.\r\n\r\n".getBytes(StandardCharsets.US_ASCII)); // DROP
            write(writer, ++fqdnId, 6, 80, ++src,
                    "GET / HTTP/1.1\r\nHost: fb.com.\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            fqdnExpected.add((long) fqdnId);
            write(writer, ++fqdnId, 6, 80, ++src,
                    "GET / HTTP/1.1\r\nHost: sub.blocked.test..\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            fqdnExpected.add((long) fqdnId);
        }
        Path fqdnOutput = dir.resolve("fqdn-trailing-dot-output.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, fqdnInput.toString(), fqdnOutput.toString(),
                    "--block-domain", "*.blocked.test", "--lbs", "1", "--fps", "2");
            if (cli.equals("DpiMtMain")) {
                check(report.contains("fb.com. -> Facebook"), cli + " classifies fb.com. as Facebook");
                check(!report.contains("sub.blocked.test.."), cli + " does not classify malformed sub.blocked.test..");
            } else {
                check(report.contains("Facebook"), cli + " classifies fb.com. as Facebook");
            }
            List<Long> actual = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(fqdnOutput.toString()), "Read trailing-dot filtered capture");
                RawPacket packet;
                while ((packet = reader.readNextPacket()) != null) actual.add(packet.getHeader().getTsUsec());
            }
            Collections.sort(actual);
            check(actual.equals(fqdnExpected), cli + " trailing-dot wildcard drop " + actual);
        }
    }

    private static void hostAndSniUnits() {
        // Valid HTTP Host authorities.
        for (List<String> pair : List.of(
                List.of("example.com", "example.com"),
                List.of("sub-1.example.com:8080", "sub-1.example.com"),
                List.of("localhost", "localhost"),
                List.of("123.example.com", "123.example.com"),
                List.of("example.com.", "example.com."),
                List.of("192.0.2.1", "192.0.2.1"),
                List.of("10.0.0.1:80", "10.0.0.1"),
                List.of("[::1]", "[::1]"),
                List.of("[::]:443", "[::]"),
                List.of("[2001:db8:0:0:0:0:2:1]", "[2001:db8:0:0:0:0:2:1]"),
                List.of("[::ffff:192.0.2.1]:8443", "[::ffff:192.0.2.1]"),
                List.of("[1:2:3:4:5:6:192.0.2.1]", "[1:2:3:4:5:6:192.0.2.1]"))) {
            byte[] req = ("GET / HTTP/1.1\r\nHost: " + pair.get(0) + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            check(pair.get(1).equals(HttpHostExtractor.extract(req, 0, req.length).orElse("")),
                    "Valid HTTP Host expected: " + pair.get(0));
        }

        // Invalid HTTP Host authorities.
        String tooLongDns = ("a".repeat(63) + ".").repeat(4) + "com"; // 259 chars > 253
        for (String bad : List.of(
                "",
                ".example.com",
                "a..b.com",
                "example.com..",
                "-bad.example.com",
                "bad-.example.com",
                "bad_host.example.com",
                "bad$host.example.com",
                "a".repeat(64) + ".com",
                tooLongDns,
                "12345",
                "999.0.0.1",
                "256.1.1.1",
                "1.2.3",
                "1.2.3.4.5",
                "01.2.3.4",
                "192.0.2.1.",
                "2001:db8::1",
                "[2001:db8::1",
                "2001:db8::1]",
                "[:::1]",
                "[2001::db8::1]",
                "[1:2:3:4:5:6:7:8:9]",
                "[1:2:3:4:5:6:7::8]",
                "[:1]",
                "[1:]",
                "[12345::1]",
                "[2001:db8::g]",
                "[::ffff:999.0.0.1]",
                "[192.0.2.1]",
                "[192.0.2.1::1]",
                "example.com:0",
                "example.com:65536",
                "example.com:abc",
                "example.com:")) {
            byte[] req = ("GET / HTTP/1.1\r\nHost: " + bad + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII);
            check(HttpHostExtractor.extract(req, 0, req.length).isEmpty(),
                    "Invalid HTTP Host rejected: " + bad);
        }

        // Valid TLS SNIs.
        for (String ok : List.of("blocked.test", "sub-1.allowed.test", "localhost", "123.example.com")) {
            byte[] ch = clientHello(ok);
            SniExtractor.SniResult res = SniExtractor.inspect(ch, 0, ch.length);
            check(res.status() == SniExtractor.SniStatus.VALID && ok.equals(res.hostname().orElse("")),
                    "Valid TLS SNI: " + ok);
        }

        // Missing TLS SNI (distinct from MALFORMED).
        byte[] absentExt = hello();
        absentExt[53] = 42;
        SniExtractor.SniResult missingRes = SniExtractor.inspect(absentExt, 0, absentExt.length);
        check(missingRes.status() == SniExtractor.SniStatus.MISSING && missingRes.hostname().isEmpty()
                && SniExtractor.extract(absentExt, 0, absentExt.length).isEmpty()
                && !SniExtractor.extractExtensions(absentExt, 0, absentExt.length).isEmpty(),
                "Missing SNI distinct from malformed SNI");
        byte[] zeroExts = clientHelloNoExtensions();
        check(SniExtractor.inspect(zeroExts, 0, zeroExts.length).status() == SniExtractor.SniStatus.MISSING,
                "ClientHello with zero extensions reports MISSING");
        byte[] absentField = clientHelloWithoutExtensionsField();
        check(SniExtractor.inspect(absentField, 0, absentField.length).status() == SniExtractor.SniStatus.MISSING,
                "Legacy ClientHello without extensions field reports MISSING");
        byte[] truncatedField = new byte[absentField.length + 1];
        System.arraycopy(absentField, 0, truncatedField, 0, absentField.length);
        truncatedField[4] = (byte) ((truncatedField.length - 5) & 0xFF);
        int trBodyLen = truncatedField.length - 9;
        truncatedField[7] = (byte) (trBodyLen >> 8);
        truncatedField[8] = (byte) trBodyLen;
        check(SniExtractor.inspect(truncatedField, 0, truncatedField.length).status() == SniExtractor.SniStatus.MALFORMED,
                "Truncated 1-byte extensions length reports MALFORMED");

        // Malformed TLS SNIs (must report MALFORMED and never classify).
        for (String badSni : List.of(
                ".blocked.test",
                "bad..blocked.test",
                "blocked.test.",
                "-blocked.test",
                "blocked-.test",
                "bad_blocked.test",
                "bad$blocked.test",
                "a".repeat(64) + ".blocked.test",
                tooLongDns,
                "192.0.2.1",
                "[2001:db8::1]")) {
            byte[] ch = clientHello(badSni);
            SniExtractor.SniResult res = SniExtractor.inspect(ch, 0, ch.length);
            check(res.status() == SniExtractor.SniStatus.MALFORMED && res.hostname().isEmpty()
                    && SniExtractor.extract(ch, 0, ch.length).isEmpty()
                    && SniExtractor.extractExtensions(ch, 0, ch.length).isEmpty(),
                    "Malformed TLS SNI rejected: " + badSni);
        }
        // Empty SNI hostname (length 0) and non-ASCII byte in SNI.
        byte[] emptySni = clientHello("");
        check(SniExtractor.inspect(emptySni, 0, emptySni.length).status() == SniExtractor.SniStatus.MALFORMED,
                "Empty TLS SNI hostname is MALFORMED");
        byte[] nonAscii = clientHello("bad.test");
        nonAscii[nonAscii.length - 8] = (byte) 0x80;
        check(SniExtractor.inspect(nonAscii, 0, nonAscii.length).status() == SniExtractor.SniStatus.MALFORMED,
                "Non-ASCII byte in TLS SNI is MALFORMED");

        // Verify ProtocolInspector does not classify malformed SNI or malformed HTTP Host.
        ConnectionTracker tracker = new ConnectionTracker(0);
        FiveTuple tlsTuple = new FiveTuple(1, 2, 9100, 443, 6);
        byte[] badTls = clientHello("bad..blocked.test");
        PacketJob tlsJob = streamJob(1, tlsTuple, 1, 0x18, badTls);
        Connection tlsFlow = tracker.observe(tlsJob);
        ProtocolInspector.inspect(tlsJob, tlsFlow, tracker);
        check(!tlsFlow.classified() && tlsFlow.getSni().isEmpty() && tlsFlow.getAppType() == AppType.HTTPS,
                "Malformed TLS SNI must not classify as confirmed domain");

        FiveTuple httpTuple = new FiveTuple(1, 2, 9101, 80, 6);
        byte[] badHttp = "GET / HTTP/1.1\r\nHost: bad..blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        PacketJob httpJob = streamJob(2, httpTuple, 1, 0x18, badHttp);
        Connection httpFlow = tracker.observe(httpJob);
        ProtocolInspector.inspect(httpJob, httpFlow, tracker);
        check(!httpFlow.classified() && httpFlow.getSni().isEmpty() && httpFlow.getAppType() == AppType.HTTP,
                "Malformed HTTP Host must not classify as confirmed domain");
    }

    private static byte[] clientHello(String sni) {
        byte[] host = sni.getBytes(StandardCharsets.US_ASCII);
        byte[] sniList = new byte[3 + host.length];
        sniList[0] = 0;
        sniList[1] = (byte) (host.length >> 8);
        sniList[2] = (byte) host.length;
        System.arraycopy(host, 0, sniList, 3, host.length);
        byte[] ext = new byte[6 + sniList.length];
        ext[0] = 0;
        ext[1] = 0;
        ext[2] = (byte) ((2 + sniList.length) >> 8);
        ext[3] = (byte) (2 + sniList.length);
        ext[4] = (byte) (sniList.length >> 8);
        ext[5] = (byte) sniList.length;
        System.arraycopy(sniList, 0, ext, 6, sniList.length);
        return wrapClientHello(ext);
    }

    private static byte[] clientHelloNoExtensions() {
        return wrapClientHello(new byte[0]);
    }

    private static byte[] clientHelloWithoutExtensionsField() {
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1;
        ByteBuffer buf = ByteBuffer.allocate(5 + 4 + bodyLen);
        buf.put((byte) 22).putShort((short) 0x0303).putShort((short) (4 + bodyLen));
        buf.put((byte) 1).put((byte) (bodyLen >> 16)).putShort((short) bodyLen);
        buf.putShort((short) 0x0303);
        buf.put(new byte[32]);
        buf.put((byte) 0);
        buf.putShort((short) 2).putShort((short) 0x002f);
        buf.put((byte) 1).put((byte) 0);
        return buf.array();
    }

    private static byte[] wrapClientHello(byte[] extensions) {
        int bodyLen = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensions.length;
        ByteBuffer buf = ByteBuffer.allocate(5 + 4 + bodyLen);
        buf.put((byte) 22).putShort((short) 0x0303).putShort((short) (4 + bodyLen));
        buf.put((byte) 1).put((byte) (bodyLen >> 16)).putShort((short) bodyLen);
        buf.putShort((short) 0x0303);
        buf.put(new byte[32]);
        buf.put((byte) 0); // session id len
        buf.putShort((short) 2).putShort((short) 0x002f); // cipher suites
        buf.put((byte) 1).put((byte) 0); // compression
        buf.putShort((short) extensions.length);
        buf.put(extensions);
        return buf.array();
    }

    static void auditRegressions(Path dir) throws Exception {
        // 1. Multi-host distinct allowed Hosts in one segment and two segments pass with no matching rule.
        Path allowCapture = dir.resolve("multi-allowed.pcap");
        byte[] oneSegAllowed = ("POST /1 HTTP/1.1\r\nHost: a1.example\r\nContent-Length: 5\r\n\r\nhello"
                + "GET /2 HTTP/1.1\r\nHost: a2.example\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        byte[] sep1 = "GET /3 HTTP/1.1\r\nHost: a3.example\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] sep2 = "GET /4 HTTP/1.1\r\nHost: a4.example\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        try (PcapWriter writer = writer(allowCapture)) {
            writeStream(writer, 1, 2501, 100, 0x18, oneSegAllowed);
            writeStream(writer, 2, 2502, 200, 0x18, sep1);
            writeStream(writer, 3, 2502, 200 + sep1.length, 0x18, sep2);
        }
        Path allowOut = dir.resolve("multi-allowed-out.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            OfflineHardeningTests.runCli(dir, 0, cli, allowCapture.toString(), allowOut.toString());
            List<Long> forwarded = new ArrayList<>();
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(allowOut.toString()), "Open multi-allowed output for " + cli);
                RawPacket p;
                while ((p = reader.readNextPacket()) != null) forwarded.add(p.getHeader().getTsUsec());
            }
            Collections.sort(forwarded);
            check(forwarded.equals(List.of(1L, 2L, 3L)), cli + " must forward all distinct allowed HTTP requests");
        }

        // 2. Overlapping IP + Domain rule on first packet latches conversation-wide block onto server reply.
        Path overlapCapture = dir.resolve("overlap-ip-domain.pcap");
        // The fixture writer serializes these integers in big-endian wire order.
        FiveTuple clientTuple = new FiveTuple(0x0a630001, 0x0a630002, 4567, 80, 6);
        byte[] req = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        byte[] reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".getBytes(StandardCharsets.US_ASCII);
        try (PcapWriter writer = writer(overlapCapture)) {
            writeTupleStream(writer, 1, clientTuple, 1, 0x18, req);
            writeTupleStream(writer, 2, clientTuple.reverse(), 1, 0x18, reply);
        }
        Path overlapOut = dir.resolve("overlap-out.pcap");
        for (String cli : List.of("SimpleDpiMain", "DpiEngineMain", "DpiMtMain")) {
            OfflineHardeningTests.runCli(dir, 0, cli, overlapCapture.toString(), overlapOut.toString(),
                    "--block-ip", "10.99.0.1", "--block-domain", "blocked.test");
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(overlapOut.toString()), "Open overlap output for " + cli);
                check(reader.readNextPacket() == null,
                        cli + " must latch conversation-wide DOMAIN block even when IP also matches");
            }
        }

        // A source-IP decision stays directional. A conversation decision ends with its TCP generation.
        Path generations = dir.resolve("http-generations.pcap");
        byte[] empty = new byte[0];
        byte[] allowed = "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
        try (PcapWriter writer = writer(generations)) {
            writeTupleStream(writer, 1, clientTuple, 1, 0x18, req);
            writeTupleStream(writer, 2, clientTuple.reverse(), 1, 0x18, reply);
            writeTupleStream(writer, 3, clientTuple.reverse(), 1 + reply.length, 0x04, empty);
            writeTupleStream(writer, 4, clientTuple, 200, 0x02, empty);
            writeTupleStream(writer, 5, clientTuple, 201, 0x18, allowed);
            writeTupleStream(writer, 6, clientTuple.reverse(), 500, 0x18, reply);
        }
        for (String cli : List.of("SimpleDpiMain", "DpiEngineMain", "DpiMtMain")) {
            for (String option : List.of("--block-domain", "--block-ip")) {
                boolean domain = option.equals("--block-domain");
                OfflineHardeningTests.runCli(dir, 0, cli, generations.toString(), overlapOut.toString(),
                        option, domain ? "blocked.test" : "10.99.0.1");
                List<Long> ids = new ArrayList<>();
                try (PcapReader reader = new PcapReader()) {
                    check(reader.open(overlapOut.toString()), "Open HTTP generation output for " + cli);
                    RawPacket packet;
                    while ((packet = reader.readNextPacket()) != null) ids.add(packet.getHeader().getTsUsec());
                }
                check(ids.equals(domain ? List.of(4L, 5L, 6L) : List.of(2L, 3L, 6L)),
                        cli + " preserves HTTP policy scope and capture order for " + option + ": " + ids);
            }
        }

        // 3. Multi-request segment where earlier Host triggers APP rule preserves blocked-flow metadata.
        Path appCapture = dir.resolve("multi-host-app-block.pcap");
        FiveTuple appClient = new FiveTuple(
                com.packetanalyzer.util.IpUtils.parseIp("10.99.0.10"),
                com.packetanalyzer.util.IpUtils.parseIp("10.99.0.20"), 5678, 80, 6);
        byte[] mixedAppSeg = ("POST /1 HTTP/1.1\r\nHost: www.youtube.com\r\nContent-Length: 5\r\n\r\nhello"
                + "GET /2 HTTP/1.1\r\nHost: allowed.example\r\n\r\n").getBytes(StandardCharsets.US_ASCII);
        try (PcapWriter writer = writer(appCapture)) {
            writeTupleStream(writer, 1, appClient, 1, 0x18, mixedAppSeg);
            writeTupleStream(writer, 2, appClient.reverse(), 1, 0x18, reply);
        }
        ConnectionTracker appUnitTracker = new ConnectionTracker(0);
        PacketJob appUnitJob = streamJob(1, appClient, 1, 0x18, mixedAppSeg);
        Connection appUnitFlow = appUnitTracker.observe(appUnitJob);
        ProtocolInspector.inspect(appUnitJob, appUnitFlow, appUnitTracker);
        RuleManager appPolicy = new RuleManager();
        appPolicy.blockApp(AppType.YOUTUBE);
        Optional<RuleManager.BlockReason> appReason = appPolicy.shouldBlockPacket(
                appClient.getSrcIp(), appClient.getDstPort(),
                appUnitFlow.getAppType(), appUnitFlow.getSni(), appUnitFlow.consumePacketHosts());
        check(appReason.isPresent() && appReason.get().getType() == RuleManager.BlockReason.Type.APP
                && "YouTube".equals(appReason.get().getDetail()),
                "Earlier Host matching APP rule triggers block even after later Host");
        RuleManager.applyMatchedRuleMetadata(appUnitFlow, appReason.get());
        appUnitTracker.blockConnection(appUnitFlow);
        check(appUnitFlow.getAction() == PacketAction.DROP && appUnitFlow.getAppType() == AppType.YOUTUBE
                && "www.youtube.com".equals(appUnitFlow.getSni()),
                "Blocked flow metadata restores matched APP type and earlier Host");

        Path appOut = dir.resolve("multi-host-app-out.pcap");
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            String report = OfflineHardeningTests.runCli(dir, 0, cli, appCapture.toString(), appOut.toString(),
                    "--block-app", "YouTube");
            check(report.contains("YouTube") && !report.contains("allowed.example")
                    && !report.contains("HTTP "),
                    cli + " must report YouTube rather than overwritten HTTP/allowed Host: " + report);
            if (cli.equals("DpiMtMain")) {
                check(report.contains("www.youtube.com -> YouTube"),
                        "DpiMtMain detected domain summary must report www.youtube.com -> YouTube");
            }
            try (PcapReader reader = new PcapReader()) {
                check(reader.open(appOut.toString()), "Open mixed-host app output for " + cli);
                check(reader.readNextPacket() == null,
                        cli + " must block conversation and drop reply on APP match");
            }
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Files.createTempDirectory("netscope-protocol-");
        try {
            http(dir);
            httpFraming(dir);
            auditRegressions(dir);
            hostAndSniValidation(dir);
            tls(dir);
            dns(dir);
            split(dir);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        System.out.println("PROTOCOL TARGETED TESTS PASSED");
    }
}
