package com.packetanalyzer;

import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.SniExtractor;
import java.util.HexFormat;
import java.util.Arrays;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.pcap.*;
import java.nio.charset.StandardCharsets;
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
            for (int i = 0; i < headers.length; i++) {
                byte[] message = (start + headers[i]).getBytes(StandardCharsets.US_ASCII);
                String expected = i < 4 ? "" : i == 4 ? "[2001:db8::1]" : "blocked.test";
                check(HttpHostExtractor.extract(message, 0, message.length).orElse("").equals(expected),
                        "Host evidence for header case " + i);
                write(writer, i + 1, 6, 80, 1234, message);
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
        }
        verify(dir, input, "blocked.test", List.of(1L,2L,3L,5L));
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
}
