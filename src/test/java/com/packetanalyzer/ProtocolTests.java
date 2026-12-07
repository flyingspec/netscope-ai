package com.packetanalyzer;

import com.packetanalyzer.dpi.FiveTuple;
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
