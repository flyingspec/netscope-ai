package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Extracts queried domain names from UDP and TCP DNS requests.
 */
public final class DnsExtractor {

    private DnsExtractor() {}

    public static boolean isDnsQuery(byte[] payload, int offset, int length) {
        if (payload == null || length < 12 || offset < 0 || offset > payload.length - length) {
            return false;
        }
        int flags = payload[offset + 2] & 0xFF;
        if ((flags & 0xf8) != 0) {
            return false;
        }
        int qdcount = IpUtils.readUint16BE(payload, offset + 4);
        return qdcount > 0;
    }

    public static Optional<String> extractQuery(byte[] payload, int offset, int length) {
        return firstDomain(extractQuestions(payload, offset, length));
    }

    /**
     * Returns question names in wire order, with the root represented by an empty string.
     * An incomplete or unsupported question invalidates the entire question section.
     */
    public static List<String> extractQuestions(byte[] payload, int offset, int length) {
        if (!isDnsQuery(payload, offset, length)) {
            return List.of();
        }

        int pos = offset + 12;
        int end = offset + length;
        int questions = IpUtils.readUint16BE(payload, offset + 4);
        if (questions > (end - pos) / 5) return List.of();
        List<String> names = new ArrayList<>();
        for (int q = 0; q < questions; q++) {
            StringBuilder name = new StringBuilder();
            int start = pos;
            while (pos < end && payload[pos] != 0) {
                int size = payload[pos++] & 255;
                if (size > 63 || size > end - pos || pos - start + size >= 255) return List.of();
                if (!name.isEmpty()) name.append('.');
                for (int i = 0; i < size; i++) {
                    int c = payload[pos++] & 255;
                    if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                            || c == '-' || c == '_')) return List.of();
                    name.append((char)c);
                }
            }
            if (end - pos < 5) return List.of();
            pos += 5; // Root terminator, QTYPE and QCLASS.
            names.add(name.toString());
        }
        return List.copyOf(names);
    }

    public static Optional<String> extractQuestion(PacketJob packet) {
        return firstDomain(extractQuestions(packet));
    }

    private static Optional<String> firstDomain(List<String> names) {
        return names.isEmpty() || names.getFirst().isEmpty()
                ? Optional.empty() : Optional.of(names.getFirst());
    }

    private static List<String> extractQuestions(PacketJob packet) {
        byte[] data = packet.getData();
        int offset = packet.getPayloadOffset();
        int length = packet.getPayloadLength();
        if (packet.getTuple().getProtocol() == 6) {
            if (length < 2 || offset < 0 || offset > data.length - length
                    || IpUtils.readUint16BE(data, offset) != length - 2) return List.of();
            offset += 2;
            length -= 2;
        }
        return extractQuestions(data, offset, length);
    }

    public static void inspect(PacketJob packet, Connection flow, ConnectionTracker tracker) {
        List<String> names = extractQuestions(packet);
        names.forEach(flow::recordPacketHost);
        names.stream().filter(name -> !name.isEmpty()).findFirst()
                .ifPresentOrElse(name -> tracker.classifyConnection(flow, AppType.DNS, name),
                        () -> { if (!flow.classified()) flow.setAppType(AppType.DNS); });
    }
}
