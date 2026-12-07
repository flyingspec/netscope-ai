package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.util.Optional;

/**
 * Extracts queried domain names from DNS UDP request payloads.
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
        if (!isDnsQuery(payload, offset, length)) {
            return Optional.empty();
        }

        int pos = offset + 12;
        int end = offset + length;
        String first = null;
        int questions = IpUtils.readUint16BE(payload, offset + 4);
        for (int q = 0; q < questions; q++) {
            StringBuilder name = new StringBuilder();
            int start = pos;
            while (pos < end && payload[pos] != 0) {
                int size = payload[pos++] & 255;
                if (size > 63 || size > end - pos || pos - start + size >= 255) return Optional.empty();
                if (!name.isEmpty()) name.append('.');
                for (int i = 0; i < size; i++) {
                    int c = payload[pos++] & 255;
                    if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                            || c == '-' || c == '_')) return Optional.empty();
                    name.append((char)c);
                }
            }
            if (end - pos < 5) return Optional.empty();
            pos += 5; // Root terminator, QTYPE and QCLASS.
            if (q == 0) first = name.toString();
        }
        return Optional.ofNullable(first).filter(name -> !name.isEmpty());
    }

    public static Optional<String> extractQuestion(PacketJob packet) {
        byte[] data = packet.getData();
        int offset = packet.getPayloadOffset();
        int length = packet.getPayloadLength();
        if (packet.getTuple().getProtocol() == 6) {
            if (length < 2 || IpUtils.readUint16BE(data, offset) != length - 2) return Optional.empty();
            offset += 2;
            length -= 2;
        }
        return extractQuery(data, offset, length);
    }

    public static void inspect(PacketJob packet, Connection flow, ConnectionTracker tracker) {
        extractQuestion(packet).ifPresentOrElse(name -> tracker.classifyConnection(flow, AppType.DNS, name),
                () -> { if (!flow.classified()) flow.setAppType(AppType.DNS); });
    }
}
