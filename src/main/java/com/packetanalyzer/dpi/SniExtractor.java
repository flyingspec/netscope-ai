package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Reads a ClientHello contained in a single complete TLS record. */
public final class SniExtractor {
    private SniExtractor() {}

    public static boolean isTlsClientHello(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 9 || offset > data.length - length) return false;
        int version = IpUtils.readUint16BE(data, offset + 1);
        int record = IpUtils.readUint16BE(data, offset + 3);
        return data[offset] == 22 && data[offset + 5] == 1 && version >= 0x0300 && version <= 0x0304
                && record >= 4 && record <= 16384 && record <= length - 5
                && IpUtils.readUint24BE(data, offset + 6) <= record - 4;
    }

    public static Optional<String> extract(byte[] data, int offset, int length) {
        return extractExtensions(data, offset, length).stream().filter(e -> e.getKey() == 0)
                .map(Map.Entry::getValue).filter(name -> !name.isEmpty()).findFirst();
    }

    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] data, int offset, int length) {
        if (!isTlsClientHello(data, offset, length)) return List.of();
        int end = offset + 9 + IpUtils.readUint24BE(data, offset + 6);
        int pos = offset + 9 + 34;
        if (pos >= end) return List.of();
        int session = data[pos++] & 255;
        if (session > 32 || end - pos < session + 2) return List.of();
        pos += session;
        int suites = IpUtils.readUint16BE(data, pos);
        pos += 2;
        if (suites < 2 || suites % 2 != 0 || suites >= end - pos) return List.of();
        pos += suites;
        int methods = data[pos++] & 255;
        if (methods == 0 || end - pos < methods + 2) return List.of();
        pos += methods;
        if (IpUtils.readUint16BE(data, pos) != end - pos - 2) return List.of();
        pos += 2;
        List<Map.Entry<Integer, String>> extensions = new ArrayList<>();
        boolean seenSni = false;
        while (pos < end) {
            if (end - pos < 4) return List.of();
            int type = IpUtils.readUint16BE(data, pos);
            int size = IpUtils.readUint16BE(data, pos + 2);
            pos += 4;
            if (size > end - pos) return List.of();
            String name = "";
            if (type == 0) {
                if (seenSni || size < 5 || IpUtils.readUint16BE(data, pos) != size - 2) return List.of();
                seenSni = true;
                int cursor = pos + 2;
                while (cursor < pos + size) {
                    if (pos + size - cursor < 3) return List.of();
                    int kind = data[cursor++] & 255;
                    int n = IpUtils.readUint16BE(data, cursor);
                    cursor += 2;
                    if (n == 0 || n > pos + size - cursor) return List.of();
                    if (kind == 0) {
                        if (!name.isEmpty()) return List.of();
                        name = new String(data, cursor, n, StandardCharsets.US_ASCII);
                        if (!name.matches("[A-Za-z0-9._-]+")) return List.of();
                    }
                    cursor += n;
                }
            }
            extensions.add(Map.entry(type, name));
            pos += size;
        }
        return extensions;
    }
}
