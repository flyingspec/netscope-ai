package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Reads a ClientHello contained in a single complete TLS record. */
public final class SniExtractor {
    public enum SniStatus { VALID, MISSING, MALFORMED }

    public record SniResult(SniStatus status, Optional<String> hostname) {}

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
        return inspect(data, offset, length).hostname();
    }

    public static SniResult inspect(byte[] data, int offset, int length) {
        return parseClientHello(data, offset, length, null);
    }

    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] data, int offset, int length) {
        List<Map.Entry<Integer, String>> extensions = new ArrayList<>();
        SniResult result = parseClientHello(data, offset, length, extensions);
        return result.status() == SniStatus.MALFORMED ? List.of() : extensions;
    }

    private static SniResult parseClientHello(byte[] data, int offset, int length,
                                              List<Map.Entry<Integer, String>> extensionsOut) {
        if (!isTlsClientHello(data, offset, length)) {
            return new SniResult(SniStatus.MALFORMED, Optional.empty());
        }
        int end = offset + 9 + IpUtils.readUint24BE(data, offset + 6);
        int pos = offset + 9 + 34;
        if (pos >= end) return new SniResult(SniStatus.MALFORMED, Optional.empty());
        int session = data[pos++] & 255;
        if (session > 32 || end - pos < session + 2) return new SniResult(SniStatus.MALFORMED, Optional.empty());
        pos += session;
        int suites = IpUtils.readUint16BE(data, pos);
        pos += 2;
        if (suites < 2 || suites % 2 != 0 || suites >= end - pos) {
            return new SniResult(SniStatus.MALFORMED, Optional.empty());
        }
        pos += suites;
        int methods = data[pos++] & 255;
        if (methods == 0 || end - pos < methods) return new SniResult(SniStatus.MALFORMED, Optional.empty());
        pos += methods;
        if (pos == end) return new SniResult(SniStatus.MISSING, Optional.empty());
        if (end - pos < 2) return new SniResult(SniStatus.MALFORMED, Optional.empty());
        if (IpUtils.readUint16BE(data, pos) != end - pos - 2) {
            return new SniResult(SniStatus.MALFORMED, Optional.empty());
        }
        pos += 2;
        String sniHost = null;
        boolean seenSni = false;
        while (pos < end) {
            if (end - pos < 4) return new SniResult(SniStatus.MALFORMED, Optional.empty());
            int type = IpUtils.readUint16BE(data, pos);
            int size = IpUtils.readUint16BE(data, pos + 2);
            pos += 4;
            if (size > end - pos) return new SniResult(SniStatus.MALFORMED, Optional.empty());
            String name = "";
            if (type == 0) {
                if (seenSni || size < 5 || IpUtils.readUint16BE(data, pos) != size - 2) {
                    return new SniResult(SniStatus.MALFORMED, Optional.empty());
                }
                seenSni = true;
                int cursor = pos + 2;
                while (cursor < pos + size) {
                    if (pos + size - cursor < 3) return new SniResult(SniStatus.MALFORMED, Optional.empty());
                    int kind = data[cursor++] & 255;
                    int n = IpUtils.readUint16BE(data, cursor);
                    cursor += 2;
                    if (n == 0 || n > pos + size - cursor) return new SniResult(SniStatus.MALFORMED, Optional.empty());
                    if (kind == 0) {
                        if (!name.isEmpty()) return new SniResult(SniStatus.MALFORMED, Optional.empty());
                        String candidate = new String(data, cursor, n, StandardCharsets.US_ASCII);
                        if (!HttpHostExtractor.isValidDnsHostname(candidate, false)) {
                            return new SniResult(SniStatus.MALFORMED, Optional.empty());
                        }
                        name = candidate;
                        sniHost = candidate;
                    }
                    cursor += n;
                }
            }
            if (extensionsOut != null) {
                extensionsOut.add(Map.entry(type, name));
            }
            pos += size;
        }
        return sniHost != null
                ? new SniResult(SniStatus.VALID, Optional.of(sniHost))
                : new SniResult(SniStatus.MISSING, Optional.empty());
    }
}
