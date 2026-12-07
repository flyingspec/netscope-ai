package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts queried domain names from DNS UDP request payloads.
 */
public final class DnsExtractor {

    private DnsExtractor() {}

    public static boolean isDnsQuery(byte[] payload, int offset, int length) {
        if (payload == null || length < 12 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        int flags = payload[offset + 2] & 0xFF;
        if ((flags & 0x80) != 0) {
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
        int endLimit = offset + length;
        StringBuilder domain = new StringBuilder();

        while (pos < endLimit) {
            int labelLen = payload[pos] & 0xFF;
            if (labelLen == 0 || labelLen > 63) {
                break;
            }
            pos++;
            if (pos + labelLen > endLimit) {
                break;
            }
            if (!domain.isEmpty()) {
                domain.append('.');
            }
            domain.append(new String(payload, pos, labelLen, StandardCharsets.US_ASCII));
            pos += labelLen;
        }

        return domain.isEmpty() ? Optional.empty() : Optional.of(domain.toString());
    }
}
