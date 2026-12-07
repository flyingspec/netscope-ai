package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.nio.charset.StandardCharsets;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Parses TLS Client Hello payloads to extract the Server Name Indication (SNI) hostname
 * and TLS extensions.
 */
public final class SniExtractor {
    private static final int CONTENT_TYPE_HANDSHAKE = 0x16;
    private static final int HANDSHAKE_CLIENT_HELLO = 0x01;
    private static final int EXTENSION_SNI = 0x0000;
    private static final int SNI_TYPE_HOSTNAME = 0x00;

    private SniExtractor() {}

    /**
     * Checks whether the given payload slice begins with a TLS Client Hello record.
     */
    public static boolean isTlsClientHello(byte[] payload, int offset, int length) {
        if (payload == null || length < 9 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        if ((payload[offset] & 0xFF) != CONTENT_TYPE_HANDSHAKE) {
            return false;
        }
        int version = IpUtils.readUint16BE(payload, offset + 1);
        if (version < 0x0300 || version > 0x0304) {
            return false;
        }
        int recordLength = IpUtils.readUint16BE(payload, offset + 3);
        if (recordLength > length - 5) {
            return false;
        }
        return (payload[offset + 5] & 0xFF) == HANDSHAKE_CLIENT_HELLO;
    }

    /**
     * Extracts the SNI hostname from a TLS Client Hello payload, if present.
     */
    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isTlsClientHello(payload, offset, length)) {
            return Optional.empty();
        }

        int endLimit = offset + length;
        int pos = offset + 5; // skip TLS record header

        // Handshake header: type (1) + length (3)
        pos += 4;

        // Client Hello body: version (2) + random (32)
        pos += 34;

        // Session ID
        if (pos >= endLimit) return Optional.empty();
        int sessionIdLen = payload[pos] & 0xFF;
        pos += 1 + sessionIdLen;

        // Cipher suites
        if (pos + 2 > endLimit) return Optional.empty();
        int cipherSuitesLen = IpUtils.readUint16BE(payload, pos);
        pos += 2 + cipherSuitesLen;

        // Compression methods
        if (pos >= endLimit) return Optional.empty();
        int compressionLen = payload[pos] & 0xFF;
        pos += 1 + compressionLen;

        // Extensions
        if (pos + 2 > endLimit) return Optional.empty();
        int extensionsLen = IpUtils.readUint16BE(payload, pos);
        pos += 2;

        int extensionsEnd = Math.min(pos + extensionsLen, endLimit);

        while (pos + 4 <= extensionsEnd) {
            int extType = IpUtils.readUint16BE(payload, pos);
            int extLen = IpUtils.readUint16BE(payload, pos + 2);
            pos += 4;

            if (pos + extLen > extensionsEnd) {
                break;
            }

            if (extType == EXTENSION_SNI) {
                if (extLen < 5) break;
                int sniListLen = IpUtils.readUint16BE(payload, pos);
                if (sniListLen < 3) break;
                int sniType = payload[pos + 2] & 0xFF;
                int sniLen = IpUtils.readUint16BE(payload, pos + 3);
                if (sniType != SNI_TYPE_HOSTNAME) break;
                if (sniLen > extLen - 5) break;

                String sni = new String(payload, pos + 5, sniLen, StandardCharsets.US_ASCII);
                return Optional.of(sni);
            }

            pos += extLen;
        }

        return Optional.empty();
    }

    /**
     * Extracts all TLS extensions from a Client Hello payload for debugging/logging.
     */
    public static List<Map.Entry<Integer, String>> extractExtensions(byte[] payload, int offset, int length) {
        List<Map.Entry<Integer, String>> extensions = new ArrayList<>();
        if (!isTlsClientHello(payload, offset, length)) {
            return extensions;
        }

        int endLimit = offset + length;
        int pos = offset + 5 + 4 + 34;

        if (pos >= endLimit) return extensions;
        pos += 1 + (payload[pos] & 0xFF);

        if (pos + 2 > endLimit) return extensions;
        pos += 2 + IpUtils.readUint16BE(payload, pos);

        if (pos >= endLimit) return extensions;
        pos += 1 + (payload[pos] & 0xFF);

        if (pos + 2 > endLimit) return extensions;
        int extensionsLen = IpUtils.readUint16BE(payload, pos);
        pos += 2;

        int extensionsEnd = Math.min(pos + extensionsLen, endLimit);
        while (pos + 4 <= extensionsEnd) {
            int extType = IpUtils.readUint16BE(payload, pos);
            int extLen = IpUtils.readUint16BE(payload, pos + 2);
            pos += 4;
            if (pos + extLen > extensionsEnd) {
                break;
            }
            String value = "";
            if (extType == EXTENSION_SNI && extLen >= 5) {
                int sniType = payload[pos + 2] & 0xFF;
                int sniLen = IpUtils.readUint16BE(payload, pos + 3);
                if (sniType == SNI_TYPE_HOSTNAME && sniLen <= extLen - 5) {
                    value = new String(payload, pos + 5, sniLen, StandardCharsets.US_ASCII);
                }
            }
            extensions.add(new AbstractMap.SimpleImmutableEntry<>(extType, value));
            pos += extLen;
        }
        return extensions;
    }
}
