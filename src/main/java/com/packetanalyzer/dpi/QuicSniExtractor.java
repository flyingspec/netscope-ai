package com.packetanalyzer.dpi;

import java.util.Optional;

/**
 * Simplified QUIC Initial packet SNI extractor.
 */
public final class QuicSniExtractor {

    private QuicSniExtractor() {}

    public static boolean isQuicInitial(byte[] payload, int offset, int length) {
        if (payload == null || length < 5 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        return (payload[offset] & 0x80) != 0;
    }

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isQuicInitial(payload, offset, length)) {
            return Optional.empty();
        }

        int endLimit = offset + length;
        for (int i = offset + 5; i + 50 < endLimit; i++) {
            if ((payload[i] & 0xFF) == 0x01) {
                int candidateOffset = i - 5;
                int candidateLen = endLimit - candidateOffset;
                Optional<String> sni = SniExtractor.extract(payload, candidateOffset, candidateLen);
                if (sni.isPresent()) {
                    return sni;
                }
            }
        }
        return Optional.empty();
    }
}
