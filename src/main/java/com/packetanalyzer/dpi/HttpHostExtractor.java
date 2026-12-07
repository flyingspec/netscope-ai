package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * Extracts the {@code Host} header from unencrypted HTTP/1.x request payloads.
 */
public final class HttpHostExtractor {
    private static final String[] HTTP_METHODS = {
            "GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"
    };

    private HttpHostExtractor() {}

    public static boolean isHttpRequest(byte[] payload, int offset, int length) {
        if (payload == null || length < 4 || offset < 0 || offset + length > payload.length) {
            return false;
        }
        String prefix = new String(payload, offset, 4, StandardCharsets.US_ASCII);
        for (String method : HTTP_METHODS) {
            if (method.equals(prefix)) {
                return true;
            }
        }
        return false;
    }

    public static Optional<String> extract(byte[] payload, int offset, int length) {
        if (!isHttpRequest(payload, offset, length)) {
            return Optional.empty();
        }

        int endLimit = offset + length;
        for (int i = offset; i + 6 < endLimit; i++) {
            if ((payload[i] == 'H' || payload[i] == 'h')
                    && (payload[i + 1] == 'o' || payload[i + 1] == 'O')
                    && (payload[i + 2] == 's' || payload[i + 2] == 'S')
                    && (payload[i + 3] == 't' || payload[i + 3] == 'T')
                    && payload[i + 4] == ':') {

                int start = i + 5;
                while (start < endLimit && (payload[start] == ' ' || payload[start] == '\t')) {
                    start++;
                }

                int end = start;
                while (end < endLimit && payload[end] != '\r' && payload[end] != '\n') {
                    end++;
                }

                if (end > start) {
                    String host = new String(payload, start, end - start, StandardCharsets.US_ASCII);
                    int colonPos = host.indexOf(':');
                    if (colonPos >= 0) {
                        host = host.substring(0, colonPos);
                    }
                    return Optional.of(host);
                }
            }
        }
        return Optional.empty();
    }
}
