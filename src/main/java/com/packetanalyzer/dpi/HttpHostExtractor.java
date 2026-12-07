package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses the first complete HTTP/1 request header block in a payload slice. */
public final class HttpHostExtractor {
    private static final String TOKEN = "[!#$%&'*+.^_`|~A-Za-z0-9-]+";
    private static final Pattern REQUEST = Pattern.compile(TOKEN + " [!-~]+ HTTP/1\\.[01]");
    private static final Pattern FIELD = Pattern.compile(TOKEN);
    private static final Pattern AUTHORITY = Pattern.compile(
            "([a-zA-Z0-9._-]+|\\[[0-9a-fA-F:.]+\\])(?::[0-9]+)?");

    private HttpHostExtractor() {}

    private static int lineEnd(byte[] data, int start, int end) {
        for (int i = start; i + 1 < end; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n') return i;
        }
        return -1;
    }

    public static boolean isHttpRequest(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) return false;
        int end = lineEnd(data, offset, offset + length);
        return end > offset && REQUEST.matcher(new String(data, offset, end - offset,
                StandardCharsets.US_ASCII)).matches();
    }

    public static Optional<String> extract(byte[] data, int offset, int length) {
        if (!isHttpRequest(data, offset, length)) return Optional.empty();
        int end = offset + length;
        int pos = lineEnd(data, offset, end) + 2;
        String host = null;
        while (pos < end) {
            int next = lineEnd(data, pos, end);
            if (next < 0) break;
            if (next == pos) return Optional.ofNullable(host);
            String line = new String(data, pos, next - pos, StandardCharsets.ISO_8859_1);
            int colon = line.indexOf(':');
            if (colon <= 0 || !FIELD.matcher(line.substring(0, colon)).matches()
                    || line.indexOf('\r') >= 0 || line.indexOf('\n') >= 0) break;
            if (line.substring(0, colon).equalsIgnoreCase("Host")) {
                String value = line.substring(colon + 1).replaceAll("^[ \\t]+|[ \\t]+$", "");
                Matcher authority = AUTHORITY.matcher(value);
                if (host != null || !authority.matches()) break;
                host = authority.group(1);
            }
            pos = next + 2;
        }
        return Optional.empty();
    }

    public static boolean inspect(PacketJob job, Connection flow, ConnectionTracker tracker) {
        Optional<String> host = extract(job.getData(), job.getPayloadOffset(), job.getPayloadLength());
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            tracker.classifyConnection(flow, app == AppType.HTTPS ? AppType.HTTP : app, host.get());
            return app != AppType.HTTPS && app != AppType.HTTP && app != AppType.UNKNOWN;
        } else if (!flow.classified()) {
            flow.setAppType(AppType.HTTP);
        }
        return false;
    }
}
