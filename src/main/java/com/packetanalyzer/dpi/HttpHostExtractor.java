package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser.TcpFlags;
import com.packetanalyzer.util.IpUtils;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Parses HTTP/1 request headers for Host evidence and tracks request body framing across TCP segments.
 */
public final class HttpHostExtractor {
    private static final String TOKEN = "[!#$%&'*+.^_`|~A-Za-z0-9-]+";
    private static final Pattern REQUEST = Pattern.compile(TOKEN + " [!-~]+ HTTP/1\\.[01]");
    private static final Pattern FIELD = Pattern.compile(TOKEN);
    private static final Pattern DIGITS = Pattern.compile("[0-9]+");
    private static final byte[] HEADER_END = {'\r', '\n', '\r', '\n'};
    private static final byte[] CRLF = {'\r', '\n'};

    private enum Framing { NONE, CONTENT_LENGTH, CHUNKED, INVALID }

    private record ParsedHeader(Framing framing, long contentLength, String host) {}

    private HttpHostExtractor() {}

    private static int lineEnd(byte[] data, int start, int end) {
        for (int i = start; i + 1 < end; i++) {
            if (data[i] == '\r' && data[i + 1] == '\n') return i;
        }
        return -1;
    }

    private static String trimOws(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && (value.charAt(start) == ' ' || value.charAt(start) == '\t')) start++;
        while (end > start && (value.charAt(end - 1) == ' ' || value.charAt(end - 1) == '\t')) end--;
        return value.substring(start, end);
    }

    private static boolean isHttpResponsePrefix(byte[] data, int pos, int end) {
        return end - pos >= 5 && data[pos] == 'H' && data[pos + 1] == 'T'
                && data[pos + 2] == 'T' && data[pos + 3] == 'P' && data[pos + 4] == '/';
    }

    private static boolean hasInvalidControlBytes(byte[] data, int start, int end) {
        for (int i = start; i < end; i++) {
            int b = data[i] & 0xFF;
            if ((b < 0x20 && b != '\t' && b != '\r' && b != '\n') || b == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean isValidHeaderLine(byte[] data, int start, int len) {
        if (len <= 0 || hasInvalidControlBytes(data, start, start + len)) return false;
        String line = new String(data, start, len, StandardCharsets.ISO_8859_1);
        int colon = line.indexOf(':');
        return colon > 0 && FIELD.matcher(line.substring(0, colon)).matches()
                && line.indexOf('\r') < 0 && line.indexOf('\n') < 0;
    }

    private static boolean isSupportedTransferEncoding(String value) {
        if (value.isEmpty()) return false;
        String[] parts = value.split(",", -1);
        boolean seenChunked = false;
        for (int i = 0; i < parts.length; i++) {
            String coding = trimOws(parts[i]).toLowerCase(Locale.ROOT);
            if (coding.isEmpty()) return false;
            if ("chunked".equals(coding)) {
                if (seenChunked || i != parts.length - 1) return false;
                seenChunked = true;
            } else if (!"gzip".equals(coding) && !"x-gzip".equals(coding)
                    && !"deflate".equals(coding) && !"compress".equals(coding)) {
                return false;
            }
        }
        return seenChunked;
    }

    private static long parseChunkSize(byte[] data, int start, int len) {
        if (len <= 0) return -1;
        int end = start + len;
        int semi = -1;
        for (int i = start; i < end; i++) {
            int b = data[i] & 0xFF;
            if (b == '\r' || b == '\n' || (b < 0x20 && b != '\t') || b == 0x7F) return -1;
            if (b == ';' && semi < 0) semi = i;
        }
        int numEnd = semi >= 0 ? semi : end;
        while (numEnd > start && (data[numEnd - 1] == ' ' || data[numEnd - 1] == '\t')) numEnd--;
        if (numEnd <= start) return -1;
        long size = 0;
        for (int i = start; i < numEnd; i++) {
            int digit = Character.digit((char) (data[i] & 0xFF), 16);
            if (digit < 0 || size > (Long.MAX_VALUE - digit) / 16) return -1;
            size = size * 16 + digit;
        }
        return size;
    }

    private static String parseAuthorityHost(String value) {
        if (value == null || value.isEmpty()) return null;
        if (value.charAt(0) == '[') {
            int close = value.indexOf(']');
            if (close < 0) return null;
            String literal = value.substring(0, close + 1);
            String inner = value.substring(1, close);
            String rest = value.substring(close + 1);
            if (!rest.isEmpty() && (rest.charAt(0) != ':' || !isValidPort(rest.substring(1)))) {
                return null;
            }
            return isValidIpv6(inner) ? literal : null;
        }
        if (value.indexOf('[') >= 0 || value.indexOf(']') >= 0) return null;
        int colon = value.indexOf(':');
        String hostPart = value;
        if (colon >= 0) {
            if (value.indexOf(':', colon + 1) >= 0 || !isValidPort(value.substring(colon + 1))) {
                return null;
            }
            hostPart = value.substring(0, colon);
        }
        if (isValidIpv4(hostPart) || isValidDnsHostname(hostPart, true)) {
            return hostPart;
        }
        return null;
    }

    private static boolean isValidPort(String portStr) {
        if (portStr.isEmpty() || portStr.length() > 5) return false;
        for (int i = 0; i < portStr.length(); i++) {
            char c = portStr.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        int port = Integer.parseInt(portStr);
        return port >= 1 && port <= 65535;
    }

    private static boolean isValidIpv4(String s) {
        if (s.isEmpty()) return false;
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            if (part.length() > 1 && part.charAt(0) == '0') return false;
            for (int i = 0; i < part.length(); i++) {
                char c = part.charAt(i);
                if (c < '0' || c > '9') return false;
            }
            if (Integer.parseInt(part) > 255) return false;
        }
        return true;
    }

    static boolean isValidIpv6(String inner) {
        if (inner.isEmpty() || inner.contains(":::")) return false;
        for (int i = 0; i < inner.length(); i++) {
            char c = inner.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.') return false;
        }
        int dbl = inner.indexOf("::");
        if (dbl >= 0 && inner.indexOf("::", dbl + 2) >= 0) return false;

        if (dbl < 0) {
            if (inner.startsWith(":") || inner.endsWith(":")) return false;
            int count = countIpv6Groups(inner.split(":", -1), true);
            return count == 8;
        }
        String left = inner.substring(0, dbl);
        String right = inner.substring(dbl + 2);
        int count = 0;
        if (!left.isEmpty()) {
            if (left.startsWith(":") || left.endsWith(":") || left.contains(".")) return false;
            int leftCount = countIpv6Groups(left.split(":", -1), false);
            if (leftCount < 0) return false;
            count += leftCount;
        }
        if (!right.isEmpty()) {
            if (right.startsWith(":") || right.endsWith(":")) return false;
            int rightCount = countIpv6Groups(right.split(":", -1), true);
            if (rightCount < 0) return false;
            count += rightCount;
        }
        return count <= 7;
    }

    private static int countIpv6Groups(String[] groups, boolean allowTrailingIpv4) {
        int count = 0;
        for (int i = 0; i < groups.length; i++) {
            String g = groups[i];
            if (g.contains(".")) {
                if (!allowTrailingIpv4 || i != groups.length - 1 || !isValidIpv4(g)) return -1;
                count += 2;
            } else {
                if (g.isEmpty() || g.length() > 4) return -1;
                for (int j = 0; j < g.length(); j++) {
                    char c = g.charAt(j);
                    boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                    if (!hex) return -1;
                }
                count++;
            }
        }
        return count;
    }

    static String normalizeFqdn(String host) {
        if (host != null && host.endsWith(".") && isValidDnsHostname(host, true)) {
            return host.substring(0, host.length() - 1);
        }
        return host;
    }

    static boolean isValidDnsHostname(String host, boolean allowTrailingDot) {
        if (host == null || host.isEmpty()) return false;
        String name = host;
        if (allowTrailingDot && name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
            if (name.isEmpty()) return false;
        }
        if (name.length() > 253) return false;
        String[] labels = name.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) return false;
            if (!isAsciiAlnum(label.charAt(0)) || !isAsciiAlnum(label.charAt(label.length() - 1))) {
                return false;
            }
            for (int i = 1; i < label.length() - 1; i++) {
                char c = label.charAt(i);
                if (!isAsciiAlnum(c) && c != '-') return false;
            }
        }
        String last = labels[labels.length - 1];
        for (int i = 0; i < last.length(); i++) {
            char c = last.charAt(i);
            if (c < '0' || c > '9') return true;
        }
        return false;
    }

    private static boolean isAsciiAlnum(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    public static boolean isHttpRequest(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < 0 || offset > data.length - length) return false;
        int end = lineEnd(data, offset, offset + length);
        return end > offset && REQUEST.matcher(new String(data, offset, end - offset,
                StandardCharsets.US_ASCII)).matches();
    }

    public static Optional<String> extract(byte[] data, int offset, int length) {
        ParsedHeader parsed = parseHeader(data, offset, length);
        return parsed.framing() == Framing.INVALID ? Optional.empty() : Optional.ofNullable(parsed.host());
    }

    private static ParsedHeader parseHeader(byte[] data, int offset, int length) {
        if (!isHttpRequest(data, offset, length)) {
            return new ParsedHeader(Framing.INVALID, 0, null);
        }
        int end = offset + length;
        int pos = lineEnd(data, offset, end) + 2;
        String host = null;
        boolean hostInvalid = false;
        boolean hasContentLength = false;
        long contentLength = 0;
        boolean hasTransferEncoding = false;
        boolean chunked = false;
        boolean malformedFraming = false;

        while (pos < end) {
            int next = lineEnd(data, pos, end);
            if (next < 0) {
                return new ParsedHeader(Framing.INVALID, 0, null);
            }
            if (next == pos) {
                if (malformedFraming || (hasTransferEncoding && hasContentLength)) {
                    return new ParsedHeader(Framing.INVALID, 0, null);
                }
                String validHost = hostInvalid ? null : host;
                if (chunked) return new ParsedHeader(Framing.CHUNKED, 0, validHost);
                if (hasContentLength) return new ParsedHeader(Framing.CONTENT_LENGTH, contentLength, validHost);
                return new ParsedHeader(Framing.NONE, 0, validHost);
            }
            if (hasInvalidControlBytes(data, pos, next)) {
                return new ParsedHeader(Framing.INVALID, 0, null);
            }
            String line = new String(data, pos, next - pos, StandardCharsets.ISO_8859_1);
            int colon = line.indexOf(':');
            if (colon <= 0 || !FIELD.matcher(line.substring(0, colon)).matches()
                    || line.indexOf('\r') >= 0 || line.indexOf('\n') >= 0) {
                return new ParsedHeader(Framing.INVALID, 0, null);
            }
            String name = line.substring(0, colon);
            String value = trimOws(line.substring(colon + 1));
            if (name.equalsIgnoreCase("Host")) {
                String validAuthority = parseAuthorityHost(value);
                if (host != null || validAuthority == null) {
                    hostInvalid = true;
                } else {
                    host = validAuthority;
                }
            } else if (name.equalsIgnoreCase("Content-Length")) {
                if (hasContentLength || !DIGITS.matcher(value).matches()) {
                    malformedFraming = true;
                } else {
                    try {
                        contentLength = Long.parseLong(value);
                        hasContentLength = true;
                    } catch (NumberFormatException e) {
                        malformedFraming = true;
                    }
                }
            } else if (name.equalsIgnoreCase("Transfer-Encoding")) {
                if (hasTransferEncoding || !isSupportedTransferEncoding(value)) {
                    malformedFraming = true;
                } else {
                    chunked = true;
                }
                hasTransferEncoding = true;
            }
            pos = next + 2;
        }
        return new ParsedHeader(Framing.INVALID, 0, null);
    }

    public static boolean inspect(PacketJob job, Connection flow, ConnectionTracker tracker) {
        flow.consumePacketHosts();
        FiveTuple tuple = job.getTuple();
        if (!flow.isHttpDirectionAllowed(tuple)) {
            return false;
        }
        FiveTuple key = job.getFlowKey();
        TcpInspectionBuffer buffer = tracker.inspectionBuffer();
        int flags = job.getTcpFlags();

        if ((flags & TcpFlags.RST) != 0) {
            buffer.release(key);
            flow.suspendHttp();
            return false;
        }
        if (flow.httpState() == Connection.HttpState.SUSPENDED) {
            if (!flow.classified()) flow.setAppType(AppType.HTTP);
            return false;
        }

        int size = job.getPayloadLength();
        if (size == 0) {
            if ((flags & TcpFlags.FIN) != 0) {
                if (flow.httpDirection() == null && buffer.hasPartial(key)
                        && !buffer.partialMatchesDirection(key, tuple)) {
                    return false;
                }
                buffer.release(key);
                if (flow.httpState() != Connection.HttpState.READY) {
                    flow.suspendHttp();
                }
            }
            return false;
        }

        byte[] data = job.getData();
        int seq = (int) IpUtils.readUint32BE(data, job.getTransportOffset() + 4);
        if ((flags & TcpFlags.SYN) != 0) seq++;
        int pos = job.getPayloadOffset();
        int end = pos + size;

        if (flow.httpDirection() == null) {
            if (flow.hasHandshakeInitiator(tuple) || tuple.getSrcPort() != 80) {
                flow.claimHttpDirection(tuple);
            } else if (buffer.hasPartial(key)) {
                if (!buffer.partialMatchesDirection(key, tuple)) {
                    return false;
                }
            } else {
                int firstLine = lineEnd(data, pos, end);
                if (firstLine >= 0) {
                    if (!isHttpRequest(data, pos, end - pos)) {
                        return false;
                    }
                    flow.claimHttpDirection(tuple);
                } else if (isHttpResponsePrefix(data, pos, end)) {
                    return false;
                }
            }
        }

        if (flow.httpSeqActive()) {
            int diff = seq - flow.httpNextSeq();
            if (diff > 0) {
                buffer.release(key);
                flow.suspendHttp();
                return false;
            }
            if (buffer.hasPartial(key)) {
                int beforePartial = buffer.partialStart(key) - seq;
                if (beforePartial >= size) {
                    return false;
                }
                if (beforePartial > 0) {
                    pos += beforePartial;
                    seq += beforePartial;
                }
            } else {
                long skip = -(long) diff;
                if (skip >= size) {
                    return false;
                }
                if (skip > 0) {
                    pos += (int) skip;
                    seq += (int) skip;
                }
            }
        }

        boolean extracted = false;
        while (pos < end && flow.httpState() != Connection.HttpState.SUSPENDED) {
            switch (flow.httpState()) {
                case READY -> {
                    if (!buffer.hasPartial(key)) {
                        int firstLine = lineEnd(data, pos, end);
                        if (firstLine >= 0 && !isHttpRequest(data, pos, end - pos)) {
                            if (!flow.classified()) flow.setAppType(AppType.HTTP);
                            flow.suspendHttp();
                            break;
                        }
                    }
                    TcpInspectionBuffer.LineResult res = buffer.readDelimited(
                            key, tuple, seq, data, pos, end, HEADER_END);
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INVALID) {
                        if (!flow.classified()) flow.setAppType(AppType.HTTP);
                        flow.suspendHttp();
                        break;
                    }
                    pos += res.consumed();
                    seq += res.consumed();
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INCOMPLETE) {
                        if ((flags & TcpFlags.FIN) != 0 || hasInvalidControlBytes(data, pos - res.consumed(), end)) {
                            buffer.release(key);
                            flow.suspendHttp();
                        }
                        if (flow.httpDirection() != null && !flow.classified()) {
                            flow.setAppType(AppType.HTTP);
                        }
                        break;
                    }
                    ParsedHeader parsed = parseHeader(res.data(), res.offset(), res.length());
                    if (parsed.framing() == Framing.INVALID) {
                        if (flow.httpDirection() == null && !isHttpRequest(res.data(), res.offset(), res.length())) {
                            return false;
                        }
                        flow.claimHttpDirection(tuple);
                        if (!flow.classified()) flow.setAppType(AppType.HTTP);
                        flow.suspendHttp();
                        break;
                    }
                    flow.claimHttpDirection(tuple);
                    if (parsed.host() != null) {
                        flow.recordPacketHost(parsed.host());
                        AppType app = AppType.sniToAppType(parsed.host());
                        tracker.classifyConnection(flow, app == AppType.HTTPS ? AppType.HTTP : app, parsed.host());
                        extracted = true;
                    } else if (!flow.classified()) {
                        flow.setAppType(AppType.HTTP);
                    }
                    if (parsed.framing() == Framing.CONTENT_LENGTH && parsed.contentLength() > 0) {
                        flow.startHttpBody(parsed.contentLength());
                    } else if (parsed.framing() == Framing.CHUNKED) {
                        flow.startHttpChunked();
                    }
                }
                case BODY -> {
                    long consume = Math.min(end - pos, flow.httpRemaining());
                    pos += (int) consume;
                    seq += (int) consume;
                    flow.consumeHttpBody(consume);
                }
                case CHUNK_DATA -> {
                    long consume = Math.min(end - pos, flow.httpRemaining());
                    pos += (int) consume;
                    seq += (int) consume;
                    flow.consumeHttpChunkData(consume);
                }
                case CHUNK_CRLF -> {
                    byte expected = flow.httpChunkCrlfPos() == 0 ? (byte) '\r' : (byte) '\n';
                    if (data[pos] != expected) {
                        buffer.release(key);
                        flow.suspendHttp();
                        break;
                    }
                    pos++;
                    seq++;
                    flow.advanceHttpChunkCrlf();
                }
                case CHUNK_SIZE -> {
                    TcpInspectionBuffer.LineResult res = buffer.readDelimited(
                            key, tuple, seq, data, pos, end, CRLF);
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INVALID) {
                        flow.suspendHttp();
                        break;
                    }
                    pos += res.consumed();
                    seq += res.consumed();
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INCOMPLETE) {
                        if ((flags & TcpFlags.FIN) != 0) {
                            buffer.release(key);
                            flow.suspendHttp();
                        }
                        break;
                    }
                    long chunkSize = parseChunkSize(res.data(), res.offset(), res.length() - 2);
                    if (chunkSize < 0) {
                        flow.suspendHttp();
                        break;
                    }
                    if (chunkSize == 0) {
                        flow.startHttpTrailers();
                    } else {
                        flow.startHttpChunkData(chunkSize);
                    }
                }
                case CHUNK_TRAILERS -> {
                    TcpInspectionBuffer.LineResult res = buffer.readDelimited(
                            key, tuple, seq, data, pos, end, CRLF);
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INVALID) {
                        flow.suspendHttp();
                        break;
                    }
                    pos += res.consumed();
                    seq += res.consumed();
                    if (res.status() == TcpInspectionBuffer.PartialStatus.INCOMPLETE) {
                        if ((flags & TcpFlags.FIN) != 0) {
                            buffer.release(key);
                            flow.suspendHttp();
                        }
                        break;
                    }
                    int lineLen = res.length() - 2;
                    if (lineLen == 0) {
                        flow.finishHttpChunked();
                    } else if (!isValidHeaderLine(res.data(), res.offset(), lineLen)) {
                        flow.suspendHttp();
                    }
                }
                case SUSPENDED -> {
                    pos = end;
                }
            }
        }

        if (flow.httpState() != Connection.HttpState.SUSPENDED) {
            if ((flags & TcpFlags.FIN) != 0 && flow.httpState() != Connection.HttpState.READY) {
                buffer.release(key);
                flow.suspendHttp();
            } else if (flow.httpDirection() != null) {
                flow.updateHttpNextSeq(seq);
            }
        }
        return extracted;
    }
}
