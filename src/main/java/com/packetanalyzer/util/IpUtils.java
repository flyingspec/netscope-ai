package com.packetanalyzer.util;

/**
 * Utility methods for IPv4 address and MAC address conversions.
 * IPv4 addresses are packed in network-byte-order integer representation
 * (first octet in least-significant byte bits 0..7) to preserve wire layout.
 */
public final class IpUtils {

    private IpUtils() {}

    /**
     * Parses a dotted-quad IPv4 string (e.g., "192.168.1.100") into a packed 32-bit int.
     */
    public static int parseIp(String ip) {
        if (ip == null || ip.isEmpty()) {
            return 0;
        }
        int result = 0;
        int octet = 0;
        int shift = 0;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            if (c == '.') {
                result |= (octet & 0xFF) << shift;
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        result |= (octet & 0xFF) << shift;
        return result;
    }

    /**
     * Parses a strict dotted-quad IPv4 string into a packed 32-bit int.
     *
     * @throws IllegalArgumentException if {@code ip} is not four 0-255 decimal octets
     */
    public static int parseStrictIp(String ip) {
        if (ip == null || ip.isEmpty()) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
        }
        String[] octets = ip.split("\\.", -1);
        if (octets.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
        }
        int result = 0;
        for (int i = 0; i < 4; i++) {
            String octet = octets[i];
            if (octet.isEmpty() || octet.length() > 3 || (octet.length() > 1 && octet.charAt(0) == '0')) {
                throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
            }
            int value = 0;
            for (int j = 0; j < octet.length(); j++) {
                char c = octet.charAt(j);
                if (c < '0' || c > '9') {
                    throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
                }
                value = value * 10 + (c - '0');
            }
            if (value > 255) {
                throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
            }
            result |= value << (i * 8);
        }
        return result;
    }

    /**
     * Reads 4 bytes from a byte array at the given offset into a packed 32-bit IPv4 int.
     */
    public static int readIpBytes(byte[] data, int offset) {
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8)
                | ((data[offset + 2] & 0xFF) << 16)
                | ((data[offset + 3] & 0xFF) << 24);
    }

    /**
     * Formats a packed 32-bit IPv4 int into a dotted-quad string.
     */
    public static String ipToString(int ip) {
        return (ip & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 24) & 0xFF);
    }

    /**
     * Formats a 6-byte MAC address starting at offset into colon-separated lowercase hex.
     */
    public static String macToString(byte[] data, int offset) {
        StringBuilder sb = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) {
                sb.append(':');
            }
            int b = data[offset + i] & 0xFF;
            if (b < 0x10) {
                sb.append('0');
            }
            sb.append(Integer.toHexString(b));
        }
        return sb.toString();
    }

    /**
     * Reads an unsigned 16-bit big-endian integer from data[offset..offset+1].
     */
    public static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    /**
     * Reads an unsigned 24-bit big-endian integer from data[offset..offset+2].
     */
    public static int readUint24BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 16)
                | ((data[offset + 1] & 0xFF) << 8)
                | (data[offset + 2] & 0xFF);
    }

    /**
     * Reads an unsigned 32-bit big-endian integer as a long from data[offset..offset+3].
     */
    public static long readUint32BE(byte[] data, int offset) {
        return ((data[offset] & 0xFFL) << 24)
                | ((data[offset + 1] & 0xFFL) << 16)
                | ((data[offset + 2] & 0xFFL) << 8)
                | (data[offset + 3] & 0xFFL);
    }
}
