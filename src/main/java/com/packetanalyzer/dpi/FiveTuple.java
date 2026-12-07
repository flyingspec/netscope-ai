package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

/**
 * Uniquely identifies a network connection/flow by its 5-tuple.
 */
public final class FiveTuple {
    private final int srcIp;
    private final int dstIp;
    private final int srcPort;
    private final int dstPort;
    private final int protocol;

    public FiveTuple(int srcIp, int dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort & 0xFFFF;
        this.dstPort = dstPort & 0xFFFF;
        this.protocol = protocol & 0xFF;
    }

    public int getSrcIp() { return srcIp; }
    public int getDstIp() { return dstIp; }
    public int getSrcPort() { return srcPort; }
    public int getDstPort() { return dstPort; }
    public int getProtocol() { return protocol; }

    /**
     * Returns the reverse 5-tuple for bidirectional flow matching.
     */
    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    /** Key shared by both directions, ordered by unsigned packed IPv4 value and then port. */
    public FiveTuple conversationKey() {
        int order = Integer.compareUnsigned(srcIp, dstIp);
        return order < 0 || (order == 0 && srcPort <= dstPort) ? this : reverse();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple other)) return false;
        return srcIp == other.srcIp
                && dstIp == other.dstIp
                && srcPort == other.srcPort
                && dstPort == other.dstPort
                && protocol == other.protocol;
    }

    @Override
    public int hashCode() {
        long h = 0;
        h ^= (srcIp & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= (dstIp & 0xFFFFFFFFL) + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= srcPort + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= dstPort + 0x9e3779b9L + (h << 6) + (h >>> 2);
        h ^= protocol + 0x9e3779b9L + (h << 6) + (h >>> 2);
        return (int) (h ^ (h >>> 32));
    }

    @Override
    public String toString() {
        String proto = switch (protocol) {
            case 6 -> "TCP";
            case 17 -> "UDP";
            default -> "?";
        };
        return IpUtils.ipToString(srcIp) + ":" + srcPort
                + " -> "
                + IpUtils.ipToString(dstIp) + ":" + dstPort
                + " (" + proto + ")";
    }
}
