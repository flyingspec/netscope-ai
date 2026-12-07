package com.packetanalyzer.pcap;

/**
 * PCAP Packet Header (16 bytes) preceding each packet in a .pcap file.
 */
public class PcapPacketHeader {
    public static final int SIZE = 16;

    private long tsSec;
    private long tsUsec;
    private long inclLen;
    private long origLen;

    public PcapPacketHeader() {}

    public PcapPacketHeader(long tsSec, long tsUsec, long inclLen, long origLen) {
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
        this.inclLen = inclLen;
        this.origLen = origLen;
    }

    public long getTsSec() { return tsSec; }
    public void setTsSec(long tsSec) { this.tsSec = tsSec; }

    public long getTsUsec() { return tsUsec; }
    public void setTsUsec(long tsUsec) { this.tsUsec = tsUsec; }

    public long getInclLen() { return inclLen; }
    public void setInclLen(long inclLen) { this.inclLen = inclLen; }

    public long getOrigLen() { return origLen; }
    public void setOrigLen(long origLen) { this.origLen = origLen; }
}
