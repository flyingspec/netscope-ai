package com.packetanalyzer.pcap;

/**
 * Represents a single raw captured packet from a PCAP file.
 */
public class RawPacket {
    private PcapPacketHeader header;
    private byte[] data;

    public RawPacket() {
        this.header = new PcapPacketHeader();
        this.data = new byte[0];
    }

    public RawPacket(PcapPacketHeader header, byte[] data) {
        this.header = header;
        this.data = data;
    }

    public PcapPacketHeader getHeader() { return header; }
    public void setHeader(PcapPacketHeader header) { this.header = header; }

    public byte[] getData() { return data; }
    public void setData(byte[] data) { this.data = data; }
}
