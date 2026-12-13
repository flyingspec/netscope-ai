package com.packetanalyzer.parser;

/**
 * Human-readable and structured representation of a parsed network packet.
 */
public class ParsedPacket {
    private long timestampSec;
    private long timestampUsec;

    // Ethernet layer
    private String srcMac = "";
    private String destMac = "";
    private int etherType;

    // IP layer
    private boolean hasIp;
    private int ipVersion;
    private String srcIp = "";
    private String destIp = "";
    private int srcIpRaw;
    private int destIpRaw;
    private int protocol;
    private int ttl;
    private int icmpType = -1;
    private int icmpCode = -1;

    // Transport layer
    private boolean hasTcp;
    private boolean hasUdp;
    private int srcPort;
    private int destPort;

    // TCP-specific
    private int tcpFlags;
    private long seqNumber;
    private long ackNumber;

    // Offsets and payload
    private int ipHeaderOffset;
    private int transportHeaderOffset;
    private int payloadOffset;
    private int payloadLength;
    private byte[] rawData;

    public long getTimestampSec() { return timestampSec; }
    public void setTimestampSec(long timestampSec) { this.timestampSec = timestampSec; }

    public long getTimestampUsec() { return timestampUsec; }
    public void setTimestampUsec(long timestampUsec) { this.timestampUsec = timestampUsec; }

    public String getSrcMac() { return srcMac; }
    public void setSrcMac(String srcMac) { this.srcMac = srcMac; }

    public String getDestMac() { return destMac; }
    public void setDestMac(String destMac) { this.destMac = destMac; }

    public int getEtherType() { return etherType; }
    public void setEtherType(int etherType) { this.etherType = etherType; }

    public boolean isHasIp() { return hasIp; }
    public void setHasIp(boolean hasIp) { this.hasIp = hasIp; }

    public int getIpVersion() { return ipVersion; }
    public void setIpVersion(int ipVersion) { this.ipVersion = ipVersion; }

    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }

    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }

    public int getSrcIpRaw() { return srcIpRaw; }
    public void setSrcIpRaw(int srcIpRaw) { this.srcIpRaw = srcIpRaw; }

    public int getDestIpRaw() { return destIpRaw; }
    public void setDestIpRaw(int destIpRaw) { this.destIpRaw = destIpRaw; }

    public int getProtocol() { return protocol; }
    public void setProtocol(int protocol) { this.protocol = protocol; }

    public int getIcmpType() { return icmpType; }
    public void setIcmpType(int icmpType) { this.icmpType = icmpType; }
    public int getIcmpCode() { return icmpCode; }
    public void setIcmpCode(int icmpCode) { this.icmpCode = icmpCode; }

    public int getTtl() { return ttl; }
    public void setTtl(int ttl) { this.ttl = ttl; }

    public boolean isHasTcp() { return hasTcp; }
    public void setHasTcp(boolean hasTcp) { this.hasTcp = hasTcp; }

    public boolean isHasUdp() { return hasUdp; }
    public void setHasUdp(boolean hasUdp) { this.hasUdp = hasUdp; }

    public int getSrcPort() { return srcPort; }
    public void setSrcPort(int srcPort) { this.srcPort = srcPort; }

    public int getDestPort() { return destPort; }
    public void setDestPort(int destPort) { this.destPort = destPort; }

    public int getTcpFlags() { return tcpFlags; }
    public void setTcpFlags(int tcpFlags) { this.tcpFlags = tcpFlags; }

    public long getSeqNumber() { return seqNumber; }
    public void setSeqNumber(long seqNumber) { this.seqNumber = seqNumber; }

    public long getAckNumber() { return ackNumber; }
    public void setAckNumber(long ackNumber) { this.ackNumber = ackNumber; }

    public int getIpHeaderOffset() { return ipHeaderOffset; }
    public void setIpHeaderOffset(int ipHeaderOffset) { this.ipHeaderOffset = ipHeaderOffset; }

    public int getTransportHeaderOffset() { return transportHeaderOffset; }
    public void setTransportHeaderOffset(int transportHeaderOffset) { this.transportHeaderOffset = transportHeaderOffset; }

    public int getPayloadOffset() { return payloadOffset; }
    public void setPayloadOffset(int payloadOffset) { this.payloadOffset = payloadOffset; }

    public int getPayloadLength() { return payloadLength; }
    public void setPayloadLength(int payloadLength) { this.payloadLength = payloadLength; }

    public byte[] getRawData() { return rawData; }
    public void setRawData(byte[] rawData) { this.rawData = rawData; }
}
