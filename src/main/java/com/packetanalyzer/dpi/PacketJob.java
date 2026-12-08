package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.RawPacket;

/**
 * Self-contained packet job passed between Reader, Load Balancers, Fast Paths, and Output Writer.
 */
public class PacketJob {
    private final long packetId;
    private final FiveTuple tuple;
    private final FiveTuple flowKey;
    private final byte[] data;
    private final int ethOffset;
    private final int ipOffset;
    private final int transportOffset;
    private final int payloadOffset;
    private final int payloadLength;
    private final int tcpFlags;
    private long captureMicros;
    private long originalLength;
    private final long tsSec;
    private final long tsUsec;

    public PacketJob(long packetId, FiveTuple tuple, byte[] data,
                     int ethOffset, int ipOffset, int transportOffset,
                     int payloadOffset, int payloadLength, int tcpFlags,
                     long tsSec, long tsUsec) {
        this.packetId = packetId;
        this.tuple = tuple;
        this.flowKey = tuple.conversationKey();
        this.data = data;
        this.originalLength = data.length;
        this.ethOffset = ethOffset;
        this.ipOffset = ipOffset;
        this.transportOffset = transportOffset;
        this.payloadOffset = payloadOffset;
        this.payloadLength = payloadLength;
        this.tcpFlags = tcpFlags;
        this.captureMicros = tsSec * 1_000_000L + tsUsec;
        this.tsSec = tsSec;
        this.tsUsec = tsUsec;
    }

    PacketJob inspectionView(byte[] payload, int length) {
        return new PacketJob(packetId, tuple, payload, 0, 0, 0, 0, length, tcpFlags, tsSec, tsUsec);
    }

    public long getPacketId() { return packetId; }
    public FiveTuple getTuple() { return tuple; }
    public FiveTuple getFlowKey() { return flowKey; }
    public byte[] getData() { return data; }
    public int getEthOffset() { return ethOffset; }
    public int getIpOffset() { return ipOffset; }
    public int getTransportOffset() { return transportOffset; }
    public int getPayloadOffset() { return payloadOffset; }
    public int getPayloadLength() { return payloadLength; }
    public int getTcpFlags() { return tcpFlags; }
    public long getOriginalLength() { return originalLength; }
    public long getCaptureMicros() { return captureMicros; }

    public long getTsSec() { return tsSec; }
    public long getTsUsec() { return tsUsec; }

    /**
     * Constructs a self-contained {@link PacketJob} from a raw and parsed packet.
     */
    public static PacketJob fromParsed(RawPacket raw, ParsedPacket parsed, long packetId) {
        return fromParsed(raw, parsed, packetId, raw.getHeader().getTsSec() * 1_000_000L + raw.getHeader().getTsUsec());
    }

    public static PacketJob fromParsed(RawPacket raw, ParsedPacket parsed, long packetId, long captureMicros) {
        FiveTuple tuple = new FiveTuple(
                parsed.getSrcIpRaw(),
                parsed.getDestIpRaw(),
                parsed.getSrcPort(),
                parsed.getDestPort(),
                parsed.getProtocol()
        );
        PacketJob job = new PacketJob(
                packetId,
                tuple,
                raw.getData(),
                0,
                parsed.getIpHeaderOffset(),
                parsed.getTransportHeaderOffset(),
                parsed.getPayloadOffset(),
                parsed.getPayloadLength(),
                parsed.getTcpFlags(),
                raw.getHeader().getTsSec(),
                raw.getHeader().getTsUsec()
        );
        job.captureMicros = captureMicros;
        job.originalLength = raw.getHeader().getOrigLen();
        return job;
    }
}
