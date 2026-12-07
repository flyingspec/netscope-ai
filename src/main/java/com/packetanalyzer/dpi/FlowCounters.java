package com.packetanalyzer.dpi;

/** Out is the first observed packet direction. In is its reverse. Bytes are captured frame lengths. */
public class FlowCounters {
    private final FiveTuple tuple;
    private long packetsIn = 0;
    private long packetsOut = 0;
    private long bytesIn = 0;
    private long bytesOut = 0;

    public FlowCounters(FiveTuple firstTuple) {
        this.tuple = firstTuple;
    }

    public FiveTuple getTuple() { return tuple; }

    public void recordPacket(FiveTuple packet, long capturedBytes) {
        recordPacket(tuple.equals(packet), capturedBytes);
    }

    void recordPacket(boolean outbound, long capturedBytes) {
        if (outbound) {
            packetsOut++;
            bytesOut += capturedBytes;
        } else {
            packetsIn++;
            bytesIn += capturedBytes;
        }
    }

    public String report(int worker) {
        return "Flow on FP" + worker + ": " + tuple + " forward=" + packetsOut + "/" + bytesOut
                + " reverse=" + packetsIn + "/" + bytesIn + " (packets/captured bytes)";
    }

    public long getPacketsIn() { return packetsIn; }
    public void incrementPacketsIn() { this.packetsIn++; }

    public long getPacketsOut() { return packetsOut; }
    public void incrementPacketsOut() { this.packetsOut++; }

    public long getBytesIn() { return bytesIn; }
    public void addBytesIn(long bytes) { this.bytesIn += bytes; }

    public long getBytesOut() { return bytesOut; }
    public void addBytesOut(long bytes) { this.bytesOut += bytes; }
}
