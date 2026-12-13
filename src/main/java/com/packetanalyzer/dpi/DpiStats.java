package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.RawPacket;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe global counters for DPI engine packet processing.
 */
public class DpiStats {
    public final AtomicLong totalPackets = new AtomicLong(0);
    public final AtomicLong parsedPackets = new AtomicLong();
    public final AtomicLong skippedPackets = new AtomicLong();
    public final AtomicLong erroredPackets = new AtomicLong();
    public final AtomicLong recordReadErrors = new AtomicLong();
    public final AtomicLong totalBytes = new AtomicLong(0);
    public final AtomicLong writerAcceptedRecords = new AtomicLong();
    /** @deprecated Use writerAcceptedRecords. Both fields reference the same counter. */
    @Deprecated public final AtomicLong forwardedPackets = writerAcceptedRecords;
    private volatile long publishedRecords;

    public long getPublishedRecords() { return publishedRecords; }

    /** Record the result only after FilteredCapture has returned from final publication. */
    public void recordPublication(boolean published) {
        publishedRecords = published ? writerAcceptedRecords.get() : 0;
    }
    public final AtomicLong droppedPackets = new AtomicLong(0);
    public final AtomicLong tcpPackets = new AtomicLong(0);
    public final AtomicLong udpPackets = new AtomicLong(0);
    public final AtomicLong otherPackets = new AtomicLong(0);
    public final AtomicLong activeConnections = new AtomicLong(0);

    private long captureMicros;
    private long expired, evicted, reused;

    public void addRetention(ConnectionTracker.TrackerStats tracker) {
        expired += tracker.expired();
        evicted += tracker.evicted();
        reused += tracker.reused();
    }

    public long getCaptureMicros() { return captureMicros; }

    /** Account for a complete record before deciding if it can enter the DPI workers. */
    public ParsedPacket parseForFiltering(RawPacket raw, boolean ethernet) {
        captureMicros = Math.max(captureMicros, raw.getHeader().getTsSec() * 1_000_000L + raw.getHeader().getTsUsec());
        totalPackets.incrementAndGet();
        totalBytes.addAndGet(raw.getData().length);
        if (!ethernet) {
            skippedPackets.incrementAndGet();
            return null;
        }
        ParsedPacket packet = PacketParser.parse(raw);
        if (packet == null) {
            erroredPackets.incrementAndGet();
            return null;
        }
        parsedPackets.incrementAndGet();
        if (packet.isHasTcp()) {
            tcpPackets.incrementAndGet();
        } else if (packet.isHasUdp()) {
            udpPackets.incrementAndGet();
        } else {
            otherPackets.incrementAndGet();
            skippedPackets.incrementAndGet();
            return null;
        }
        return packet;
    }

    /** Verify the final counters after all workers have joined. */
    public boolean allRecordsAccountedFor() {
        long outcomes = writerAcceptedRecords.get() + droppedPackets.get() + skippedPackets.get() + erroredPackets.get();
        if (outcomes != totalPackets.get()) {
            System.err.println("Packet accounting mismatch: " + totalPackets.get() + " read, " + outcomes + " outcomes");
            return false;
        }
        return recordReadErrors.get() == 0;
    }

    public String inputReport() {
        return "  Expired flows: " + expired + "\n  Evicted flows: " + evicted + "\n  Reused flows: " + reused + "\n"
                + "  Read: " + totalPackets.get() + "\n"
                + "  Parsed: " + parsedPackets.get() + "\n"
                + "  Skipped: " + skippedPackets.get() + "\n"
                + "  Errored: " + erroredPackets.get() + "\n"
                + "  Record read errors: " + recordReadErrors.get() + "\n";
    }
}
