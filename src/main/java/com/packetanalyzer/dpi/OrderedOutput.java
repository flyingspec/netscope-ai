package com.packetanalyzer.dpi;

import com.packetanalyzer.pcap.PcapWriter;
import java.util.HashMap;
import java.util.Map;

/** Admission bounds the entire interval between reader dispatch and ordered retirement. */
public final class OrderedOutput implements Thread.UncaughtExceptionHandler {
    private record Decision(PacketJob job, PacketAction action) {}
    private final Map<Long, Decision> pending = new HashMap<>();
    private final int capacity;
    private final DpiStats stats;
    private long admitted;
    private long retired;
    private Throwable failure;
    private PcapWriter writer;

    public OrderedOutput(int capacity, DpiStats stats) {
        if (capacity < 1) throw new IllegalArgumentException("Positive output window required");
        this.capacity = capacity;
        this.stats = stats;
    }

    public void open(PcapWriter writer) { this.writer = writer; }

    public synchronized boolean admit() {
        try {
            while (failure == null && admitted - retired == capacity) wait();
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail(e);
        }
        if (failure != null) {
            stats.erroredPackets.incrementAndGet(); // Parsed before waiting for admission.
            return false;
        }
        admitted++;
        return true;
    }

    public synchronized void complete(PacketJob job, PacketAction action) {
        if (failure != null) return;
        long id = job.getPacketId();
        if (id < retired || id >= admitted || pending.put(id, new Decision(job, action)) != null) {
            throw new IllegalStateException("Unexpected decision for packet " + id);
        }
        Decision decision;
        while ((decision = pending.remove(retired)) != null) {
            PacketJob packet = decision.job();
            if (decision.action() == PacketAction.DROP) {
                stats.droppedPackets.incrementAndGet();
            } else if (writer.writePacket(packet.getTsSec(), packet.getTsUsec(), packet.getData(), packet.getOriginalLength())) {
                stats.writerAcceptedRecords.incrementAndGet();
            } else {
                fail(new IllegalStateException("Filtered capture write failed"));
                break;
            }
            retired++;
        }
        notifyAll();
    }

    public synchronized void fail(Throwable cause) {
        if (failure == null) {
            failure = cause;
            System.err.println("Offline pipeline failed: " + cause);
        }
        notifyAll();
    }

    @Override public void uncaughtException(Thread thread, Throwable cause) { fail(cause); }

    /** Called after every producer has joined. Account for each unfinished admitted record once. */
    public synchronized boolean finish() {
        if (retired != admitted) {
            fail(new IllegalStateException("Missing decisions after shutdown"));
            stats.erroredPackets.addAndGet(admitted - retired);
            retired = admitted;
        }
        pending.clear();
        return failure == null;
    }

    public static void join(Thread thread) {
        boolean interrupted = false;
        for (;;) {
            try {
                thread.join();
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) Thread.currentThread().interrupt();
    }
}
