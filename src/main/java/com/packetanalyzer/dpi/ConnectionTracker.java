package com.packetanalyzer.dpi;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.function.Consumer;

/**
 * Per-Fast-Path flow table tracking active connections, classification state, and flow stats.
 */
public class ConnectionTracker {

    public static final int DEFAULT_LIMIT = 100_000;

    public record TrackerStats(
            int activeConnections,
            long totalConnectionsSeen,
            long classifiedConnections,
            long blockedConnections, long expired, long evicted, long reused
    ) {}

    private final int fpId;
    private final int maxConnections;
    private final LinkedHashMap<FiveTuple, Connection> connections = new LinkedHashMap<>();
    // Both indexes follow packet order at a monotonic capture-time watermark.
    private final LinkedHashSet<FiveTuple> tcp = new LinkedHashSet<>();
    private final LinkedHashSet<FiveTuple> udp = new LinkedHashSet<>();
    private final TcpInspectionBuffer inspection = new TcpInspectionBuffer();
    private Instant watermark = Instant.EPOCH;
    private long expired;
    private long evicted;
    private long reused;

    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, DEFAULT_LIMIT);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        if (maxConnections < 1) throw new IllegalArgumentException("Positive flow capacity required");
        this.maxConnections = maxConnections;
    }

    public int getFpId() {
        return fpId;
    }

    public Connection getOrCreateConnection(FiveTuple tuple) {
        return getOrCreateConnection(tuple, tuple.conversationKey());
    }

    synchronized Connection getOrCreateConnection(FiveTuple tuple, FiveTuple key) {
        Connection existing = connections.get(key);
        if (existing != null) {
            return existing;
        }
        if (connections.size() >= maxConnections) {
            remove(connections.firstEntry().getKey());
            evicted++;
        }
        Connection conn = new Connection(tuple);
        conn.setFirstSeen(watermark);
        conn.setLastSeen(watermark);
        connections.put(key, conn);
        index(key).add(key);
        totalSeen++;
        return conn;
    }

    public synchronized Connection observe(PacketJob job) {
        advanceCaptureTime(job.getCaptureMicros());
        FiveTuple key = job.getFlowKey();
        Connection conn = connections.get(key);
        if (conn != null && key.getProtocol() == 6 && conn.startsNewGeneration(job.getTcpFlags())) {
            remove(key);
            reused++;
        }
        conn = getOrCreateConnection(job.getTuple(), key);
        boolean forward = conn.getTuple().equals(job.getTuple());
        updateConnection(conn, job.getData().length, forward);
        if (key.getProtocol() == 6) conn.observeTcp(job.getTcpFlags(), forward);
        return conn;
    }

    synchronized PacketJob inspectionPayload(PacketJob packet) {
        return inspection.inspect(packet);
    }

    synchronized TcpInspectionBuffer inspectionBuffer() {
        return inspection;
    }

    public synchronized Connection getConnection(FiveTuple tuple) {
        return connections.get(tuple.conversationKey());
    }

    public synchronized void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn == null) return;
        FiveTuple key = conn.getTuple().conversationKey();
        if (connections.get(key) != conn) return;
        connections.putLast(key, conn);
        index(key).addLast(key);
        conn.setLastSeen(watermark);
        conn.recordPacket(isOutbound, packetSize);
    }

    public synchronized void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;
        if (!conn.classified()) {
            conn.markClassified();
            classifiedCount++;
        }
        conn.setAppType(app);
        conn.setSni(sni);
    }

    public synchronized void blockConnection(Connection conn) {
        if (conn == null) return;
        inspection.release(conn.getTuple().conversationKey());
        conn.setAction(PacketAction.DROP);
        recordBlockedPacket(conn);
    }

    public synchronized void recordBlockedPacket(Connection conn) {
        if (conn.markBlockedPacket()) {
            blockedCount++;
        }
    }

    public synchronized void closeConnection(FiveTuple tuple) {
        Connection conn = getConnection(tuple);
        if (conn != null) {
            conn.close();
        }
    }

    public synchronized int cleanupStale(Duration timeout) {
        return expire(tcp, timeout) + expire(udp, timeout);
    }

    public synchronized void finishCapture(long micros) {
        advanceCaptureTime(micros);
        inspection.clear();
    }

    public synchronized void advanceCaptureTime(long micros) {
        Instant now = Instant.ofEpochSecond(micros / 1_000_000, micros % 1_000_000 * 1000);
        if (!now.isAfter(watermark)) return;
        watermark = now;
        expire(tcp, Duration.ofSeconds(300));
        expire(udp, Duration.ofSeconds(60));
    }

    private LinkedHashSet<FiveTuple> index(FiveTuple key) {
        return key.getProtocol() == 6 ? tcp : udp;
    }

    private void remove(FiveTuple key) {
        inspection.release(key);
        connections.remove(key);
        index(key).remove(key);
    }

    private int expire(LinkedHashSet<FiveTuple> keys, Duration timeout) {
        Instant cutoff = watermark.minus(timeout);
        int count = 0;
        while (!keys.isEmpty()) {
            FiveTuple key = keys.getFirst();
            if (connections.get(key).getLastSeen().isAfter(cutoff)) break;
            remove(key);
            count++;
        }
        expired += count;
        return count;
    }

    public synchronized List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public synchronized int getActiveCount() {
        return connections.size();
    }

    public synchronized TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount, expired, evicted, reused);
    }

    public synchronized void clear() {
        inspection.clear();
        connections.clear();
        tcp.clear();
        udp.clear();
        watermark = Instant.EPOCH;
    }

    public synchronized void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

}
