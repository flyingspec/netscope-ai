package com.packetanalyzer.dpi;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Per-Fast-Path flow table tracking active connections, classification state, and flow stats.
 */
public class ConnectionTracker {

    public record TrackerStats(
            int activeConnections,
            long totalConnectionsSeen,
            long classifiedConnections,
            long blockedConnections
    ) {}

    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, Connection> connections = new HashMap<>();

    private long totalSeen = 0;
    private long classifiedCount = 0;
    private long blockedCount = 0;

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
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
            evictOldest();
        }
        Connection conn = new Connection(tuple);
        connections.put(key, conn);
        totalSeen++;
        return conn;
    }

    public synchronized Connection observe(PacketJob job) {
        FiveTuple key = job.getFlowKey();
        Connection conn = connections.get(key);
        if (conn != null && key.getProtocol() == 6 && conn.startsNewGeneration(job.getTcpFlags())) {
            connections.remove(key);
        }
        conn = getOrCreateConnection(job.getTuple(), key);
        boolean forward = conn.getTuple().equals(job.getTuple());
        updateConnection(conn, job.getData().length, forward);
        if (key.getProtocol() == 6) conn.observeTcp(job.getTcpFlags(), forward);
        return conn;
    }

    public synchronized Connection getConnection(FiveTuple tuple) {
        return connections.get(tuple.conversationKey());
    }

    public synchronized void updateConnection(Connection conn, long packetSize, boolean isOutbound) {
        if (conn == null) return;
        conn.setLastSeen(Instant.now());
        conn.recordPacket(isOutbound, packetSize);
    }

    public synchronized void classifyConnection(Connection conn, AppType app, String sni) {
        if (conn == null) return;
        if (!conn.classified()) {
            conn.setAppType(app);
            conn.setSni(sni);
            conn.markClassified();
            classifiedCount++;
        }
    }

    public synchronized void blockConnection(Connection conn) {
        if (conn == null) return;
        conn.setAction(PacketAction.DROP);
        recordBlockedPacket(conn);
    }

    synchronized void recordBlockedPacket(Connection conn) {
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
        Instant now = Instant.now();
        int removed = 0;
        Iterator<Map.Entry<FiveTuple, Connection>> it = connections.entrySet().iterator();
        while (it.hasNext()) {
            Connection conn = it.next().getValue();
            Duration age = Duration.between(conn.getLastSeen(), now);
            if (age.compareTo(timeout) > 0 || conn.getState() == ConnectionState.CLOSED) {
                it.remove();
                removed++;
            }
        }
        return removed;
    }

    public synchronized List<Connection> getAllConnections() {
        return new ArrayList<>(connections.values());
    }

    public synchronized int getActiveCount() {
        return connections.size();
    }

    public synchronized TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }

    public synchronized void clear() {
        connections.clear();
    }

    public synchronized void forEach(Consumer<Connection> callback) {
        for (Connection conn : connections.values()) {
            callback.accept(conn);
        }
    }

    private void evictOldest() {
        if (connections.isEmpty()) return;
        FiveTuple oldestKey = null;
        Instant oldestTime = null;
        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            Instant seen = entry.getValue().getLastSeen();
            if (oldestTime == null || seen.isBefore(oldestTime)) {
                oldestTime = seen;
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}
