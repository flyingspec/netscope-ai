package com.packetanalyzer.dpi;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Manages a pool of {@link FastPathProcessor} worker threads and aggregates their reports.
 */
public class FpManager {

    public record AggregatedStats(
            long totalProcessed,
            long totalForwardDecisions,
            long totalDropDecisions,
            long totalConnections
    ) {
        /** @deprecated Use totalForwardDecisions(). */
        @Deprecated public long totalForwarded() { return totalForwardDecisions; }
        /** @deprecated Use totalDropDecisions(). */
        @Deprecated public long totalDropped() { return totalDropDecisions; }
    }

    private boolean lifecycleConsumed;
    private final List<FastPathProcessor> fps;

    public FpManager(int numFps, RuleManager ruleManager,
                     FastPathProcessor.PacketOutputCallback outputCallback) {
        this(numFps, ruleManager, outputCallback, 10_000);
    }

    public FpManager(int numFps, RuleManager ruleManager,
                     FastPathProcessor.PacketOutputCallback outputCallback, int queueCapacity) {
        this(numFps, ruleManager, outputCallback, queueCapacity, ConnectionTracker.DEFAULT_LIMIT);
    }

    public FpManager(int numFps, RuleManager ruleManager,
                     FastPathProcessor.PacketOutputCallback outputCallback, int queueCapacity, int flowLimit) {
        if (numFps < 1 || queueCapacity < 1 || flowLimit < 1) {
            throw new IllegalArgumentException("Fast path count, queue capacity, and flow limit must be positive");
        }
        this.fps = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback, queueCapacity, flowLimit));
        }
        System.out.println("[FPManager] Created " + numFps + " fast path processors");
    }

    public void startAll() { startAll(null); }

    void startAll(Thread.UncaughtExceptionHandler handler) {
        startAll(handler, Thread::start);
    }

    synchronized void startAll(Thread.UncaughtExceptionHandler handler, Consumer<Thread> starter) {
        if (lifecycleConsumed) throw new IllegalStateException("FpManager can only be started once");
        lifecycleConsumed = true;
        try {
            for (FastPathProcessor fp : fps) {
                fp.start(handler, starter);
            }
        } catch (Throwable failure) {
            stopAll();
            throw failure;
        }
    }

    public synchronized void stopAll() {
        lifecycleConsumed = true;
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    public List<ThreadSafeQueue<PacketJob>> getQueues() {
        List<ThreadSafeQueue<PacketJob>> queues = new ArrayList<>(fps.size());
        for (FastPathProcessor fp : fps) {
            queues.add(fp.getInputQueue());
        }
        return queues;
    }

    public int getNumFPs() {
        return fps.size();
    }

    public boolean allQueuesEmpty() {
        for (FastPathProcessor fp : fps) {
            if (!fp.getInputQueue().empty()) {
                return false;
            }
        }
        return true;
    }

    public AggregatedStats getAggregatedStats() {
        long processed = 0;
        long forwarded = 0;
        long dropped = 0;
        long connections = 0;

        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats stats = fp.getStats();
            processed += stats.packetsProcessed();
            forwarded += stats.forwardDecisions();
            dropped += stats.dropDecisions();
            connections += stats.connectionsTracked();
        }
        return new AggregatedStats(processed, forwarded, dropped, connections);
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        Map<String, Long> domainCounts = new HashMap<>();
        long[] totals = new long[2]; // [0]=classified, [1]=unknown

        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(conn -> {
                appCounts.merge(conn.getAppType(), 1L, Long::sum);
                if (conn.getAppType() == AppType.UNKNOWN) {
                    totals[1]++;
                } else {
                    totals[0]++;
                }
                if (!conn.getSni().isEmpty()) {
                    domainCounts.merge(conn.getSni(), 1L, Long::sum);
                }
            });
        }

        long totalClassified = totals[0];
        long totalUnknown = totals[1];
        long total = totalClassified + totalUnknown;
        double classifiedPct = total > 0 ? (100.0 * totalClassified / total) : 0.0;
        double unknownPct = total > 0 ? (100.0 * totalUnknown / total) : 0.0;

        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                 APPLICATION CLASSIFICATION REPORT            ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append(String.format("║ Total Connections:    %10d                             ║%n", total));
        sb.append(String.format("║ Classified:           %10d (%5.1f%%)                   ║%n",
                totalClassified, classifiedPct));
        sb.append(String.format("║ Unidentified:         %10d (%5.1f%%)                   ║%n",
                totalUnknown, unknownPct));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║                    APPLICATION DISTRIBUTION                  ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appCounts.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, barLen));
            sb.append(String.format("║ %-15s%8d %5.1f%% %-20s         ║%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, bar));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }
}
