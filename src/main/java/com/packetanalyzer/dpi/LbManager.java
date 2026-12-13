package com.packetanalyzer.dpi;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Manages a pool of {@link LoadBalancer} threads and assigns each incoming packet
 * to a load balancer via 5-tuple hashing.
 */
public class LbManager {

    public record AggregatedStats(long totalReceived, long totalDispatched) {}

    private boolean lifecycleConsumed;
    private final List<LoadBalancer> lbs;
    private final int fpsPerLb;

    public LbManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this(numLbs, fpsPerLb, fpQueues, 10_000);
    }

    public LbManager(int numLbs, int fpsPerLb,
                     List<ThreadSafeQueue<PacketJob>> fpQueues, int queueCapacity) {
        if (numLbs < 1 || fpsPerLb < 1 || queueCapacity < 1) {
            throw new IllegalArgumentException("Load balancer, fast path, and queue counts must be positive");
        }
        long totalFps = (long) numLbs * fpsPerLb;
        if (totalFps > Integer.MAX_VALUE || fpQueues == null || fpQueues.size() != totalFps) {
            throw new IllegalArgumentException("Fast path queues do not match worker topology");
        }
        this.fpsPerLb = fpsPerLb;
        this.lbs = new ArrayList<>(numLbs);
        for (int lbId = 0; lbId < numLbs; lbId++) {
            int fpStart = lbId * fpsPerLb;
            List<ThreadSafeQueue<PacketJob>> lbFpQueues =
                    new ArrayList<>(fpQueues.subList(fpStart, fpStart + fpsPerLb));
            lbs.add(new LoadBalancer(lbId, lbFpQueues, fpStart, queueCapacity));
        }
        System.out.println("[LBManager] Created " + numLbs + " load balancers, " + fpsPerLb + " FPs each");
    }

    public void startAll() { startAll(null); }

    void startAll(Thread.UncaughtExceptionHandler handler) {
        startAll(handler, Thread::start);
    }

    synchronized void startAll(Thread.UncaughtExceptionHandler handler, Consumer<Thread> starter) {
        if (lifecycleConsumed) throw new IllegalStateException("LbManager can only be started once");
        lifecycleConsumed = true;
        try {
            for (LoadBalancer lb : lbs) {
                lb.start(handler, starter);
            }
        } catch (Throwable failure) {
            stopAll();
            throw failure;
        }
    }

    public synchronized void stopAll() {
        lifecycleConsumed = true;
        for (LoadBalancer lb : lbs) {
            lb.stop();
        }
    }

    public LoadBalancer getLBForPacket(FiveTuple tuple) {
        int lbIndex = Math.floorMod(tuple.conversationKey().hashCode(), lbs.size());
        return lbs.get(lbIndex);
    }

    public LoadBalancer getLB(int id) {
        return lbs.get(id);
    }

    public int getNumLBs() {
        return lbs.size();
    }

    public int getFpsPerLb() {
        return fpsPerLb;
    }

    public boolean allQueuesEmpty() {
        for (LoadBalancer lb : lbs) {
            if (!lb.getInputQueue().empty()) {
                return false;
            }
        }
        return true;
    }

    public AggregatedStats getAggregatedStats() {
        long received = 0;
        long dispatched = 0;
        for (LoadBalancer lb : lbs) {
            LoadBalancer.LBStats stats = lb.getStats();
            received += stats.packetsReceived();
            dispatched += stats.packetsDispatched();
        }
        return new AggregatedStats(received, dispatched);
    }
}
