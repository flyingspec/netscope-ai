package com.packetanalyzer.dpi;

import java.util.ArrayList;
import java.util.List;

/**
 * Manages a pool of {@link LoadBalancer} threads and assigns each incoming packet
 * to a load balancer via 5-tuple hashing.
 */
public class LbManager {

    public record AggregatedStats(long totalReceived, long totalDispatched) {}

    private final List<LoadBalancer> lbs;
    private final int fpsPerLb;

    public LbManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        this(numLbs, fpsPerLb, fpQueues, 10_000);
    }

    public LbManager(int numLbs, int fpsPerLb,
                     List<ThreadSafeQueue<PacketJob>> fpQueues, int queueCapacity) {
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
        for (LoadBalancer lb : lbs) {
            lb.start(handler);
        }
    }

    public void stopAll() {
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
