package com.packetanalyzer.dpi;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Load Balancer thread: receives packets from the reader and routes each flow
 * consistently via 5-tuple hash to one of its assigned Fast Path queues.
 */
public class LoadBalancer {

    public record LBStats(
            long packetsReceived,
            long packetsDispatched,
            long[] perFpPackets
    ) {}

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;

    private final AtomicLong packetsReceived = new AtomicLong(0);
    private final AtomicLong packetsDispatched = new AtomicLong(0);
    private final long[] perFpCounts;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this(lbId, fpQueues, fpStartId, 10_000);
    }

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues,
                        int fpStartId, int queueCapacity) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.numFps = fpQueues.size();
        this.inputQueue = new ThreadSafeQueue<>(queueCapacity);
        this.fpQueues = fpQueues;
        this.perFpCounts = new long[numFps];
    }

    public void start() { start(null); }

    void start(Thread.UncaughtExceptionHandler failureHandler) {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        thread = new Thread(this::run, "DPI-LB-" + lbId);
        thread.setUncaughtExceptionHandler(failureHandler);
        thread.start();
        System.out.println("[LB" + lbId + "] Started (serving FP" + fpStartId
                + "-FP" + (fpStartId + numFps - 1) + ")");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        inputQueue.shutdown();
        if (thread != null) {
            OrderedOutput.join(thread);
        }
        System.out.println("[LB" + lbId + "] Stopped");
    }

    private void run() {
        while (running.get() || !inputQueue.empty()) {
            if (Thread.currentThread().isInterrupted()) throw new IllegalStateException("Worker interrupted");
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                continue;
            }
            PacketJob job = jobOpt.get();
            packetsReceived.incrementAndGet();

            int fpIndex = selectFP(job.getFlowKey());
            fpQueues.get(fpIndex).push(job);

            packetsDispatched.incrementAndGet();
            perFpCounts[fpIndex]++;
        }
    }

    private int selectFP(FiveTuple tuple) {
        int mixed = Integer.rotateRight(tuple.hashCode(), 16);
        return Math.floorMod(mixed, numFps);
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public LBStats getStats() {
        return new LBStats(packetsReceived.get(), packetsDispatched.get(), perFpCounts.clone());
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }
}
