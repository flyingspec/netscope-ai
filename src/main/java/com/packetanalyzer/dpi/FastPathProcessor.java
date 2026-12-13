package com.packetanalyzer.dpi;


import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Fast Path Processor thread: performs flow tracking, payload DPI (SNI/HTTP/DNS),
 * rule matching, and packet forwarding/dropping decisions.
 */
public class FastPathProcessor {

    @FunctionalInterface
    public interface PacketOutputCallback {
        void onPacketDecision(PacketJob job, PacketAction action);
    }

    public record FPStats(
            long packetsProcessed,
            long forwardDecisions,
            long dropDecisions,
            int connectionsTracked,
            long sniExtractions,
            long classificationHits
    ) {
        /** @deprecated Use forwardDecisions(). */
        @Deprecated public long packetsForwarded() { return forwardDecisions; }
        /** @deprecated Use dropDecisions(). */
        @Deprecated public long packetsDropped() { return dropDecisions; }
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong forwardDecisions = new AtomicLong(0);
    private final AtomicLong dropDecisions = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this(fpId, ruleManager, outputCallback, 10_000);
    }

    public FastPathProcessor(int fpId, RuleManager ruleManager,
                             PacketOutputCallback outputCallback, int queueCapacity) {
        this(fpId, ruleManager, outputCallback, queueCapacity, ConnectionTracker.DEFAULT_LIMIT);
    }

    public FastPathProcessor(int fpId, RuleManager ruleManager,
                             PacketOutputCallback outputCallback, int queueCapacity, int flowLimit) {
        this.fpId = fpId;
        this.inputQueue = new ThreadSafeQueue<>(queueCapacity);
        this.connTracker = new ConnectionTracker(fpId, flowLimit);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() { start(null); }

    void start(Thread.UncaughtExceptionHandler failureHandler) {
        start(failureHandler, Thread::start);
    }

    synchronized void start(Thread.UncaughtExceptionHandler failureHandler, Consumer<Thread> starter) {
        if (thread != null || inputQueue.isShutdown()) {
            throw new IllegalStateException("FastPathProcessor can only be started once");
        }
        running.set(true);
        try {
            thread = new Thread(this::run, "DPI-FP-" + fpId);
            thread.setUncaughtExceptionHandler(failureHandler);
            starter.accept(thread);
            System.out.println("[FP" + fpId + "] Started");
        } catch (Throwable t) {
            running.set(false);
            inputQueue.shutdown();
            if (thread != null && thread.isAlive()) {
                OrderedOutput.join(thread);
            }
            throw t;
        }
    }

    public synchronized void stop() {
        inputQueue.shutdown();
        if (!running.compareAndSet(true, false)) {
            return;
        }
        if (thread != null) {
            OrderedOutput.join(thread);
        }
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    private void run() {
        while (running.get() || !inputQueue.empty()) {
            if (Thread.currentThread().isInterrupted()) throw new IllegalStateException("Worker interrupted");
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                continue;
            }

            PacketJob job = jobOpt.get();
            packetsProcessed.incrementAndGet();

            PacketAction action = processPacket(job);
            if (action == PacketAction.DROP) {
                dropDecisions.incrementAndGet();
            } else {
                forwardDecisions.incrementAndGet();
            }
            if (outputCallback != null) {
                outputCallback.onPacketDecision(job, action);
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.observe(job);
        if (conn.getAction() == PacketAction.DROP) {
            conn.consumePacketHosts();
            return PacketAction.DROP;
        }

        ProtocolInspector.Evidence evidence = ProtocolInspector.inspect(job, conn, connTracker);
        if (evidence == ProtocolInspector.Evidence.TLS_SNI) sniExtractions.incrementAndGet();
        if (evidence != ProtocolInspector.Evidence.NONE && conn.getAppType() != AppType.HTTP
                && conn.getAppType() != AppType.HTTPS && conn.getAppType() != AppType.UNKNOWN) {
            classificationHits.incrementAndGet();
        }
        if (conn.getAction() == PacketAction.DROP) {
            return PacketAction.DROP;
        }
        return checkRules(job, conn);
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlockPacket(
                job.getTuple().getSrcIp(),
                job.getTuple().getDstPort(),
                conn.getAppType(),
                conn.getSni(),
                conn.consumePacketHosts()
        );

        if (reason.isPresent()) {
            RuleManager.BlockReason br = reason.get();
            RuleManager.applyMatchedRuleMetadata(conn, br);
            String label = switch (br.getType()) {
                case IP -> "IP " + br.getDetail();
                case APP -> "App " + br.getDetail();
                case DOMAIN -> "Domain " + br.getDetail();
                case PORT -> "Port " + br.getDetail();
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + label);
            if (br.appliesToConversation()) {
                connTracker.blockConnection(conn);
            } else {
                connTracker.recordBlockedPacket(conn);
            }
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public FPStats getStats() {
        return new FPStats(
                packetsProcessed.get(),
                forwardDecisions.get(),
                dropDecisions.get(),
                connTracker.getActiveCount(),
                sniExtractions.get(),
                classificationHits.get()
        );
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }
}
