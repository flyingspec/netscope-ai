package com.packetanalyzer.dpi;


import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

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
            long packetsForwarded,
            long packetsDropped,
            int connectionsTracked,
            long sniExtractions,
            long classificationHits
    ) {}

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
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
        if (!running.compareAndSet(false, true)) {
            return;
        }
        thread = new Thread(this::run, "DPI-FP-" + fpId);
        thread.setUncaughtExceptionHandler(failureHandler);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        inputQueue.shutdown();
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
            if (outputCallback != null) {
                outputCallback.onPacketDecision(job, action);
            }

            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.observe(job);
        if (conn.getAction() == PacketAction.DROP) {
            return PacketAction.DROP;
        }

        ProtocolInspector.Evidence evidence = ProtocolInspector.inspect(job, conn, connTracker);
        if (evidence == ProtocolInspector.Evidence.TLS_SNI) sniExtractions.incrementAndGet();
        if (evidence != ProtocolInspector.Evidence.NONE && conn.getAppType() != AppType.HTTP
                && conn.getAppType() != AppType.HTTPS && conn.getAppType() != AppType.UNKNOWN) {
            classificationHits.incrementAndGet();
        }
        return checkRules(job, conn);
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.getTuple().getSrcIp(),
                job.getTuple().getDstPort(),
                conn.getAppType(),
                conn.getSni()
        );

        if (reason.isPresent()) {
            RuleManager.BlockReason br = reason.get();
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
                packetsForwarded.get(),
                packetsDropped.get(),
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
