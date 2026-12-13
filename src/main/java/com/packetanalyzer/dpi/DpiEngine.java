package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.FilteredCapture;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.io.UncheckedIOException;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/**
 * Main multi-threaded Deep Packet Inspection (DPI) engine orchestrator:
 * Reader -> Load Balancers -> Fast Path Processors -> Output Queue -> Output Writer.
 */
public class DpiEngine {

    public static class Config {
        private int numLoadBalancers = 2;
        private int fpsPerLb = 2;
        private int flowLimit = ConnectionTracker.DEFAULT_LIMIT;
        public int getFlowLimit() { return flowLimit; }
        public void setFlowLimit(int limit) {
            if (limit < 1) throw new IllegalArgumentException("Positive flow limit required");
            flowLimit = limit;
        }

        private int queueSize = 10_000;
        private String rulesFile = "";
        private boolean verbose = false;

        public int getNumLoadBalancers() { return numLoadBalancers; }
        public void setNumLoadBalancers(int numLoadBalancers) {
            if (numLoadBalancers < 1) {
                throw new IllegalArgumentException("Positive load balancer count required");
            }
            if ((long) numLoadBalancers * fpsPerLb > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Worker count exceeds integer range");
            }
            this.numLoadBalancers = numLoadBalancers;
        }

        public int getFpsPerLb() { return fpsPerLb; }
        public void setFpsPerLb(int fpsPerLb) {
            if (fpsPerLb < 1) {
                throw new IllegalArgumentException("Positive fast path count per LB required");
            }
            if ((long) numLoadBalancers * fpsPerLb > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("Worker count exceeds integer range");
            }
            this.fpsPerLb = fpsPerLb;
        }

        public int getQueueSize() { return queueSize; }
        public void setQueueSize(int queueSize) {
            if (queueSize < 1) {
                throw new IllegalArgumentException("Positive queue size required");
            }
            this.queueSize = queueSize;
        }

        public String getRulesFile() { return rulesFile; }
        public void setRulesFile(String rulesFile) { this.rulesFile = rulesFile == null ? "" : rulesFile; }

        public boolean isVerbose() { return verbose; }
        public void setVerbose(boolean verbose) { this.verbose = verbose; }
    }

    private final Config config;
    private final int queueSize;
    private volatile RuleManager ruleManager = new RuleManager();
    private volatile boolean ownedPolicyUnavailable;
    private boolean externalRuleManager;
    private GlobalConnectionTable globalConnTable;
    private FpManager fpManager;
    private LbManager lbManager;

    private final OrderedOutput output;
    private final Object lifecycleLock = new Object();
    private Thread readerThread;
    private Consumer<Thread> threadStarter = Thread::start;
    private UnaryOperator<PcapWriter> writerWrapper = UnaryOperator.identity();

    private final DpiStats stats = new DpiStats();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);
    private final AtomicBoolean captureInProgress = new AtomicBoolean(false);
    private boolean lifecycleConsumed = false;
    private String initializedRulesFile;

    public DpiEngine(Config config) {
        if (config == null) {
            throw new IllegalArgumentException("Config must not be null");
        }
        int numLbs = config.getNumLoadBalancers();
        int fpsPerLb = config.getFpsPerLb();
        if (numLbs < 1 || fpsPerLb < 1 || config.getFlowLimit() < 1 || config.getQueueSize() < 1) {
            throw new IllegalArgumentException("Worker, flow-limit, and queue counts must be positive");
        }
        long totalWorkers = (long) numLbs * fpsPerLb;
        if (totalWorkers > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Worker count exceeds integer range");
        }
        this.config = config;
        this.queueSize = config.getQueueSize();
        this.output = new OrderedOutput(queueSize, stats);

        int totalFps = (int) totalWorkers;
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                           ║");
        System.out.println("║               Deep Packet Inspection System                  ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ Configuration:                                               ║");
        System.out.printf("║   Load Balancers:    %3d                                     ║%n", config.getNumLoadBalancers());
        System.out.printf("║   FPs per LB:        %3d                                     ║%n", config.getFpsPerLb());
        System.out.printf("║   Total FP threads:  %3d                                     ║%n", totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝");
    }

    public boolean initialize() {
        synchronized (lifecycleLock) {
            if (captureInProgress.get() || running.get()) {
                System.err.println("[DPIEngine] Cannot initialize while capture is active");
                return false;
            }
            if (lifecycleConsumed) {
                throw new IllegalStateException("DpiEngine cannot be reinitialized after capture lifecycle has started");
            }
            return initializeLocked();
        }
    }

    private boolean initializeLocked() {
        fpManager = null;
        lbManager = null;
        globalConnTable = null;
        initializedRulesFile = null;

        ownedPolicyUnavailable = !externalRuleManager;
        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
        FpManager nextFps = new FpManager(totalFps, ruleManager, output::complete, queueSize, config.getFlowLimit());
        LbManager nextLbs = new LbManager(config.getNumLoadBalancers(), config.getFpsPerLb(), nextFps.getQueues(), queueSize);
        GlobalConnectionTable nextTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            nextTable.registerTracker(i, nextFps.getFP(i).getConnectionTracker());
        }

        String rulesFile = config.getRulesFile();
        boolean loaded = externalRuleManager
                ? rulesFile.isEmpty() || ruleManager.loadRules(rulesFile)
                : ruleManager.replaceConfiguredRules(rulesFile);
        if (!loaded) {
            System.err.println("[DPIEngine] Failed to load rules file: " + rulesFile);
            return false;
        }
        fpManager = nextFps;
        lbManager = nextLbs;
        globalConnTable = nextTable;
        ownedPolicyUnavailable = false;
        initializedRulesFile = rulesFile;
        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    void setThreadStarter(Consumer<Thread> threadStarter) {
        this.threadStarter = threadStarter == null ? Thread::start : threadStarter;
    }

    void setRuleManager(RuleManager ruleManager) {
        synchronized (lifecycleLock) {
            if (captureInProgress.get() || lifecycleConsumed) {
                throw new IllegalStateException("Cannot replace policy after capture ownership begins");
            }
            fpManager = null;
            lbManager = null;
            globalConnTable = null;
            this.ruleManager = ruleManager == null ? new RuleManager() : ruleManager;
            this.externalRuleManager = ruleManager != null;
            ownedPolicyUnavailable = false;
        }
    }
    void setWriterWrapper(UnaryOperator<PcapWriter> writerWrapper) {
        this.writerWrapper = writerWrapper == null ? UnaryOperator.identity() : writerWrapper;
    }
    Thread getReaderThread() { return readerThread; }
    FpManager getFpManager() { return fpManager; }
    LbManager getLbManager() { return lbManager; }
    boolean isCaptureInProgress() { return captureInProgress.get(); }

    public void start() {
        synchronized (lifecycleLock) {
            if (running.get()) throw new IllegalStateException("DpiEngine already started");
            if (captureInProgress.get()) {
                System.err.println("[DPIEngine] Cannot start while capture is in progress");
                return;
            }
            if (lifecycleConsumed) {
                throw new IllegalStateException("DpiEngine cannot be restarted after capture lifecycle has started");
            }
            if (fpManager == null || lbManager == null) {
                throw new IllegalStateException("DpiEngine is not initialized");
            }
            startLocked();
        }
    }

    private void startLocked() {
        if (lifecycleConsumed) throw new IllegalStateException("DpiEngine already started");
        lifecycleConsumed = true;
        running.set(true);
        processingComplete.set(false);
        try {
            fpManager.startAll(output, threadStarter);
            lbManager.startAll(output, threadStarter);
        } catch (Throwable t) {
            output.fail(t);
            stop();
            throw t;
        }
        System.out.println("[DPIEngine] All threads started");
    }

    public void stop() {
        synchronized (lifecycleLock) {
            if (!running.compareAndSet(true, false)) {
                return;
            }

            if (readerThread != null && readerThread.isAlive()) {
                output.fail(new IllegalStateException("Stopped during capture"));
            }
            if (lbManager != null) {
                lbManager.stopAll();
            }
            if (fpManager != null) {
                fpManager.stopAll();
            }
            if (readerThread != null && readerThread.isAlive()) {
                OrderedOutput.join(readerThread);
            }
        }

        System.out.println("[DPIEngine] All threads stopped");
    }

    public void waitForCompletion() {
        Thread reader;
        synchronized (lifecycleLock) {
            reader = readerThread;
        }
        if (reader != null) {
            OrderedOutput.join(reader);
        }

        stop();
        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        if (!captureInProgress.compareAndSet(false, true)) {
            System.err.println("[DPIEngine] Capture already in progress");
            return false;
        }
        try {
            synchronized (lifecycleLock) {
                if (lifecycleConsumed) {
                    throw new IllegalStateException(
                            "DpiEngine instance can process only one capture; create a new instance");
                }
                if (running.get()) {
                    System.err.println("[DPIEngine] Engine is already running");
                    return false;
                }
                if ((fpManager == null || !Objects.equals(initializedRulesFile, config.getRulesFile()))
                        && !initializeLocked()) {
                    return false;
                }
            }

            System.out.println("\n[DPIEngine] Processing: " + inputFile);
            System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

            boolean published = FilteredCapture.process(inputFile, outputFile, (reader, writer) -> {
                output.open(writerWrapper.apply(writer));
                Error pendingError = null;
                try {
                    synchronized (lifecycleLock) {
                        startLocked();
                        readerThread = new Thread(() -> readerThreadFunc(reader), "DPI-Reader");
                        readerThread.setUncaughtExceptionHandler(output);
                        threadStarter.accept(readerThread);
                    }
                    waitForCompletion();
                } catch (RuntimeException t) {
                    output.fail(t);
                    stop();
                } catch (Error e) {
                    output.fail(e);
                    stop();
                    pendingError = e;
                }
                for (int i = 0; i < fpManager.getNumFPs(); i++) {
                    ConnectionTracker tracker = fpManager.getFP(i).getConnectionTracker();
                    tracker.finishCapture(stats.getCaptureMicros());
                    stats.addRetention(tracker.getStats());
                }
                stats.activeConnections.set(fpManager.getAggregatedStats().totalConnections());
                if (Thread.currentThread().isInterrupted()) output.fail(new InterruptedException());
                boolean success = output.finish();
                if (pendingError != null) {
                    throw pendingError;
                }
                System.out.print(processingReport());
                if (config.isVerbose()) {
                    for (int i = 0; i < fpManager.getNumFPs(); i++) {
                        ConnectionTracker tracker = fpManager.getFP(i).getConnectionTracker();
                        tracker.forEach(conn -> System.out.println(conn.report(tracker.getFpId())));
                    }
                }
                System.out.print(fpManager.generateClassificationReport());
                return stats.allRecordsAccountedFor() && success;
            });
            stats.recordPublication(published);
            System.out.println("Published records: " + stats.getPublishedRecords());
            return published;
        } finally {
            captureInProgress.set(false);
        }
    }

    private void readerThreadFunc(PcapReader reader) {
        try {
            long packetId = 0;
            System.out.println("[Reader] Starting packet processing...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = stats.parseForFiltering(raw, reader.isEthernet());
                if (parsed == null) {
                    continue;
                }
                if (!output.admit()) break;
                PacketJob job = PacketJob.fromParsed(raw, parsed, packetId++, stats.getCaptureMicros());
                LoadBalancer lb = lbManager.getLBForPacket(job.getFlowKey());
                lb.getInputQueue().push(job);
            }

            System.out.println("[Reader] Finished reading " + stats.totalPackets.get() + " packets");
        } catch (UncheckedIOException e) {
            stats.recordReadErrors.incrementAndGet();
            System.err.println(e.getMessage());
        }
    }

    // ========== Rule Management API ==========

    public void blockIP(String ip) {
        ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        ruleManager.unblockIP(ip);
    }

    public void blockPort(int port) {
        ruleManager.blockPort(port);
    }

    public void unblockPort(int port) {
        ruleManager.unblockPort(port);
    }

    public void blockApp(AppType app) {
        ruleManager.blockApp(Objects.requireNonNull(app));
    }

    public void blockApp(String appName) {
        blockApp(AppType.fromString(appName).orElseThrow(
                () -> new IllegalArgumentException("Unknown app: " + appName)));
    }

    public void unblockApp(AppType app) {
        ruleManager.unblockApp(Objects.requireNonNull(app));
    }

    public void unblockApp(String appName) {
        unblockApp(AppType.fromString(appName).orElseThrow(
                () -> new IllegalArgumentException("Unknown app: " + appName)));
    }

    public void blockDomain(String domain) {
        ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (!RuleManager.isValidDomainRule(domain)) throw new IllegalArgumentException("Invalid domain: " + domain);
        ruleManager.unblockDomain(domain);
    }

    public boolean loadRules(String filename) {
        return ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========

    public String generateReport() {
        return processingReport() + "Published records: " + stats.getPublishedRecords() + "\n";
    }

    private String processingReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        sb.append("║                    DPI ENGINE STATISTICS                     ║\n");
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ PACKET STATISTICS                                            ║\n");
        sb.append(String.format("║   Total Packets:      %12d                           ║%n", stats.totalPackets.get()));
        sb.append(stats.inputReport());
        sb.append(String.format("║   Total Bytes:        %12d                           ║%n", stats.totalBytes.get()));
        sb.append(String.format("║   TCP Packets:        %12d                           ║%n", stats.tcpPackets.get()));
        sb.append(String.format("║   UDP Packets:        %12d                           ║%n", stats.udpPackets.get()));
        sb.append("╠══════════════════════════════════════════════════════════════╣\n");
        sb.append("║ FILTERING STATISTICS                                         ║\n");
        sb.append(String.format("║   Writer-accepted records: %7d                           ║%n", stats.writerAcceptedRecords.get()));
        sb.append(String.format("║   Dropped/Blocked:    %12d                           ║%n", stats.droppedPackets.get()));

        long total = stats.totalPackets.get();
        if (total > 0) {
            double dropRate = 100.0 * stats.droppedPackets.get() / total;
            sb.append(String.format("║   Drop Rate:          %11.2f%%                           ║%n", dropRate));
        }

        if (lbManager != null) {
            LbManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ LOAD BALANCER STATISTICS                                     ║\n");
            sb.append(String.format("║   LB Received:        %12d                           ║%n", lbStats.totalReceived()));
            sb.append(String.format("║   LB Dispatched:      %12d                           ║%n", lbStats.totalDispatched()));
        }

        if (fpManager != null) {
            FpManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ FAST PATH STATISTICS                                         ║\n");
            sb.append(String.format("║   FP Processed:       %12d                           ║%n", fpStats.totalProcessed()));
            sb.append(String.format("║   FP forward decisions: %10d                           ║%n", fpStats.totalForwardDecisions()));
            sb.append(String.format("║   FP drop decisions:    %10d                           ║%n", fpStats.totalDropDecisions()));
            sb.append(String.format("║   Active Connections: %12d                           ║%n", fpStats.totalConnections()));
        }

        RuleManager availablePolicy = getRuleManager();
        if (availablePolicy != null) {
            RuleManager.RuleStats ruleStats = availablePolicy.getStats();
            sb.append("╠══════════════════════════════════════════════════════════════╣\n");
            sb.append("║ BLOCKING RULES                                               ║\n");
            sb.append(String.format("║   Blocked IPs:        %12d                           ║%n", ruleStats.blockedIps()));
            sb.append(String.format("║   Blocked Apps:       %12d                           ║%n", ruleStats.blockedApps()));
            sb.append(String.format("║   Blocked Domains:    %12d                           ║%n", ruleStats.blockedDomains()));
            sb.append(String.format("║   Blocked Ports:      %12d                           ║%n", ruleStats.blockedPorts()));
        }

        sb.append("╚══════════════════════════════════════════════════════════════╝\n");
        return sb.toString();
    }

    public String generateClassificationReport() {
        return fpManager != null ? fpManager.generateClassificationReport() : "";
    }

    public DpiStats getStats() {
        return stats;
    }

    public void printStatus() {
        System.out.println("\n--- Live Status ---");
        System.out.println("Packets: " + stats.totalPackets.get()
                + " | Writer-accepted records: " + stats.writerAcceptedRecords.get()
                + " | Dropped: " + stats.droppedPackets.get());
        if (fpManager != null) {
            System.out.println("Connections: " + fpManager.getAggregatedStats().totalConnections());
        }
    }

    /**
     * Returns the policy manager, or null while the engine-owned policy is unavailable.
     * Rule-management methods can still edit retained programmatic rules for a later retry.
     */
    public RuleManager getRuleManager() {
        return ownedPolicyUnavailable ? null : ruleManager;
    }
    public Config getConfig() { return config; }
    public boolean isRunning() { return running.get(); }
    public boolean isProcessingComplete() { return processingComplete.get(); }
}
