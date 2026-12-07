package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.FilteredCapture;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.io.UncheckedIOException;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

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
        public void setNumLoadBalancers(int numLoadBalancers) { this.numLoadBalancers = numLoadBalancers; }

        public int getFpsPerLb() { return fpsPerLb; }
        public void setFpsPerLb(int fpsPerLb) { this.fpsPerLb = fpsPerLb; }

        public int getQueueSize() { return queueSize; }
        public void setQueueSize(int queueSize) { this.queueSize = queueSize; }

        public String getRulesFile() { return rulesFile; }
        public void setRulesFile(String rulesFile) { this.rulesFile = rulesFile == null ? "" : rulesFile; }

        public boolean isVerbose() { return verbose; }
        public void setVerbose(boolean verbose) { this.verbose = verbose; }
    }

    private final Config config;
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnTable;
    private FpManager fpManager;
    private LbManager lbManager;

    private final ThreadSafeQueue<PacketJob> outputQueue;
    private Thread outputThread;
    private Thread readerThread;
    private PcapWriter pcapWriter = new PcapWriter();

    private final DpiStats stats = new DpiStats();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);

    public DpiEngine(Config config) {
        this.config = config;
        this.outputQueue = new ThreadSafeQueue<>(config.getQueueSize());

        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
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
        ruleManager = new RuleManager();

        if (!config.getRulesFile().isEmpty()) {
            ruleManager.loadRules(config.getRulesFile());
        }

        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
        fpManager = new FpManager(totalFps, ruleManager, this::handleOutput, config.getQueueSize(), config.getFlowLimit());
        lbManager = new LbManager(config.getNumLoadBalancers(), config.getFpsPerLb(),
                fpManager.getQueues(), config.getQueueSize());

        globalConnTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }

        System.out.println("[DPIEngine] Initialized successfully");
        return true;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        processingComplete.set(false);

        outputThread = new Thread(this::outputThreadFunc, "DPI-Output");
        outputThread.start();

        fpManager.startAll();
        lbManager.startAll();

        System.out.println("[DPIEngine] All threads started");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }

        if (lbManager != null) {
            lbManager.stopAll();
        }
        if (fpManager != null) {
            fpManager.stopAll();
        }

        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        System.out.println("[DPIEngine] All threads stopped");
    }

    public void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        stop();
        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println("\n[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

        if (ruleManager == null && !initialize()) {
            return false;
        }

        return FilteredCapture.process(inputFile, outputFile, (reader, writer) -> {
            pcapWriter = writer;
            start();
            readerThread = new Thread(() -> readerThreadFunc(reader), "DPI-Reader");
            readerThread.start();
            waitForCompletion();
            for (int i = 0; i < fpManager.getNumFPs(); i++) {
                ConnectionTracker tracker = fpManager.getFP(i).getConnectionTracker();
                tracker.advanceCaptureTime(stats.getCaptureMicros());
                stats.addRetention(tracker.getStats());
            }
            stats.activeConnections.set(fpManager.getAggregatedStats().totalConnections());
            System.out.print(generateReport());
            if (config.isVerbose()) {
                for (int i = 0; i < fpManager.getNumFPs(); i++) {
                    ConnectionTracker tracker = fpManager.getFP(i).getConnectionTracker();
                    tracker.forEach(conn -> System.out.println(conn.report(tracker.getFpId())));
                }
            }
            System.out.print(fpManager.generateClassificationReport());
            return stats.allRecordsAccountedFor();
        });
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

    private void outputThreadFunc() {
        Optional<PacketJob> next;
        while ((next = outputQueue.pop()).isPresent()) {
            PacketJob job = next.get();
            if (pcapWriter.writePacket(job.getTsSec(), job.getTsUsec(), job.getData(), job.getOriginalLength())) {
                stats.forwardedPackets.incrementAndGet();
            } else {
                stats.erroredPackets.incrementAndGet();
            }
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }
        outputQueue.push(job);
    }

    // ========== Rule Management API ==========

    public void blockIP(String ip) {
        if (ruleManager != null) ruleManager.blockIP(ip);
    }

    public void unblockIP(String ip) {
        if (ruleManager != null) ruleManager.unblockIP(ip);
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) ruleManager.blockApp(app);
    }

    public void blockApp(String appName) {
        Optional<AppType> app = AppType.fromString(appName);
        if (app.isPresent()) {
            blockApp(app.get());
        } else {
            System.err.println("[DPIEngine] Unknown app: " + appName);
        }
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) ruleManager.unblockApp(app);
    }

    public void unblockApp(String appName) {
        AppType.fromString(appName).ifPresent(this::unblockApp);
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) ruleManager.unblockDomain(domain);
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    // ========== Reporting ==========

    public String generateReport() {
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
        sb.append(String.format("║   Forwarded:          %12d                           ║%n", stats.forwardedPackets.get()));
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
            sb.append(String.format("║   FP Forwarded:       %12d                           ║%n", fpStats.totalForwarded()));
            sb.append(String.format("║   FP Dropped:         %12d                           ║%n", fpStats.totalDropped()));
            sb.append(String.format("║   Active Connections: %12d                           ║%n", fpStats.totalConnections()));
        }

        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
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
                + " | Forwarded: " + stats.forwardedPackets.get()
                + " | Dropped: " + stats.droppedPackets.get());
        if (fpManager != null) {
            System.out.println("Connections: " + fpManager.getAggregatedStats().totalConnections());
        }
    }

    public RuleManager getRuleManager() { return ruleManager; }
    public Config getConfig() { return config; }
    public boolean isRunning() { return running.get(); }
    public boolean isProcessingComplete() { return processingComplete.get(); }
}
