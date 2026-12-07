package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapGlobalHeader;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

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
    private final PcapWriter pcapWriter = new PcapWriter();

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
        fpManager = new FpManager(totalFps, ruleManager, this::handleOutput, config.getQueueSize());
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

        // Wait for LB, FP, and output queues to drain cleanly
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline) {
            boolean lbDone = lbManager == null || lbManager.allQueuesEmpty();
            boolean fpDone = fpManager == null || fpManager.allQueuesEmpty();
            boolean outDone = outputQueue.empty();
            if (lbDone && fpDone && outDone) {
                break;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println("\n[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

        if (ruleManager == null && !initialize()) {
            return false;
        }

        if (!pcapWriter.open(outputFile)) {
            System.err.println("[DPIEngine] Error: Cannot open output file");
            return false;
        }

        start();

        readerThread = new Thread(() -> readerThreadFunc(inputFile), "DPI-Reader");
        readerThread.start();

        waitForCompletion();
        stop();
        pcapWriter.close();

        System.out.print(generateReport());
        System.out.print(fpManager.generateClassificationReport());

        return true;
    }

    private void readerThreadFunc(String inputFile) {
        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                System.err.println("[Reader] Error: Cannot open input file");
                return;
            }

            writeOutputHeader(reader.getGlobalHeader());

            long packetId = 0;
            System.out.println("[Reader] Starting packet processing...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed == null) {
                    continue;
                }
                if (!parsed.isHasIp() || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                    continue;
                }

                PacketJob job = PacketJob.fromParsed(raw, parsed, packetId++);

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(raw.getData().length);
                if (parsed.isHasTcp()) {
                    stats.tcpPackets.incrementAndGet();
                } else if (parsed.isHasUdp()) {
                    stats.udpPackets.incrementAndGet();
                }

                LoadBalancer lb = lbManager.getLBForPacket(job.getTuple());
                lb.getInputQueue().push(job);
            }

            System.out.println("[Reader] Finished reading " + packetId + " packets");
        }
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.empty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(100);
            if (jobOpt.isPresent()) {
                writeOutputPacket(jobOpt.get());
            } else if (!running.get()) {
                break;
            }
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.droppedPackets.incrementAndGet();
            return;
        }
        stats.forwardedPackets.incrementAndGet();
        outputQueue.push(job);
    }

    private boolean writeOutputHeader(PcapGlobalHeader header) {
        return pcapWriter.writeGlobalHeader(header);
    }

    private void writeOutputPacket(PacketJob job) {
        pcapWriter.writePacket(job.getTsSec(), job.getTsUsec(), job.getData());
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
