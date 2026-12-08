package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.DpiStats;
import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.PacketAction;
import com.packetanalyzer.dpi.OrderedOutput;
import com.packetanalyzer.dpi.ProtocolInspector;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.ThreadSafeQueue;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.FilteredCapture;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded DPI Engine v2.0 CLI (Reader -> Load Balancers -> Fast Paths -> Output).
 * Mirrors the original C++ {@code dpi_mt.cpp} behavior and report output.
 */
public final class DpiMtMain {

    private static final class MtStats extends DpiStats {
        final Object appLock = new Object();
        final Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);

        void recordApp(AppType app) {
            synchronized (appLock) {
                appCounts.merge(app, 1L, Long::sum);
            }
        }
    }

    private static final class FastPathWorker {
        private final RuleManager rules;
        private final MtStats stats;
        private final OrderedOutput output;
        private final ThreadSafeQueue<PacketJob> inputQueue;
        private final ConnectionTracker flows;
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong processed = new AtomicLong(0);
        private Thread thread;

        FastPathWorker(int id, RuleManager rules, MtStats stats, OrderedOutput output, int flowLimit, int capacity) {
            inputQueue = new ThreadSafeQueue<>(capacity);
            this.flows = new ConnectionTracker(id, flowLimit);
            this.rules = rules;
            this.stats = stats;
            this.output = output;
            this.thread = new Thread(this::run, "DPI-MT-FP-" + id);
            thread.setUncaughtExceptionHandler(output);
        }

        void start() {
            running.set(true);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            OrderedOutput.join(thread);
        }

        ThreadSafeQueue<PacketJob> queue() { return inputQueue; }
        long processed() { return processed.get(); }

        private void run() {
            while (running.get() || !inputQueue.empty()) {
                if (Thread.currentThread().isInterrupted()) throw new IllegalStateException("Worker interrupted");
                Optional<PacketJob> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    continue;
                }

                processed.incrementAndGet();
                PacketJob pkt = pktOpt.get();
                Connection flow = flows.observe(pkt);
                ProtocolInspector.inspect(pkt, flow, flows);
                boolean drop = flow.getAction() == PacketAction.DROP;
                if (!drop) {
                    var reason = rules.shouldBlock(pkt.getTuple().getSrcIp(), pkt.getTuple().getDstPort(),
                            flow.getAppType(), flow.getSni());
                    drop = reason.isPresent();
                    if (drop && reason.get().appliesToConversation()) flows.blockConnection(flow);
                }
                stats.recordApp(flow.getAppType());

                output.complete(pkt, drop ? PacketAction.DROP : PacketAction.FORWARD);
            }
        }

    }

    private static final class LoadBalancerWorker {
        private final List<FastPathWorker> fps;
        private final ThreadSafeQueue<PacketJob> inputQueue;
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong dispatched = new AtomicLong(0);
        private final Thread thread;

        LoadBalancerWorker(int id, List<FastPathWorker> fps, int capacity, OrderedOutput output) {
            inputQueue = new ThreadSafeQueue<>(capacity);
            this.fps = fps;
            this.thread = new Thread(this::run, "DPI-MT-LB-" + id);
            thread.setUncaughtExceptionHandler(output);
        }

        void start() {
            running.set(true);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            OrderedOutput.join(thread);
        }

        ThreadSafeQueue<PacketJob> queue() { return inputQueue; }
        long dispatched() { return dispatched.get(); }

        private void run() {
            while (running.get() || !inputQueue.empty()) {
                if (Thread.currentThread().isInterrupted()) throw new IllegalStateException("Worker interrupted");
                Optional<PacketJob> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    continue;
                }
                PacketJob pkt = pktOpt.get();
                int mixed = Integer.rotateRight(pkt.getFlowKey().hashCode(), 16);
                int fpIdx = Math.floorMod(mixed, fps.size());
                fps.get(fpIdx).queue().push(pkt);
                dispatched.incrementAndGet();
            }
        }
    }

    private final boolean verbose;
    private final RuleManager rules = new RuleManager();
    private final MtStats stats = new MtStats();
    private final OrderedOutput output;
    private final List<FastPathWorker> fps = new ArrayList<>();
    private final List<LoadBalancerWorker> lbs = new ArrayList<>();

    public DpiMtMain(int numLbs, int fpsPerLb) {
        this(numLbs, fpsPerLb, false, ConnectionTracker.DEFAULT_LIMIT, 10_000);
    }

    private DpiMtMain(int numLbs, int fpsPerLb, boolean verbose, int flowLimit, int capacity) {
        output = new OrderedOutput(capacity, stats);
        this.verbose = verbose;
        int totalFps = numLbs * fpsPerLb;
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d        ║%n",
                numLbs, fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        for (int i = 0; i < totalFps; i++) {
            fps.add(new FastPathWorker(i, rules, stats, output, flowLimit, capacity));
        }

        for (int lb = 0; lb < numLbs; lb++) {
            int start = lb * fpsPerLb;
            lbs.add(new LoadBalancerWorker(lb, new ArrayList<>(fps.subList(start, start + fpsPerLb)), capacity, output));
        }
    }

    public boolean process(String inputFile, String outputFile) {
        return FilteredCapture.process(inputFile, outputFile, this::filter);
    }

    private boolean filter(PcapReader reader, PcapWriter writer) {
        output.open(writer);
        for (FastPathWorker fp : fps) fp.start();
        for (LoadBalancerWorker lb : lbs) lb.start();

        try {
            System.out.println("[Reader] Processing packets...");
            long pktId = 0;
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = stats.parseForFiltering(raw, reader.isEthernet());
                if (parsed == null) {
                    continue;
                }
                if (!output.admit()) break;
                PacketJob pkt = PacketJob.fromParsed(raw, parsed, pktId++, stats.getCaptureMicros());
                int lbIdx = Math.floorMod(pkt.getFlowKey().hashCode(), lbs.size());
                lbs.get(lbIdx).queue().push(pkt);
            }

            System.out.println("[Reader] Done reading " + stats.totalPackets.get() + " packets");
        } catch (UncheckedIOException e) {
            stats.recordReadErrors.incrementAndGet();
            System.err.println(e.getMessage());
        } catch (RuntimeException e) {
            output.fail(e);
        }

        for (LoadBalancerWorker lb : lbs) lb.stop();
        for (FastPathWorker fp : fps) fp.stop();

        if (Thread.currentThread().isInterrupted()) output.fail(new InterruptedException());
        boolean success = output.finish();
        for (FastPathWorker fp : fps) {
            fp.flows.finishCapture(stats.getCaptureMicros());
            stats.addRetention(fp.flows.getStats());
        }
        stats.activeConnections.set(fps.stream().mapToLong(fp -> fp.flows.getActiveCount()).sum());
        printReport();
        if (verbose) {
            for (int i = 0; i < fps.size(); i++) {
                for (Connection flow : fps.get(i).flows.getAllConnections()) {
                    System.out.println(flow.report(i));
                }
            }
        }
        return stats.allRecordsAccountedFor() && success;
    }

    private void printReport() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %12d                             ║%n", stats.totalPackets.get());
        System.out.print(stats.inputReport());
        System.out.println("  Active Connections: " + stats.activeConnections.get());
        System.out.printf("║ Total Bytes:        %12d                             ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:        %12d                             ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:        %12d                             ║%n", stats.udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:          %12d                             ║%n", stats.forwardedPackets.get());
        System.out.printf("║ Dropped:            %12d                             ║%n", stats.droppedPackets.get());

        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║ THREAD STATISTICS                                            ║");
        for (int i = 0; i < lbs.size(); i++) {
            System.out.printf("║   LB%d dispatched:   %12d                             ║%n", i, lbs.get(i).dispatched());
        }
        for (int i = 0; i < fps.size(); i++) {
            System.out.printf("║   FP%d processed:    %12d                             ║%n", i, fps.get(i).processed());
        }

        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                   APPLICATION BREAKDOWN                      ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        synchronized (stats.appLock) {
            List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(stats.appCounts.entrySet());
            sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

            long total = stats.totalPackets.get();
            for (Map.Entry<AppType, Long> entry : sortedApps) {
                double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
                int barLen = (int) (pct / 5.0);
                String bar = "#".repeat(Math.max(0, barLen));
                System.out.printf("║ %-15s%8d %5.1f%% %-20s         ║%n",
                        entry.getKey().getDisplayName(), entry.getValue(), pct, bar);
            }

            System.out.println("╚══════════════════════════════════════════════════════════════╝");

            Map<String, AppType> detectedSnis = new HashMap<>();
            for (FastPathWorker fp : fps) {
                fp.flows.forEach(flow -> {
                    if (!flow.getSni().isEmpty()) detectedSnis.put(flow.getSni(), flow.getAppType());
                });
            }
            if (!detectedSnis.isEmpty()) {
                System.out.println("\n[Detected Domains/SNIs]");
                for (Map.Entry<String, AppType> entry : detectedSnis.entrySet()) {
                    System.out.println("  - " + entry.getKey() + " -> " + entry.getValue().getDisplayName());
                }
            }
        }
    }

    public static void main(String[] args) {
        if (DpiArguments.help(args)) {
            printUsage();
            return;
        }
        DpiArguments options;
        try {
            options = DpiArguments.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            printUsage();
            System.exit(2);
            return;
        }
        DpiMtMain engine = new DpiMtMain(options.config.getNumLoadBalancers(), options.config.getFpsPerLb(),
                options.config.isVerbose(), options.config.getFlowLimit(), options.config.getQueueSize());
        if (!options.applyRules(engine.rules) || !engine.process(args[0], args[1])) {
            System.err.println("Failed to process file");
            System.exit(1);
        }
        System.out.println("Output written to: " + args[1]);
    }

    private static void printUsage() {
        System.out.println("""

                DPI Engine v2.0 - Multi-threaded Deep Packet Inspection
                ========================================================

                Usage: java com.packetanalyzer.cli.DpiMtMain <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring or *.wildcard match)
                  --queue-size <n>       Queue and ordered output window capacity (default: 10000)
                  --flow-limit <n>       Maximum retained flows per worker (default: 100000)
                  --verbose              Report worker and directional counts per flow
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)

                Example:
                  java com.packetanalyzer.cli.DpiMtMain test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }
}
