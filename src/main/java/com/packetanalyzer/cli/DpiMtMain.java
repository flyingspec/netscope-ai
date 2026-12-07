package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.dpi.ThreadSafeQueue;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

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

    private static final class FlowEntry {
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        boolean blocked = false;
        boolean classified = false;
    }

    private static final class MtStats {
        final AtomicLong totalPackets = new AtomicLong(0);
        final AtomicLong totalBytes = new AtomicLong(0);
        final AtomicLong forwarded = new AtomicLong(0);
        final AtomicLong dropped = new AtomicLong(0);
        final AtomicLong tcpPackets = new AtomicLong(0);
        final AtomicLong udpPackets = new AtomicLong(0);

        final Object appLock = new Object();
        final Map<AppType, Long> appCounts = new EnumMap<>(AppType.class);
        final Map<String, AppType> detectedSnis = new HashMap<>();

        void recordApp(AppType app, String sni) {
            synchronized (appLock) {
                appCounts.merge(app, 1L, Long::sum);
                if (sni != null && !sni.isEmpty()) {
                    detectedSnis.put(sni, app);
                }
            }
        }
    }

    private static final class FastPathWorker {
        private final RuleManager rules;
        private final MtStats stats;
        private final ThreadSafeQueue<PacketJob> outputQueue;
        private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10_000);
        private final Map<FiveTuple, FlowEntry> flows = new HashMap<>();
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong processed = new AtomicLong(0);
        private Thread thread;

        FastPathWorker(int id, RuleManager rules, MtStats stats, ThreadSafeQueue<PacketJob> outputQueue) {
            this.rules = rules;
            this.stats = stats;
            this.outputQueue = outputQueue;
            this.thread = new Thread(this::run, "DPI-MT-FP-" + id);
        }

        void start() {
            running.set(true);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        ThreadSafeQueue<PacketJob> queue() { return inputQueue; }
        long processed() { return processed.get(); }

        private void run() {
            while (running.get() || !inputQueue.empty()) {
                Optional<PacketJob> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    if (!running.get()) break;
                    continue;
                }

                processed.incrementAndGet();
                PacketJob pkt = pktOpt.get();
                FlowEntry flow = flows.computeIfAbsent(pkt.getTuple(), k -> new FlowEntry());

                if (!flow.classified) {
                    classifyFlow(pkt, flow);
                }

                if (!flow.blocked) {
                    flow.blocked = rules.shouldBlock(
                            pkt.getTuple().getSrcIp(), pkt.getTuple().getDstPort(), flow.appType, flow.sni
                    ).isPresent();
                }

                stats.recordApp(flow.appType, flow.sni);

                if (flow.blocked) {
                    stats.dropped.incrementAndGet();
                } else {
                    stats.forwarded.incrementAndGet();
                    outputQueue.push(pkt);
                }
            }
        }

        private void classifyFlow(PacketJob pkt, FlowEntry flow) {
            if (pkt.getTuple().getDstPort() == 443 && pkt.getPayloadLength() > 5) {
                Optional<String> sni = SniExtractor.extract(
                        pkt.getData(), pkt.getPayloadOffset(), pkt.getPayloadLength());
                if (sni.isPresent()) {
                    flow.sni = sni.get();
                    flow.appType = AppType.sniToAppType(sni.get());
                    flow.classified = true;
                    return;
                }
            }

            if (pkt.getTuple().getDstPort() == 80 && pkt.getPayloadLength() > 10) {
                Optional<String> host = HttpHostExtractor.extract(
                        pkt.getData(), pkt.getPayloadOffset(), pkt.getPayloadLength());
                if (host.isPresent()) {
                    flow.sni = host.get();
                    AppType app = AppType.sniToAppType(host.get());
                    flow.appType = (app == AppType.HTTPS) ? AppType.HTTP : app;
                    flow.classified = true;
                    return;
                }
            }

            if (pkt.getTuple().getDstPort() == 53 || pkt.getTuple().getSrcPort() == 53) {
                flow.appType = AppType.DNS;
                flow.classified = true;
                return;
            }

            if (pkt.getTuple().getDstPort() == 443) {
                flow.appType = AppType.HTTPS;
            } else if (pkt.getTuple().getDstPort() == 80) {
                flow.appType = AppType.HTTP;
            }
        }
    }

    private static final class LoadBalancerWorker {
        private final List<FastPathWorker> fps;
        private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>(10_000);
        private final AtomicBoolean running = new AtomicBoolean(false);
        private final AtomicLong dispatched = new AtomicLong(0);
        private final Thread thread;

        LoadBalancerWorker(int id, List<FastPathWorker> fps) {
            this.fps = fps;
            this.thread = new Thread(this::run, "DPI-MT-LB-" + id);
        }

        void start() {
            running.set(true);
            thread.start();
        }

        void stop() {
            running.set(false);
            inputQueue.shutdown();
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        ThreadSafeQueue<PacketJob> queue() { return inputQueue; }
        long dispatched() { return dispatched.get(); }

        private void run() {
            while (running.get() || !inputQueue.empty()) {
                Optional<PacketJob> pktOpt = inputQueue.popWithTimeout(100);
                if (pktOpt.isEmpty()) {
                    if (!running.get()) break;
                    continue;
                }
                PacketJob pkt = pktOpt.get();
                int mixed = Integer.rotateRight(pkt.getTuple().hashCode(), 16);
                int fpIdx = Math.floorMod(mixed, fps.size());
                fps.get(fpIdx).queue().push(pkt);
                dispatched.incrementAndGet();
            }
        }
    }

    private final RuleManager rules = new RuleManager();
    private final MtStats stats = new MtStats();
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>(10_000);
    private final List<FastPathWorker> fps = new ArrayList<>();
    private final List<LoadBalancerWorker> lbs = new ArrayList<>();

    public DpiMtMain(int numLbs, int fpsPerLb) {
        int totalFps = numLbs * fpsPerLb;
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║              DPI ENGINE v2.0 (Multi-threaded)                ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Load Balancers: %2d    FPs per LB: %2d    Total FPs: %2d        ║%n",
                numLbs, fpsPerLb, totalFps);
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        for (int i = 0; i < totalFps; i++) {
            fps.add(new FastPathWorker(i, rules, stats, outputQueue));
        }

        for (int lb = 0; lb < numLbs; lb++) {
            int start = lb * fpsPerLb;
            lbs.add(new LoadBalancerWorker(lb, new ArrayList<>(fps.subList(start, start + fpsPerLb))));
        }
    }

    public boolean process(String inputFile, String outputFile) {
        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {
            if (!reader.open(inputFile)) {
                return false;
            }
            if (!writer.open(outputFile)) {
                System.err.println("Cannot open output file");
                return false;
            }

            writer.writeGlobalHeader(reader.getGlobalHeader());

            for (FastPathWorker fp : fps) fp.start();
            for (LoadBalancerWorker lb : lbs) lb.start();

            AtomicBoolean outputRunning = new AtomicBoolean(true);
            Thread outputThread = new Thread(() -> {
                while (outputRunning.get() || !outputQueue.empty()) {
                    Optional<PacketJob> pktOpt = outputQueue.popWithTimeout(50);
                    if (pktOpt.isPresent()) {
                        PacketJob job = pktOpt.get();
                        writer.writePacket(job.getTsSec(), job.getTsUsec(), job.getData());
                    }
                }
            }, "DPI-MT-Output");
            outputThread.start();

            System.out.println("[Reader] Processing packets...");
            long pktId = 0;
            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed == null || !parsed.isHasIp()
                        || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                    continue;
                }

                PacketJob pkt = PacketJob.fromParsed(raw, parsed, pktId++);

                stats.totalPackets.incrementAndGet();
                stats.totalBytes.addAndGet(pkt.getData().length);
                if (parsed.isHasTcp()) {
                    stats.tcpPackets.incrementAndGet();
                } else if (parsed.isHasUdp()) {
                    stats.udpPackets.incrementAndGet();
                }

                int lbIdx = Math.floorMod(pkt.getTuple().hashCode(), lbs.size());
                lbs.get(lbIdx).queue().push(pkt);
            }

            System.out.println("[Reader] Done reading " + pktId + " packets");

            // Drain LB and FP queues cleanly before shutting down
            drainQueues();

            for (LoadBalancerWorker lb : lbs) lb.stop();
            for (FastPathWorker fp : fps) fp.stop();

            outputRunning.set(false);
            outputQueue.shutdown();
            try {
                outputThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        printReport();
        return true;
    }

    private void drainQueues() {
        long deadline = System.currentTimeMillis() + 5_000;
        while (System.currentTimeMillis() < deadline) {
            boolean allEmpty = true;
            for (LoadBalancerWorker lb : lbs) {
                if (!lb.queue().empty()) {
                    allEmpty = false;
                    break;
                }
            }
            if (allEmpty) {
                for (FastPathWorker fp : fps) {
                    if (!fp.queue().empty()) {
                        allEmpty = false;
                        break;
                    }
                }
            }
            if (allEmpty && outputQueue.empty()) {
                break;
            }
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    private void printReport() {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %12d                             ║%n", stats.totalPackets.get());
        System.out.printf("║ Total Bytes:        %12d                             ║%n", stats.totalBytes.get());
        System.out.printf("║ TCP Packets:        %12d                             ║%n", stats.tcpPackets.get());
        System.out.printf("║ UDP Packets:        %12d                             ║%n", stats.udpPackets.get());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Forwarded:          %12d                             ║%n", stats.forwarded.get());
        System.out.printf("║ Dropped:            %12d                             ║%n", stats.dropped.get());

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

            if (!stats.detectedSnis.isEmpty()) {
                System.out.println("\n[Detected Domains/SNIs]");
                for (Map.Entry<String, AppType> entry : stats.detectedSnis.entrySet()) {
                    System.out.println("  - " + entry.getKey() + " -> " + entry.getValue().getDisplayName());
                }
            }
        }
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String input = args[0];
        String output = args[1];

        int numLbs = 2;
        int fpsPerLb = 2;
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if ("--block-ip".equals(arg) && i + 1 < args.length) {
                blockIps.add(args[++i]);
            } else if ("--block-app".equals(arg) && i + 1 < args.length) {
                blockApps.add(args[++i]);
            } else if ("--block-domain".equals(arg) && i + 1 < args.length) {
                blockDomains.add(args[++i]);
            } else if ("--rules".equals(arg) && i + 1 < args.length) {
                rulesFile = args[++i];
            } else if ("--lbs".equals(arg) && i + 1 < args.length) {
                numLbs = Integer.parseInt(args[++i]);
            } else if ("--fps".equals(arg) && i + 1 < args.length) {
                fpsPerLb = Integer.parseInt(args[++i]);
            } else if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            }
        }

        DpiMtMain engine = new DpiMtMain(numLbs, fpsPerLb);
        if (!rulesFile.isEmpty()) {
            engine.rules.loadRules(rulesFile);
        }
        for (String ip : blockIps) engine.rules.blockIP(ip);
        for (String app : blockApps) {
            AppType.fromString(app).ifPresentOrElse(
                    engine.rules::blockApp,
                    () -> System.err.println("[Rules] Unknown app: " + app)
            );
        }
        for (String dom : blockDomains) engine.rules.blockDomain(dom);

        if (!engine.process(input, output)) {
            System.exit(1);
        }
        System.out.println("\nOutput written to: " + output);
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
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)

                Example:
                  java com.packetanalyzer.cli.DpiMtMain test_dpi.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }
}
