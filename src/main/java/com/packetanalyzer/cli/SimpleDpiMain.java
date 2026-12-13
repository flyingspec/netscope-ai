package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.Connection;
import com.packetanalyzer.dpi.ConnectionTracker;
import com.packetanalyzer.dpi.DpiStats;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.dpi.PacketAction;
import com.packetanalyzer.dpi.PacketJob;
import com.packetanalyzer.dpi.ProtocolInspector;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.FilteredCapture;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.pcap.RawPacket;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Single-threaded DPI engine CLI for learning and small captures.
 * Mirrors the original C++ {@code main_working.cpp}.
 */
public final class SimpleDpiMain {

    private static final class Flow {
        final FiveTuple tuple;
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets = 0;
        long bytes = 0;
        boolean blocked = false;

        Flow(FiveTuple tuple) {
            this.tuple = tuple;
        }
    }

    private SimpleDpiMain() {}

    public static void main(String[] args) {
        if (DpiArguments.help(args)) {
            printUsage();
            return;
        }
        if (args.length < 2 || !DpiArguments.isPathArgument(args[0]) || !DpiArguments.isPathArgument(args[1])) {
            System.err.println("Input and output capture paths are required");
            printUsage();
            System.exit(2);
            return;
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager rules = new RuleManager();

        try {
            for (int i = 2; i < args.length; i++) {
                String key = args[i];
                if (!"--block-ip".equals(key) && !"--block-app".equals(key) && !"--block-domain".equals(key)) {
                    throw new IllegalArgumentException("Unknown option: " + key);
                }
                if (++i == args.length || DpiArguments.isMissingValue(args[i])) {
                    throw new IllegalArgumentException("Missing value for option: " + key);
                }
                String value = args[i];
                switch (key) {
                    case "--block-ip" -> rules.blockIP(value);
                    case "--block-app" -> rules.blockApp(AppType.fromString(value).orElseThrow(
                            () -> new IllegalArgumentException("Unknown application: " + value)));
                    case "--block-domain" -> rules.blockDomain(value);
                }
            }
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage());
            printUsage();
            System.exit(2);
            return;
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                           ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        DpiStats stats = new DpiStats();
        boolean ok = FilteredCapture.process(inputFile, outputFile, (reader, writer) -> filter(reader, writer, rules, stats));
        stats.recordPublication(ok);
        System.out.println("Published records: " + stats.getPublishedRecords());
        if (!ok) System.exit(1);
        System.out.println("\nOutput written to: " + outputFile);
    }

    private static boolean filter(PcapReader reader, PcapWriter writer, RuleManager rules, DpiStats stats) {
        Map<FiveTuple, Flow> flows = new LinkedHashMap<>();
        Map<AppType, Long> appStats = new EnumMap<>(AppType.class);
        ConnectionTracker dnsTracker = new ConnectionTracker(0);
        ConnectionTracker httpTracker = new ConnectionTracker(0);

        try {
            System.out.println("[DPI] Processing packets...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                ParsedPacket parsed = stats.parseForFiltering(raw, reader.isEthernet());
                if (parsed == null) {
                    continue;
                }

                FiveTuple tuple = new FiveTuple(
                        parsed.getSrcIpRaw(), parsed.getDestIpRaw(),
                        parsed.getSrcPort(), parsed.getDestPort(), parsed.getProtocol()
                );

                Flow flow = flows.computeIfAbsent(tuple, Flow::new);
                flow.packets++;
                flow.bytes += raw.getData().length;

                Connection http = null;
                if (parsed.isHasTcp() && (tuple.getDstPort() == 80 || tuple.getSrcPort() == 80)) {
                    PacketJob job = PacketJob.fromParsed(raw, parsed, stats.totalPackets.get(), stats.getCaptureMicros());
                    http = httpTracker.observe(job);
                    if (tuple.getDstPort() == 80) {
                        // Restore request evidence only from the current TCP generation.
                        flow.appType = http.getAppType();
                        flow.sni = http.getSni();
                    }
                }

                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS)
                        && flow.sni.isEmpty() && parsed.isHasTcp() && parsed.getDestPort() == 443
                        && parsed.getPayloadLength() > 5) {
                    Optional<String> sni = SniExtractor.extract(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                    if (sni.isPresent()) {
                        flow.sni = sni.get();
                        flow.appType = AppType.sniToAppType(sni.get());
                    }
                }

                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP)
                        && flow.sni.isEmpty() && parsed.isHasTcp() && parsed.getDestPort() == 80
                        && parsed.getPayloadLength() > 0) {
                    Optional<String> host = HttpHostExtractor.extract(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                    if (host.isPresent()) {
                        flow.sni = host.get();
                        AppType app = AppType.sniToAppType(host.get());
                        flow.appType = (app == AppType.HTTPS) ? AppType.HTTP : app;
                    }
                }

                if (flow.appType == AppType.UNKNOWN
                        && (parsed.getDestPort() == 53 || parsed.getSrcPort() == 53)) {
                    flow.appType = AppType.DNS;
                }

                if (flow.appType == AppType.UNKNOWN) {
                    if (parsed.getDestPort() == 443) {
                        flow.appType = AppType.HTTPS;
                    } else if (parsed.getDestPort() == 80) {
                        flow.appType = AppType.HTTP;
                    }
                }

                boolean wasBlocked = flow.blocked;
                if (http != null && tuple.getDstPort() == 80) {
                    http.setAppType(flow.appType);
                    http.setSni(flow.sni);
                }
                // TCP requests to port 80 remain on the HTTP path, including when sourced from port 53.
                if (http != null && http.getAction() == PacketAction.DROP) {
                    flow.blocked = true;
                } else if (flow.appType == AppType.DNS && (!parsed.isHasTcp() || tuple.getDstPort() != 80)) {
                    PacketJob job = PacketJob.fromParsed(raw, parsed, stats.totalPackets.get(), stats.getCaptureMicros());
                    flow.blocked = shouldBlockDns(job, flow, dnsTracker, rules);
                } else if (http != null || !flow.blocked) {
                    var reason = rules.shouldBlock(tuple.getSrcIp(), tuple.getDstPort(), flow.appType, flow.sni);
                    flow.blocked = reason.isPresent();
                    if (http != null && tuple.getDstPort() == 80
                            && reason.isPresent() && reason.get().appliesToConversation()) {
                        httpTracker.blockConnection(http);
                    }
                }
                if (!wasBlocked && flow.blocked) {
                    System.out.print("[BLOCKED] " + parsed.getSrcIp() + " -> " + parsed.getDestIp()
                            + " (" + flow.appType.getDisplayName());
                    if (!flow.sni.isEmpty()) {
                        System.out.print(": " + flow.sni);
                    }
                    System.out.println(")");
                }

                appStats.merge(flow.appType, 1L, Long::sum);

                if (flow.blocked) {
                    stats.droppedPackets.incrementAndGet();
                } else {
                    if (writer.writePacket(raw.getHeader().getTsSec(), raw.getHeader().getTsUsec(),
                            raw.getData(), raw.getHeader().getOrigLen())) {
                        stats.writerAcceptedRecords.incrementAndGet();
                    } else {
                        stats.erroredPackets.incrementAndGet();
                    }
                }
            }
        } catch (java.io.UncheckedIOException e) {
            stats.recordReadErrors.incrementAndGet();
            System.err.println(e.getMessage());
        }

        System.out.print(stats.inputReport());
        printReport(stats.totalPackets.get(), stats.writerAcceptedRecords.get(), stats.droppedPackets.get(), flows, appStats);
        return stats.allRecordsAccountedFor();
    }

    private static boolean shouldBlockDns(PacketJob job, Flow flow, ConnectionTracker tracker, RuleManager rules) {
        Connection connection = tracker.observe(job);
        if (connection.getAction() == PacketAction.DROP) {
            flow.sni = connection.getSni();
            return true;
        }

        ProtocolInspector.inspect(job, connection, tracker);
        Optional<RuleManager.BlockReason> reason = rules.shouldBlockPacket(
                flow.tuple.getSrcIp(), flow.tuple.getDstPort(), connection.getAppType(),
                connection.getSni(), connection.consumePacketHosts());
        if (reason.isPresent()) {
            var match = reason.get();
            RuleManager.applyMatchedRuleMetadata(connection, match);
            if (match.appliesToConversation()) {
                tracker.blockConnection(connection);
            } else {
                tracker.recordBlockedPacket(connection);
            }
        }
        flow.sni = connection.getSni();
        return reason.isPresent();
    }

    private static void printReport(long totalPackets, long forwarded, long dropped,
                                    Map<FiveTuple, Flow> flows, Map<AppType, Long> appStats) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                               ║%n", totalPackets);
        System.out.printf("║ Writer-accepted records: %5d                               ║%n", forwarded);
        System.out.printf("║ Dropped:            %10d                               ║%n", dropped);
        System.out.printf("║ Active Flows:       %10d                               ║%n", flows.size());
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.println("║                    APPLICATION BREAKDOWN                     ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");

        List<Map.Entry<AppType, Long>> sortedApps = new ArrayList<>(appStats.entrySet());
        sortedApps.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));

        for (Map.Entry<AppType, Long> entry : sortedApps) {
            double pct = totalPackets > 0 ? (100.0 * entry.getValue() / totalPackets) : 0.0;
            int barLen = (int) (pct / 5.0);
            String bar = "#".repeat(Math.max(0, barLen));
            System.out.printf("║ %-15s%8d %5.1f%% %-20s         ║%n",
                    entry.getKey().getDisplayName(), entry.getValue(), pct, bar);
        }
        System.out.println("╚══════════════════════════════════════════════════════════════╝");

        System.out.println("\n[Detected Applications/Domains]");
        Map<String, AppType> uniqueSnis = new HashMap<>();
        for (Flow flow : flows.values()) {
            if (!flow.sni.isEmpty()) {
                uniqueSnis.put(flow.sni, flow.appType);
            }
        }
        for (Map.Entry<String, AppType> entry : uniqueSnis.entrySet()) {
            System.out.println("  - " + entry.getKey() + " -> " + entry.getValue().getDisplayName());
        }

    }

    private static void printUsage() {
        System.out.println("""

                DPI Engine - Deep Packet Inspection System
                ==========================================

                Usage: java com.packetanalyzer.cli.SimpleDpiMain <input.pcap> <output.pcap> [options]

                Options:
                  --block-ip <ip>        Block traffic from source IP
                  --block-app <app>      Block application (YouTube, Facebook, etc.)
                  --block-domain <dom>   Block domain (substring match)

                Example:
                  java com.packetanalyzer.cli.SimpleDpiMain capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50
                """);
    }
}
