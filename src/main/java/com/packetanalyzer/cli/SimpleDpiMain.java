package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.HttpHostExtractor;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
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
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        RuleManager rules = new RuleManager();

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if ("--block-ip".equals(arg) && i + 1 < args.length) {
                rules.blockIP(args[++i]);
            } else if ("--block-app".equals(arg) && i + 1 < args.length) {
                String appName = args[++i];
                AppType.fromString(appName).ifPresentOrElse(
                        rules::blockApp,
                        () -> System.err.println("[Rules] Unknown app: " + appName)
                );
            } else if ("--block-domain".equals(arg) && i + 1 < args.length) {
                rules.blockDomain(args[++i]);
            } else if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            }
        }

        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                    DPI ENGINE v1.0                           ║");
        System.out.println("╚══════════════════════════════════════════════════════════════╝\n");

        Map<FiveTuple, Flow> flows = new LinkedHashMap<>();
        long totalPackets = 0;
        long forwarded = 0;
        long dropped = 0;
        Map<AppType, Long> appStats = new EnumMap<>(AppType.class);

        try (PcapReader reader = new PcapReader();
             PcapWriter writer = new PcapWriter()) {
            if (!reader.open(inputFile)) {
                System.exit(1);
            }
            if (!writer.open(outputFile)) {
                System.err.println("Error: Cannot open output file");
                System.exit(1);
            }

            writer.writeGlobalHeader(reader.getGlobalHeader());
            System.out.println("[DPI] Processing packets...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                totalPackets++;
                ParsedPacket parsed = PacketParser.parse(raw);
                if (parsed == null || !parsed.isHasIp()
                        || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                    continue;
                }

                FiveTuple tuple = new FiveTuple(
                        parsed.getSrcIpRaw(), parsed.getDestIpRaw(),
                        parsed.getSrcPort(), parsed.getDestPort(), parsed.getProtocol()
                );

                Flow flow = flows.computeIfAbsent(tuple, Flow::new);
                flow.packets++;
                flow.bytes += raw.getData().length;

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

                if (!flow.blocked) {
                    boolean blocked = rules.shouldBlock(
                            tuple.getSrcIp(), tuple.getDstPort(), flow.appType, flow.sni).isPresent();
                    if (blocked) {
                        flow.blocked = true;
                        System.out.print("[BLOCKED] " + parsed.getSrcIp() + " -> " + parsed.getDestIp()
                                + " (" + flow.appType.getDisplayName());
                        if (!flow.sni.isEmpty()) {
                            System.out.print(": " + flow.sni);
                        }
                        System.out.println(")");
                    }
                }

                appStats.merge(flow.appType, 1L, Long::sum);

                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    writer.writePacket(raw.getHeader().getTsSec(), raw.getHeader().getTsUsec(), raw.getData());
                }
            }
        }

        printReport(totalPackets, forwarded, dropped, flows, appStats, outputFile);
    }

    private static void printReport(long totalPackets, long forwarded, long dropped,
                                    Map<FiveTuple, Flow> flows, Map<AppType, Long> appStats,
                                    String outputFile) {
        System.out.println();
        System.out.println("╔══════════════════════════════════════════════════════════════╗");
        System.out.println("║                      PROCESSING REPORT                       ║");
        System.out.println("╠══════════════════════════════════════════════════════════════╣");
        System.out.printf("║ Total Packets:      %10d                               ║%n", totalPackets);
        System.out.printf("║ Forwarded:          %10d                               ║%n", forwarded);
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

        System.out.println("\nOutput written to: " + outputFile);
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
