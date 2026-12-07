package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.DpiEngine;

import java.util.ArrayList;
import java.util.List;

/**
 * Modular multi-threaded DPI Engine CLI supporting rules persistence and verbose mode.
 * Mirrors the original C++ {@code main_dpi.cpp}.
 */
public final class DpiEngineMain {

    private DpiEngineMain() {}

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DpiEngine.Config config = new DpiEngine.Config();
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
                config.setNumLoadBalancers(Integer.parseInt(args[++i]));
            } else if ("--fps".equals(arg) && i + 1 < args.length) {
                config.setFpsPerLb(Integer.parseInt(args[++i]));
            } else if ("--verbose".equals(arg)) {
                config.setVerbose(true);
            } else if ("--help".equals(arg) || "-h".equals(arg)) {
                printUsage();
                return;
            }
        }

        DpiEngine engine = new DpiEngine(config);
        if (!engine.initialize()) {
            System.err.println("Failed to initialize DPI engine");
            System.exit(1);
        }

        if (!rulesFile.isEmpty()) {
            engine.loadRules(rulesFile);
        }

        for (String ip : blockIps) engine.blockIP(ip);
        for (String app : blockApps) engine.blockApp(app);
        for (String domain : blockDomains) engine.blockDomain(domain);

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            System.exit(1);
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }

    private static void printUsage() {
        System.out.println("""

                ╔══════════════════════════════════════════════════════════════╗
                ║                    DPI ENGINE v1.0                           ║
                ║               Deep Packet Inspection System                  ║
                ╚══════════════════════════════════════════════════════════════╝

                Usage: java com.packetanalyzer.cli.DpiEngineMain <input.pcap> <output.pcap> [options]

                Arguments:
                  input.pcap     Input PCAP file (captured user traffic)
                  output.pcap    Output PCAP file (filtered traffic to internet)

                Options:
                  --block-ip <ip>        Block packets from source IP
                  --block-app <app>      Block application (e.g., YouTube, Facebook)
                  --block-domain <dom>   Block domain (supports wildcards: *.facebook.com)
                  --rules <file>         Load blocking rules from file
                  --lbs <n>              Number of load balancer threads (default: 2)
                  --fps <n>              FP threads per LB (default: 2)
                  --verbose              Enable verbose output

                Supported Apps for Blocking:
                  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
                  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub
                """);
    }
}
