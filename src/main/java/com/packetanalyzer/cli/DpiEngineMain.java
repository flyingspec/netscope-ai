package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.DpiEngine;

/**
 * Modular multi-threaded DPI Engine CLI supporting rules persistence and verbose mode.
 * Mirrors the original C++ {@code main_dpi.cpp}.
 */
public final class DpiEngineMain {

    private DpiEngineMain() {}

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
        DpiEngine engine = new DpiEngine(options.config);
        if (!engine.initialize() || !options.applyRules(engine.getRuleManager())
                || !engine.processFile(args[0], args[1])) {
            System.err.println("Failed to process file");
            System.exit(1);
        }
        System.out.println("Output written to: " + args[1]);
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
                  --queue-size <n>       Queue and ordered output window capacity (default: 10000)
                  --flow-limit <n>       Maximum retained flows per worker (default: 100000)
                  --verbose              Report worker and directional counts per flow

                Supported Apps for Blocking:
                  Google, YouTube, Facebook, Instagram, Twitter/X, Netflix, Amazon,
                  Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub
                """);
    }
}
