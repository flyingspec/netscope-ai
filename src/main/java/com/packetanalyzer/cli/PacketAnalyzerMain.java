package com.packetanalyzer.cli;

import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.io.UncheckedIOException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * CLI tool displaying detailed layer-by-layer packet summaries from a PCAP file.
 * Mirrors the original C++ {@code main.cpp} / {@code packet_analyzer} target.
 */
public final class PacketAnalyzerMain {

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private PacketAnalyzerMain() {}

    public static void main(String[] args) {
        if (DpiArguments.help(args)) {
            printUsage();
            return;
        }
        if (args.length < 1 || args.length > 2 || !DpiArguments.isPathArgument(args[0])) {
            System.err.println("A single input capture path and optional packet limit are required");
            printUsage();
            System.exit(2);
            return;
        }

        String filename = args[0];
        int maxPackets = -1;
        if (args.length == 2) {
            try {
                maxPackets = Integer.parseInt(args[1]);
                if (maxPackets <= 0) {
                    throw new IllegalArgumentException("max_packets must be positive");
                }
            } catch (IllegalArgumentException e) {
                System.err.println("Invalid max_packets value: " + args[1]);
                printUsage();
                System.exit(2);
                return;
            }
        }

        System.out.println("====================================");
        System.out.println("     Packet Analyzer v1.0");
        System.out.println("====================================\n");

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(filename)) {
                System.exit(1);
            }

            System.out.println("\n--- Reading packets ---");

            int packetCount = 0;
            int parseErrors = 0;
            int skipped = 0;
            RawPacket raw;

            boolean readFailed = false;
            try {
                while ((raw = reader.readNextPacket()) != null) {
                    packetCount++;
                    ParsedPacket parsed = reader.isEthernet() ? PacketParser.parse(raw) : null;
                    if (parsed != null) {
                        printPacketSummary(parsed, packetCount);
                    } else if (!reader.isEthernet()) {
                        skipped++;
                    } else {
                        System.err.println("Warning: Failed to parse packet #" + packetCount);
                        parseErrors++;
                    }

                    if (maxPackets > 0 && packetCount >= maxPackets) {
                        System.out.println("\n(Stopped after " + maxPackets + " packets)");
                        break;
                    }
                }
            } catch (UncheckedIOException e) {
                System.err.println(e.getMessage());
                readFailed = true;
            }

            System.out.println("\n====================================");
            System.out.println("Summary:");
            System.out.println("  Total packets read:  " + packetCount);
            System.out.println("  Parsed:              " + (packetCount - parseErrors - skipped));
            System.out.println("  Skipped:             " + skipped);
            System.out.println("  Parse errors:        " + parseErrors);
            System.out.println("  Record read errors:  " + (readFailed ? 1 : 0));
            System.out.println("====================================");
            if (readFailed) System.exit(1);
        }
    }

    private static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        String timeStr = TIME_FMT.format(Instant.ofEpochSecond(pkt.getTimestampSec()));

        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.printf("Time: %s.%06d%n", timeStr, pkt.getTimestampUsec());

        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.getSrcMac());
        System.out.println("  Destination MAC: " + pkt.getDestMac());
        System.out.printf("  EtherType:       0x%04x", pkt.getEtherType());
        if (pkt.getEtherType() == PacketParser.EtherType.IPV4) {
            System.out.print(" (IPv4)");
        } else if (pkt.getEtherType() == PacketParser.EtherType.IPV6) {
            System.out.print(" (IPv6)");
        } else if (pkt.getEtherType() == PacketParser.EtherType.ARP) {
            System.out.print(" (ARP)");
        }
        System.out.println();

        if (pkt.isHasIp()) {
            System.out.println("\n[IPv" + pkt.getIpVersion() + "]");
            System.out.println("  Source IP:      " + pkt.getSrcIp());
            System.out.println("  Destination IP: " + pkt.getDestIp());
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.getProtocol()));
            System.out.println("  TTL:            " + pkt.getTtl());
        }

        if (pkt.getIcmpType() >= 0) {
            System.out.println("\n[ICMP]");
            System.out.println("  Type: " + pkt.getIcmpType() + "  Code: " + pkt.getIcmpCode());
        }

        if (pkt.isHasTcp()) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
            System.out.println("  Sequence Number:  " + pkt.getSeqNumber());
            System.out.println("  Ack Number:       " + pkt.getAckNumber());
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.getTcpFlags()));
        }

        if (pkt.isHasUdp()) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
        }

        if (pkt.getPayloadLength() > 0) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.getPayloadLength() + " bytes");
            System.out.print("  Preview: ");
            int previewLen = Math.min(pkt.getPayloadLength(), 32);
            byte[] data = pkt.getRawData();
            int offset = pkt.getPayloadOffset();
            for (int i = 0; i < previewLen; i++) {
                System.out.printf("%02x ", data[offset + i] & 0xFF);
            }
            if (pkt.getPayloadLength() > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    private static void printUsage() {
        System.out.println("Usage: java com.packetanalyzer.cli.PacketAnalyzerMain <pcap_file> [max_packets]");
        System.out.println("\nArguments:");
        System.out.println("  pcap_file   - Path to a .pcap file captured by Wireshark");
        System.out.println("  max_packets - (Optional) Maximum number of packets to display");
    }
}
