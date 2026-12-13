package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.SniExtractor;
import com.packetanalyzer.parser.PacketParser;
import com.packetanalyzer.parser.ParsedPacket;
import com.packetanalyzer.pcap.PcapReader;
import com.packetanalyzer.pcap.RawPacket;

import java.util.Optional;

/**
 * Simple single-threaded SNI extraction test CLI.
 * Mirrors the original C++ {@code main_simple.cpp}.
 */
public final class SimpleSniMain {

    private SimpleSniMain() {}

    public static void main(String[] args) {
        if (DpiArguments.help(args)) {
            System.out.println("Usage: java com.packetanalyzer.cli.SimpleSniMain <pcap_file>");
            return;
        }
        if (args.length != 1 || !DpiArguments.isPathArgument(args[0])) {
            System.err.println("Usage: java com.packetanalyzer.cli.SimpleSniMain <pcap_file>");
            System.exit(2);
            return;
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(args[0])) {
                System.exit(1);
            }

            int count = 0;
            int tlsCount = 0;
            System.out.println("Processing packets...");

            RawPacket raw;
            while ((raw = reader.readNextPacket()) != null) {
                count++;
                ParsedPacket parsed = reader.isEthernet() ? PacketParser.parse(raw) : null;
                if (parsed == null || !parsed.isHasIp()) {
                    continue;
                }

                System.out.print("Packet " + count + ": "
                        + parsed.getSrcIp() + ":" + parsed.getSrcPort()
                        + " -> " + parsed.getDestIp() + ":" + parsed.getDestPort());

                if (parsed.isHasTcp() && parsed.getDestPort() == 443 && parsed.getPayloadLength() > 0) {
                    Optional<String> sni = SniExtractor.extract(
                            parsed.getRawData(), parsed.getPayloadOffset(), parsed.getPayloadLength());
                    if (sni.isPresent()) {
                        System.out.print(" [SNI: " + sni.get() + "]");
                        tlsCount++;
                    }
                }
                System.out.println();
            }

            System.out.println("\nTotal packets: " + count);
            System.out.println("SNI extracted: " + tlsCount);
        } catch (java.io.UncheckedIOException e) {
            System.err.println(e.getMessage());
            System.exit(1);
        }
    }
}
