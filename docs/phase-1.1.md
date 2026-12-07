# Phase 1.1 — Offline capture hardening

The two multithreaded engines process classic PCAP 2.4 files with microsecond timestamps in either byte order. The reader supports captured record lengths up to 65,535 bytes. Ethernet decoding covers IPv4, TCP, UDP, and the ICMP type and code. The filtering pipeline accepts unfragmented IPv4 TCP and UDP.

## Reading the report

| Field | Meaning |
| --- | --- |
| Read / Total Packets | Complete input records, including unsupported and malformed frames |
| Parsed | Records for which the packet parser produced a representation, including Ethernet-only records and ICMP |
| Forwarded | Records accepted by the filtered capture writer |
| Dropped | Records rejected by a filtering rule |
| Skipped | Complete records with an unsupported link type, network protocol, or transport, including IPv4 fragments |
| Errored | Complete records that failed packet parsing or could not be written |
| Record read errors | A fatal error reading the next PCAP record. The reader stops because the next record boundary cannot be trusted. |

On a completed run, **read = forwarded + dropped + skipped + errored**. Parsed overlaps those outcomes. A valid PCAP header followed immediately by EOF is an empty capture. An incomplete record after the header is a read error and is excluded from the complete-record total.

The engines continue after a malformed frame when its PCAP record boundary is intact. They preserve capture timestamps and original wire lengths when forwarding a snaplen-limited packet. A fatal input or output failure prevents publication of the staged output. Counts on a failed run describe work performed before failure.

## CLI and verification

Both DPI entry points exit with 0 after a completed run or a help request, 1 for a file or processing failure, and 2 for invalid arguments. Run `./build.ps1 -Test` with JDK 21 to verify the project fixture, parser boundaries, accounting, output preservation, and process exit codes. To include the optional reference-capture regression after building, run `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite <path-to-original-test_dpi.pcap>`.

## Capture library decision

**Recommendation: retain the Java reader for this offline milestone.** It keeps the CLI and Windows CI reproducible with just a JDK. The trade-off is maintaining PCAP validation and a deliberately limited set of decoders.

Pcap4J offers libpcap-backed offline reading, data-link identification, and a broader packet model. Adopting it would require Java dependencies, a compatible native library such as Npcap on Windows, and integration tests for native loading and compatibility with the existing packet model. Reconsider it when a required capture format or data-link type justifies those costs. [Pcap4J features and dependencies](https://github.com/kaitoy/pcap4j#features)
