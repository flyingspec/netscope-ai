# Phase 1.1 — Offline capture hardening

The two multithreaded engines process classic PCAP 2.4 files with microsecond timestamps in either byte order. Ethernet decoding covers IPv4, TCP, UDP, and the ICMP type and code. The filtering pipeline accepts unfragmented IPv4 TCP and UDP.

An untagged Ethernet frame carrying a maximum-size IPv4 datagram occupies **65,549 bytes** (14 bytes of Ethernet header plus 65,535 bytes of IPv4). With a captured four-byte Ethernet frame check sequence (FCS), it occupies **65,553 bytes**. The reader therefore sets `MAX_CAPTURED_RECORD_BYTES = 0xffff + 14 + 4` and also checks the captured length against the file's snapshot length and the record's original length. This bound is specific to untagged Ethernet and IPv4. Arbitrary encapsulations and jumbo frames are outside the verified scope.

## Reading the report

| Field | Meaning |
| --- | --- |
| Read / Total Packets | Complete input records, including unsupported and malformed frames |
| Parsed | Records for which the packet parser produced a representation, including Ethernet-only records and ICMP |
| FP processed | Jobs dequeued by a fast-path worker. A policy exception can end processing before a decision. |
| FP forward decisions / FP drop decisions | Jobs for which the worker selected the corresponding action. Counted before submitting that action to ordered output. Each job has at most one decision. |
| Writer-accepted records | Complete records for which the staged writer returned success from `writePacket`. With workers, writes occur as ordered output retires decisions in input order. Buffered data can still fail at flush or publication. |
| Dropped / Dropped/Blocked | Drop decisions retired in input order. The single-threaded filter counts a drop when it processes the record. |
| Published records | Records included in the destination by this invocation. The count is zero until writer finalization and atomic destination replacement succeed. The operation result distinguishes a successfully published empty capture from failure. |
| Skipped | Complete records with an unsupported link type, network protocol, or transport, including IPv4 fragments |
| Errored | Malformed complete records, records rejected at admission after failure, and admitted records left unretired at shutdown (including a failed write). Each contributes once. |
| Record read errors | A fatal error reading the next PCAP record. The reader stops because the next record boundary cannot be trusted. |

After shutdown, **read = writer-accepted records + dropped + skipped + errored**. Parsed overlaps those outcomes. Worker decisions and publication are separate observations of the same records and are excluded from this sum. For example, three workers' forward decisions can yield one accepted write followed by a write failure. That invocation publishes zero records and preserves the prior destination. A valid PCAP header followed immediately by EOF is an empty capture. An incomplete record after the header is a read error and is excluded from the complete-record total.

`DpiStats.writerAcceptedRecords` is the writer counter. `getPublishedRecords()` returns the published count. The deprecated `forwardedPackets` field aliases the same atomic writer counter. Per-worker `FPStats.forwardDecisions()` and `dropDecisions()` are summed by `AggregatedStats.totalForwardDecisions()` and `totalDropDecisions()`. The older worker and pool accessors remain aliases. Live reads of different counters can span different instants. Compare final values after processing returns.

Total bytes sums captured frame lengths. TCP, UDP and other packet counts classify parsed records. Load-balancer received and dispatched counts measure dequeue and downstream handoff. Active connections counts retained tracker entries. Expired, evicted and reused count lifetime expiry, capacity removal and tuple reuse. Per-flow forward/reverse packet and byte totals describe the first observed tuple direction and its reverse, including blocked traffic. SNI extractions count TLS-name evidence and classification hits count evidence producing a specific application beyond HTTP, HTTPS or unknown. These traffic, flow and classification counters do not measure output writes.

The engines continue after a malformed frame when its PCAP record boundary is intact. They preserve capture timestamps and original wire lengths when forwarding a snaplen-limited packet. A fatal input or output failure prevents publication of the staged output. Counts on a failed run describe work performed before failure.

## CLI and verification

Both DPI entry points exit with 0 after a completed run or a help request, 1 for a file or processing failure, and 2 for invalid arguments. Run `./build.ps1 -Test` with JDK 21 to verify the project fixture, parser boundaries, accounting, output preservation, and process exit codes. To include the optional reference-capture regression after building, run `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite <path-to-original-test_dpi.pcap>`.

## Capture library decision

**Recommendation: retain the Java reader for this offline milestone.** It keeps the CLI and Windows CI reproducible with just a JDK. The trade-off is maintaining PCAP validation and a deliberately limited set of decoders.

Pcap4J offers libpcap-backed offline reading, data-link identification, and a broader packet model. Adopting it would require Java dependencies, a compatible native library such as Npcap on Windows, and integration tests for native loading and compatibility with the existing packet model. Reconsider it when a required capture format or data-link type justifies those costs. [Pcap4J features and dependencies](https://github.com/kaitoy/pcap4j#features)
