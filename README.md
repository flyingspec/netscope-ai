# NetScope AI

NetScope AI is a Java 21 tool for inspecting recorded network traffic and writing filtered PCAP files. It extends the original [Packet_analyzer project](https://github.com/perryvegehan/Packet_analyzer) with bidirectional flow tracking, bounded multithreaded processing, and capture-order output.

## Run an example

From the repository root in PowerShell, with JDK 21 on your PATH:

```powershell
.\build.ps1
java -cp out com.packetanalyzer.cli.DpiMtMain src/test/resources/offline.pcap filtered.pcap --block-domain blocked.test
```

The bundled four-record fixture produces a filtered capture with three retained records. The CLI reports forwarded, dropped, skipped, and errored records. Use `DpiMtMain --help` with the same Java classpath to see rule and worker options.

## What the offline engine handles

- Classic PCAP 2.4 with microsecond timestamps in either byte order. Filtering covers unfragmented IPv4 TCP and UDP over Ethernet.
- HTTP/1 Host headers, TLS ClientHello SNI, and DNS questions over UDP and TCP when the evidence is visible. Flow tracking keeps both directions of a conversation on the same worker.
- Bounded queues and per-flow inspection buffers. The writer retains packet order and stages output before publishing it, so a fatal processing failure preserves the existing destination.

## Latest progress

The current Phase 2 working tree includes the A-01 Ethernet metadata repair. The reader identifies Ethernet from the low 16 bits of the classic PCAP link-type field, preserves FCS metadata and frame bytes, and rejects headers with reserved bits set. Before the repair, a valid four-record fixture with explicit FCS metadata produced only a 24-byte header. The regression now checks complete output bytes across all three filtering CLIs.

The latest local working-tree validation passed **837 assertions** with the bundled suite and **1,089 assertions** with the optional 77-packet reference capture. The FCS regression covered **24 cases** across the single-threaded CLI and both multithreaded CLIs. Independent review of A-01 is pending. These results include local source and test changes beyond this README commit.

```powershell
.\build.ps1 -Test
# Optional, with the original Packet_analyzer checkout alongside this repository
java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ..\Packet_analyzer\test_dpi.pcap
```

The build script recreates `out/`. See [offline capture behavior](docs/phase-1.1.md) for report fields and [development progress](PROGRESS.md) for the milestone history.

## Scope and limitations

This phase works on saved captures. Live capture, access-control enforcement, ML, and a dashboard are future work. Encrypted payloads and encrypted ClientHello can limit hostname visibility. Out-of-order TCP reassembly, TLS ClientHellos spanning multiple TLS records, and per-frame FCS checksum verification are outside the current scope. Throughput has yet to be benchmarked.
