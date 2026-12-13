# NetScope AI

NetScope AI is a Java 21 tool for inspecting recorded network traffic and writing filtered PCAP files. It extends the original [Packet_analyzer project](https://github.com/perryvegehan/Packet_analyzer) with bidirectional flow tracking, bounded multithreaded processing, and capture-order output.

## Run an example

From the repository root in PowerShell, with JDK 21 on your PATH:

```powershell
.\build.ps1
java -cp out com.packetanalyzer.cli.DpiMtMain src/test/resources/offline.pcap filtered.pcap --block-domain blocked.test
```

The bundled four-record fixture produces a filtered capture with three retained records. The CLI reports forwarded, dropped, skipped, and errored records. Use `DpiMtMain --help` with the same Java classpath to see rule and worker options.

## CLI arguments

Pass the input and output paths before filter options. `PacketAnalyzerMain` takes an input path and an optional positive packet limit. `SimpleSniMain` takes only an input path. For filenames beginning with a dash, use an explicit path such as `./-input.pcap`, `./--output.pcap`, or `--rules ./-policy.txt`. Pass `-h` or `--help` alone for usage. Invalid argument lists exit with code 2 before opening the capture or destination.

## What the offline engine handles

- Classic PCAP 2.4 with microsecond timestamps in either byte order. Filtering covers unfragmented IPv4 TCP and UDP over Ethernet.
- HTTP/1 Host headers, TLS ClientHello SNI, and DNS questions over UDP and TCP when the evidence is visible. Flow tracking keeps both directions of a conversation on the same worker.
- The single-threaded `SimpleDpiMain` checks DNS question names against domain policy over UDP and TCP. On TCP port 80, an HTTP request's domain or application block also applies to replies in the same conversation. A new TCP generation gets a fresh decision. Source-IP rules remain directional.
- Bounded queues and per-flow inspection buffers. The writer retains packet order and stages output before publishing it, so a fatal processing failure preserves the existing destination.

## Latest progress

Phase 2 offline implementation is complete. On December 13, 2026, Antigravity independently verified all nine final-audit repairs (DEF-B1 through DEF-B9). Java 21 compilation succeeded. The self-contained suite passed **1,262 assertions** and the suite with the optional 77-packet reference capture passed **1,514 assertions**.

```powershell
.\build.ps1 -Test
# Optional, with the original Packet_analyzer checkout alongside this repository
java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ..\Packet_analyzer\test_dpi.pcap
```

The build script recreates `out/`. See [offline capture behavior](docs/phase-1.1.md) for report fields and [development progress](PROGRESS.md) for the milestone history.

## Scope and limitations

This phase works on saved captures. Live capture, access-control enforcement, ML, and a dashboard are future work. Encrypted payloads and encrypted ClientHello can limit hostname visibility. Out-of-order TCP reassembly, TLS ClientHellos spanning multiple TLS records, and per-frame FCS checksum verification are outside the current scope. Throughput has yet to be benchmarked.

Phase 2 removed the unused `QuicSniExtractor`. QUIC Initial decryption and QUIC SNI extraction remain outside the offline engine's scope.
