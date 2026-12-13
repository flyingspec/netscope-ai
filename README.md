# NetScope AI

NetScope AI inspects saved PCAP files and writes a filtered copy in the original packet order. It uses visible DNS questions, HTTP Host headers and TLS server names to identify traffic. Filtering runs offline and leaves the input capture unchanged.

The Java 21 engine extends [Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer) with bidirectional flow tracking and bounded multithreaded processing.

## Try it with four packets

The [bundled capture](src/test/resources/offline.pcap) contains one DNS query, one HTTP request and two TLS ClientHellos. This example removes the packet for `blocked.test` and keeps the other three.

Run the commands from the repository root in PowerShell with **JDK 21** on your `PATH`. The build recreates `out/`. The screenshots show output from this example with color added for readability.

### 1. Inspect the input

```powershell
.\build.ps1
java -cp out com.packetanalyzer.cli.SimpleSniMain src/test/resources/offline.pcap
```

Packets 3 and 4 both go to port 443. The TLS **Server Name Indication (SNI)** field tells them apart. Packet 3 names `blocked.test` and packet 4 names `allowed.test`.

![Input capture with four packets. Packet 3 shows blocked.test and packet 4 shows allowed.test.](docs/screenshots/input-packets.png)

### 2. Filter by domain

```powershell
java -cp out com.packetanalyzer.cli.DpiMtMain `
    src/test/resources/offline.pcap filtered.pcap `
    --block-domain blocked.test
```

The report shows **4 read, 1 dropped and 3 published**. The application breakdown and detected domains describe the input, so `blocked.test` still appears there. Look for `Published records: 3` at the end to confirm how many records reached `filtered.pcap`.

![End of the filter report showing two HTTPS packets, one HTTP packet and one DNS packet detected, with three records published to filtered.pcap.](docs/screenshots/filter-report.png)

### 3. Check the saved output

```powershell
java -cp out com.packetanalyzer.cli.SimpleSniMain filtered.pcap
```

The DNS and HTTP packets stay first. The original fourth packet, identifiable by source port `50004`, is now packet 3. Only `allowed.test` remains visible in TLS.

![Filtered capture with three packets in order. The only remaining TLS server name is allowed.test on the packet from source port 50004.](docs/screenshots/filtered-packets.png)

## Choosing a command

| To do this | Run after building |
| --- | --- |
| Inspect the first packet's headers and payload preview | `java -cp out com.packetanalyzer.cli.PacketAnalyzerMain filtered.pcap 1` |
| List packets and visible TLS server names | `java -cp out com.packetanalyzer.cli.SimpleSniMain filtered.pcap` |
| See filter rules, worker counts and queue options | `java -cp out com.packetanalyzer.cli.DpiMtMain --help` |

Pass the input and output paths before filter options. Use a separate output path. A successful run replaces an existing destination, while a fatal processing failure preserves it.

`PacketAnalyzerMain` accepts an optional positive packet limit. `SimpleSniMain` takes only an input path. For filenames beginning with a dash, use an explicit path such as `./-input.pcap` or `--rules ./-policy.txt`. Pass `-h` or `--help` alone for usage. Invalid arguments exit with code 2 before opening the capture or destination.

## What the offline engine handles

- Classic PCAP 2.4 with microsecond timestamps in either byte order. Filtering covers unfragmented IPv4 TCP and UDP over Ethernet.
- HTTP/1 Host headers, TLS ClientHello SNI, and DNS questions over UDP and TCP when the evidence is visible. Flow tracking keeps both directions of a conversation on the same worker.
- The single-threaded `SimpleDpiMain` checks DNS question names against domain policy over UDP and TCP. On TCP port 80, an HTTP request's domain or application block also applies to replies in the same conversation. A new TCP generation gets a fresh decision. Source-IP rules remain directional.
- Bounded queues and per-flow inspection buffers. The writer stages records in capture order and publishes the result only after processing succeeds.

See [offline capture behavior](docs/phase-1.1.md) for the difference between worker decisions, writer-accepted records and published records.

## Run the regression tests

```powershell
.\build.ps1 -Test
# Optional, with the original Packet_analyzer checkout alongside this repository
java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ..\Packet_analyzer\test_dpi.pcap
```

The [Phase 2 release](https://github.com/flyingspec/netscope-ai/pull/1) passed **1,262 assertions** in [Windows CI](https://github.com/flyingspec/netscope-ai/actions/runs/49141106704) and **1,514 assertions** locally with the optional 77-packet reference capture. [Development progress](PROGRESS.md) records the milestones and independent verification of DEF-B1 through DEF-B9.

## Scope and limitations

This phase works on saved captures. Live capture, access-control enforcement, ML, and a dashboard are future work. Encrypted payloads and encrypted ClientHello can limit hostname visibility. Out-of-order TCP reassembly, TLS ClientHellos spanning multiple TLS records, and per-frame FCS checksum verification are outside the current scope. Throughput has yet to be benchmarked.

Phase 2 removed the unused `QuicSniExtractor`. QUIC Initial decryption and QUIC SNI extraction remain outside the offline engine's scope.
