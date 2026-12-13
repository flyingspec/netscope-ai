# NetScope AI progress

## Phase 1.1 — Offline capture hardening

The seven audit items are addressed on `phase-1-offline-tests`. Both DPI engines account for complete input records, distinguish damaged capture files from malformed frames, enforce protocol lengths, and use consistent CLI exit codes. The basic analyzer exposes ICMP type and code. The milestone records the recommendation to retain the custom offline reader. [Behavior and library decision](docs/phase-1.1.md)

The self-contained Java 21 suite passed 202 assertions locally. Including the original 77-packet reference capture raised the total to 307. Windows CI runs the self-contained suite on each push. [Windows workflow and run history](https://github.com/flyingspec/netscope-ai/actions/workflows/offline-tests.yml?query=branch%3Aphase-1-offline-tests)

The implementation supports classic microsecond PCAP with Ethernet/IPv4 filtering. Formal acceptance of that format boundary remains open.

## Phase 2 Milestone 1 — Bidirectional flow identity and worker ownership

Both multithreaded CLIs now route a TCP or UDP conversation through one load balancer to one fast-path worker. The flow key pairs each IPv4 address with its port and includes the transport protocol. The packet retains its original source and destination for filtering. Source-IP and destination-port matches drop the matching direction. Application and domain matches use evidence learned on the conversation.

Both CLIs accept `--verbose` to report the owner and directional packet and byte counts for each retained flow. Forward means the direction of the first packet observed for that flow, including when capture starts with a reply. Bytes count captured Ethernet frames and include dropped packets. Identical source and destination endpoints count in the first-observed direction.

Local verification on 7 December 2026 passed 302 assertions with `./build.ps1 -Test` and 554 including the reference capture with `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ../Packet_analyzer/test_dpi.pcap`. Both CLIs ran with one worker and with two load balancers and two workers each. All four reference runs accounted for 77 packets, 43 observed directional tuples and 27 logical conversations, with exactly one owner and matching directional counts for every conversation. The synthetic policy fixture produced the same forwarded records across all four runs, including their timestamps, captured bytes and original wire lengths.

Milestone 1 was pushed as `8b08bd5`. Its [Windows CI run](https://github.com/flyingspec/netscope-ai/actions/runs/47898621474) passed.

## Phase 2 Milestone 2 — Flow lifecycle and retention

Both offline engines use the same worker-local tracker. TCP establishment requires an initiator SYN, a reverse SYN-ACK and a subsequent initiator ACK. Captures beginning without the initial SYN are marked midstream. One FIN half-closes the conversation, FINs from both directions close it, and RST closes it immediately. Transport transitions preserve classification and blocking. A bare SYN following observed closure begins a fresh generation with fresh counters, evidence and policy. These transitions use observed flags and direction. Sequence-number validation and undetected closes remain limitations.

Idle expiry uses the largest capture timestamp observed by the reader through the current record. Each worker advances on its next packet and all workers advance at EOF. An entry expires at 60 idle seconds for UDP or 300 for TCP. Earlier timestamps cannot move the clock backward. Closed entries retain trailing packets until expiry, eviction or a new generation. At capacity, a worker evicts its least recently touched entry. The default cap is 100,000 conversations per worker, configurable through `--flow-limit`. The reports count expiry, capacity eviction and tuple reuse separately. Retained entries supply the end-of-run domain inventory.

On 8 December 2026 the self-contained suite passed 361 assertions locally. Including the reference capture passed 613. Both CLIs passed one- and four-worker replays that check exact forwarded records after a blocked reset and tuple reuse, capture-time gaps, capacity pressure and backward timestamps. The reference still yields 27 conversations from 43 directional tuples. The next milestone is shared protocol-aware DPI extraction.

## Phase 2 Milestone 3 — Shared protocol inspection

Both multithreaded CLIs inspect complete HTTP/1 request headers, TLS ClientHello server names and DNS questions through one worker entry point. A later complete HTTP request or DNS question can update the name on an open flow. DNS inspection supports ordinary uncompressed questions over UDP and a single length-prefixed message over TCP.

For client traffic to TCP ports 80, 443 and 53, workers can retain one partial message per flow. On-demand payload buffers are limited to 16 KiB per flow and 4 MiB per worker. Contiguous segments and identical overlapping bytes can complete a message. Gaps and conflicting overlaps discard the partial message. Filtering takes effect on the packet that supplies sufficient evidence. HTTP pipelining, out-of-order reconstruction, and TLS handshakes spanning multiple TLS records remain outside this scope.

Local verification passed 464 self-contained assertions and 716 with the 77-packet reference capture. The regression fixtures exercise both CLIs, split messages, retransmissions, gaps, conflicting overlap and worker buffer capacity.

## Phase 2 Milestone 4 — Ordered offline output and worker failure

Both multithreaded engines now emit forwarded records in their original input sequence. Each parsed job reserves an output slot before dispatch, and a forward or drop decision retires that slot in sequence. The shared ordered writer bounds outstanding jobs by the configured queue capacity. Both CLIs accept `--queue-size`, with a default of 10,000. Workers serialize writes while retiring consecutive decisions. The throughput impact has not been benchmarked.

A worker failure wakes a waiting reader. Shutdown joins the workers, counts outstanding admitted records as errors, and discards the temporary capture on failure. The regressions interrupt a fast-path worker and a load balancer in each CLI under a capacity-one configuration. Each process returned failure within the test deadline and preserved the existing destination file.

Local verification passed 488 self-contained assertions and 740 including the reference capture. A separate replay of 4,096 input records produced the expected 3,072 forwarded records byte for byte in input order in both engines with one and four workers.

## Phase 2 hardening — Audit fixes and failure recovery

`HttpHostExtractor` tracks request body framing (`Content-Length` and supported `Transfer-Encoding: chunked`) across TCP segments without creating Host evidence from body or trailer bytes, retains per-direction TCP sequence tracking (`httpSeqActive`) across completed single-segment requests and partial headers in `READY`, rejects control bytes consistently across whole and split headers, and ignores uninitiated `srcPort == 80` responses (`HTTP/...` or non-request first lines) so symmetric `80 <-> 80` traffic does not suspend client inspection.

Multi-request TCP segments no longer drop flows without a matching rule: `HttpHostExtractor` records all Hosts parsed in the segment, and both `DpiEngine` (`FastPathProcessor`) and `DpiMtMain` evaluate `RuleManager.shouldBlockPacket(...)` across all packet Hosts. Conversation-wide `APP` and `DOMAIN` rules take precedence over directional `IP` and `PORT` rules, and `RuleManager.applyMatchedRuleMetadata(...)` restores the matching earlier Host and application classification on the blocked flow when a later request in the same segment overwrote it.

Authority and SNI validation reject malformed DNS labels, invalid IPv4/IPv6 HTTP Host authorities, and malformed TLS SNIs without classifying them as confirmed domains, while keeping `MISSING` distinct from `MALFORMED` in `SniExtractor` (including legacy ClientHellos without an extensions field). TCP tuple reuse requires a bare `SYN`, rejecting `SYN|FIN` after flow closure.

`DpiEngine` snapshots `queueSize` at construction and serializes `start()`, `stop()`, and `readerThread` startup under `lifecycleLock`. Both `DpiEngine` and `DpiMtMain` finish worker shutdown and `OrderedOutput.finish()` reconciliation before rethrowing `Error`s. Four deterministic failure suites (`StartupFailureTests`, `MtStartupFailureTests`, `RuntimeFailureTests`, `MtRuntimeFailureTests`) cover partial startup failure, concurrent start/stop, worker exceptions/`Error`s, writer failures with full admission windows, and mixed retired+outstanding failure accounting; `OfflineHardeningTests` executes all four and aggregates their non-zero assertion total into one summary check in `PacketAnalyzerTestSuite`.

Remaining limitations: capture ingestion supports classic microsecond PCAP 2.4 over Ethernet/IPv4 (unfragmented TCP/UDP) only; out-of-order TCP segment reassembly, HTTP pipelining across gaps, and multi-record TLS ClientHellos remain out of scope; `OrderedOutput` throughput impact has not been benchmarked; and automated verification uses `./build.ps1 -Test` (`PacketAnalyzerTestSuite`) rather than Maven's test lifecycle (`pom.xml` configures compilation/packaging without JUnit 5 or Surefire).

Local verification after all Phase 2 hardening fixes passed 717 self-contained assertions with `./build.ps1 -Test` and 969 including the 77-packet reference capture with `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ..\Packet_analyzer\test_dpi.pcap`.

## Phase 2 Batch 1 — Rules loading, capture ownership, and atomic publication

`IpUtils.parseStrictIp()` and `RuleManager.loadRules()` validate rules files (regular-file readability, known sections, strict IPv4 octets, known `AppType` names, `0..65535` ports, and domain/wildcard rules) before mutating policy state. `DpiEngine.initializeLocked()` clears `fpManager`, `lbManager`, `globalConnTable`, and `initializedRulesFile` up front and returns `false` if loading fails, preventing `processFile()` from falling back to stale policy; `processFile()` also reinitializes if `config.getRulesFile()` changed after initialization.

`DpiEngine` guards `processFile()` with `captureInProgress` (`AtomicBoolean`) from entry through final reporting, `FilteredCapture` publication/cleanup, and `finally` release. Competing `processFile()` calls return `false` immediately without modifying active capture state or output files, and `initialize()` and public `start()` refuse to run while `captureInProgress` is active (`processFile()` uses `startLocked()`).

`FilteredCapture.process()` removes the non-atomic `REPLACE_EXISTING` fallback and publishes exclusively via `Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)` behind a package-private `Publisher` test seam, deleting temporary files in `finally` without masking publication failures.

Final `RuleManager` audit fixes:
- **Atomic single-snapshot decisions**: `RuleManager` stores all categories in an immutable `RuleSnapshot` (`volatile`) replaced atomically under `writeLock`, with lock-free reads on packet hot paths. `shouldBlockPacket()` uses `overridesShouldBlock(getClass())`, `ACTIVE_SNAPSHOT` (`ThreadLocal<RuleSnapshot>`), and `currentSnapshot()` (restored in `finally`) so both empty subclasses and `shouldBlock`-overriding subclasses evaluate Host checks and fallback against one snapshot, even if `loadRules()` executes mid-decision.
- **Domain validation & `::1]` compatibility**: `RuleManager.isValidDomainRule()` validates `*.<dns>` wildcards with `HttpHostExtractor.isValidDnsHostname()` (rejecting `*..example.test`, `*.a/b`, etc.) and complete `[...]` IPv6 literals with `HttpHostExtractor.isValidIpv6()` (recognized inside `[BLOCKED_DOMAINS]` by `loadRules()` without colliding with `[SECTION]` headers), while `isIpv6LiteralSuffix()` preserves trailing-`]` IPv6 literal substrings such as `::1]` across `blockDomain()`, `saveRules()`, `loadRules()`, and HTTP Host matching.

Local verification (Batch 1 fixes and final `RuleManager` fixes):
- Focused suites after Batch 1 edits: `RulesLoadingTests` passed 306 assertions, `CaptureOwnershipTests` passed 46 assertions, `RuntimeFailureTests` passed 64 assertions; `FilteredCaptureTests` passed 12 assertions standalone after its final edit and also ran inside `OfflineHardeningTests`.
- Full self-contained suite (`.\build.ps1 -Test` / `PacketAnalyzerTestSuite`) passed 717 assertions locally (with `OfflineHardeningTests` aggregating sub-suite assertion counts into one summary check).

## Phase 2 Controlled Repair Verification (Batches B-001 through B-005)

- **B-001 — Single-capture lifecycle & worker accounting parity**: `DpiEngine` and `DpiMtMain` enforce an explicit single-capture-per-instance lifecycle (`lifecycleConsumed`), immediately throwing `IllegalStateException` on post-start `processFile()`, `initialize()`, `start()`, or `DpiMtMain.process()` reuse without mutating outputs, rules, or stats, while preserving pre-start retry and concurrent `captureInProgress` rejection (`false`). `DpiMtMain.FastPathWorker` now invokes `flows.recordBlockedPacket(flow)` on IP/PORT drops for parity with `FastPathProcessor`.
- **B-002 — Strict programmatic validation**: `IpUtils.parseStrictIp()` rejects leading-zero octets; `RuleManager.blockIP(String)` / `unblockIP(String)` and `DpiEngine.blockIP(String)` / `unblockIP(String)` validate via `parseStrictIp()`; `RuleManager.blockPort(int)` / `unblockPort(int)` reject ports outside `0..65535`; and `DpiEngine.Config`, `DpiEngine`, `DpiMtMain`, `FpManager`, and `LbManager` reject non-positive or overflowing worker/queue/flow counts with `IllegalArgumentException`.
- **B-003 — Trailing-dot FQDN hostname normalization**: `HttpHostExtractor.normalizeFqdn()` strips a single valid trailing root dot during `RuleManager.isDomainBlocked()` and `AppType.sniToAppType()` evaluation so valid FQDNs (e.g., `sub.blocked.test.`, `fb.com.`) match wildcard rules and app suffixes while preserving `HttpHostExtractor.extract()` output and rejecting malformed trailing-dot hosts (`fb.com..`, `.fb.com.`).
- **B-004 — PCAP and capture path guards**: `PcapReader.isEthernet()` checks `globalHeader != null && globalHeader.getNetwork() == 1`, and `PcapReader.open()`, `PcapWriter.open()`, and `FilteredCapture.process()` reject null or blank paths cleanly by returning `false`.
- **B-005 — Legacy CLI argument and exit-code fixes**: `SimpleDpiMain`, `PacketAnalyzerMain`, and `SimpleSniMain` remain minimal legacy tools while handling `--help`/`-h` with exit `0`, validating options/counts/bounds, and exiting `2` on invalid CLI arguments instead of silently ignoring options or throwing uncaught exceptions.

Local verification after all controlled repair batches:
- `.\build.ps1 -Test`: `ALL TESTS PASSED (759 assertions)` (exit `0`).
- `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ..\Packet_analyzer\test_dpi.pcap`: `ALL TESTS PASSED (1011 assertions)` (exit `0`).
- Standalone focused sub-suites: `CaptureOwnershipTests` (67), `RulesLoadingTests` (373), `RuntimeFailureTests` (64), `MtRuntimeFailureTests` (64), `StartupFailureTests` (90), `MtStartupFailureTests` (21), `FilteredCaptureTests` (17), and `ProtocolTests` all passed (exit `0`).

Remaining limitations: Java 21 `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` delegates atomicity to the OS/filesystem and does not guarantee parent-directory `fsync` across power loss; `DpiEngine` and `DpiMtMain` are intentionally single-capture per instance; capture ingestion remains classic microsecond PCAP 2.4 over Ethernet/IPv4 (unfragmented TCP/UDP); out-of-order TCP reassembly, HTTP pipelining across gaps, and multi-record TLS ClientHellos remain out of scope; `OrderedOutput` throughput impact has not been benchmarked; and Maven (`mvn`) / JUnit 5 test execution is not configured (`pom.xml` has no JUnit 5/Surefire and `mvn` is not installed in this environment).

## December 13, 2026 — Phase 2 offline implementation complete

Antigravity independently verified all nine final-audit defects. Java 21 compilation succeeded, the self-contained suite passed **1,262 assertions**, and the suite with the original reference capture passed **1,514 assertions**. The independent audit also established effective ACL denial on the restricted rules-file fixture.

| Defects | Completed change |
|---|---|
| DEF-B1, DEF-B2 | DNS policy evaluates all names in a valid question section. `SimpleDpiMain` uses shared DNS inspection and carries port-80 HTTP domain and application blocks to replies in the same TCP generation. Source-IP rules remain directional. |
| DEF-B3 | The PCAP record bound covers a maximum-size IPv4 datagram on untagged Ethernet, including an optional captured four-byte FCS. Snapshot length and original length still bound each read. |
| DEF-B4, DEF-B5 | Application display names match case-insensitively. Domain validation rejects a lone dot. |
| DEF-B6 | After initialization fails, the engine reports only policy visible through its getter. Programmatic edits remain available for retry. |
| DEF-B7, DEF-B8 | The CLI rejects repeated `--rules` and dash-prefixed option values. Domain validation rejects a lone hyphen and preserves valid hyphenated rules. |
| DEF-B9 | Removed the unused `QuicSniExtractor`. QUIC Initial decryption remains outside Phase 2. |

Filtering remains limited to saved classic microsecond PCAP captures of unfragmented IPv4 TCP/UDP on untagged Ethernet. TCP inspection is bounded. Out-of-order reassembly, multi-record TLS ClientHellos, FCS checksum validation and throughput benchmarking remain outside the verified scope.

The final audit verdict was **READY AFTER DOCUMENTATION CORRECTIONS**. The capture-size, README and ledger corrections are complete. Final release authorization is pending.
