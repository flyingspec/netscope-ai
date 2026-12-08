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
