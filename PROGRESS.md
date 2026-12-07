# NetScope AI progress

## Phase 1.1 — Offline capture hardening

The seven audit items are addressed on `phase-1-offline-tests`. Both DPI engines account for complete input records, distinguish damaged capture files from malformed frames, enforce protocol lengths, and use consistent CLI exit codes. The basic analyzer exposes ICMP type and code. The milestone records the recommendation to retain the custom offline reader. [Behavior and library decision](docs/phase-1.1.md)

The self-contained Java 21 suite passed 202 assertions locally. Including the original 77-packet reference capture raised the total to 307. Windows CI runs the self-contained suite on each push. [Windows workflow and run history](https://github.com/flyingspec/netscope-ai/actions/workflows/offline-tests.yml?query=branch%3Aphase-1-offline-tests)

The implementation supports classic microsecond PCAP with Ethernet/IPv4 filtering. Formal acceptance of that format boundary remains open.

## Phase 2 Milestone 1 — Bidirectional flow identity and worker ownership

Both multithreaded CLIs now route a TCP or UDP conversation through one load balancer to one fast-path worker. The flow key pairs each IPv4 address with its port and includes the transport protocol. The packet retains its original source and destination for filtering. Source-IP and destination-port matches drop the matching direction. Application and domain matches use evidence learned on the conversation.

Both CLIs accept `--verbose` to report the owner and directional packet and byte counts for each retained flow. Forward means the direction of the first packet observed for that flow, including when capture starts with a reply. Bytes count captured Ethernet frames and include dropped packets. Identical source and destination endpoints count in the first-observed direction.

Local verification on 7 December 2026 passed 302 assertions with `./build.ps1 -Test` and 554 including the reference capture with `java -cp out com.packetanalyzer.PacketAnalyzerTestSuite ../Packet_analyzer/test_dpi.pcap`. Both CLIs ran with one worker and with two load balancers and two workers each. All four reference runs accounted for 77 packets, 43 observed directional tuples and 27 logical conversations, with exactly one owner and matching directional counts for every conversation. The synthetic policy fixture produced the same forwarded records across all four runs, including their timestamps, captured bytes and original wire lengths.

Milestone 1 is complete locally. Milestone 2 covers transport lifecycle, expiration and bounded retention and awaits approval.
