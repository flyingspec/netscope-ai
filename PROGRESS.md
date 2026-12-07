# NetScope AI progress

## Phase 1.1 — Offline capture hardening

The seven audit items are addressed on `phase-1-offline-tests`. Both DPI engines account for complete input records, distinguish damaged capture files from malformed frames, enforce protocol lengths, and use consistent CLI exit codes. The basic analyzer exposes ICMP type and code. The milestone records the recommendation to retain the custom offline reader. [Behavior and library decision](docs/phase-1.1.md)

The self-contained Java 21 suite passed 202 assertions locally. Including the original 77-packet reference capture raised the total to 307. Windows CI runs the self-contained suite on each push. [Windows workflow and run history](https://github.com/flyingspec/netscope-ai/actions/workflows/offline-tests.yml?query=branch%3Aphase-1-offline-tests)

The remaining scope decision is acceptance of classic microsecond PCAP and Ethernet/IPv4 as the Phase 1 format boundary. Phase 2 awaits explicit approval.
