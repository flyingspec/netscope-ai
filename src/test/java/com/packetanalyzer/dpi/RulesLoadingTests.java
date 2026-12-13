package com.packetanalyzer.dpi;

import com.packetanalyzer.pcap.PcapGlobalHeader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.util.IpUtils;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;

/** Regression tests for rules-file loading failures and valid enforcement across DpiEngine and CLIs. */
public final class RulesLoadingTests {
    private RulesLoadingTests() {}

    public static int run(Path fixture) throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-rules-loading-");
        try {
            byte[] sentinel = "RULES_SENTINEL_OUTPUT".getBytes(StandardCharsets.US_ASCII);
            Path output = dir.resolve("output.pcap");
            Files.write(output, sentinel);

            // 1. Missing rules file
            Path missing = dir.resolve("does-not-exist.rules");
            assertions += verifyFailureEverywhere(fixture, missing, output, sentinel, true, "missing rules file");

            // 2. Malformed rules files (various syntax/semantic errors + partial policy check)
            List<String> malformedContents = List.of(
                    "[BLOCKED_IPS]\n999.1.1.1\n",
                    "[BLOCKED_IPS]\nnot-an-ip\n",
                    "[BLOCKED_APPS]\nNotARealApp\n",
                    "[BLOCKED_PORTS]\nnot-a-port\n",
                    "[BLOCKED_PORTS]\n70000\n",
                    "[BLOCKED_PORTS]\n-1\n",
                    "[BLOCKED_DOMAINS]\nbad domain.test\n",
                    "[BLOCKED_DOMAINS]\n*invalid.test\n",
                    "[BLOCKED_DOMAINS]\n*.\n",
                    "[BLOCKED_DOMAINS]\n*..example.test\n",
                    "[BLOCKED_DOMAINS]\n*.a/b\n",
                    "[BLOCKED_DOMAINS]\n*.*.example.test\n",
                    "[BLOCKED_DOMAINS]\n*.example.test.\n",
                    "[BLOCKED_DOMAINS]\n*.123\n",
                    "[BLOCKED_DOMAINS]\n[:::1]\n",
                    "[BLOCKED_DOMAINS]\n[UNKNOWN_SECTION]\n",
                    "[UNKNOWN_SECTION]\nblocked.test\n",
                    "[BLOCKED_IPS\n192.0.2.1\n",
                    "blocked.test\n",
                    // Valid prefix followed by malformed line: must NOT partially load!
                    "[BLOCKED_IPS]\n192.0.2.7\n[BLOCKED_DOMAINS]\nblocked.test\n[BLOCKED_PORTS]\nnot-a-port\n"
            );
            for (int i = 0; i < malformedContents.size(); i++) {
                Path malformed = dir.resolve("malformed-" + i + ".rules");
                Files.writeString(malformed, malformedContents.get(i), StandardCharsets.UTF_8);

                RuleManager rm = new RuleManager();
                assertTrue(!rm.loadRules(malformed.toString()), "RuleManager must reject malformed file #" + i);
                assertions++;
                RuleManager.RuleStats stats = rm.getStats();
                assertTrue(stats.blockedIps() == 0 && stats.blockedApps() == 0
                                && stats.blockedDomains() == 0 && stats.blockedPorts() == 0,
                        "Malformed file #" + i + " must leave zero partial rules");
                assertions++;

                boolean testCli = (i == 0 || i == malformedContents.size() - 1);
                assertions += verifyFailureEverywhere(fixture, malformed, output, sentinel, testCli,
                        "malformed rules file #" + i);
            }
            assertions += testRootOnlyRuleRejection(dir, output, sentinel);

            // 3. Unreadable rules file: directory and restricted-permission regular file
            Path asDirectory = Files.createDirectory(dir.resolve("rules-dir"));
            assertions += verifyFailureEverywhere(fixture, asDirectory, output, sentinel, true,
                    "directory as rules file");

            assertions += unreadableFixture(dir, fixture, output, sentinel);

            // 4. Valid rules file through direct DpiEngine and both CLI entry points
            Path valid = dir.resolve("valid.rules");
            Files.writeString(valid, "[BLOCKED_DOMAINS]\nblocked.test\n", StandardCharsets.UTF_8);

            DpiEngine.Config cfg = new DpiEngine.Config();
            cfg.setNumLoadBalancers(1);
            cfg.setFpsPerLb(1);
            cfg.setRulesFile(valid.toString());
            DpiEngine engine = new DpiEngine(cfg);
            assertTrue(engine.initialize(), "DpiEngine.initialize() succeeds with valid rules file");
            assertions++;
            Path directOut = dir.resolve("direct-valid.pcap");
            assertTrue(engine.processFile(fixture.toString(), directOut.toString()),
                    "DpiEngine.processFile() succeeds with valid rules file");
            assertions++;
            assertTrue(engine.getStats().forwardedPackets.get() == 3
                            && engine.getStats().droppedPackets.get() == 1,
                    "Direct DpiEngine enforces rules loaded from config rulesFile");
            assertions++;

            for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
                Path cliOut = dir.resolve(cli + "-valid.pcap");
                String report = runCli(dir, 0, cli, fixture.toString(), cliOut.toString(),
                        "--rules", valid.toString());
                String dropLabel = cli.equals("DpiMtMain") ? "Dropped:" : "Dropped/Blocked:";
                assertTrue(Pattern.compile(Pattern.quote(dropLabel) + "\\h+1\\b").matcher(report).find()
                                && Files.exists(cliOut),
                        cli + " enforces valid --rules file");
                assertions++;
            }

            // 5. Failed reinitialization must prevent capture using stale fpManager/policy
            assertions += testFailedReinitializationPreventsCapture(dir, fixture, valid, missing);
            assertions += testPolicyReportingAfterFailedInitialization(dir, fixture, valid, missing);

            // 5b. Successful reinitialization with different/empty/no rules file replaces engine-owned policy
            assertions += testReinitializationPolicyReplacementAndInjection(dir, fixture, valid, missing);

            // 6. Concurrent loadRules() must be atomic to readers across all rule categories
            assertions += testConcurrentLoadRulesIsAtomic(dir);

            // 6b. Deterministic single-snapshot consistency in shouldBlockPacket() including subclasses
            assertions += testShouldBlockPacketSingleSnapshotForSubclasses(dir);

            // 7. Invalid wildcard rules rejected everywhere & save/load round-trip preserves [::1], ::1], and all rules
            assertions += testDomainValidationAndRoundTrip(dir);

            // 8. Strict programmatic IP and port validation (no silent masking or zero-packing)
            assertions += testProgrammaticIpAndPortValidation(dir);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) {
                    Files.deleteIfExists(file);
                }
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static int testFailedReinitializationPreventsCapture(Path dir, Path fixture,
                                                                 Path validRules, Path missingRules) throws Exception {
        int assertions = 0;
        byte[] sentinel = "REINIT_SENTINEL_OUTPUT".getBytes(StandardCharsets.US_ASCII);
        Path output = dir.resolve("reinit-output.pcap");
        Files.write(output, sentinel);

        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(1);
        cfg.setRulesFile(validRules.toString());
        DpiEngine engine = new DpiEngine(cfg);

        assertTrue(engine.initialize(), "Initial initialize() succeeds with valid rules file");
        assertions++;
        assertTrue(engine.getFpManager() != null, "Initial fpManager created");
        assertions++;

        cfg.setRulesFile(missingRules.toString());
        assertTrue(!engine.initialize(), "Reinitialization must fail when rules file is changed to missing");
        assertions++;
        assertTrue(engine.getFpManager() == null, "Failed reinitialization must clear stale fpManager");
        assertions++;
        assertTrue(!engine.processFile(fixture.toString(), output.toString()),
                "processFile() must fail after failed reinitialization");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                "Output must remain byte-for-byte unchanged after failed reinitialization");
        assertions++;

        // Also guard direct config mutation before processFile() without calling initialize() again.
        DpiEngine.Config cfg2 = new DpiEngine.Config();
        cfg2.setNumLoadBalancers(1);
        cfg2.setFpsPerLb(1);
        DpiEngine engine2 = new DpiEngine(cfg2);
        assertTrue(engine2.initialize(), "Initial initialize() succeeds without rules file");
        assertions++;
        cfg2.setRulesFile(missingRules.toString());
        assertTrue(!engine2.processFile(fixture.toString(), output.toString()),
                "processFile() must fail when configured rules file is changed to missing before capture");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                "Output unchanged when mutated rules file is missing");
        assertions++;

        return assertions;
    }

    private static int testReinitializationPolicyReplacementAndInjection(Path dir, Path fixture,
                                                                         Path fileB, Path missingRules) throws Exception {
        int assertions = 0;
        Path fileA = dir.resolve("policy-a.rules");
        Files.writeString(fileA, "[BLOCKED_DOMAINS]\nallowed.test\n", StandardCharsets.UTF_8);
        Path emptyRules = dir.resolve("empty.rules");
        Files.writeString(emptyRules, "", StandardCharsets.UTF_8);

        // 1. Initialize with file A, then reinitialize with file B -> only file B applies (end-to-end capture)
        DpiEngine.Config cfg1 = new DpiEngine.Config();
        cfg1.setNumLoadBalancers(1);
        cfg1.setFpsPerLb(1);
        cfg1.setRulesFile(fileA.toString());
        DpiEngine engine1 = new DpiEngine(cfg1);
        assertTrue(engine1.initialize(), "Initialize with file A succeeds");
        assertions++;
        assertTrue(engine1.getRuleManager().isDomainBlocked("allowed.test")
                        && !engine1.getRuleManager().isDomainBlocked("blocked.test"),
                "File A policy active before reinitialization");
        assertions++;

        cfg1.setRulesFile(fileB.toString());
        assertTrue(engine1.initialize(), "Reinitialize with file B succeeds");
        assertions++;
        assertTrue(!engine1.getRuleManager().isDomainBlocked("allowed.test")
                        && engine1.getRuleManager().isDomainBlocked("blocked.test"),
                "Only file B policy remains after reinitializing engine-owned manager");
        assertions++;
        Path outB = dir.resolve("reinit-file-b.pcap");
        assertTrue(engine1.processFile(fixture.toString(), outB.toString()),
                "processFile() succeeds after reinitializing with file B");
        assertions++;
        assertTrue(engine1.getStats().droppedPackets.get() == 1
                        && engine1.getStats().forwardedPackets.get() == 3,
                "Reinitialized capture drops only file B domain (blocked.test)");
        assertions++;

        // 2. Initialize with file A, then reinitialize with an empty valid rules file -> A's rules removed
        DpiEngine.Config cfg2 = new DpiEngine.Config();
        cfg2.setNumLoadBalancers(1);
        cfg2.setFpsPerLb(1);
        cfg2.setRulesFile(fileA.toString());
        DpiEngine engine2 = new DpiEngine(cfg2);
        assertTrue(engine2.initialize(), "Initialize with file A before empty reinit succeeds");
        assertions++;
        cfg2.setRulesFile(emptyRules.toString());
        assertTrue(engine2.initialize(), "Reinitialize with empty valid rules file succeeds");
        assertions++;
        assertTrue(engine2.getRuleManager().getStats().equals(new RuleManager.RuleStats(0, 0, 0, 0)),
                "Empty rules file clears prior engine-owned rules");
        assertions++;
        Path outEmpty = dir.resolve("reinit-empty.pcap");
        assertTrue(engine2.processFile(fixture.toString(), outEmpty.toString()),
                "processFile() succeeds after reinitializing with empty valid rules file");
        assertions++;
        assertTrue(engine2.getStats().droppedPackets.get() == 0
                        && engine2.getStats().forwardedPackets.get() == 4,
                "No stale file A packets dropped after empty rules reinitialization");
        assertions++;

        // 3. Initialize with file A, then reinitialize with no rules file ("") -> clean policy
        DpiEngine.Config cfg3 = new DpiEngine.Config();
        cfg3.setNumLoadBalancers(1);
        cfg3.setFpsPerLb(1);
        cfg3.setRulesFile(fileA.toString());
        DpiEngine engine3 = new DpiEngine(cfg3);
        assertTrue(engine3.initialize(), "Initialize with file A before blank reinit succeeds");
        assertions++;
        cfg3.setRulesFile("");
        assertTrue(engine3.initialize(), "Reinitialize with no rules file succeeds");
        assertions++;
        assertTrue(engine3.getRuleManager().getStats().equals(new RuleManager.RuleStats(0, 0, 0, 0)),
                "Reinitializing with no rules file yields a clean empty policy");
        assertions++;
        Path outBlank = dir.resolve("reinit-blank.pcap");
        assertTrue(engine3.processFile(fixture.toString(), outBlank.toString()),
                "processFile() succeeds after reinitializing with no rules file");
        assertions++;
        assertTrue(engine3.getStats().droppedPackets.get() == 0
                        && engine3.getStats().forwardedPackets.get() == 4,
                "No stale file A packets dropped after no-rules-file reinitialization");
        assertions++;

        // 4. Externally injected RuleManager is preserved across initialize() and manual-rule + file merge
        RuleManager external = new RuleManager();
        external.blockDomain("manual.test");
        DpiEngine.Config extCfg = new DpiEngine.Config();
        extCfg.setNumLoadBalancers(1);
        extCfg.setFpsPerLb(1);
        extCfg.setRulesFile(fileA.toString());
        DpiEngine extEngine = new DpiEngine(extCfg);
        extEngine.setRuleManager(external);
        assertTrue(extEngine.initialize(), "Initialize with externally injected RuleManager succeeds");
        assertions++;
        assertTrue(extEngine.getRuleManager() == external, "External RuleManager instance preserved");
        assertions++;
        assertTrue(external.isDomainBlocked("manual.test") && external.isDomainBlocked("allowed.test"),
                "External RuleManager merges configured rulesFile onto pre-existing manual rules");
        assertions++;
        extCfg.setRulesFile(fileB.toString());
        assertTrue(extEngine.initialize(), "Second initialize() preserves external RuleManager");
        assertions++;
        assertTrue(extEngine.getRuleManager() == external
                        && external.isDomainBlocked("manual.test")
                        && external.isDomainBlocked("allowed.test")
                        && external.isDomainBlocked("blocked.test"),
                "External RuleManager is not silently discarded on reinitialization");
        assertions++;
        Path outExt = dir.resolve("reinit-external.pcap");
        assertTrue(extEngine.processFile(fixture.toString(), outExt.toString()),
                "processFile() succeeds with retained external RuleManager");
        assertions++;
        assertTrue(extEngine.getStats().droppedPackets.get() == 3
                        && extEngine.getStats().forwardedPackets.get() == 1,
                "External RuleManager drops merged file A (allowed.test DNS+TLS) and file B (blocked.test) packets");
        assertions++;

        // Engine-owned manual rule + loadRules() merge after initialize()
        DpiEngine.Config mergeCfg = new DpiEngine.Config();
        mergeCfg.setNumLoadBalancers(1);
        mergeCfg.setFpsPerLb(1);
        DpiEngine mergeEngine = new DpiEngine(mergeCfg);
        assertTrue(mergeEngine.initialize(), "Initialize clean engine for manual + file merge");
        assertions++;
        mergeEngine.blockDomain("allowed.test");
        assertTrue(mergeEngine.loadRules(fileB.toString()), "Incremental DpiEngine.loadRules succeeds");
        assertions++;
        Path outMerge = dir.resolve("manual-plus-file.pcap");
        assertTrue(mergeEngine.processFile(fixture.toString(), outMerge.toString()),
                "processFile() runs with merged manual and loaded rules");
        assertions++;
        assertTrue(mergeEngine.getStats().droppedPackets.get() == 3
                        && mergeEngine.getStats().forwardedPackets.get() == 1,
                "Manual rule + loadRules drops all allowed.test (DNS+TLS) and blocked.test packets");
        assertions++;

        // 5. CLI --rules combined with manual --block-domain overrides
        for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
            Path cliOut = dir.resolve(cli + "-rules-plus-override.pcap");
            String report = runCli(dir, 0, cli, fixture.toString(), cliOut.toString(),
                    "--rules", fileB.toString(), "--block-domain", "allowed.test");
            String dropLabel = cli.equals("DpiMtMain") ? "Dropped:" : "Dropped/Blocked:";
            assertTrue(Pattern.compile(Pattern.quote(dropLabel) + "\\h+3\\b").matcher(report).find(),
                    cli + " enforces both --rules and --block-domain override");
            assertions++;
        }

        // 6. Failed initialization after valid initialization cannot resurrect stale rules on subsequent init
        DpiEngine.Config resCfg = new DpiEngine.Config();
        resCfg.setNumLoadBalancers(1);
        resCfg.setFpsPerLb(1);
        resCfg.setRulesFile(fileA.toString());
        DpiEngine resEngine = new DpiEngine(resCfg);
        assertTrue(resEngine.initialize(), "Initial initialize() with file A succeeds");
        assertions++;
        resCfg.setRulesFile(missingRules.toString());
        assertTrue(!resEngine.initialize(), "Failed reinitialization with missing rules returns false");
        assertions++;
        assertTrue(resEngine.getRuleManager() == null && resEngine.getFpManager() == null,
                "Failed reinitialization clears stale engine-owned managers");
        assertions++;
        resCfg.setRulesFile("");
        assertTrue(resEngine.initialize(), "Subsequent initialize() with no rules file succeeds cleanly");
        assertions++;
        assertTrue(resEngine.getRuleManager().getStats().equals(new RuleManager.RuleStats(0, 0, 0, 0)),
                "Subsequent clean initialize() does not resurrect file A rules");
        assertions++;
        Path outRes = dir.resolve("no-resurrect.pcap");
        assertTrue(resEngine.processFile(fixture.toString(), outRes.toString()),
                "processFile() succeeds after clean recovery initialization");
        assertions++;
        assertTrue(resEngine.getStats().droppedPackets.get() == 0
                        && resEngine.getStats().forwardedPackets.get() == 4,
                "No resurrected file A drops after failed -> clean reinitialization");
        assertions++;

        return assertions;
    }

    private static int testConcurrentLoadRulesIsAtomic(Path dir) throws Exception {
        int assertions = 0;
        Path newPolicy = dir.resolve("atomic-new.rules");
        Files.writeString(newPolicy, """
                [BLOCKED_IPS]
                198.51.100.10
                [BLOCKED_APPS]
                Netflix
                [BLOCKED_DOMAINS]
                new-blocked.test
                [BLOCKED_PORTS]
                9090
                """, StandardCharsets.UTF_8);

        int oldIp = IpUtils.parseStrictIp("192.0.2.1");
        int newIp = IpUtils.parseStrictIp("198.51.100.10");

        for (int round = 0; round < 40; round++) {
            RuleManager rm = new RuleManager();
            rm.blockIP(oldIp);

            CountDownLatch startGate = new CountDownLatch(1);
            CountDownLatch writerDone = new CountDownLatch(1);
            AtomicReference<Throwable> failure = new AtomicReference<>();

            Thread[] readers = new Thread[4];
            for (int r = 0; r < readers.length; r++) {
                readers[r] = new Thread(() -> {
                    try {
                        startGate.await(5, TimeUnit.SECONDS);
                        while (writerDone.getCount() > 0) {
                            RuleManager.RuleStats s = rm.getStats();
                            boolean oldStats = s.blockedIps() == 1 && s.blockedApps() == 0
                                    && s.blockedDomains() == 0 && s.blockedPorts() == 0;
                            boolean newStats = s.blockedIps() == 2 && s.blockedApps() == 1
                                    && s.blockedDomains() == 1 && s.blockedPorts() == 1;
                            if (!oldStats && !newStats) {
                                throw new AssertionError("Observed partial RuleStats snapshot: " + s);
                            }

                            // APP has higher priority than IP/DOMAIN/PORT in shouldBlock, while loadRules
                            // parses IP -> APP -> DOMAIN -> PORT: non-atomic loading would expose IP/PORT
                            // without APP.
                            Optional<RuleManager.BlockReason> reason = rm.shouldBlock(
                                    newIp, 9090, AppType.NETFLIX, "new-blocked.test");
                            if (reason.isPresent() && reason.get().getType() != RuleManager.BlockReason.Type.APP) {
                                throw new AssertionError("Observed partial policy in shouldBlock: "
                                        + reason.get().getType());
                            }

                            // Similarly in shouldBlockPacket: DOMAIN must appear atomically with IP/PORT.
                            Optional<RuleManager.BlockReason> pktReason = rm.shouldBlockPacket(
                                    newIp, 9090, AppType.UNKNOWN, "", List.of("new-blocked.test"));
                            if (pktReason.isPresent()
                                    && pktReason.get().getType() != RuleManager.BlockReason.Type.DOMAIN) {
                                throw new AssertionError("Observed partial policy in shouldBlockPacket: "
                                        + pktReason.get().getType());
                            }
                        }
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    }
                }, "Rules-Atomic-Reader-" + r);
                readers[r].start();
            }

            startGate.countDown();
            assertTrue(rm.loadRules(newPolicy.toString()), "Concurrent loadRules succeeds");
            writerDone.countDown();
            for (Thread reader : readers) {
                reader.join(5_000);
                assertTrue(!reader.isAlive(), "Reader thread terminated");
            }
            if (failure.get() != null) {
                throw new AssertionError("Concurrent rules atomicity check failed on round " + round,
                        failure.get());
            }
            RuleManager.RuleStats finalStats = rm.getStats();
            assertTrue(finalStats.blockedIps() == 2 && finalStats.blockedApps() == 1
                            && finalStats.blockedDomains() == 1 && finalStats.blockedPorts() == 1,
                    "Final policy contains all categories");
        }
        assertions += 40 * 2;
        return assertions;
    }

    private static int testShouldBlockPacketSingleSnapshotForSubclasses(Path dir) throws Exception {
        int assertions = 0;
        Path newPolicy = dir.resolve("subclass-atomic.rules");
        Files.writeString(newPolicy, """
                [BLOCKED_IPS]
                198.51.100.10
                [BLOCKED_APPS]
                Netflix
                [BLOCKED_DOMAINS]
                new-blocked.test
                [BLOCKED_PORTS]
                9090
                """, StandardCharsets.UTF_8);

        int oldIp = IpUtils.parseStrictIp("192.0.2.1");
        int newIp = IpUtils.parseStrictIp("198.51.100.10");

        // Case A: Empty subclass (overrides nothing) with loadRules() forced during Host checks
        // before fallback. Must match RuleManager base behavior and use only the old snapshot.
        RuleManager emptySubclass = new RuleManager() {};
        emptySubclass.blockIP(oldIp);
        AtomicBoolean triggeredEmpty = new AtomicBoolean(false);
        List<String> triggeringHosts = new AbstractList<>() {
            @Override
            public String get(int index) {
                if (index == 0 && triggeredEmpty.compareAndSet(false, true)) {
                    assertTrue(emptySubclass.loadRules(newPolicy.toString()),
                            "loadRules during Host check succeeds");
                }
                return "allowed.test";
            }

            @Override
            public int size() {
                return 1;
            }
        };
        Optional<RuleManager.BlockReason> emptyResult = emptySubclass.shouldBlockPacket(
                newIp, 9090, AppType.NETFLIX, "new-blocked.test", triggeringHosts);
        assertTrue(triggeredEmpty.get(), "loadRules was forced between Host check and fallback");
        assertions++;
        assertTrue(emptyResult.isEmpty(),
                "Empty subclass must evaluate fallback against the same pre-loadRules snapshot");
        assertions++;

        Optional<RuleManager.BlockReason> emptyNext = emptySubclass.shouldBlockPacket(
                newIp, 9090, AppType.NETFLIX, "new-blocked.test", List.of("allowed.test"));
        assertTrue(emptyNext.isPresent() && emptyNext.get().getType() == RuleManager.BlockReason.Type.APP,
                "Subsequent decision on empty subclass observes the complete new policy");
        assertions++;

        // Case B: Subclass overriding shouldBlock() that forces loadRules() between Host checks and
        // super.shouldBlock(). Must not observe the new snapshot midway through the same decision.
        AtomicBoolean triggeredOverride = new AtomicBoolean(false);
        RuleManager overridingSubclass = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (triggeredOverride.compareAndSet(false, true)) {
                    assertTrue(loadRules(newPolicy.toString()), "loadRules in shouldBlock succeeds");
                }
                return super.shouldBlock(srcIp, dstPort, app, domain);
            }
        };
        overridingSubclass.blockIP(oldIp);

        Optional<RuleManager.BlockReason> overrideResult = overridingSubclass.shouldBlockPacket(
                newIp, 9090, AppType.NETFLIX, "new-blocked.test", List.of("allowed.test"));
        assertTrue(triggeredOverride.get(), "shouldBlock override executed loadRules");
        assertions++;
        assertTrue(overrideResult.isEmpty(),
                "Overriding subclass calling super.shouldBlock must not mix old Host checks with new fallback");
        assertions++;

        Optional<RuleManager.BlockReason> overrideNext = overridingSubclass.shouldBlockPacket(
                newIp, 9090, AppType.NETFLIX, "new-blocked.test", List.of("allowed.test"));
        assertTrue(overrideNext.isPresent()
                        && overrideNext.get().getType() == RuleManager.BlockReason.Type.APP,
                "Subsequent decision on overriding subclass observes the complete new policy");
        assertions++;

        return assertions;
    }

    private static int testPolicyReportingAfterFailedInitialization(Path dir, Path fixture,
                                                                     Path validRules, Path missingRules) throws Exception {
        int assertions = 0;
        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setRulesFile(missingRules.toString());
        DpiEngine engine = new DpiEngine(cfg);
        assertTrue(!engine.initialize(), "Missing rules file fails initial initialization");
        assertions++;
        assertTrue(engine.getRuleManager() == null, "Engine-owned policy is unavailable after failure");
        assertions++;

        String retainedIp = "192.0.2.7";
        engine.blockIP(retainedIp);
        assertTrue(!engine.generateReport().contains("BLOCKING RULES"),
                "Failed initialization report must omit unavailable policy totals");
        assertions++;
        try {
            engine.start();
            throw new AssertionError("Failed initialization must prevent start");
        } catch (IllegalStateException expected) {
            assertTrue(!engine.isRunning(), "Failed initialization leaves the engine stopped");
            assertions++;
        }
        Path destination = dir.resolve("failed-policy-report.pcap");
        byte[] sentinel = {11, 22, 33};
        Files.write(destination, sentinel);
        assertTrue(!engine.processFile(fixture.toString(), destination.toString())
                        && Arrays.equals(Files.readAllBytes(destination), sentinel),
                "Failed initialization prevents capture and preserves the destination");
        assertions++;

        cfg.setRulesFile(validRules.toString());
        assertTrue(engine.initialize(), "Correcting the rules file permits initialization retry");
        assertions++;
        RuleManager recovered = engine.getRuleManager();
        assertTrue(recovered != null && recovered.isIPBlocked(IpUtils.parseStrictIp(retainedIp))
                        && recovered.isDomainBlocked("blocked.test"),
                "Retry exposes the programmatic edit and configured rules");
        assertions++;
        assertTrue(Pattern.compile("Blocked IPs:\\h+1\\b").matcher(engine.generateReport()).find(),
                "Recovered report includes the retained programmatic rule");
        assertions++;

        cfg.setRulesFile(missingRules.toString());
        assertTrue(!engine.initialize() && engine.getRuleManager() == null
                        && !engine.generateReport().contains("BLOCKING RULES"),
                "Failed reinitialization also hides the previously configured policy");
        assertions++;
        cfg.setRulesFile("");
        assertTrue(engine.initialize() && engine.getRuleManager() == recovered
                        && recovered.isIPBlocked(IpUtils.parseStrictIp(retainedIp))
                        && !recovered.isDomainBlocked("blocked.test"),
                "Retry without a file preserves the programmatic edit without restoring stale configured rules");
        assertions++;

        DpiEngine.Config injectedCfg = new DpiEngine.Config();
        injectedCfg.setRulesFile(missingRules.toString());
        DpiEngine injected = new DpiEngine(injectedCfg);
        RuleManager external = new RuleManager();
        external.blockIP(retainedIp);
        injected.setRuleManager(external);
        assertTrue(!injected.initialize() && injected.getRuleManager() == external,
                "Failed initialization keeps the injected policy visible");
        assertions++;
        injected.blockPort(8080);
        assertTrue(external.isPortBlocked(8080)
                        && Pattern.compile("Blocked Ports:\\h+1\\b").matcher(injected.generateReport()).find(),
                "Injected policy remains editable and reportable after failure");
        assertions++;
        return assertions;
    }

    private static int testRootOnlyRuleRejection(Path dir, Path output, byte[] sentinel) throws Exception {
        RuleManager manager = new RuleManager();
        manager.blockDomain("existing.test");
        manager.blockPort(8080);
        RuleManager.RuleStats before = manager.getStats();

        Path invalid = dir.resolve("root-only.rules");
        Files.writeString(invalid, "[BLOCKED_IPS]\n192.0.2.7\n[BLOCKED_DOMAINS]\nnew.test\n.\n");
        assertTrue(!manager.loadRules(invalid.toString()), "Reject a file containing a root-only domain rule");
        assertTrue(manager.getStats().equals(before) && manager.isPortBlocked(8080)
                        && manager.getBlockedDomains().equals(List.of("existing.test")),
                "Rejected file preserves the existing policy and publishes none of its prefix");

        int assertions = 2;
        Path missingInput = dir.resolve("root-only-input.pcap");
        for (String cli : List.of("SimpleDpiMain", "DpiEngineMain", "DpiMtMain")) {
            String report = runCli(dir, 2, cli, missingInput.toString(), output.toString(), "--block-domain", ".");
            assertTrue(report.contains("Invalid domain rule"), cli + " rejects the domain before opening the input");
            assertTrue(Arrays.equals(Files.readAllBytes(output), sentinel), cli + " preserves the destination");
            assertions += 3;
        }
        return assertions;
    }

    private static int testDomainValidationAndRoundTrip(Path dir) throws Exception {
        int assertions = 0;
        RuleManager invalidTarget = new RuleManager();
        for (String badWildcard : List.of("*..example.test", "*.a/b", "*.", "*invalid.test",
                "*.*.example.test", "*.example.test.", "*.123", "[:::1]", ":::1]",
                "foo[bar]", "bad]domain", "example]", "bad domain.test")) {
            boolean rejected = false;
            try {
                invalidTarget.blockDomain(badWildcard);
            } catch (IllegalArgumentException expected) {
                rejected = true;
            }
            assertTrue(rejected, "blockDomain must reject invalid domain/wildcard: " + badWildcard);
            assertions++;
        }

        // Verify CLI --block-domain rejects malformed wildcards with exit 2
        Path dummyIn = dir.resolve("dummy.pcap");
        Path dummyOut = dir.resolve("dummy-out.pcap");
        runCli(dir, 2, "DpiEngineMain", dummyIn.toString(), dummyOut.toString(), "--block-domain", "*.a/b");
        assertions++;
        runCli(dir, 2, "DpiMtMain", dummyIn.toString(), dummyOut.toString(), "--block-domain", "*..example.test");
        assertions++;

        // Direct ::1] literal substring rule insertion, save/load round-trip, and [::1] matching
        RuleManager suffixOnly = new RuleManager();
        suffixOnly.blockDomain("::1]");
        assertTrue(suffixOnly.isDomainBlocked("[::1]") && !suffixOnly.isDomainBlocked("[::2]"),
                "Direct blockDomain(\"::1]\") matches [::1] without matching [::2]");
        assertions++;
        Path suffixFile = dir.resolve("suffix-roundtrip.rules");
        assertTrue(suffixOnly.saveRules(suffixFile.toString()), "saveRules succeeds for ::1]");
        assertions++;
        RuleManager suffixLoaded = new RuleManager();
        assertTrue(suffixLoaded.loadRules(suffixFile.toString()), "loadRules succeeds for ::1]");
        assertions++;
        assertTrue(suffixLoaded.isDomainBlocked("[::1]") && !suffixLoaded.isDomainBlocked("[::2]"),
                "Reloaded ::1] rule matches [::1] without matching [::2]");
        assertions++;
        Optional<RuleManager.BlockReason> suffixMatch = suffixLoaded.shouldBlockPacket(
                IpUtils.parseStrictIp("10.0.0.1"), 80, AppType.HTTP, "", List.of("[::1]"));
        assertTrue(suffixMatch.isPresent()
                        && suffixMatch.get().getType() == RuleManager.BlockReason.Type.DOMAIN
                        && "[::1]".equals(suffixMatch.get().getHost()),
                "Reloaded ::1] rule blocks HTTP Host [::1]");
        assertions++;

        // Save/load round trip of every supported rule kind, including [::1] and literal substrings
        RuleManager source = new RuleManager();
        source.blockIP("192.0.2.7");
        source.blockApp(AppType.YOUTUBE);
        source.blockApp(AppType.TWITTER);
        source.blockDomain("[::1]");
        source.blockDomain("::1]");
        source.blockDomain("[2001:db8::1]");
        source.blockDomain("blocked.test");
        source.blockDomain("ads");
        source.blockDomain("*.example.test");
        source.blockPort(4040);
        source.blockPort(0);
        source.blockPort(65535);

        Path saved = dir.resolve("roundtrip.rules");
        assertTrue(source.saveRules(saved.toString()), "saveRules succeeds for all supported rule types");
        assertions++;

        RuleManager loaded = new RuleManager();
        assertTrue(loaded.loadRules(saved.toString()), "loadRules succeeds for saved rules including [::1]");
        assertions++;
        assertTrue(loaded.getStats().equals(source.getStats()), "Round-trip RuleStats match exactly");
        assertions++;
        assertTrue(loaded.isIPBlocked(IpUtils.parseStrictIp("192.0.2.7")), "Round-trip IP preserved");
        assertions++;
        assertTrue(loaded.isAppBlocked(AppType.YOUTUBE) && loaded.isAppBlocked(AppType.TWITTER),
                "Round-trip apps preserved");
        assertions++;
        assertTrue(loaded.isDomainBlocked("[::1]") && loaded.isDomainBlocked("[2001:db8::1]"),
                "Round-trip bracketed IPv6 host rules preserved");
        assertions++;
        assertTrue(loaded.isDomainBlocked("sub.blocked.test") && loaded.isDomainBlocked("myads.org"),
                "Round-trip literal substring domain rules preserved");
        assertions++;
        assertTrue(loaded.isDomainBlocked("sub.example.test")
                        && loaded.isDomainBlocked("example.test")
                        && !loaded.isDomainBlocked("notexample.test"),
                "Round-trip wildcard domain rule preserved");
        assertions++;
        assertTrue(loaded.isPortBlocked(4040) && loaded.isPortBlocked(0) && loaded.isPortBlocked(65535),
                "Round-trip port rules preserved");
        assertions++;

        // End-to-end capture enforcing loaded [::1] HTTP Host rule
        Path ipv6Capture = dir.resolve("ipv6-host.pcap");
        writeHttpCapture(ipv6Capture, List.of("[::1]", "allowed.test"));
        Path ipv6Out = dir.resolve("ipv6-host-out.pcap");
        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(1);
        cfg.setRulesFile(saved.toString());
        DpiEngine engine = new DpiEngine(cfg);
        assertTrue(engine.processFile(ipv6Capture.toString(), ipv6Out.toString()),
                "DpiEngine enforces round-tripped rules including [::1]");
        assertions++;
        assertTrue(engine.getStats().droppedPackets.get() == 1 && engine.getStats().forwardedPackets.get() == 1,
                "DpiEngine drops Host: [::1] and forwards Host: allowed.test");
        assertions++;

        // Trailing-dot normalization on valid DNS hostnames preserves malformed rejection
        RuleManager wildcardRm = new RuleManager();
        wildcardRm.blockDomain("*.example.test");
        wildcardRm.blockApp(AppType.FACEBOOK);
        assertTrue(wildcardRm.isDomainBlocked("sub.example.test."),
                "Trailing-dot subdomain matches *.example.test");
        assertions++;
        assertTrue(wildcardRm.isDomainBlocked("example.test."),
                "Trailing-dot root domain matches *.example.test");
        assertions++;
        assertTrue(!wildcardRm.isDomainBlocked("sub.example.test.."),
                "Malformed double trailing-dot must not match *.example.test");
        assertions++;
        assertTrue(!wildcardRm.isDomainBlocked(".example.test."),
                "Malformed leading-dot must not match *.example.test");
        assertions++;
        Optional<RuleManager.BlockReason> fqdnHostBlock = wildcardRm.shouldBlockPacket(
                IpUtils.parseStrictIp("10.0.0.1"), 80, AppType.HTTP, "", List.of("sub.example.test."));
        assertTrue(fqdnHostBlock.isPresent() && fqdnHostBlock.get().getType() == RuleManager.BlockReason.Type.DOMAIN,
                "shouldBlockPacket matches trailing-dot HTTP Host against wildcard rule");
        assertions++;
        Optional<RuleManager.BlockReason> fqdnAppBlock = wildcardRm.shouldBlockPacket(
                IpUtils.parseStrictIp("10.0.0.1"), 80, AppType.HTTP, "", List.of("fb.com."));
        assertTrue(fqdnAppBlock.isPresent() && fqdnAppBlock.get().getType() == RuleManager.BlockReason.Type.APP,
                "shouldBlockPacket matches trailing-dot fb.com. against blocked AppType.FACEBOOK");
        assertions++;

        return assertions;
    }

    private static int testProgrammaticIpAndPortValidation(Path dir) throws Exception {
        int assertions = 0;
        RuleManager rm = new RuleManager();
        rm.blockIP("192.0.2.10");
        rm.blockPort(8080);

        for (String badIp : List.of("", "not-an-ip", "999.1.1.1", "192.168.1", "1.2.3.4.5", "010.0.0.1")) {
            boolean threwBlock = false;
            try {
                rm.blockIP(badIp);
            } catch (IllegalArgumentException expected) {
                threwBlock = true;
            }
            assertTrue(threwBlock, "RuleManager.blockIP must reject invalid IP: " + badIp);
            assertions++;

            boolean threwUnblock = false;
            try {
                rm.unblockIP(badIp);
            } catch (IllegalArgumentException expected) {
                threwUnblock = true;
            }
            assertTrue(threwUnblock, "RuleManager.unblockIP must reject invalid IP: " + badIp);
            assertions++;
        }
        boolean threwNullBlock = false;
        try {
            rm.blockIP((String) null);
        } catch (IllegalArgumentException expected) {
            threwNullBlock = true;
        }
        assertTrue(threwNullBlock, "RuleManager.blockIP(null) must throw IllegalArgumentException");
        assertions++;

        for (int badPort : List.of(-1, -100, 65536, 70000)) {
            boolean threwBlock = false;
            try {
                rm.blockPort(badPort);
            } catch (IllegalArgumentException expected) {
                threwBlock = true;
            }
            assertTrue(threwBlock, "RuleManager.blockPort must reject out-of-range port: " + badPort);
            assertions++;

            boolean threwUnblock = false;
            try {
                rm.unblockPort(badPort);
            } catch (IllegalArgumentException expected) {
                threwUnblock = true;
            }
            assertTrue(threwUnblock, "RuleManager.unblockPort must reject out-of-range port: " + badPort);
            assertions++;
        }

        // Valid boundaries 0 and 65535 remain accepted and existing rules are uncorrupted.
        rm.blockPort(0);
        rm.blockPort(65535);
        assertTrue(rm.isPortBlocked(0) && rm.isPortBlocked(65535) && rm.isPortBlocked(8080)
                        && !rm.isIPBlocked(0) && rm.isIPBlocked(IpUtils.parseStrictIp("192.0.2.10"))
                        && rm.getStats().blockedIps() == 1 && rm.getStats().blockedPorts() == 3,
                "Invalid IP/port rejections do not mutate or corrupt existing rules");
        assertions++;

        // Leading-zero IPv4 also rejected in rules file loading and DpiEngine.blockIP
        Path leadingZeroRules = dir.resolve("leading-zero.rules");
        Files.writeString(leadingZeroRules, "[BLOCKED_IPS]\n010.0.0.1\n", StandardCharsets.UTF_8);
        assertTrue(!rm.loadRules(leadingZeroRules.toString()), "loadRules rejects leading-zero IPv4 octet");
        assertions++;

        DpiEngine engine = new DpiEngine(new DpiEngine.Config());
        assertTrue(engine.initialize(), "Engine initializes for blockIP validation test");
        assertions++;
        boolean engineRejected = false;
        try {
            engine.blockIP("999.1.1.1");
        } catch (IllegalArgumentException expected) {
            engineRejected = true;
        }
        assertTrue(engineRejected && engine.getRuleManager().getStats().blockedIps() == 0,
                "DpiEngine.blockIP rejects invalid IP without mutating rules");
        assertions++;

        return assertions;
    }

    private static void writeHttpCapture(Path file, List<String> hosts) {
        try (PcapWriter writer = new PcapWriter()) {
            assertTrue(writer.open(file.toString()), "Open synthetic HTTP capture");
            assertTrue(writer.writeGlobalHeader(new PcapGlobalHeader(
                    PcapGlobalHeader.MAGIC_NATIVE, 2, 4, 0, 0, 65535, 1)), "Write PCAP header");
            int portBase = 41000;
            for (int i = 0; i < hosts.size(); i++) {
                byte[] payload = ("GET / HTTP/1.1\r\nHost: " + hosts.get(i) + "\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII);
                byte[] frame = buildIpv4TcpFrame(
                        IpUtils.parseStrictIp("10.10.0." + (i + 1)),
                        IpUtils.parseStrictIp("10.10.0.250"),
                        portBase + i, 80, payload);
                assertTrue(writer.writePacket(1, i + 1L, frame, frame.length), "Write HTTP packet");
            }
        }
    }

    private static byte[] buildIpv4TcpFrame(int srcIp, int dstIp, int srcPort, int dstPort, byte[] payload) {
        int ipLen = 20 + 20 + payload.length;
        ByteBuffer buf = ByteBuffer.allocate(14 + ipLen);
        buf.put(new byte[12]);
        buf.putShort((short) 0x0800);
        buf.put((byte) 0x45).put((byte) 0).putShort((short) ipLen);
        buf.putShort((short) 1).putShort((short) 0x4000).put((byte) 64).put((byte) 6).putShort((short) 0);
        buf.putInt(Integer.reverseBytes(srcIp));
        buf.putInt(Integer.reverseBytes(dstIp));
        buf.putShort((short) srcPort).putShort((short) dstPort);
        buf.putInt(1).putInt(0);
        buf.put((byte) 0x50).put((byte) 0x18).putShort((short) 65535).putShort((short) 0).putShort((short) 0);
        buf.put(payload);
        return buf.array();
    }

    private static int verifyFailureEverywhere(Path fixture, Path rulesFile, Path output,
                                             byte[] sentinel, boolean testCli, String label) throws Exception {
        int assertions = 0;

        DpiEngine.Config initCfg = new DpiEngine.Config();
        initCfg.setRulesFile(rulesFile.toString());
        DpiEngine initEngine = new DpiEngine(initCfg);
        assertTrue(!initEngine.initialize(), "DpiEngine.initialize() must fail on " + label);
        assertions++;
        assertTrue(!initEngine.processFile(fixture.toString(), output.toString()),
                "DpiEngine.processFile() must still fail after failed initialize() on " + label);
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                "Existing output preserved after initialize() failure on " + label);
        assertions++;

        DpiEngine.Config directCfg = new DpiEngine.Config();
        directCfg.setRulesFile(rulesFile.toString());
        DpiEngine directEngine = new DpiEngine(directCfg);
        assertTrue(!directEngine.processFile(fixture.toString(), output.toString()),
                "Direct DpiEngine.processFile() must fail on " + label);
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                "Existing output preserved after processFile() failure on " + label);
        assertions++;

        if (testCli) {
            for (String cli : List.of("DpiEngineMain", "DpiMtMain")) {
                runCli(output.getParent(), 1, cli, fixture.toString(), output.toString(),
                        "--rules", rulesFile.toString());
                assertions++;
                assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                        cli + " preserves existing output on " + label);
                assertions++;
            }
        }

        return assertions;
    }

    private static String runCli(Path dir, int expectedExit, String cls, String... args) throws Exception {
        List<String> command = new ArrayList<>(List.of(
                Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), "com.packetanalyzer.cli." + cls));
        command.addAll(List.of(args));
        Path log = dir.resolve("rules-cli.log");
        Process process = new ProcessBuilder(command).redirectErrorStream(true).redirectOutput(log.toFile()).start();
        if (!process.waitFor(20, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
            throw new AssertionError(cls + " failed to terminate");
        }
        String output = Files.readString(log, StandardCharsets.UTF_8);
        assertTrue(process.exitValue() == expectedExit,
                cls + " expected exit " + expectedExit + " but got " + process.exitValue() + ": " + output);
        return output;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    private static int unreadableFixture(Path dir, Path fixture, Path output, byte[] sentinel) throws Exception {
        int assertions = 0;
        Path unreadable = dir.resolve("unreadable.rules");
        Files.writeString(unreadable, "[BLOCKED_DOMAINS]\nblocked.test\n", StandardCharsets.UTF_8);
        assertTrue(Files.readString(unreadable).contains("blocked.test"), "Readable ACL fixture before restriction");
        assertions++;
        AclFileAttributeView aclView = Files.getFileAttributeView(unreadable, AclFileAttributeView.class);
        if (aclView != null) {
            List<AclEntry> originalAcl = aclView.getAcl();
            UserPrincipal owner = aclView.getOwner();
            AclEntry denyRead = AclEntry.newBuilder().setType(AclEntryType.DENY).setPrincipal(owner)
                    .setPermissions(AclEntryPermission.READ_DATA).build();
            List<AclEntry> deniedAcl = new ArrayList<>(originalAcl);
            deniedAcl.add(0, denyRead);
            try {
                aclView.setAcl(deniedAcl);
            } catch (IOException | SecurityException e) {
                throw new IOException("ACL SETUP FAILED for owner " + owner, e);
            }
            try {
                assertions += checkEffectiveRead(fixture, output, sentinel, unreadable);
            } finally {
                aclView.setAcl(originalAcl);
            }
        } else if (Files.getFileAttributeView(unreadable, PosixFileAttributeView.class) != null) {
            Set<PosixFilePermission> original = Files.getPosixFilePermissions(unreadable);
            Files.setPosixFilePermissions(unreadable, EnumSet.noneOf(PosixFilePermission.class));
            try {
                assertions += checkEffectiveRead(fixture, output, sentinel, unreadable);
            } finally {
                Files.setPosixFilePermissions(unreadable, original);
            }
        } else {
            System.out.println("UNREADABILITY NOT ESTABLISHED: filesystem has no supported permission view");
        }
        assertTrue(Files.readString(unreadable).contains("blocked.test"), "Fixture readable after restoration");
        return assertions + 1;
    }

    private static int checkEffectiveRead(Path fixture, Path output, byte[] sentinel, Path rules)
            throws Exception {
        try {
            Files.readAllBytes(rules);
        } catch (AccessDeniedException denied) {
            System.out.println("UNREADABILITY ESTABLISHED: effective read denied for " + rules);
            RuleManager manager = new RuleManager();
            manager.blockPort(80);
            assertTrue(!manager.loadRules(rules.toString()), "Loader rejects effectively unreadable file");
            assertTrue(manager.isPortBlocked(80) && !manager.isDomainBlocked("blocked.test"),
                    "Denied load preserves prior policy");
            return 2 + verifyFailureEverywhere(fixture, rules, output, sentinel, true, "effectively unreadable file");
        }
        System.out.println("UNREADABILITY NOT ESTABLISHED: effective read succeeded after restriction; "
                + "unreadable-loader assertions did not run");
        RuleManager manager = new RuleManager();
        assertTrue(manager.loadRules(rules.toString()) && manager.isDomainBlocked("blocked.test"),
                "Loader accepts rules readable by the current identity");
        return 1;
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1 && args[0].equals("--acl")) {
            Path dir = Files.createTempDirectory("netscope-acl-");
            Path output = dir.resolve("output.pcap");
            byte[] sentinel = {1, 2, 3};
            try {
                Files.write(output, sentinel);
                int count = unreadableFixture(dir, Path.of("src/test/resources/offline.pcap"), output, sentinel);
                System.out.println("ACL fixture completed (" + count + " assertions)");
            } finally {
                try (var files = Files.list(dir)) {
                    for (Path file : files.toList()) Files.delete(file);
                }
                Files.delete(dir);
            }
            return;
        }
        int count = run(Path.of(args.length > 0 ? args[0] : "src/test/resources/offline.pcap"));
        System.out.println("RULES LOADING TESTS PASSED (" + count + " assertions)");
    }
}
