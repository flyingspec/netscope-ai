package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/** Deterministic latch-based concurrency and ownership-release tests for DpiEngine.processFile(). */
public final class CaptureOwnershipTests {
    private static final long DEADLINE_MS = 5_000L;

    private CaptureOwnershipTests() {}

    public static int run(Path fixture) throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-capture-ownership-");
        try {
            assertions += testMidCaptureOverlapRejected(dir, fixture);
            assertions += testStartupOverlapRejected(dir, fixture);
            assertions += testStartDuringFinalReportingAndPublication(dir, fixture);
            assertions += testOwnershipReleasedOnFailures(dir, fixture);
            assertions += testSingleCaptureLifecycleEnforced(dir, fixture);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static int testMidCaptureOverlapRejected(Path dir, Path fixture) throws Exception {
        int assertions = 0;
        Path output1 = dir.resolve("active-output.pcap");
        Path output2 = dir.resolve("competing-output.pcap");
        byte[] sentinel2 = "COMPETING_SENTINEL".getBytes(StandardCharsets.US_ASCII);
        Files.write(output2, sentinel2);

        CountDownLatch workerHolding = new CountDownLatch(1);
        CountDownLatch releaseWorker = new CountDownLatch(1);
        AtomicInteger writerOpenCount = new AtomicInteger(0);

        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(2);
        cfg.setQueueSize(1);
        DpiEngine engine = new DpiEngine(cfg);
        engine.setWriterWrapper(writer -> {
            writerOpenCount.incrementAndGet();
            return writer;
        });
        engine.setRuleManager(new RuleManager() {
            private final AtomicBoolean held = new AtomicBoolean(false);

            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (held.compareAndSet(false, true)) {
                    workerHolding.countDown();
                    awaitLatch(releaseWorker);
                }
                return Optional.empty();
            }
        });

        AtomicBoolean firstResult = new AtomicBoolean(false);
        Thread firstCaller = new Thread(
                () -> firstResult.set(engine.processFile(fixture.toString(), output1.toString())),
                "Capture-Owner-1");
        firstCaller.start();

        try {
            assertTrue(workerHolding.await(DEADLINE_MS, TimeUnit.MILLISECONDS),
                    "Active capture reached worker hold point");
            assertions++;

            Thread activeReader = engine.getReaderThread();
            assertTrue(activeReader != null, "Active reader thread created");
            assertions++;
            long waitDeadline = System.currentTimeMillis() + DEADLINE_MS;
            while (activeReader.getState() != Thread.State.WAITING
                    && System.currentTimeMillis() < waitDeadline) {
                Thread.onSpinWait();
            }
            assertTrue(activeReader.getState() == Thread.State.WAITING && activeReader.isAlive(),
                    "Active reader deterministically parked in bounded admission window");
            assertions++;

            FpManager activeFps = engine.getFpManager();
            LbManager activeLbs = engine.getLbManager();
            assertTrue(engine.isCaptureInProgress() && engine.isRunning(),
                    "Active capture owns engine state before competing call");
            assertions++;

            // Competing processFile() on another thread must fail immediately without touching active state.
            AtomicBoolean competingResult = new AtomicBoolean(true);
            Thread competingCaller = new Thread(
                    () -> competingResult.set(engine.processFile(fixture.toString(), output2.toString())),
                    "Capture-Competing-2");
            competingCaller.start();
            competingCaller.join(DEADLINE_MS);

            assertTrue(!competingCaller.isAlive(), "Competing processFile() returned immediately without blocking");
            assertions++;
            assertTrue(!competingResult.get(), "Competing processFile() was rejected");
            assertions++;
            assertTrue(Arrays.equals(sentinel2, Files.readAllBytes(output2)),
                    "Competing output file remained byte-for-byte untouched");
            assertions++;
            assertTrue(writerOpenCount.get() == 1, "Active capture writer was not replaced");
            assertions++;
            assertTrue(engine.getReaderThread() == activeReader && activeReader.isAlive(),
                    "Active reader thread reference unchanged and still active");
            assertions++;
            assertTrue(engine.getFpManager() == activeFps && engine.getLbManager() == activeLbs,
                    "Active worker managers unchanged");
            assertions++;
            assertTrue(engine.isRunning() && engine.isCaptureInProgress(),
                    "Active capture remains running and owned");
            assertions++;
            for (int i = 0; i < activeLbs.getNumLBs(); i++) {
                assertTrue(!activeLbs.getLB(i).getInputQueue().isShutdown(), "Active LB queue not shut down");
                assertions++;
            }
            for (int i = 0; i < activeFps.getNumFPs(); i++) {
                assertTrue(!activeFps.getFP(i).getInputQueue().isShutdown(), "Active FP queue not shut down");
                assertions++;
            }
        } finally {
            releaseWorker.countDown();
            firstCaller.join(DEADLINE_MS);
        }
        assertTrue(!firstCaller.isAlive(), "Active capture completed within deadline");
        assertions++;
        assertTrue(firstResult.get(), "Active capture succeeded after rejecting competing call");
        assertions++;
        assertTrue(!engine.isCaptureInProgress(), "Ownership released after capture completion");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 4
                        && engine.getStats().forwardedPackets.get() == 4
                        && engine.getStats().allRecordsAccountedFor(),
                "Counters reflect only the active capture's 4 packets");
        assertions++;
        return assertions;
    }

    private static int testStartupOverlapRejected(Path dir, Path fixture) throws Exception {
        int assertions = 0;
        Path output1 = dir.resolve("startup-active.pcap");
        Path output2 = dir.resolve("startup-competing.pcap");
        byte[] sentinel2 = "STARTUP_COMPETING_SENTINEL".getBytes(StandardCharsets.US_ASCII);
        Files.write(output2, sentinel2);

        CountDownLatch startupHolding = new CountDownLatch(1);
        CountDownLatch releaseStartup = new CountDownLatch(1);
        AtomicInteger writerOpenCount = new AtomicInteger(0);

        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(1);
        DpiEngine engine = new DpiEngine(cfg);
        engine.setWriterWrapper(writer -> {
            writerOpenCount.incrementAndGet();
            return writer;
        });
        engine.setThreadStarter(thread -> {
            if ("DPI-FP-0".equals(thread.getName())) {
                startupHolding.countDown();
                awaitLatch(releaseStartup);
            }
            thread.start();
        });

        AtomicBoolean firstResult = new AtomicBoolean(false);
        Thread firstCaller = new Thread(
                () -> firstResult.set(engine.processFile(fixture.toString(), output1.toString())),
                "Startup-Owner-1");
        firstCaller.start();

        try {
            assertTrue(startupHolding.await(DEADLINE_MS, TimeUnit.MILLISECONDS),
                    "Active capture reached startup hold point");
            assertions++;

            AtomicBoolean competingResult = new AtomicBoolean(true);
            Thread competingCaller = new Thread(
                    () -> competingResult.set(engine.processFile(fixture.toString(), output2.toString())),
                    "Startup-Competing-2");
            competingCaller.start();
            competingCaller.join(DEADLINE_MS);

            assertTrue(!competingCaller.isAlive() && !competingResult.get(),
                    "Competing processFile() rejected during startup");
            assertions++;
            assertTrue(Arrays.equals(sentinel2, Files.readAllBytes(output2)),
                    "Competing output untouched during startup rejection");
            assertions++;
            assertTrue(writerOpenCount.get() == 1, "Writer wrapper called only once");
            assertions++;
        } finally {
            releaseStartup.countDown();
            firstCaller.join(DEADLINE_MS);
        }
        assertTrue(!firstCaller.isAlive() && firstResult.get(),
                "Startup-held active capture completed cleanly");
        assertions++;
        assertTrue(!engine.isCaptureInProgress(), "Ownership released after startup-held capture");
        assertions++;
        return assertions;
    }

    private static int testStartDuringFinalReportingAndPublication(Path dir, Path fixture) throws Exception {
        int assertions = 0;
        Path output = dir.resolve("final-reporting-output.pcap");

        CountDownLatch finalReportHolding = new CountDownLatch(1);
        CountDownLatch releaseFinalReport = new CountDownLatch(1);
        List<Thread> startedThreads = new ArrayList<>();

        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(1);
        DpiEngine engine = new DpiEngine(cfg);
        engine.setThreadStarter(thread -> {
            synchronized (startedThreads) {
                startedThreads.add(thread);
            }
            thread.start();
        });
        engine.setRuleManager(new RuleManager() {
            @Override
            public RuleStats getStats() {
                finalReportHolding.countDown();
                awaitLatch(releaseFinalReport);
                return super.getStats();
            }
        });

        AtomicBoolean result = new AtomicBoolean(false);
        Thread ownerThread = new Thread(
                () -> result.set(engine.processFile(fixture.toString(), output.toString())),
                "Capture-Final-Owner");
        ownerThread.start();

        try {
            assertTrue(finalReportHolding.await(DEADLINE_MS, TimeUnit.MILLISECONDS),
                    "processFile() paused inside final reporting");
            assertions++;
            assertTrue(engine.isCaptureInProgress() && !engine.isRunning() && engine.isProcessingComplete(),
                    "Capture still owns lifecycle during final reporting after workers stopped");
            assertions++;

            int threadCountBeforeStart = countThreads(startedThreads);
            AtomicBoolean initResult = new AtomicBoolean(true);
            Thread intruder = new Thread(() -> {
                engine.start();
                initResult.set(engine.initialize());
                engine.stop();
            }, "FinalReport-Start-Intruder");
            intruder.start();
            intruder.join(DEADLINE_MS);

            assertTrue(!intruder.isAlive(), "Concurrent start()/initialize()/stop() returned promptly");
            assertions++;
            assertTrue(!initResult.get(), "initialize() rejected during final reporting");
            assertions++;
            assertTrue(!engine.isRunning() && engine.isCaptureInProgress() && engine.isProcessingComplete(),
                    "Public start() did not restart workers or flip lifecycle flags during final reporting");
            assertions++;
            assertTrue(countThreads(startedThreads) == threadCountBeforeStart,
                    "No worker threads restarted during final reporting");
            assertions++;
        } finally {
            releaseFinalReport.countDown();
            ownerThread.join(DEADLINE_MS);
        }

        assertTrue(!ownerThread.isAlive() && result.get(), "processFile() finished cleanly");
        assertions++;
        assertTrue(!engine.isCaptureInProgress() && !engine.isRunning(),
                "Ownership and running state released after final reporting and publication");
        assertions++;
        synchronized (startedThreads) {
            for (Thread t : startedThreads) {
                assertTrue(!t.isAlive(), "No worker thread left alive: " + t.getName());
                assertions++;
            }
        }
        assertTrue(Files.exists(output), "Published output exists after completion");
        assertions++;
        return assertions;
    }

    private static int countThreads(List<Thread> threads) {
        synchronized (threads) {
            return threads.size();
        }
    }

    private static int testOwnershipReleasedOnFailures(Path dir, Path fixture) throws Exception {
        int assertions = 0;

        // 1. Rules failure during lazy initialize() inside processFile()
        DpiEngine.Config badRulesCfg = new DpiEngine.Config();
        badRulesCfg.setRulesFile(dir.resolve("missing.rules").toString());
        DpiEngine badRulesEngine = new DpiEngine(badRulesCfg);
        Path out = dir.resolve("retry-output.pcap");
        assertTrue(!badRulesEngine.processFile(fixture.toString(), out.toString()),
                "processFile fails on missing rules file");
        assertions++;
        assertTrue(!badRulesEngine.isCaptureInProgress(),
                "Ownership released after rules-load initialization failure");
        assertions++;

        // 2. Missing input file failure in FilteredCapture -> subsequent valid capture must succeed
        DpiEngine.Config retryCfg = new DpiEngine.Config();
        retryCfg.setNumLoadBalancers(1);
        retryCfg.setFpsPerLb(1);
        DpiEngine retryEngine = new DpiEngine(retryCfg);
        assertTrue(!retryEngine.processFile(dir.resolve("missing-input.pcap").toString(), out.toString()),
                "processFile fails on missing input file");
        assertions++;
        assertTrue(!retryEngine.isCaptureInProgress(),
                "Ownership released after missing-input failure");
        assertions++;
        assertTrue(retryEngine.processFile(fixture.toString(), out.toString()),
                "Subsequent processFile succeeds after prior input-open failure");
        assertions++;
        assertTrue(!retryEngine.isCaptureInProgress(),
                "Ownership released after recovery capture");
        assertions++;

        // 3. Worker failure path
        DpiEngine workerFailEngine = new DpiEngine(retryCfg);
        workerFailEngine.setRuleManager(new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                throw new IllegalStateException("Injected worker failure");
            }
        });
        assertTrue(!workerFailEngine.processFile(fixture.toString(), out.toString()),
                "processFile returns false on worker exception");
        assertions++;
        assertTrue(!workerFailEngine.isCaptureInProgress(),
                "Ownership released after worker exception");
        assertions++;

        // 4. Error propagation path
        DpiEngine errorEngine = new DpiEngine(retryCfg);
        errorEngine.setThreadStarter(thread -> {
            if ("DPI-Reader".equals(thread.getName())) {
                throw new AssertionError("Injected caller/reader Error");
            }
            thread.start();
        });
        boolean threwError = false;
        try {
            errorEngine.processFile(fixture.toString(), out.toString());
        } catch (AssertionError expected) {
            threwError = true;
        }
        assertTrue(threwError, "Error propagated from processFile()");
        assertions++;
        assertTrue(!errorEngine.isCaptureInProgress(),
                "Ownership released even when Error is thrown");
        assertions++;

        return assertions;
    }

    private static int testSingleCaptureLifecycleEnforced(Path dir, Path fixture) throws Exception {
        int assertions = 0;
        byte[] sentinel = "SINGLE_USE_ENGINE_SENTINEL".getBytes(StandardCharsets.US_ASCII);

        // 1. After a completed processFile(), repeated processFile(), initialize(), and start() must fail immediately.
        DpiEngine.Config cfg = new DpiEngine.Config();
        cfg.setNumLoadBalancers(1);
        cfg.setFpsPerLb(1);
        DpiEngine completedEngine = new DpiEngine(cfg);
        assertTrue(completedEngine.initialize(), "Initial engine initialize() succeeds");
        assertions++;
        completedEngine.blockDomain("blocked.test");
        Path out1 = dir.resolve("single-use-1.pcap");
        Path out2 = dir.resolve("single-use-2.pcap");
        Files.write(out2, sentinel);

        assertTrue(completedEngine.processFile(fixture.toString(), out1.toString()),
                "First processFile() succeeds");
        assertions++;
        byte[] out1Bytes = Files.readAllBytes(out1);
        long prevTotal = completedEngine.getStats().totalPackets.get();
        long prevFwd = completedEngine.getStats().forwardedPackets.get();
        long prevDrop = completedEngine.getStats().droppedPackets.get();
        assertTrue(prevTotal == 4 && prevFwd == 3 && prevDrop == 1,
                "First run recorded expected packet counts");
        assertions++;

        boolean reuseThrew = false;
        try {
            completedEngine.processFile(fixture.toString(), out2.toString());
        } catch (IllegalStateException expected) {
            reuseThrew = true;
        }
        assertTrue(reuseThrew, "Second processFile() on completed DpiEngine throws IllegalStateException");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                "Rejected second processFile() leaves target output untouched");
        assertions++;
        assertTrue(Arrays.equals(out1Bytes, Files.readAllBytes(out1)),
                "Rejected second processFile() leaves prior output untouched");
        assertions++;
        assertTrue(completedEngine.getStats().totalPackets.get() == prevTotal
                        && completedEngine.getStats().forwardedPackets.get() == prevFwd
                        && completedEngine.getStats().droppedPackets.get() == prevDrop,
                "Rejected second processFile() preserves existing stats");
        assertions++;
        assertTrue(!completedEngine.isCaptureInProgress() && !completedEngine.isRunning(),
                "Rejected second processFile() does not corrupt lifecycle flags");
        assertions++;

        boolean reinitThrew = false;
        try {
            completedEngine.initialize();
        } catch (IllegalStateException expected) {
            reinitThrew = true;
        }
        assertTrue(reinitThrew, "initialize() after completed capture throws IllegalStateException");
        assertions++;

        boolean restartThrew = false;
        try {
            completedEngine.start();
        } catch (IllegalStateException expected) {
            restartThrew = true;
        }
        assertTrue(restartThrew, "start() after completed capture throws IllegalStateException");
        assertions++;
        assertTrue(!completedEngine.isRunning(), "Rejected start() leaves engine stopped");
        assertions++;

        // 2. After a failed processFile() where workers started, reuse must also fail immediately.
        DpiEngine failedEngine = new DpiEngine(cfg);
        failedEngine.setRuleManager(new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                throw new IllegalStateException("Injected worker failure");
            }
        });
        assertTrue(!failedEngine.processFile(fixture.toString(), out1.toString()),
                "Failed capture returns false");
        assertions++;
        boolean failedReuseThrew = false;
        try {
            failedEngine.processFile(fixture.toString(), out2.toString());
        } catch (IllegalStateException expected) {
            failedReuseThrew = true;
        }
        assertTrue(failedReuseThrew, "Second processFile() after failed worker run throws IllegalStateException");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                "Rejected reuse after failed capture preserves output");
        assertions++;
        boolean failedReinitThrew = false;
        try {
            failedEngine.initialize();
        } catch (IllegalStateException expected) {
            failedReinitThrew = true;
        }
        assertTrue(failedReinitThrew, "initialize() after failed worker run throws IllegalStateException");
        assertions++;

        // 3. Direct initialize() -> start() -> stop() also consumes the single lifecycle.
        DpiEngine manualEngine = new DpiEngine(cfg);
        assertTrue(manualEngine.initialize(), "Manual engine initializes");
        assertions++;
        manualEngine.start();
        manualEngine.stop();
        boolean manualReuseThrew = false;
        try {
            manualEngine.processFile(fixture.toString(), out2.toString());
        } catch (IllegalStateException expected) {
            manualReuseThrew = true;
        }
        assertTrue(manualReuseThrew, "processFile() after manual start()/stop() throws IllegalStateException");
        assertions++;

        // 4. Programmatic rules survive a pre-capture missing-input failure before the real single capture.
        DpiEngine preStartRetry = new DpiEngine(cfg);
        assertTrue(preStartRetry.initialize(), "Pre-start engine initializes");
        assertions++;
        preStartRetry.blockDomain("blocked.test");
        assertTrue(!preStartRetry.processFile(dir.resolve("absent-before-start.pcap").toString(), out2.toString()),
                "Missing input before capture start fails cleanly");
        assertions++;
        assertTrue(preStartRetry.processFile(fixture.toString(), out1.toString()),
                "Single capture succeeds after pre-start input-open failure");
        assertions++;
        assertTrue(preStartRetry.getStats().droppedPackets.get() == 1
                        && preStartRetry.getStats().forwardedPackets.get() == 3,
                "Programmatic rules preserved across pre-start retry");
        assertions++;

        return assertions;
    }

    private static void awaitLatch(CountDownLatch latch) {
        try {
            if (!latch.await(DEADLINE_MS, TimeUnit.MILLISECONDS)) {
                throw new IllegalStateException("Latch timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting on latch", e);
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    public static void main(String[] args) throws Exception {
        int count = run(Path.of(args.length > 0 ? args[0] : "src/test/resources/offline.pcap"));
        System.out.println("CAPTURE OWNERSHIP TESTS PASSED (" + count + " assertions)");
    }
}
