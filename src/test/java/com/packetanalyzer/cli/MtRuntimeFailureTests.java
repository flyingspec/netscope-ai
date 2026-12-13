package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.FiveTuple;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.RuntimeFailureTests;
import com.packetanalyzer.pcap.PcapWriter;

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

/** Deterministic Milestone 4 runtime failure regression tests for DpiMtMain. */
public final class MtRuntimeFailureTests {
    private static final long DEADLINE_MS = 5_000L;

    private MtRuntimeFailureTests() {}

    public static int run() throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-runtime-mt-");
        try {
            FiveTuple fp0Flow = RuntimeFailureTests.findTupleForFp(0, 2);
            FiveTuple fp1Flow = RuntimeFailureTests.findTupleForFp(1, 2);
            byte[] sentinel = "EXISTING_MT_RUNTIME_OUTPUT".getBytes(StandardCharsets.US_ASCII);
            Path output = dir.resolve("mt-output.pcap");

            // 1. Unexpected worker exception while earliest packet is held and admission window is full.
            Path workerCapture = dir.resolve("mt-worker-fail.pcap");
            RuntimeFailureTests.writeTestCapture(workerCapture, List.of(fp0Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testWorkerExceptionWithFullWindow(workerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 2. Writer failure while earliest output position is pending and admission window is full.
            Path writerCapture = dir.resolve("mt-writer-fail.pcap");
            RuntimeFailureTests.writeTestCapture(writerCapture, List.of(fp0Flow, fp1Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testWriterFailureWithFullWindow(writerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 3. Error (AssertionError) finishes OrderedOutput before propagating or exiting.
            Files.write(output, sentinel);
            assertions += testErrorAfterAdmission(workerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 4. Failure after a mix of forwarded and dropped retired records with outstanding packets.
            Path mixedCapture = dir.resolve("mt-mixed-fail.pcap");
            RuntimeFailureTests.writeTestCapture(mixedCapture,
                    List.of(fp0Flow, fp0Flow, fp0Flow, fp0Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testFailureAfterRetiredMix(mixedCapture, output, sentinel, fp0Flow, fp1Flow);

            // 5. Explicit single-capture lifecycle: second process() must fail immediately without touching output.
            assertions += testSingleCaptureLifecycle(dir, workerCapture, sentinel, fp0Flow, fp1Flow);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static int testWorkerExceptionWithFullWindow(Path input, Path output, byte[] sentinel,
                                                         FiveTuple fp0Flow, FiveTuple fp1Flow) throws Exception {
        int assertions = 0;
        CountDownLatch fp0Holding = new CountDownLatch(1);
        CountDownLatch releaseFp0 = new CountDownLatch(1);
        CountDownLatch fp1Ready = new CountDownLatch(1);
        CountDownLatch triggerFp1Throw = new CountDownLatch(1);

        RuleManager customRules = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp()) {
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    fp1Ready.countDown();
                    awaitLatch(triggerFp1Throw);
                    throw new IllegalStateException("Injected MT worker failure");
                }
                return Optional.empty();
            }
        };

        List<Thread> started = new ArrayList<>();
        DpiMtMain engine = new DpiMtMain(1, 2, 2, customRules, null, t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.process(input.toString(), output.toString())),
                "MT-WorkerFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT FP0 reached hold point");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT FP1 reached failure point");
        assertions++;
        RuntimeFailureTests.awaitCondition(() -> runner.getState() == Thread.State.WAITING,
                "MT reader blocked in full admission window");
        assertions++;

        triggerFp1Throw.countDown();
        RuntimeFailureTests.awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "MT reader woke from full admission window on worker failure");
        assertions++;

        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive(), "DpiMtMain terminated within deadline on worker failure");
        assertions++;
        assertTrue(!result.get(), "DpiMtMain.process returned false on worker failure");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 3
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().writerAcceptedRecords.get() == 0
                && engine.getStats().getPublishedRecords() == 0
                && engine.getStats().droppedPackets.get() == 0
                && engine.getStats().allRecordsAccountedFor(),
                "Every admitted MT packet accounted for exactly once");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No MT worker thread remains alive: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing MT output preserved");
        assertions++;
        return assertions;
    }

    private static int testWriterFailureWithFullWindow(Path input, Path output, byte[] sentinel,
                                                       FiveTuple fp0Flow, FiveTuple fp1Flow) throws Exception {
        int assertions = 0;
        CountDownLatch fp0Holding = new CountDownLatch(1);
        CountDownLatch releaseFp0 = new CountDownLatch(1);
        CountDownLatch fp1SecondReached = new CountDownLatch(1);
        AtomicBoolean writeAttempted = new AtomicBoolean(false);
        int[] fp1Seen = {0};

        RuleManager customRules = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp()) {
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    if (++fp1Seen[0] == 2) {
                        fp1SecondReached.countDown();
                    }
                }
                return Optional.empty();
            }
        };

        List<Thread> started = new ArrayList<>();
        DpiMtMain engine = new DpiMtMain(1, 2, 3, customRules, ignored -> new PcapWriter() {
            @Override
            public boolean writePacket(long tsSec, long tsUsec, byte[] data, long originalLength) {
                writeAttempted.set(true);
                return false;
            }
        }, t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.process(input.toString(), output.toString())),
                "MT-WriterFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT FP0 holding earliest packet");
        assertions++;
        assertTrue(fp1SecondReached.await(DEADLINE_MS, TimeUnit.MILLISECONDS),
                "MT FP1 queued packet 1 in OrderedOutput.pending");
        assertions++;
        RuntimeFailureTests.awaitCondition(() -> runner.getState() == Thread.State.WAITING,
                "MT reader blocked in full admission window");
        assertions++;

        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive(), "DpiMtMain terminated within deadline on writer failure");
        assertions++;
        assertTrue(writeAttempted.get(), "MT writer failure triggered on earliest output position");
        assertions++;
        assertTrue(!result.get(), "DpiMtMain.process returned false on writer failure");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 4
                && engine.getStats().erroredPackets.get() == 4
                && engine.getStats().writerAcceptedRecords.get() == 0
                && engine.getStats().getPublishedRecords() == 0
                && engine.getStats().droppedPackets.get() == 0
                && engine.getStats().allRecordsAccountedFor(),
                "MT packet accounting reconciled on writer failure");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No MT worker thread remains alive: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing MT output preserved");
        assertions++;
        return assertions;
    }

    private static int testErrorAfterAdmission(Path input, Path output, byte[] sentinel,
                                               FiveTuple fp0Flow, FiveTuple fp1Flow) throws Exception {
        int assertions = 0;
        CountDownLatch fp0Holding = new CountDownLatch(1);
        CountDownLatch releaseFp0 = new CountDownLatch(1);
        CountDownLatch fp1Ready = new CountDownLatch(1);
        CountDownLatch triggerFp1Throw = new CountDownLatch(1);
        List<Thread> started = new ArrayList<>();
        DpiMtMain engine = new DpiMtMain(1, 2, 2, new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp()) {
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    fp1Ready.countDown();
                    awaitLatch(triggerFp1Throw);
                    throw new AssertionError("Injected MT worker AssertionError");
                }
                return Optional.empty();
            }
        }, null, t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.process(input.toString(), output.toString())),
                "MT-WorkerError-Runner");
        runner.start();
        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT worker Error FP0 holding");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT worker Error FP1 ready");
        assertions++;
        RuntimeFailureTests.awaitCondition(() -> runner.getState() == Thread.State.WAITING,
                "MT worker Error reader blocked in admission window");
        assertions++;
        triggerFp1Throw.countDown();
        RuntimeFailureTests.awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "MT worker Error recorded errored packet before releasing FP0");
        assertions++;
        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive() && !result.get(), "MT worker Error runner terminated cleanly");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 3
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().allRecordsAccountedFor(),
                "MT worker AssertionError accounted for all packets");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No MT thread leaked on Error: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing MT output preserved on Error");
        assertions++;

        // Caller-thread Error during startup/admission still calls output.finish() before rethrowing.
        List<Thread> callerStarted = new ArrayList<>();
        DpiMtMain callerEngine = new DpiMtMain(1, 2, 2, new RuleManager(), null, t -> {
            callerStarted.add(t);
            t.start();
            if ("DPI-MT-LB-0".equals(t.getName())) {
                throw new AssertionError("Injected MT caller-thread Error");
            }
        });
        Throwable callerErr = null;
        try {
            callerEngine.process(input.toString(), output.toString());
        } catch (AssertionError expected) {
            callerErr = expected;
        }
        assertTrue(callerErr != null && callerEngine.getStats().allRecordsAccountedFor(),
                "MT caller-thread Error finishes accounting before rethrowing");
        assertions++;
        for (Thread t : callerStarted) {
            assertTrue(!t.isAlive(), "No MT thread leaked after caller-thread Error: " + t.getName());
            assertions++;
        }
        return assertions;
    }

    private static int testFailureAfterRetiredMix(Path input, Path output, byte[] sentinel,
                                                    FiveTuple fp0Flow, FiveTuple fp1Flow) throws Exception {
        int assertions = 0;
        CountDownLatch fp0Holding = new CountDownLatch(1);
        CountDownLatch releaseFp0 = new CountDownLatch(1);
        CountDownLatch fp1Ready = new CountDownLatch(1);
        CountDownLatch triggerFp1Throw = new CountDownLatch(1);
        AtomicInteger fp0Calls = new AtomicInteger(0);
        List<Long> writtenUsecs = new ArrayList<>();

        RuleManager customRules = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp()) {
                    int n = fp0Calls.incrementAndGet();
                    if (n == 1 || n == 3) {
                        return Optional.empty();
                    }
                    if (n == 2) {
                        return Optional.of(new BlockReason(BlockReason.Type.IP,
                                com.packetanalyzer.util.IpUtils.ipToString(srcIp)));
                    }
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    awaitLatch(fp0Holding);
                    fp1Ready.countDown();
                    awaitLatch(triggerFp1Throw);
                    throw new IllegalStateException("Injected MT failure after retired mix");
                }
                return Optional.empty();
            }
        };

        List<Thread> started = new ArrayList<>();
        DpiMtMain engine = new DpiMtMain(1, 2, 2, customRules, delegate -> new PcapWriter() {
            @Override
            public boolean writePacket(long tsSec, long tsUsec, byte[] data, long originalLength) {
                synchronized (writtenUsecs) {
                    writtenUsecs.add(tsUsec);
                }
                return delegate.writePacket(tsSec, tsUsec, data, originalLength);
            }
        }, t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.process(input.toString(), output.toString())),
                "MT-MixedFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT mixed-fail FP0 holding at packet 4");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT mixed-fail FP1 holding at packet 5");
        assertions++;
        RuntimeFailureTests.awaitCondition(() -> runner.getState() == Thread.State.WAITING,
                "MT mixed-fail reader blocked on packet 6 admission");
        assertions++;

        triggerFp1Throw.countDown();
        RuntimeFailureTests.awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "MT mixed-fail woke reader on failure");
        assertions++;
        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive() && !result.get(), "MT mixed-fail stopped cleanly");
        assertions++;
        assertTrue(writtenUsecs.equals(List.of(1L, 3L)), "MT exact retired forwarded packets preserved in order");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 6
                && engine.getStats().writerAcceptedRecords.get() == 2
                && engine.getStats().getPublishedRecords() == 0
                && engine.getStats().droppedPackets.get() == 1
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().allRecordsAccountedFor(),
                "MT mixed retired + outstanding packet accounting reconciled");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "MT mixed-fail thread dead: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing MT output preserved");
        assertions++;
        return assertions;
    }

    private static int testSingleCaptureLifecycle(Path dir, Path input, byte[] sentinel,
                                                  FiveTuple fp0Flow, FiveTuple fp1Flow) throws Exception {
        int assertions = 0;
        Path out1 = dir.resolve("mt-single-1.pcap");
        Path out2 = dir.resolve("mt-single-2.pcap");
        Files.write(out2, sentinel);

        // 1. After completed process(), a second process() throws IllegalStateException and preserves state/output.
        DpiMtMain completed = new DpiMtMain(1, 2);
        assertTrue(completed.process(input.toString(), out1.toString()), "First DpiMtMain.process succeeds");
        assertions++;
        byte[] out1Bytes = Files.readAllBytes(out1);
        long prevTotal = completed.getStats().totalPackets.get();
        long prevFwd = completed.getStats().forwardedPackets.get();
        boolean reuseThrew = false;
        try {
            completed.process(input.toString(), out2.toString());
        } catch (IllegalStateException expected) {
            reuseThrew = true;
        }
        assertTrue(reuseThrew, "Second DpiMtMain.process throws IllegalStateException");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                "Rejected second DpiMtMain.process preserves target output");
        assertions++;
        assertTrue(Arrays.equals(out1Bytes, Files.readAllBytes(out1)),
                "Rejected second DpiMtMain.process preserves first output");
        assertions++;
        assertTrue(completed.getStats().totalPackets.get() == prevTotal
                        && completed.getStats().forwardedPackets.get() == prevFwd,
                "Rejected second DpiMtMain.process preserves stats");
        assertions++;

        // 2. After a failed process() where workers started, reuse also throws IllegalStateException.
        DpiMtMain failed = new DpiMtMain(1, 2, 2, new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp1Flow.getSrcIp()) {
                    throw new IllegalStateException("Injected MT failure");
                }
                return Optional.empty();
            }
        }, null, null);
        assertTrue(!failed.process(input.toString(), out1.toString()), "Failed DpiMtMain.process returns false");
        assertions++;
        boolean failedReuseThrew = false;
        try {
            failed.process(input.toString(), out2.toString());
        } catch (IllegalStateException expected) {
            failedReuseThrew = true;
        }
        assertTrue(failedReuseThrew, "Reuse after failed DpiMtMain.process throws IllegalStateException");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                "Rejected reuse after failed DpiMtMain.process preserves target output");
        assertions++;

        // 3. Competing concurrent process() while active returns false without throwing or disrupting active run.
        CountDownLatch holding = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        DpiMtMain concurrent = new DpiMtMain(1, 2, 2, new RuleManager() {
            private final AtomicBoolean once = new AtomicBoolean(false);
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp() && once.compareAndSet(false, true)) {
                    holding.countDown();
                    awaitLatch(release);
                }
                return Optional.empty();
            }
        }, null, null);
        AtomicBoolean activeOk = new AtomicBoolean(false);
        Thread owner = new Thread(() -> activeOk.set(concurrent.process(input.toString(), out1.toString())),
                "MT-Concurrent-Owner");
        owner.start();
        try {
            assertTrue(holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "MT owner holding in worker");
            assertions++;
            AtomicBoolean intruderOk = new AtomicBoolean(true);
            Thread intruder = new Thread(() -> intruderOk.set(concurrent.process(input.toString(), out2.toString())),
                    "MT-Concurrent-Intruder");
            intruder.start();
            intruder.join(DEADLINE_MS);
            assertTrue(!intruder.isAlive() && !intruderOk.get(),
                    "Concurrent DpiMtMain.process returns false promptly");
            assertions++;
            assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                    "Concurrent rejected DpiMtMain.process preserves target output");
            assertions++;
        } finally {
            release.countDown();
            owner.join(DEADLINE_MS);
        }
        assertTrue(!owner.isAlive() && activeOk.get(), "Active MT run succeeds after concurrent rejection");
        assertions++;

        // 4. Pre-start missing-input failure does not burn the single lifecycle before real run.
        DpiMtMain preStartRetry = new DpiMtMain(1, 2);
        assertTrue(!preStartRetry.process(dir.resolve("missing-mt.pcap").toString(), out2.toString()),
                "Pre-start missing input fails cleanly");
        assertions++;
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(out2)),
                "Pre-start missing input preserves target output");
        assertions++;
        assertTrue(preStartRetry.process(input.toString(), out1.toString()),
                "Single capture succeeds after pre-start missing-input failure");
        assertions++;

        // 5. IP-rule drop records blocked connection count in DpiMtMain (parity with FastPathProcessor).
        RuleManager ipRule = new RuleManager();
        ipRule.blockIP(fp0Flow.getSrcIp());
        DpiMtMain ipBlocked = new DpiMtMain(1, 2, 4, ipRule, null, null);
        assertTrue(ipBlocked.process(input.toString(), out1.toString()), "IP-blocked MT capture succeeds");
        assertions++;
        assertTrue(ipBlocked.getStats().droppedPackets.get() == 1 && ipBlocked.totalBlockedConnections() == 1,
                "DpiMtMain records blockedConnections on IP rule drops");
        assertions++;

        return assertions;
    }

    private static void awaitLatch(CountDownLatch latch) {
        try {
            if (!latch.await(DEADLINE_MS, TimeUnit.MILLISECONDS)) {
                throw new AssertionError("Timed out awaiting latch");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while awaiting latch", e);
        }
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    public static void main(String[] args) throws Exception {
        int count = run();
        System.out.println("DPI MT RUNTIME FAILURE TESTS PASSED (" + count + " assertions)");
    }
}
