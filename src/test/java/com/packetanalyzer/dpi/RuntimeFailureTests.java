package com.packetanalyzer.dpi;

import com.packetanalyzer.pcap.PcapGlobalHeader;
import com.packetanalyzer.pcap.PcapWriter;
import com.packetanalyzer.util.IpUtils;

import java.nio.ByteBuffer;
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
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;

/** Deterministic Milestone 4 runtime failure regression tests for DpiEngine. */
public final class RuntimeFailureTests {
    private static final long DEADLINE_MS = 5_000L;

    private RuntimeFailureTests() {}

    public static int run() throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-runtime-engine-");
        try {
            FiveTuple fp0Flow = findTupleForFp(0, 2);
            FiveTuple fp1Flow = findTupleForFp(1, 2);
            byte[] sentinel = "EXISTING_RUNTIME_OUTPUT".getBytes(StandardCharsets.US_ASCII);
            Path output = dir.resolve("output.pcap");

            assertions += forwardingMetrics(dir);

            // 1. Unexpected worker exception while earliest packet is held and admission window is full.
            Path workerCapture = dir.resolve("worker-fail.pcap");
            writeTestCapture(workerCapture, List.of(fp0Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testWorkerExceptionWithFullWindow(workerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 2. Writer failure while earliest output position is pending and admission window is full.
            Path writerCapture = dir.resolve("writer-fail.pcap");
            writeTestCapture(writerCapture, List.of(fp0Flow, fp1Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testWriterFailureWithFullWindow(writerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 3. Config queueSize mutated before initialize() must apply to both OrderedOutput and queues.
            Files.write(output, sentinel);
            assertions += testMutatedConfigQueueSize(workerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 4. Error (AssertionError) thrown on caller/reader path finishes OrderedOutput before rethrowing.
            Files.write(output, sentinel);
            assertions += testErrorAfterAdmission(workerCapture, output, sentinel, fp0Flow, fp1Flow);

            // 5. Failure after a mix of forwarded and dropped retired records with outstanding packets.
            Path mixedCapture = dir.resolve("mixed-fail.pcap");
            writeTestCapture(mixedCapture, List.of(fp0Flow, fp0Flow, fp0Flow, fp0Flow, fp1Flow, fp1Flow));
            Files.write(output, sentinel);
            assertions += testFailureAfterRetiredMix(mixedCapture, output, sentinel, fp0Flow, fp1Flow);
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static int forwardingMetrics(Path dir) throws Exception {
        int assertions = 0;
        Path input = Path.of("src/test/resources/offline.pcap");
        Path dest = dir.resolve("metrics.pcap");
        byte[] sentinel = {10, 20, 30};
        for (int limit : List.of(0, 1, 3)) {
            Files.write(dest, sentinel);
            DpiEngine engine = new DpiEngine(new DpiEngine.Config());
            engine.blockDomain("blocked.test");
            engine.setWriterWrapper(delegate -> new PcapWriter() {
                int accepted;
                @Override
                public boolean writePacket(long sec, long usec, byte[] data, long orig) {
                    if (accepted == limit) return false;
                    boolean ok = delegate.writePacket(sec, usec, data, orig);
                    if (ok) accepted++;
                    return ok;
                }
            });
            boolean published = engine.processFile(input.toString(), dest.toString());
            assertTrue(published == (limit == 3), "Publication result for write limit " + limit);
            assertions++;
            assertTrue(published || Arrays.equals(sentinel, Files.readAllBytes(dest)), "Preserve prior destination");
            assertions++;
            String report = engine.generateReport();
            assertMetric(report, "Writer-accepted records", limit);
            assertMetric(report, "Published records", published ? 3 : 0);
            assertions += 2;
            if (published) {
                assertMetric(report, "FP forward decisions", 3);
                assertMetric(report, "FP drop decisions", 1);
                assertions += 2;
            }
            assertTrue(engine.getStats().allRecordsAccountedFor(), "Reconcile partial writes");
            assertions++;
        }
        return assertions;
    }

    private static void assertMetric(String report, String label, long expected) {
        assertTrue(java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(label + ":")
                        + "\\h+" + expected + "\\b").matcher(report).find(),
                label + " should be " + expected + " in " + report);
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
                    throw new IllegalStateException("Injected worker failure");
                }
                return Optional.empty();
            }
        };

        DpiEngine.Config config = new DpiEngine.Config();
        config.setNumLoadBalancers(1);
        config.setFpsPerLb(2);
        config.setQueueSize(2);
        DpiEngine engine = new DpiEngine(config);
        List<Thread> started = new ArrayList<>();
        engine.setRuleManager(customRules);
        engine.setThreadStarter(t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.processFile(input.toString(), output.toString())),
                "Engine-WorkerFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "FP0 reached hold point");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "FP1 reached failure point");
        assertions++;
        awaitCondition(() -> engine.getReaderThread() != null
                && engine.getReaderThread().getState() == Thread.State.WAITING,
                "Reader blocked in full admission window");
        assertions++;

        triggerFp1Throw.countDown();
        awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "Reader woke from full admission window on worker failure");
        assertions++;
        awaitCondition(() -> !engine.getReaderThread().isAlive(), "Reader exited after admission failure");
        assertions++;

        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive(), "DpiEngine terminated within deadline on worker failure");
        assertions++;
        assertTrue(!result.get(), "DpiEngine.processFile returned false on worker failure");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 3
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().forwardedPackets.get() == 0
                && engine.getStats().droppedPackets.get() == 0
                && engine.getStats().allRecordsAccountedFor(),
                "Every admitted packet accounted for exactly once");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No worker thread remains alive: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing output preserved");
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
                    // FIFO on FP1 guarantees packet 1 already entered OrderedOutput.pending before packet 2 reaches here.
                    if (++fp1Seen[0] == 2) {
                        fp1SecondReached.countDown();
                    }
                }
                return Optional.empty();
            }
        };

        DpiEngine.Config config = new DpiEngine.Config();
        config.setNumLoadBalancers(1);
        config.setFpsPerLb(2);
        config.setQueueSize(3);
        DpiEngine engine = new DpiEngine(config);
        List<Thread> started = new ArrayList<>();
        engine.setRuleManager(customRules);
        engine.setThreadStarter(t -> {
            started.add(t);
            t.start();
        });
        engine.setWriterWrapper(ignored -> new PcapWriter() {
            @Override
            public boolean writePacket(long tsSec, long tsUsec, byte[] data, long originalLength) {
                writeAttempted.set(true);
                return false;
            }
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.processFile(input.toString(), output.toString())),
                "Engine-WriterFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "FP0 holding earliest packet");
        assertions++;
        assertTrue(fp1SecondReached.await(DEADLINE_MS, TimeUnit.MILLISECONDS),
                "FP1 queued packet 1 in OrderedOutput.pending");
        assertions++;
        awaitCondition(() -> engine.getReaderThread() != null
                && engine.getReaderThread().getState() == Thread.State.WAITING,
                "Reader blocked in full admission window");
        assertions++;

        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive(), "DpiEngine terminated within deadline on writer failure");
        assertions++;
        assertTrue(writeAttempted.get(), "Writer failure triggered on earliest output position");
        assertions++;
        assertTrue(!result.get(), "DpiEngine.processFile returned false on writer failure");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 4
                && engine.getStats().erroredPackets.get() == 4
                && engine.getStats().forwardedPackets.get() == 0
                && engine.getStats().droppedPackets.get() == 0
                && engine.getStats().allRecordsAccountedFor(),
                "Packet accounting reconciled on writer failure");
        assertions++;
        assertMetric(engine.generateReport(), "FP forward decisions", 3);
        assertMetric(engine.generateReport(), "Published records", 0);
        assertions += 2;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No worker thread remains alive: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing output preserved");
        assertions++;
        return assertions;
    }

    private static int testMutatedConfigQueueSize(Path input, Path output, byte[] sentinel,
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
                    throw new IllegalStateException("Injected mutated-queue failure");
                }
                return Optional.empty();
            }
        };

        DpiEngine.Config config = new DpiEngine.Config();
        config.setNumLoadBalancers(1);
        config.setFpsPerLb(2);
        config.setQueueSize(2);
        DpiEngine engine = new DpiEngine(config);
        config.setQueueSize(64);
        List<Thread> started = new ArrayList<>();
        engine.setRuleManager(customRules);
        engine.setThreadStarter(t -> {
            started.add(t);
            t.start();
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.processFile(input.toString(), output.toString())),
                "Engine-MutatedCfg-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Mutated-cfg FP0 holding");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Mutated-cfg FP1 ready");
        assertions++;
        awaitCondition(() -> engine.getReaderThread() != null
                && engine.getReaderThread().getState() == Thread.State.WAITING,
                "Mutated-cfg reader still uses constructor queueSize=2");
        assertions++;
        triggerFp1Throw.countDown();
        awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1, "Mutated-cfg errored");
        assertions++;
        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive() && !result.get(), "Mutated-cfg DpiEngine failed cleanly within deadline");
        assertions++;
        assertTrue(engine.getStats().allRecordsAccountedFor(), "Mutated-cfg accounting reconciled");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "Mutated-cfg worker thread dead: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing output preserved");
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
        DpiEngine.Config config = new DpiEngine.Config();
        config.setNumLoadBalancers(1);
        config.setFpsPerLb(2);
        config.setQueueSize(2);
        DpiEngine engine = new DpiEngine(config);
        List<Thread> started = new ArrayList<>();
        engine.setThreadStarter(t -> {
            started.add(t);
            t.start();
        });
        engine.setRuleManager(new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
                if (srcIp == fp0Flow.getSrcIp()) {
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    fp1Ready.countDown();
                    awaitLatch(triggerFp1Throw);
                    throw new AssertionError("Injected worker AssertionError");
                }
                return Optional.empty();
            }
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.processFile(input.toString(), output.toString())),
                "Engine-WorkerError-Runner");
        runner.start();
        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Worker Error FP0 holding");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Worker Error FP1 ready");
        assertions++;
        awaitCondition(() -> engine.getReaderThread() != null
                && engine.getReaderThread().getState() == Thread.State.WAITING,
                "Worker Error reader blocked in admission window");
        assertions++;
        triggerFp1Throw.countDown();
        awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "Worker Error recorded errored packet before releasing FP0");
        assertions++;
        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive() && !result.get(), "Worker Error terminated cleanly with failure");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 3
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().allRecordsAccountedFor(),
                "Worker AssertionError accounted for all packets");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "No thread leaked on worker AssertionError: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing output preserved on Error");
        assertions++;

        // Caller-thread Error inside processFile still calls output.finish() before rethrowing.
        DpiEngine readerErrEngine = new DpiEngine(config);
        List<Thread> errStarted = new ArrayList<>();
        readerErrEngine.setThreadStarter(t -> {
            errStarted.add(t);
            t.start();
            if ("DPI-Reader".equals(t.getName())) {
                throw new AssertionError("Injected reader-start Error");
            }
        });
        Throwable readerErr = null;
        try {
            readerErrEngine.processFile(input.toString(), output.toString());
        } catch (AssertionError expected) {
            readerErr = expected;
        }
        assertTrue(readerErr != null && readerErrEngine.getStats().allRecordsAccountedFor(),
                "Caller-thread Error finishes accounting before rethrowing");
        assertions++;
        for (Thread t : errStarted) {
            assertTrue(!t.isAlive(), "No thread leaked after Error: " + t.getName());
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
                        return Optional.of(new BlockReason(BlockReason.Type.IP, IpUtils.ipToString(srcIp)));
                    }
                    fp0Holding.countDown();
                    awaitLatch(releaseFp0);
                } else if (srcIp == fp1Flow.getSrcIp()) {
                    awaitLatch(fp0Holding);
                    fp1Ready.countDown();
                    awaitLatch(triggerFp1Throw);
                    throw new IllegalStateException("Injected failure after retired mix");
                }
                return Optional.empty();
            }
        };

        DpiEngine.Config config = new DpiEngine.Config();
        config.setNumLoadBalancers(1);
        config.setFpsPerLb(2);
        config.setQueueSize(2);
        DpiEngine engine = new DpiEngine(config);
        List<Thread> started = new ArrayList<>();
        engine.setRuleManager(customRules);
        engine.setThreadStarter(t -> {
            started.add(t);
            t.start();
        });
        engine.setWriterWrapper(delegate -> new PcapWriter() {
            @Override
            public boolean writePacket(long tsSec, long tsUsec, byte[] data, long originalLength) {
                synchronized (writtenUsecs) {
                    writtenUsecs.add(tsUsec);
                }
                return delegate.writePacket(tsSec, tsUsec, data, originalLength);
            }
        });

        AtomicBoolean result = new AtomicBoolean(true);
        Thread runner = new Thread(() -> result.set(engine.processFile(input.toString(), output.toString())),
                "Engine-MixedFail-Runner");
        runner.start();

        assertTrue(fp0Holding.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Mixed-fail FP0 holding at packet 4");
        assertions++;
        assertTrue(fp1Ready.await(DEADLINE_MS, TimeUnit.MILLISECONDS), "Mixed-fail FP1 holding at packet 5");
        assertions++;
        awaitCondition(() -> engine.getReaderThread() != null
                && engine.getReaderThread().getState() == Thread.State.WAITING,
                "Mixed-fail reader blocked on packet 6 admission");
        assertions++;

        triggerFp1Throw.countDown();
        awaitCondition(() -> engine.getStats().erroredPackets.get() >= 1,
                "Mixed-fail woke reader on failure");
        assertions++;
        releaseFp0.countDown();
        runner.join(DEADLINE_MS);
        assertTrue(!runner.isAlive() && !result.get(), "Mixed-fail engine stopped cleanly");
        assertions++;
        assertTrue(writtenUsecs.equals(List.of(1L, 3L)), "Exact retired forwarded packets preserved in order");
        assertions++;
        assertTrue(engine.getStats().totalPackets.get() == 6
                && engine.getStats().forwardedPackets.get() == 2
                && engine.getStats().droppedPackets.get() == 1
                && engine.getStats().erroredPackets.get() == 3
                && engine.getStats().allRecordsAccountedFor(),
                "Mixed retired + outstanding packet accounting reconciled");
        assertions++;
        for (Thread t : started) {
            assertTrue(!t.isAlive(), "Mixed-fail thread dead: " + t.getName());
            assertions++;
        }
        assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)), "Existing output preserved");
        assertions++;
        return assertions;
    }

    public static FiveTuple findTupleForFp(int targetFp, int numFps) {
        int baseIp = IpUtils.parseIp("10.0.0." + (1 + targetFp));
        int dstIp = IpUtils.parseIp("10.0.0.254");
        for (int port = 10_000; port < 60_000; port++) {
            FiveTuple candidate = new FiveTuple(baseIp, dstIp, port, 80, 17);
            int mixed = Integer.rotateRight(candidate.conversationKey().hashCode(), 16);
            if (Math.floorMod(mixed, numFps) == targetFp) {
                return candidate;
            }
        }
        throw new AssertionError("No tuple mapped to FP" + targetFp);
    }

    public static void writeTestCapture(Path path, List<FiveTuple> flows) {
        try (PcapWriter writer = new PcapWriter()) {
            assertTrue(writer.open(path.toString()), "Open runtime failure fixture");
            assertTrue(writer.writeGlobalHeader(new PcapGlobalHeader(
                    PcapGlobalHeader.MAGIC_NATIVE, 2, 4, 0, 0, 65535, 1)), "Write fixture header");
            int id = 0;
            for (FiveTuple tuple : flows) {
                id++;
                ByteBuffer frame = ByteBuffer.allocate(14 + 20 + 8);
                frame.putShort(12, (short) 0x0800);
                frame.put(14, (byte) 0x45);
                frame.putShort(16, (short) (20 + 8));
                frame.put(23, (byte) tuple.getProtocol());
                frame.putInt(26, Integer.reverseBytes(tuple.getSrcIp()))
                        .putInt(30, Integer.reverseBytes(tuple.getDstIp()));
                frame.putShort(34, (short) tuple.getSrcPort()).putShort(36, (short) tuple.getDstPort());
                frame.putShort(38, (short) 8);
                assertTrue(writer.writePacket(1, id, frame.array()), "Write fixture record");
            }
        }
    }

    public static void awaitCondition(BooleanSupplier condition, String message) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(DEADLINE_MS);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() >= deadline) {
                throw new AssertionError("Timed out waiting for: " + message);
            }
            LockSupport.parkNanos(100_000L);
        }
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
        System.out.println("DPI ENGINE RUNTIME FAILURE TESTS PASSED (" + count + " assertions)");
    }
}
