package com.packetanalyzer.dpi;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Deterministic regression checks for partial worker-startup failures in DpiEngine. */
public final class StartupFailureTests {
    private StartupFailureTests() {}

    public static int run(Path fixture) throws Exception {
        int assertions = 0;
        Path dir = Files.createTempDirectory("netscope-startup-engine-");
        try {
            byte[] sentinel = "EXISTING_OUTPUT_SENTINEL".getBytes(StandardCharsets.US_ASCII);
            Path output = dir.resolve("existing-output.pcap");
            Files.write(output, sentinel);

            for (String failTarget : List.of("DPI-FP-1", "DPI-LB-1", "DPI-Reader", "DPI-Reader-POST")) {
                List<Thread> seen = new ArrayList<>();
                DpiEngine.Config config = new DpiEngine.Config();
                config.setNumLoadBalancers(2);
                config.setFpsPerLb(2);
                config.setQueueSize(1);
                DpiEngine engine = new DpiEngine(config);
                engine.setThreadStarter(thread -> {
                    seen.add(thread);
                    if (failTarget.equals(thread.getName())) {
                        throw new IllegalStateException("Injected startup failure on " + failTarget);
                    }
                    thread.start();
                    if ("DPI-Reader-POST".equals(failTarget) && "DPI-Reader".equals(thread.getName())) {
                        throw new IllegalStateException("Injected post-start failure on DPI-Reader");
                    }
                });

                boolean ok = engine.processFile(fixture.toString(), output.toString());
                assertTrue(!ok, "processFile must fail on " + failTarget);
                assertions++;
                assertTrue(Arrays.equals(sentinel, Files.readAllBytes(output)),
                        "Existing output preserved on " + failTarget);
                assertions++;
                assertTrue(engine.getStats().allRecordsAccountedFor(),
                        "Packet accounting reconciled on " + failTarget);
                assertions++;

                for (Thread t : seen) {
                    assertTrue(!t.isAlive(), "Worker thread leaked after " + failTarget + ": " + t.getName());
                    assertions++;
                }
                for (int i = 0; i < engine.getLbManager().getNumLBs(); i++) {
                    assertTrue(engine.getLbManager().getLB(i).getInputQueue().isShutdown(),
                            "LB queue shutdown on " + failTarget);
                    assertions++;
                }
                for (int i = 0; i < engine.getFpManager().getNumFPs(); i++) {
                    assertTrue(engine.getFpManager().getFP(i).getInputQueue().isShutdown(),
                            "FP queue shutdown on " + failTarget);
                    assertions++;
                }
            }

            // Also verify direct start() cleans up started threads and queues on partial failure.
            List<Thread> directSeen = new ArrayList<>();
            DpiEngine.Config directCfg = new DpiEngine.Config();
            directCfg.setNumLoadBalancers(2);
            directCfg.setFpsPerLb(1);
            DpiEngine direct = new DpiEngine(directCfg);
            assertTrue(direct.initialize(), "Direct engine initializes");
            assertions++;
            direct.setThreadStarter(thread -> {
                directSeen.add(thread);
                if ("DPI-LB-1".equals(thread.getName())) {
                    throw new IllegalStateException("Injected direct start() failure");
                }
                thread.start();
            });
            boolean threw = false;
            try {
                direct.start();
            } catch (IllegalStateException expected) {
                threw = true;
            }
            assertTrue(threw, "Direct start() must propagate failure");
            assertions++;
            for (Thread t : directSeen) {
                assertTrue(!t.isAlive(), "Direct start() leaked thread: " + t.getName());
                assertions++;
            }
            for (int i = 0; i < direct.getLbManager().getNumLBs(); i++) {
                assertTrue(direct.getLbManager().getLB(i).getInputQueue().isShutdown(),
                        "Direct start() LB queue shutdown");
                assertions++;
            }
            for (int i = 0; i < direct.getFpManager().getNumFPs(); i++) {
                assertTrue(direct.getFpManager().getFP(i).getInputQueue().isShutdown(),
                        "Direct start() FP queue shutdown");
                assertions++;
            }

            // Concurrent stop() racing with start() must shut down queues and join all started workers.
            List<Thread> raceSeen = new ArrayList<>();
            CountDownLatch fp1Starting = new CountDownLatch(1);
            CountDownLatch releaseFp1 = new CountDownLatch(1);
            DpiEngine.Config raceCfg = new DpiEngine.Config();
            raceCfg.setNumLoadBalancers(1);
            raceCfg.setFpsPerLb(2);
            raceCfg.setQueueSize(1);
            DpiEngine raceEngine = new DpiEngine(raceCfg);
            raceEngine.setThreadStarter(thread -> {
                synchronized (raceSeen) {
                    raceSeen.add(thread);
                }
                if ("DPI-FP-1".equals(thread.getName())) {
                    fp1Starting.countDown();
                    try {
                        releaseFp1.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                thread.start();
            });
            Thread runner = new Thread(() -> raceEngine.processFile(fixture.toString(), output.toString()),
                    "Engine-StartStop-Race");
            runner.start();
            assertTrue(fp1Starting.await(5, TimeUnit.SECONDS), "Reached DPI-FP-1 startup race point");
            assertions++;
            Thread stopper = new Thread(raceEngine::stop, "Engine-Stop-Caller");
            stopper.start();
            long waitStart = System.currentTimeMillis();
            while (stopper.isAlive() && stopper.getState() != Thread.State.BLOCKED
                    && System.currentTimeMillis() - waitStart < 1_000L) {
                Thread.onSpinWait();
            }
            releaseFp1.countDown();
            stopper.join(5_000);
            runner.join(5_000);
            assertTrue(!stopper.isAlive() && !runner.isAlive(), "Engine terminated cleanly after start/stop race");
            assertions++;
            synchronized (raceSeen) {
                for (Thread t : raceSeen) {
                    assertTrue(!t.isAlive(), "Start/stop race leaked thread: " + t.getName());
                    assertions++;
                }
            }

            // Invalid or overflowing Config / DpiEngine parameters must throw IllegalArgumentException immediately.
            assertions += testInvalidConfigValidation();
        } finally {
            try (var files = Files.list(dir)) {
                for (Path file : files.toList()) Files.deleteIfExists(file);
            }
            Files.deleteIfExists(dir);
        }
        return assertions;
    }

    private static int testInvalidConfigValidation() {
        int assertions = 0;
        for (int bad : List.of(0, -1, -50)) {
            DpiEngine.Config c = new DpiEngine.Config();
            assertThrowsIllegalArg(() -> c.setNumLoadBalancers(bad), "setNumLoadBalancers(" + bad + ")");
            assertions++;
            assertThrowsIllegalArg(() -> c.setFpsPerLb(bad), "setFpsPerLb(" + bad + ")");
            assertions++;
            assertThrowsIllegalArg(() -> c.setQueueSize(bad), "setQueueSize(" + bad + ")");
            assertions++;
            assertThrowsIllegalArg(() -> c.setFlowLimit(bad), "setFlowLimit(" + bad + ")");
            assertions++;
        }
        DpiEngine.Config overflow = new DpiEngine.Config();
        overflow.setNumLoadBalancers(2);
        assertThrowsIllegalArg(() -> overflow.setFpsPerLb(Integer.MAX_VALUE), "Overflowing numLbs * fpsPerLb");
        assertions++;
        assertThrowsIllegalArg(() -> new DpiEngine(null), "Null DpiEngine config");
        assertions++;
        assertThrowsIllegalArg(() -> new FpManager(0, new RuleManager(), null, 1, 1), "FpManager 0 FPs");
        assertions++;
        assertThrowsIllegalArg(() -> new LbManager(0, 1, List.of(), 1), "LbManager 0 LBs");
        assertions++;
        return assertions;
    }

    private static void assertThrowsIllegalArg(Runnable action, String label) {
        boolean threw = false;
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            threw = true;
        }
        assertTrue(threw, "Expected IllegalArgumentException for " + label);
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("FAILED: " + message);
        }
    }

    public static void main(String[] args) throws Exception {
        int count = run(Path.of(args.length > 0 ? args[0] : "src/test/resources/offline.pcap"));
        System.out.println("DPI ENGINE STARTUP FAILURE TESTS PASSED (" + count + " assertions)");
    }
}
