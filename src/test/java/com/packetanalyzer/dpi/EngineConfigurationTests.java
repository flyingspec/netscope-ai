package com.packetanalyzer.dpi;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public final class EngineConfigurationTests {
    private final Path fixture = Path.of("src/test/resources/offline.pcap");
    private int assertions;

    private void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
        assertions++;
    }

    private void reject(Runnable action) {
        try {
            action.run();
        } catch (IllegalStateException expected) {
            assertions++;
            return;
        }
        throw new AssertionError("One-shot start should have been rejected");
    }

    private void capture(DpiEngine engine, Path out, Integer... retained) throws Exception {
        check(engine.processFile(fixture.toString(), out.toString()), "Capture should succeed");
        byte[] input = Files.readAllBytes(fixture);
        ByteBuffer records = ByteBuffer.wrap(input).order(ByteOrder.LITTLE_ENDIAN);
        ByteArrayOutputStream expected = new ByteArrayOutputStream();
        expected.write(input, 0, 24);
        for (int offset = 24, id = 1; offset < input.length; id++) {
            int size = 16 + records.getInt(offset + 8);
            if (List.of(retained).contains(id)) expected.write(input, offset, size);
            offset += size;
        }
        check(Arrays.equals(expected.toByteArray(), Files.readAllBytes(out)),
                "Expected exact original records " + List.of(retained));
    }

    private void policy() throws Exception {
        Path dir = Files.createTempDirectory("engine-policy");
        Path out = dir.resolve("output.pcap");
        Path file = dir.resolve("config.rules");
        try {
            DpiEngine.Config config = new DpiEngine.Config();
            DpiEngine automatic = new DpiEngine(config);
            automatic.blockDomain("blocked.test");
            check(!automatic.processFile(dir.resolve("missing.pcap").toString(), out.toString()),
                    "Input-open failure leaves the capture available for retry");
            capture(automatic, out, 1, 2, 4);

            DpiEngine explicit = new DpiEngine(config);
            explicit.blockDomain("blocked.test");
            explicit.blockPort(80);
            try {
                explicit.blockDomain("*invalid");
                throw new AssertionError("Invalid rule accepted before initialization");
            } catch (IllegalArgumentException expected) {
                assertions++;
            }
            config.setRulesFile(file.toString());
            Files.writeString(file, "[BLOCKED_IPS]\n192.0.2.1\n[INVALID]\n");
            check(!explicit.initialize(), "Reject incomplete configured file");
            Files.writeString(file, "[BLOCKED_APPS]\nDNS\n");
            check(explicit.initialize(), "Retry with valid file");
            check(explicit.initialize(), "Repeat pre-start initialization");
            capture(explicit, out, 4);
            byte[] published = Files.readAllBytes(out);
            long total = explicit.getStats().totalPackets.get();
            reject(() -> explicit.processFile(fixture.toString(), out.toString()));
            check(Arrays.equals(published, Files.readAllBytes(out)) && explicit.getStats().totalPackets.get() == total,
                    "Rejected reuse preserves output and record count");

            DpiEngine injected = new DpiEngine(config);
            RuleManager external = new RuleManager();
            injected.setRuleManager(external);
            injected.blockIP("192.0.2.1");
            check(injected.initialize() && injected.getRuleManager() == external, "Keep injected policy");
            capture(injected, out);

            DpiEngine overlap = new DpiEngine(config);
            check(overlap.initialize(), "Load initial configured DNS rule");
            overlap.getRuleManager().blockApp(AppType.DNS);
            config.setRulesFile("");
            check(overlap.initialize(), "Replace configured policy");
            capture(overlap, out, 2, 3, 4);
        } finally {
            Files.deleteIfExists(out);
            Files.deleteIfExists(file);
            Files.delete(dir);
        }
    }

    private void workers() {
        FastPathProcessor fp = new FastPathProcessor(0, new RuleManager(), (job, action) -> {});
        List<Thread> threads = new ArrayList<>();
        fp.start(null, t -> { threads.add(t); t.start(); });
        try {
            reject(fp::start);
        } finally {
            fp.stop();
        }
        fp.stop();
        try {
            reject(fp::start);
        } finally {
            fp.stop();
        }
        check(fp.getInputQueue().isShutdown() && !threads.get(0).isAlive(), "FP closed and joined");
        LbManager lbs = new LbManager(2, 1, List.of(fp.getInputQueue(), fp.getInputQueue()));
        try {
            reject(() -> lbs.startAll(null, t -> {
                threads.add(t);
                t.start();
                if (threads.size() == 3) throw new IllegalStateException("failure after thread start");
            }));
            check(threads.stream().noneMatch(Thread::isAlive), "Pool joined all partial starts");
            check(lbs.getLB(0).getInputQueue().isShutdown() && lbs.getLB(1).getInputQueue().isShutdown(),
                    "Partial startup closed all LB queues");
        } finally {
            lbs.stopAll();
        }
        reject(lbs::startAll);
    }

    private void engine() {
        DpiEngine engine = new DpiEngine(new DpiEngine.Config());
        check(engine.initialize(), "Explicit initialization");
        engine.start();
        try {
            reject(engine::start);
            check(!engine.initialize(), "Reject initialization while running");
        } finally {
            engine.stop();
        }
        engine.stop();
        reject(engine::start);
        reject(engine::initialize);
    }

    public static int run() throws Exception {
        EngineConfigurationTests tests = new EngineConfigurationTests();
        tests.policy();
        tests.workers();
        tests.engine();
        return tests.assertions;
    }

    public static void main(String[] args) throws Exception {
        EngineConfigurationTests tests = new EngineConfigurationTests();
        if (args.length == 0) {
            System.out.println("Engine configuration tests passed (" + run() + " assertions)");
            return;
        }
        switch (args[0]) {
            case "policy" -> tests.policy();
            case "workers" -> tests.workers();
            case "engine" -> tests.engine();
            default -> throw new IllegalArgumentException(args[0]);
        }
        System.out.println(args[0] + " passed (" + tests.assertions + " assertions)");
    }
}
