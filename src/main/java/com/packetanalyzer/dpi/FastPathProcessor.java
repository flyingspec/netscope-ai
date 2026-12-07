package com.packetanalyzer.dpi;

import com.packetanalyzer.parser.PacketParser;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Fast Path Processor thread: performs flow tracking, payload DPI (SNI/HTTP/DNS),
 * rule matching, and packet forwarding/dropping decisions.
 */
public class FastPathProcessor {

    @FunctionalInterface
    public interface PacketOutputCallback {
        void onPacketDecision(PacketJob job, PacketAction action);
    }

    public record FPStats(
            long packetsProcessed,
            long packetsForwarded,
            long packetsDropped,
            int connectionsTracked,
            long sniExtractions,
            long classificationHits
    ) {}

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;

    private final AtomicLong packetsProcessed = new AtomicLong(0);
    private final AtomicLong packetsForwarded = new AtomicLong(0);
    private final AtomicLong packetsDropped = new AtomicLong(0);
    private final AtomicLong sniExtractions = new AtomicLong(0);
    private final AtomicLong classificationHits = new AtomicLong(0);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this(fpId, ruleManager, outputCallback, 10_000);
    }

    public FastPathProcessor(int fpId, RuleManager ruleManager,
                             PacketOutputCallback outputCallback, int queueCapacity) {
        this.fpId = fpId;
        this.inputQueue = new ThreadSafeQueue<>(queueCapacity);
        this.connTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        thread = new Thread(this::run, "DPI-FP-" + fpId);
        thread.start();
        System.out.println("[FP" + fpId + "] Started");
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) {
            return;
        }
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed.get() + " packets)");
    }

    private void run() {
        while (running.get() || !inputQueue.empty()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(100);
            if (jobOpt.isEmpty()) {
                connTracker.cleanupStale(Duration.ofSeconds(300));
                continue;
            }

            PacketJob job = jobOpt.get();
            packetsProcessed.incrementAndGet();

            PacketAction action = processPacket(job);
            if (outputCallback != null) {
                outputCallback.onPacketDecision(job, action);
            }

            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection conn = connTracker.getOrCreateConnection(job.getTuple(), job.getFlowKey());
        if (conn == null) {
            return PacketAction.FORWARD;
        }

        connTracker.updateConnection(conn, job.getData().length, conn.getTuple().equals(job.getTuple()));

        if (job.getTuple().getProtocol() == PacketParser.Protocol.TCP) {
            updateTcpState(conn, job.getTcpFlags());
        }

        if (conn.getState() == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        if (conn.getState() != ConnectionState.CLASSIFIED && job.getPayloadLength() > 0) {
            inspectPayload(job, conn);
        }

        return checkRules(job, conn);
    }

    private void inspectPayload(PacketJob job, Connection conn) {
        int payloadLen = job.getPayloadLength();
        int payloadOffset = job.getPayloadOffset();
        byte[] data = job.getData();

        if (payloadLen <= 0 || payloadOffset >= data.length) {
            return;
        }

        if (tryExtractSni(job, conn)) {
            return;
        }

        if (tryExtractHttpHost(job, conn)) {
            return;
        }

        if (job.getTuple().getDstPort() == 53 || job.getTuple().getSrcPort() == 53) {
            Optional<String> domain = DnsExtractor.extractQuery(data, payloadOffset, payloadLen);
            if (domain.isPresent()) {
                connTracker.classifyConnection(conn, AppType.DNS, domain.get());
                return;
            }
        }

        if (job.getTuple().getDstPort() == 80) {
            connTracker.classifyConnection(conn, AppType.HTTP, "");
        } else if (job.getTuple().getDstPort() == 443) {
            connTracker.classifyConnection(conn, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSni(PacketJob job, Connection conn) {
        if (job.getTuple().getDstPort() != 443 && job.getPayloadLength() < 50) {
            return false;
        }
        int payloadOffset = job.getPayloadOffset();
        int payloadLen = job.getPayloadLength();
        byte[] data = job.getData();
        if (payloadOffset >= data.length || payloadLen <= 0) {
            return false;
        }

        Optional<String> sni = SniExtractor.extract(data, payloadOffset, payloadLen);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = AppType.sniToAppType(sni.get());
            connTracker.classifyConnection(conn, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHttpHost(PacketJob job, Connection conn) {
        if (job.getTuple().getDstPort() != 80) {
            return false;
        }
        int payloadOffset = job.getPayloadOffset();
        int payloadLen = job.getPayloadLength();
        byte[] data = job.getData();
        if (payloadOffset >= data.length || payloadLen <= 0) {
            return false;
        }

        Optional<String> host = HttpHostExtractor.extract(data, payloadOffset, payloadLen);
        if (host.isPresent()) {
            AppType app = AppType.sniToAppType(host.get());
            if (app == AppType.HTTPS) {
                app = AppType.HTTP;
            }
            connTracker.classifyConnection(conn, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection conn) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }

        Optional<RuleManager.BlockReason> reason = ruleManager.shouldBlock(
                job.getTuple().getSrcIp(),
                job.getTuple().getDstPort(),
                conn.getAppType(),
                conn.getSni()
        );

        if (reason.isPresent()) {
            RuleManager.BlockReason br = reason.get();
            String label = switch (br.getType()) {
                case IP -> "IP " + br.getDetail();
                case APP -> "App " + br.getDetail();
                case DOMAIN -> "Domain " + br.getDetail();
                case PORT -> "Port " + br.getDetail();
            };
            System.out.println("[FP" + fpId + "] BLOCKED packet: " + label);
            if (br.appliesToConversation()) {
                connTracker.blockConnection(conn);
            } else {
                connTracker.recordBlockedPacket(conn);
            }
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    private void updateTcpState(Connection conn, int tcpFlags) {
        boolean syn = (tcpFlags & PacketParser.TcpFlags.SYN) != 0;
        boolean ack = (tcpFlags & PacketParser.TcpFlags.ACK) != 0;
        boolean fin = (tcpFlags & PacketParser.TcpFlags.FIN) != 0;
        boolean rst = (tcpFlags & PacketParser.TcpFlags.RST) != 0;

        if (syn) {
            if (ack) {
                conn.setSynAckSeen(true);
            } else {
                conn.setSynSeen(true);
            }
        }
        if (conn.isSynSeen() && conn.isSynAckSeen() && ack) {
            if (conn.getState() == ConnectionState.NEW) {
                conn.setState(ConnectionState.ESTABLISHED);
            }
        }
        if (fin) {
            conn.setFinSeen(true);
        }
        if (rst || (conn.isFinSeen() && ack)) {
            conn.setState(ConnectionState.CLOSED);
        }
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public FPStats getStats() {
        return new FPStats(
                packetsProcessed.get(),
                packetsForwarded.get(),
                packetsDropped.get(),
                connTracker.getActiveCount(),
                sniExtractions.get(),
                classificationHits.get()
        );
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }
}
