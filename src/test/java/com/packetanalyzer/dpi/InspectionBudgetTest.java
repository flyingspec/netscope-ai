package com.packetanalyzer.dpi;

/** Exercises actual partial-buffer reservations independently of garbage collection. */
public final class InspectionBudgetTest {
    public static void run() {
        TcpInspectionBuffer buffer = new TcpInspectionBuffer();
        FiveTuple first = new FiveTuple(1, 2, 1, 443, 6);
        for (int port = 1; port <= 300; port++) {
            byte[] bytes = new byte[55];
            bytes[54] = 22;
            buffer.inspect(new PacketJob(port, new FiveTuple(1, 2, port, 443, 6), bytes,
                    0, 14, 34, 54, 1, 16, 0, 0));
        }
        if (buffer.reservedBytes() != 4 * 1024 * 1024) throw new AssertionError("Worker buffer cap");
        buffer.release(first.conversationKey());
        if (buffer.reservedBytes() != 4 * 1024 * 1024 - 16384) throw new AssertionError("Flow release");
        buffer.clear();
        if (buffer.reservedBytes() != 0) throw new AssertionError("Tracker cleanup");
    }
}
