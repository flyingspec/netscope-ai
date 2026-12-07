package com.packetanalyzer.dpi;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe global counters for DPI engine packet processing.
 */
public class DpiStats {
    public final AtomicLong totalPackets = new AtomicLong(0);
    public final AtomicLong totalBytes = new AtomicLong(0);
    public final AtomicLong forwardedPackets = new AtomicLong(0);
    public final AtomicLong droppedPackets = new AtomicLong(0);
    public final AtomicLong tcpPackets = new AtomicLong(0);
    public final AtomicLong udpPackets = new AtomicLong(0);
    public final AtomicLong otherPackets = new AtomicLong(0);
    public final AtomicLong activeConnections = new AtomicLong(0);
}
