package com.packetanalyzer.dpi;

/**
 * Lifecycle states of a tracked network flow.
 */
public enum ConnectionState {
    NEW,
    ESTABLISHED,
    CLASSIFIED,
    BLOCKED,
    CLOSED
}
