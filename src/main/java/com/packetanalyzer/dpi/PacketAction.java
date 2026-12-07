package com.packetanalyzer.dpi;

/**
 * Policy decision applied to a packet after inspection and rule evaluation.
 */
public enum PacketAction {
    FORWARD,
    DROP,
    INSPECT,
    LOG_ONLY
}
