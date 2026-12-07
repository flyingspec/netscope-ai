package com.packetanalyzer.dpi;

import java.time.Instant;

/**
 * Flow entry tracked per connection in a Fast Path processor.
 */
public class Connection extends FlowCounters {
    private ConnectionState state = ConnectionState.NEW;
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";

    private Instant firstSeen;
    private Instant lastSeen;

    private PacketAction action = PacketAction.FORWARD;
    private boolean hadBlockedPacket;

    private boolean synSeen = false;
    private boolean synAckSeen = false;
    private boolean finSeen = false;

    public Connection(FiveTuple tuple) {
        super(tuple);
        Instant now = Instant.now();
        this.firstSeen = now;
        this.lastSeen = now;
    }

    boolean markBlockedPacket() {
        boolean firstBlock = !hadBlockedPacket;
        hadBlockedPacket = true;
        return firstBlock;
    }

    public ConnectionState getState() { return state; }
    public void setState(ConnectionState state) { this.state = state; }

    public AppType getAppType() { return appType; }
    public void setAppType(AppType appType) { this.appType = appType; }

    public String getSni() { return sni; }
    public void setSni(String sni) { this.sni = sni == null ? "" : sni; }

    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }

    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }

    public PacketAction getAction() { return action; }
    public void setAction(PacketAction action) { this.action = action; }

    public boolean isSynSeen() { return synSeen; }
    public void setSynSeen(boolean synSeen) { this.synSeen = synSeen; }

    public boolean isSynAckSeen() { return synAckSeen; }
    public void setSynAckSeen(boolean synAckSeen) { this.synAckSeen = synAckSeen; }

    public boolean isFinSeen() { return finSeen; }
    public void setFinSeen(boolean finSeen) { this.finSeen = finSeen; }
}
