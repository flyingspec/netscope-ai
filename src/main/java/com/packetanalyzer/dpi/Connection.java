package com.packetanalyzer.dpi;

import java.time.Instant;
import com.packetanalyzer.parser.PacketParser.TcpFlags;

/**
 * Flow entry tracked per connection in a Fast Path processor.
 */
public class Connection extends FlowCounters {
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";

    private Instant firstSeen;
    private Instant lastSeen;

    private PacketAction action = PacketAction.FORWARD;
    private boolean hadBlockedPacket;

    public enum Transport { NEW, SYN_SENT, SYN_ACK_SEEN, ESTABLISHED, MIDSTREAM, HALF_CLOSED, CLOSED }

    private Transport transport = Transport.NEW;
    private boolean classified;
    private int finDirections;

    public Transport transport() { return transport; }
    public boolean classified() { return classified; }

    boolean startsNewGeneration(int flags) {
        return transport == Transport.CLOSED && (flags & (TcpFlags.SYN | TcpFlags.ACK | TcpFlags.RST))
                == TcpFlags.SYN;
    }

    void observeTcp(int flags, boolean forward) {
        boolean syn = (flags & TcpFlags.SYN) != 0;
        boolean ack = (flags & TcpFlags.ACK) != 0;
        if (transport == Transport.CLOSED) return;
        if ((flags & TcpFlags.RST) != 0) {
            transport = Transport.CLOSED;
        } else if ((flags & TcpFlags.FIN) != 0) {
            finDirections |= forward ? 1 : 2;
            transport = finDirections == 3 ? Transport.CLOSED : Transport.HALF_CLOSED;
        } else if (transport == Transport.NEW) {
            transport = syn && !ack ? Transport.SYN_SENT : Transport.MIDSTREAM;
        } else if (transport == Transport.SYN_SENT && syn && ack && !forward) {
            transport = Transport.SYN_ACK_SEEN;
        } else if (transport == Transport.SYN_ACK_SEEN && !syn && ack && forward) {
            transport = Transport.ESTABLISHED;
        }
    }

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

    public ConnectionState getState() {
        if (transport == Transport.CLOSED) return ConnectionState.CLOSED;
        if (action == PacketAction.DROP) return ConnectionState.BLOCKED;
        if (classified) return ConnectionState.CLASSIFIED;
        return transport == Transport.ESTABLISHED ? ConnectionState.ESTABLISHED : ConnectionState.NEW;
    }
    void markClassified() { classified = true; }
    void close() { transport = Transport.CLOSED; }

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

}
