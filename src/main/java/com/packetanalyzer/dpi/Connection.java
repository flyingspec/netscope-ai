package com.packetanalyzer.dpi;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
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
    enum HttpState { READY, BODY, CHUNK_SIZE, CHUNK_DATA, CHUNK_CRLF, CHUNK_TRAILERS, SUSPENDED }

    private Transport transport = Transport.NEW;
    private boolean classified;
    private int finDirections;
    private boolean handshakeInitiated;
    private HttpState httpState = HttpState.READY;
    private FiveTuple httpDirection;
    private long httpRemaining;
    private int httpNextSeq;
    private boolean httpSeqActive;
    private int httpChunkCrlfPos;
    private List<String> packetHosts;

    public Transport transport() { return transport; }
    public boolean classified() { return classified; }
    HttpState httpState() { return httpState; }
    long httpRemaining() { return httpRemaining; }
    int httpNextSeq() { return httpNextSeq; }
    boolean httpSeqActive() { return httpSeqActive; }
    FiveTuple httpDirection() { return httpDirection; }
    int httpChunkCrlfPos() { return httpChunkCrlfPos; }

    boolean hasHandshakeInitiator(FiveTuple tuple) {
        return handshakeInitiated && getTuple().equals(tuple);
    }

    void recordPacketHost(String host) {
        if (host == null || host.isEmpty()) return;
        if (packetHosts == null) packetHosts = new ArrayList<>(2);
        packetHosts.add(host);
    }

    public List<String> consumePacketHosts() {
        if (packetHosts == null || packetHosts.isEmpty()) return List.of();
        List<String> copy = new ArrayList<>(packetHosts);
        packetHosts.clear();
        return copy;
    }

    boolean isHttpDirectionAllowed(FiveTuple tuple) {
        return httpDirection == null || httpDirection.equals(tuple);
    }

    void claimHttpDirection(FiveTuple tuple) {
        if (httpDirection == null) {
            httpDirection = tuple;
        }
    }

    void startHttpBody(long length) {
        httpState = HttpState.BODY;
        httpRemaining = length;
    }

    void consumeHttpBody(long count) {
        httpRemaining -= count;
        if (httpRemaining == 0) {
            httpState = HttpState.READY;
        }
    }

    void startHttpChunked() {
        httpState = HttpState.CHUNK_SIZE;
        httpRemaining = 0;
        httpChunkCrlfPos = 0;
    }

    void startHttpChunkData(long length) {
        httpState = HttpState.CHUNK_DATA;
        httpRemaining = length;
    }

    void consumeHttpChunkData(long count) {
        httpRemaining -= count;
        if (httpRemaining == 0) {
            httpState = HttpState.CHUNK_CRLF;
            httpChunkCrlfPos = 0;
        }
    }

    void advanceHttpChunkCrlf() {
        httpChunkCrlfPos++;
        if (httpChunkCrlfPos == 2) {
            httpState = HttpState.CHUNK_SIZE;
            httpChunkCrlfPos = 0;
        }
    }

    void startHttpTrailers() {
        httpState = HttpState.CHUNK_TRAILERS;
    }

    void finishHttpChunked() {
        httpState = HttpState.READY;
        httpRemaining = 0;
        httpChunkCrlfPos = 0;
    }

    void updateHttpNextSeq(int nextSeq) {
        if (!httpSeqActive || (nextSeq - httpNextSeq) > 0) {
            httpNextSeq = nextSeq;
        }
        httpSeqActive = httpState != HttpState.SUSPENDED;
    }

    void suspendHttp() {
        httpState = HttpState.SUSPENDED;
        httpRemaining = 0;
        httpSeqActive = false;
        httpChunkCrlfPos = 0;
    }

    boolean startsNewGeneration(int flags) {
        return transport == Transport.CLOSED
                && (flags & (TcpFlags.SYN | TcpFlags.ACK | TcpFlags.RST | TcpFlags.FIN)) == TcpFlags.SYN;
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
            if (syn && !ack) {
                handshakeInitiated = true;
                transport = Transport.SYN_SENT;
            } else {
                transport = Transport.MIDSTREAM;
            }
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
