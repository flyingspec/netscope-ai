package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;
import com.packetanalyzer.parser.PacketParser.TcpFlags;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Worker-local scratch space for one incomplete client message per conversation. */
final class TcpInspectionBuffer {
    static final int PER_FLOW = 16 * 1024;
    static final int PER_WORKER = 4 * 1024 * 1024;
    private final Map<FiveTuple, Partial> pending = new HashMap<>();

    private static final class Partial {
        final byte[] data = new byte[PER_FLOW];
        final FiveTuple direction;
        final int start;
        int used;
        Partial(FiveTuple direction, int start) {
            this.direction = direction;
            this.start = start;
        }
    }

    enum PartialStatus { COMPLETE, INCOMPLETE, INVALID }

    record LineResult(PartialStatus status, byte[] data, int offset, int length, int consumed) {}

    void release(FiveTuple key) { pending.remove(key); }
    void clear() { pending.clear(); }
    int reservedBytes() { return pending.size() * PER_FLOW; }
    boolean hasPartial(FiveTuple key) { return pending.containsKey(key); }
    int partialStart(FiveTuple key) { return pending.get(key).start; }
    boolean partialMatchesDirection(FiveTuple key, FiveTuple direction) {
        Partial partial = pending.get(key);
        return partial != null && partial.direction.equals(direction);
    }

    LineResult readDelimited(FiveTuple key, FiveTuple direction, int seq,
                             byte[] seg, int segOff, int segEnd, byte[] delimiter) {
        int segLen = segEnd - segOff;
        Partial partial = pending.get(key);
        if (partial != null) {
            if (!partial.direction.equals(direction)) {
                release(key);
                return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
            }
            int index = seq - partial.start;
            if (index < 0 || index > partial.used) {
                release(key);
                return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
            }
            int overlap = Math.min(partial.used - index, segLen);
            if (!Arrays.equals(partial.data, index, index + overlap, seg, segOff, segOff + overlap)) {
                release(key);
                return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
            }
            if (overlap == segLen) {
                return new LineResult(PartialStatus.INCOMPLETE, null, 0, 0, segLen);
            }
            int newOff = segOff + overlap;
            int newLen = segLen - overlap;
            int delEnd = findDelimiter(partial.data, partial.used, seg, newOff, segEnd, delimiter);
            if (delEnd < 0) {
                if (newLen > PER_FLOW - partial.used) {
                    release(key);
                    return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
                }
                System.arraycopy(seg, newOff, partial.data, partial.used, newLen);
                partial.used += newLen;
                return new LineResult(PartialStatus.INCOMPLETE, null, 0, 0, segLen);
            }
            int copyLen = delEnd - partial.used;
            if (copyLen > PER_FLOW - partial.used) {
                release(key);
                return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
            }
            System.arraycopy(seg, newOff, partial.data, partial.used, copyLen);
            int totalLen = partial.used + copyLen;
            release(key);
            return new LineResult(PartialStatus.COMPLETE, partial.data, 0, totalLen, overlap + copyLen);
        }

        int delEnd = findDelimiter(null, 0, seg, segOff, segEnd, delimiter);
        if (delEnd >= 0) {
            return new LineResult(PartialStatus.COMPLETE, seg, segOff, delEnd, delEnd);
        }
        if (segLen >= PER_FLOW || pending.size() >= PER_WORKER / PER_FLOW) {
            return new LineResult(PartialStatus.INVALID, null, 0, 0, 0);
        }
        partial = new Partial(direction, seq);
        System.arraycopy(seg, segOff, partial.data, 0, segLen);
        partial.used = segLen;
        pending.put(key, partial);
        return new LineResult(PartialStatus.INCOMPLETE, null, 0, 0, segLen);
    }

    private static int findDelimiter(byte[] prefix, int prefixLen,
                                     byte[] seg, int segOff, int segEnd, byte[] delimiter) {
        int segLen = segEnd - segOff;
        int total = prefixLen + segLen;
        int dLen = delimiter.length;
        int start = Math.max(0, prefixLen - (dLen - 1));
        for (int i = start; i + dLen <= total; i++) {
            boolean match = true;
            for (int j = 0; j < dLen; j++) {
                int idx = i + j;
                byte b = idx < prefixLen ? prefix[idx] : seg[segOff + idx - prefixLen];
                if (b != delimiter[j]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                return i + dLen;
            }
        }
        return -1;
    }

    PacketJob inspect(PacketJob job) {
        FiveTuple tuple = job.getTuple();
        if (tuple.getProtocol() != 6) return job;
        FiveTuple key = job.getFlowKey();
        if ((job.getTcpFlags() & TcpFlags.RST) != 0) {
            release(key);
            return job;
        }
        int port = tuple.getDstPort();
        int size = job.getPayloadLength();
        if (size == 0 && (job.getTcpFlags() & TcpFlags.FIN) != 0) {
            Partial partial = pending.get(key);
            if (partial != null && partial.direction.equals(tuple)) release(key);
        }
        if (size == 0 || (port != 80 && port != 443 && port != 53)) return job;
        int offset = job.getPayloadOffset();
        byte[] data = job.getData();
        int seq = (int)IpUtils.readUint32BE(data, job.getTransportOffset() + 4);
        if ((job.getTcpFlags() & TcpFlags.SYN) != 0) seq++;
        Partial partial = pending.get(key);
        if (partial != null && !partial.direction.equals(tuple)) return job;
        if (partial != null) {
            int index = seq - partial.start; // Modular 32-bit TCP sequence distance.
            if (index >= 0 && index <= partial.used) {
                int overlap = Math.min(partial.used - index, size);
                int append = size - overlap;
                if (append > PER_FLOW - partial.used || !Arrays.equals(partial.data, index, index + overlap,
                        data, offset, offset + overlap)) {
                    release(key);
                    return job.inspectionView(data, 0);
                }
                int previous = partial.used;
                System.arraycopy(data, offset + overlap, partial.data, previous, append);
                partial.used += append;
                if (partial.used < PER_FLOW && (job.getTcpFlags() & TcpFlags.FIN) == 0
                        && incomplete(port, partial.data, 0, partial.used, previous)) {
                    return job.inspectionView(partial.data, 0);
                }
                release(key);
                return job.inspectionView(partial.data, partial.used);
            }
            release(key);
        }
        if (size < PER_FLOW && pending.size() < PER_WORKER / PER_FLOW && (job.getTcpFlags() & TcpFlags.FIN) == 0
                && incomplete(port, data, offset, size, 0)) {
            partial = new Partial(tuple, seq);
            System.arraycopy(data, offset, partial.data, 0, size);
            partial.used = size;
            pending.put(key, partial);
        }
        return job;
    }

    private static boolean incomplete(int port, byte[] data, int offset, int size, int previouslyScanned) {
        if (port == 53) {
            if (size < 2) return true;
            int frame = 2 + IpUtils.readUint16BE(data, offset);
            return frame >= 14 && frame <= PER_FLOW && size < frame;
        }
        if (port == 443) {
            if (data[offset] != 22 || size > 1 && data[offset + 1] != 3) return false;
            if (size < 5) return true;
            int frame = 5 + IpUtils.readUint16BE(data, offset + 3);
            return frame <= PER_FLOW && size < frame && (size == 5 || data[offset + 5] == 1);
        }
        if (data[offset] < 'A' || data[offset] > 'Z') return false;
        for (int i = offset + Math.max(0, previouslyScanned - 3); i + 3 < offset + size; i++) {
            if (data[i] == '\r' && data[i+1] == '\n' && data[i+2] == '\r' && data[i+3] == '\n') return false;
        }
        return true;
    }
}
