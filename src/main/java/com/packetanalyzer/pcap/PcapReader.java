package com.packetanalyzer.pcap;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets sequentially from a standard .pcap file, handling both
 * little-endian and big-endian PCAP byte orders.
 */
public class PcapReader implements AutoCloseable {
    private static final long LINK_TYPE_MASK = 0x0000_ffffL;
    private static final long LINKTYPE_ETHERNET = 1;
    // Maximum IPv4 datagram plus the untagged Ethernet header and a captured FCS.
    private static final int MAX_CAPTURED_RECORD_BYTES = 0xffff + 14 + 4;
    // Classic PCAP reserves bits 16-25 and bit 27. Bit 26 and bits 28-31 carry FCS metadata.
    private static final long RESERVED_LINK_INFO_BITS = 0x0bff_0000L;
    private InputStream inputStream;
    private PcapGlobalHeader globalHeader;
    private boolean needsByteSwap = false;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;

    /**
     * Opens a PCAP file and reads/validates its 24-byte global header.
     */
    public boolean open(String filename) {
        close();
        if (filename == null || filename.isBlank()) {
            System.err.println("Error: PCAP file path must not be empty");
            return false;
        }

        try {
            inputStream = new BufferedInputStream(new FileInputStream(filename));
            byte[] headerBytes = readExact(PcapGlobalHeader.SIZE);
            if (headerBytes == null) {
                System.err.println("Error: Could not read PCAP global header");
                close();
                return false;
            }

            ByteBuffer buf = ByteBuffer.wrap(headerBytes).order(ByteOrder.LITTLE_ENDIAN);
            long magic = buf.getInt() & 0xFFFFFFFFL;

            if (magic == PcapGlobalHeader.MAGIC_NATIVE) {
                needsByteSwap = false;
                byteOrder = ByteOrder.LITTLE_ENDIAN;
            } else if (magic == PcapGlobalHeader.MAGIC_SWAPPED) {
                needsByteSwap = true;
                byteOrder = ByteOrder.BIG_ENDIAN;
                buf.order(ByteOrder.BIG_ENDIAN);
            } else {
                System.err.printf("Error: Invalid PCAP magic number: 0x%08x%n", magic);
                close();
                return false;
            }

            int versionMajor = buf.getShort() & 0xFFFF;
            int versionMinor = buf.getShort() & 0xFFFF;
            int thiszone = buf.getInt();
            long sigfigs = buf.getInt() & 0xFFFFFFFFL;
            long snaplen = buf.getInt() & 0xFFFFFFFFL;
            long network = buf.getInt() & 0xFFFFFFFFL;

            if (versionMajor != 2 || versionMinor != 4 || snaplen == 0) {
                throw new IOException("Unsupported PCAP version or invalid snapshot length");
            }
            if ((network & RESERVED_LINK_INFO_BITS) != 0) {
                throw new IOException("Reserved bits set in PCAP link-layer information");
            }

            globalHeader = new PcapGlobalHeader(
                    PcapGlobalHeader.MAGIC_NATIVE,
                    versionMajor, versionMinor, thiszone, sigfigs, snaplen, network
            );

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + versionMajor + "." + versionMinor);
            System.out.println("  Snaplen: " + snaplen + " bytes");
            System.out.println("  Link type: " + (network & LINK_TYPE_MASK) + (isEthernet() ? " (Ethernet)" : ""));
            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    /**
     * Reads the next packet from the PCAP stream. Returns null only at a clean record boundary at EOF.
     * @throws UncheckedIOException if the file ends within a record or a record is invalid
     */
    public RawPacket readNextPacket() {
        if (inputStream == null) {
            throw new IllegalStateException("PCAP reader is closed");
        }

        try {
            byte[] pktHdrBytes = readExact(PcapPacketHeader.SIZE);
            if (pktHdrBytes == null) {
                return null;
            }

            ByteBuffer buf = ByteBuffer.wrap(pktHdrBytes).order(byteOrder);
            long tsSec = buf.getInt() & 0xFFFFFFFFL;
            long tsUsec = buf.getInt() & 0xFFFFFFFFL;
            long inclLen = buf.getInt() & 0xFFFFFFFFL;
            long origLen = buf.getInt() & 0xFFFFFFFFL;

            if (inclLen > globalHeader.getSnaplen() || inclLen > MAX_CAPTURED_RECORD_BYTES || inclLen > origLen) {
                throw new IOException("Invalid captured length " + inclLen + " (original " + origLen + ")");
            }
            if (tsUsec >= 1_000_000) {
                throw new IOException("Invalid microsecond timestamp " + tsUsec);
            }

            byte[] data = readExact((int) inclLen);
            if (data == null) {
                throw new EOFException("Missing captured packet data");
            }

            PcapPacketHeader pktHeader = new PcapPacketHeader(tsSec, tsUsec, inclLen, origLen);
            return new RawPacket(pktHeader, data);
        } catch (IOException e) {
            close();
            throw new UncheckedIOException("Error reading PCAP record: " + e.getMessage(), e);
        }
    }

    /**
     * Populates an existing RawPacket instance for callers mirroring the C++ signature.
     */
    public boolean readNextPacket(RawPacket target) {
        RawPacket next = readNextPacket();
        if (next == null) {
            return false;
        }
        target.setHeader(next.getHeader());
        target.setData(next.getData());
        return true;
    }

    private byte[] readExact(int length) throws IOException {
        if (length == 0) {
            return new byte[0];
        }
        byte[] buffer = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = inputStream.read(buffer, offset, length - offset);
            if (read == -1) {
                if (offset == 0) {
                    return null;
                }
                throw new EOFException("Unexpected EOF while reading " + length + " bytes");
            }
            offset += read;
        }
        return buffer;
    }

    public PcapGlobalHeader getGlobalHeader() {
        return globalHeader;
    }

    public boolean isEthernet() {
        return globalHeader != null && (globalHeader.getNetwork() & LINK_TYPE_MASK) == LINKTYPE_ETHERNET;
    }

    public boolean isOpen() {
        return inputStream != null;
    }

    public boolean needsByteSwap() {
        return needsByteSwap;
    }

    @Override
    public void close() {
        if (inputStream != null) {
            try {
                inputStream.close();
            } catch (IOException ignored) {
            }
            inputStream = null;
        }
        needsByteSwap = false;
        globalHeader = null;
    }
}
