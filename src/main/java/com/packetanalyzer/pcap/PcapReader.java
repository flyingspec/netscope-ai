package com.packetanalyzer.pcap;

import java.io.BufferedInputStream;
import java.io.EOFException;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Reads packets sequentially from a standard .pcap file, handling both
 * little-endian and big-endian PCAP byte orders.
 */
public class PcapReader implements AutoCloseable {
    private InputStream inputStream;
    private PcapGlobalHeader globalHeader;
    private boolean needsByteSwap = false;
    private ByteOrder byteOrder = ByteOrder.LITTLE_ENDIAN;

    /**
     * Opens a PCAP file and reads/validates its 24-byte global header.
     */
    public boolean open(String filename) {
        close();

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

            globalHeader = new PcapGlobalHeader(
                    PcapGlobalHeader.MAGIC_NATIVE,
                    versionMajor, versionMinor, thiszone, sigfigs, snaplen, network
            );

            System.out.println("Opened PCAP file: " + filename);
            System.out.println("  Version: " + versionMajor + "." + versionMinor);
            System.out.println("  Snaplen: " + snaplen + " bytes");
            System.out.println("  Link type: " + network + (network == 1 ? " (Ethernet)" : ""));
            return true;
        } catch (IOException e) {
            System.err.println("Error: Could not open file: " + filename + " (" + e.getMessage() + ")");
            close();
            return false;
        }
    }

    /**
     * Reads the next packet from the PCAP stream. Returns null on EOF or error.
     */
    public RawPacket readNextPacket() {
        if (inputStream == null) {
            return null;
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

            if (inclLen > globalHeader.getSnaplen() || inclLen > 65535) {
                System.err.println("Error: Invalid packet length: " + inclLen);
                return null;
            }

            byte[] data = readExact((int) inclLen);
            if (data == null) {
                System.err.println("Error: Could not read packet data");
                return null;
            }

            PcapPacketHeader pktHeader = new PcapPacketHeader(tsSec, tsUsec, inclLen, origLen);
            return new RawPacket(pktHeader, data);
        } catch (IOException e) {
            System.err.println("Error reading packet: " + e.getMessage());
            return null;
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
    }
}
