package com.packetanalyzer.pcap;

import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Thread-safe PCAP file writer writing standard little-endian PCAP headers and packets.
 */
public class PcapWriter implements AutoCloseable {
    private OutputStream outputStream;
    private boolean failed;
    private final Object writeLock = new Object();

    public boolean open(String filename) {
        close();
        failed = false;
        if (filename == null || filename.isBlank()) {
            System.err.println("Error: Output PCAP file path must not be empty");
            return false;
        }
        try {
            outputStream = new BufferedOutputStream(new FileOutputStream(filename));
            return true;
        } catch (IOException e) {
            System.err.println("Error: Cannot open output file: " + filename + " (" + e.getMessage() + ")");
            return false;
        }
    }

    public boolean writeGlobalHeader(PcapGlobalHeader header) {
        synchronized (writeLock) {
            if (outputStream == null || header == null) {
                return false;
            }
            ByteBuffer buf = ByteBuffer.allocate(PcapGlobalHeader.SIZE).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt((int) PcapGlobalHeader.MAGIC_NATIVE);
            buf.putShort((short) header.getVersionMajor());
            buf.putShort((short) header.getVersionMinor());
            buf.putInt(header.getThiszone());
            buf.putInt((int) header.getSigfigs());
            buf.putInt((int) header.getSnaplen());
            buf.putInt((int) header.getNetwork());
            try {
                outputStream.write(buf.array());
                return true;
            } catch (IOException e) {
                failed = true;
                System.err.println("Cannot write output PCAP: " + e.getMessage());
                return false;
            }
        }
    }

    public boolean writePacket(long tsSec, long tsUsec, byte[] data) {
        return data != null && writePacket(tsSec, tsUsec, data, data.length);
    }

    public boolean writePacket(long tsSec, long tsUsec, byte[] data, long originalLength) {
        synchronized (writeLock) {
            if (outputStream == null || data == null) {
                return false;
            }
            ByteBuffer buf = ByteBuffer.allocate(PcapPacketHeader.SIZE).order(ByteOrder.LITTLE_ENDIAN);
            buf.putInt((int) tsSec);
            buf.putInt((int) tsUsec);
            buf.putInt(data.length);
            buf.putInt((int) originalLength);
            try {
                outputStream.write(buf.array());
                outputStream.write(data);
                return true;
            } catch (IOException e) {
                failed = true;
                System.err.println("Cannot write output PCAP: " + e.getMessage());
                return false;
            }
        }
    }

    public boolean isOpen() {
        synchronized (writeLock) {
            return outputStream != null;
        }
    }

    @Override
    public void close() {
        finish();
    }

    public boolean finish() {
        synchronized (writeLock) {
            if (outputStream != null) {
                try {
                    outputStream.close();
                } catch (IOException e) {
                    failed = true;
                    System.err.println("Cannot finish output PCAP: " + e.getMessage());
                }
                outputStream = null;
            }
            return !failed;
        }
    }
}
