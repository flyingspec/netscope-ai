package com.packetanalyzer.pcap;

/**
 * PCAP Global Header (24 bytes) located at the start of every .pcap file.
 */
public class PcapGlobalHeader {
    public static final int SIZE = 24;
    public static final long MAGIC_NATIVE = 0xa1b2c3d4L;
    public static final long MAGIC_SWAPPED = 0xd4c3b2a1L;

    private long magicNumber;
    private int versionMajor;
    private int versionMinor;
    private int thiszone;
    private long sigfigs;
    private long snaplen;
    private long network;

    public PcapGlobalHeader() {}

    public PcapGlobalHeader(long magicNumber, int versionMajor, int versionMinor,
                            int thiszone, long sigfigs, long snaplen, long network) {
        this.magicNumber = magicNumber;
        this.versionMajor = versionMajor;
        this.versionMinor = versionMinor;
        this.thiszone = thiszone;
        this.sigfigs = sigfigs;
        this.snaplen = snaplen;
        this.network = network;
    }

    public long getMagicNumber() { return magicNumber; }
    public void setMagicNumber(long magicNumber) { this.magicNumber = magicNumber; }

    public int getVersionMajor() { return versionMajor; }
    public void setVersionMajor(int versionMajor) { this.versionMajor = versionMajor; }

    public int getVersionMinor() { return versionMinor; }
    public void setVersionMinor(int versionMinor) { this.versionMinor = versionMinor; }

    public int getThiszone() { return thiszone; }
    public void setThiszone(int thiszone) { this.thiszone = thiszone; }

    public long getSigfigs() { return sigfigs; }
    public void setSigfigs(long sigfigs) { this.sigfigs = sigfigs; }

    public long getSnaplen() { return snaplen; }
    public void setSnaplen(long snaplen) { this.snaplen = snaplen; }

    public long getNetwork() { return network; }
    public void setNetwork(long network) { this.network = network; }
}
