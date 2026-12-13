package com.packetanalyzer.parser;

import com.packetanalyzer.pcap.RawPacket;
import com.packetanalyzer.util.IpUtils;

/**
 * Parses raw Ethernet/IPv4/TCP/UDP frames into structured {@link ParsedPacket} objects.
 */
public final class PacketParser {

    public static final class TcpFlags {
        public static final int FIN = 0x01;
        public static final int SYN = 0x02;
        public static final int RST = 0x04;
        public static final int PSH = 0x08;
        public static final int ACK = 0x10;
        public static final int URG = 0x20;
        private TcpFlags() {}
    }

    public static final class Protocol {
        public static final int ICMP = 1;
        public static final int TCP = 6;
        public static final int UDP = 17;
        private Protocol() {}
    }

    public static final class EtherType {
        public static final int IPV4 = 0x0800;
        public static final int IPV6 = 0x86DD;
        public static final int ARP = 0x0806;
        private EtherType() {}
    }

    private static final int ETH_HEADER_LEN = 14;
    private static final int MIN_IP_HEADER_LEN = 20;
    private static final int MIN_TCP_HEADER_LEN = 20;
    private static final int UDP_HEADER_LEN = 8;

    private PacketParser() {}

    /**
     * Parses a raw captured packet. Returns null if the packet is malformed or truncated.
     */
    public static ParsedPacket parse(RawPacket raw) {
        if (raw == null || raw.getHeader() == null || raw.getData() == null) {
            return null;
        }
        byte[] data = raw.getData();
        int len = data.length;

        ParsedPacket parsed = new ParsedPacket();
        parsed.setTimestampSec(raw.getHeader().getTsSec());
        parsed.setTimestampUsec(raw.getHeader().getTsUsec());
        parsed.setRawData(data);

        int offset = parseEthernet(data, len, parsed);
        if (offset < 0) {
            return null;
        }

        if (parsed.getEtherType() == EtherType.IPV4) {
            parsed.setIpHeaderOffset(offset);
            offset = parseIPv4(data, len, parsed, offset);
            if (offset < 0) {
                return null;
            }

            int ipStart = parsed.getIpHeaderOffset();
            int ipEnd = ipStart + IpUtils.readUint16BE(data, ipStart + 2);
            // A snapshot may end partway through a valid on-wire datagram.
            if (ipEnd < offset || (ipEnd > len && ipEnd > raw.getHeader().getOrigLen())) {
                return null;
            }
            len = Math.min(len, ipEnd);
            int fragment = IpUtils.readUint16BE(data, ipStart + 6) & 0x3fff;
            parsed.setTransportHeaderOffset(offset);
            if (fragment != 0) {
                // Reassembly is required before transport inspection.
                parsed.setPayloadOffset(offset);
                parsed.setPayloadLength(len - offset);
                return parsed;
            }
            if (parsed.getProtocol() == Protocol.TCP) {
                offset = parseTCP(data, len, parsed, offset);
                if (offset < 0) {
                    return null;
                }
            } else if (parsed.getProtocol() == Protocol.UDP) {
                int udpStart = offset;
                offset = parseUDP(data, len, parsed, offset);
                if (offset < 0) {
                    return null;
                }
                int udpLength = IpUtils.readUint16BE(data, udpStart + 4);
                if (udpLength < UDP_HEADER_LEN || udpStart + udpLength > ipEnd) {
                    return null;
                }
                len = Math.min(len, udpStart + udpLength);
            } else if (parsed.getProtocol() == Protocol.ICMP) {
                if (len - offset < 8) {
                    return null;
                }
                parsed.setIcmpType(data[offset] & 0xff);
                parsed.setIcmpCode(data[offset + 1] & 0xff);
                offset += 8;
            }
        }

        parsed.setPayloadOffset(offset);
        parsed.setPayloadLength(Math.max(0, len - offset));
        return parsed;
    }

    private static int parseEthernet(byte[] data, int len, ParsedPacket parsed) {
        if (len < ETH_HEADER_LEN) {
            return -1;
        }
        parsed.setDestMac(IpUtils.macToString(data, 0));
        parsed.setSrcMac(IpUtils.macToString(data, 6));
        parsed.setEtherType(IpUtils.readUint16BE(data, 12));
        return ETH_HEADER_LEN;
    }

    private static int parseIPv4(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + MIN_IP_HEADER_LEN) {
            return -1;
        }
        int versionIhl = data[offset] & 0xFF;
        int ipVersion = (versionIhl >>> 4) & 0x0F;
        int ihl = versionIhl & 0x0F;
        parsed.setIpVersion(ipVersion);

        if (ipVersion != 4) {
            return -1;
        }

        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < MIN_IP_HEADER_LEN || len < offset + ipHeaderLen) {
            return -1;
        }

        parsed.setTtl(data[offset + 8] & 0xFF);
        parsed.setProtocol(data[offset + 9] & 0xFF);

        int srcIpRaw = IpUtils.readIpBytes(data, offset + 12);
        int dstIpRaw = IpUtils.readIpBytes(data, offset + 16);
        parsed.setSrcIpRaw(srcIpRaw);
        parsed.setDestIpRaw(dstIpRaw);
        parsed.setSrcIp(IpUtils.ipToString(srcIpRaw));
        parsed.setDestIp(IpUtils.ipToString(dstIpRaw));
        parsed.setHasIp(true);

        return offset + ipHeaderLen;
    }

    private static int parseTCP(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + MIN_TCP_HEADER_LEN) {
            return -1;
        }
        parsed.setSrcPort(IpUtils.readUint16BE(data, offset));
        parsed.setDestPort(IpUtils.readUint16BE(data, offset + 2));
        parsed.setSeqNumber(IpUtils.readUint32BE(data, offset + 4));
        parsed.setAckNumber(IpUtils.readUint32BE(data, offset + 8));

        int dataOffset = (data[offset + 12] >>> 4) & 0x0F;
        int tcpHeaderLen = dataOffset * 4;
        parsed.setTcpFlags(data[offset + 13] & 0xFF);

        if (tcpHeaderLen < MIN_TCP_HEADER_LEN || len < offset + tcpHeaderLen) {
            return -1;
        }

        parsed.setHasTcp(true);
        return offset + tcpHeaderLen;
    }

    private static int parseUDP(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + UDP_HEADER_LEN) {
            return -1;
        }
        parsed.setSrcPort(IpUtils.readUint16BE(data, offset));
        parsed.setDestPort(IpUtils.readUint16BE(data, offset + 2));
        parsed.setHasUdp(true);
        return offset + UDP_HEADER_LEN;
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case Protocol.ICMP -> "ICMP";
            case Protocol.TCP -> "TCP";
            case Protocol.UDP -> "UDP";
            default -> "Unknown(" + protocol + ")";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & TcpFlags.SYN) != 0) sb.append("SYN ");
        if ((flags & TcpFlags.ACK) != 0) sb.append("ACK ");
        if ((flags & TcpFlags.FIN) != 0) sb.append("FIN ");
        if ((flags & TcpFlags.RST) != 0) sb.append("RST ");
        if ((flags & TcpFlags.PSH) != 0) sb.append("PSH ");
        if ((flags & TcpFlags.URG) != 0) sb.append("URG ");
        if (sb.isEmpty()) {
            return "none";
        }
        sb.setLength(sb.length() - 1);
        return sb.toString();
    }
}
