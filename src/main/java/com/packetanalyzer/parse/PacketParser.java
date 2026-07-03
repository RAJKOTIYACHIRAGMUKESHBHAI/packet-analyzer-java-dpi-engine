package com.packetanalyzer.parse;

import com.packetanalyzer.io.RawPacket;
import com.packetanalyzer.util.PortableNet;

import java.nio.charset.StandardCharsets;

public final class PacketParser {
    private PacketParser() {
    }

    public static final class TCPFlags {
        public static final int FIN = 0x01;
        public static final int SYN = 0x02;
        public static final int RST = 0x04;
        public static final int PSH = 0x08;
        public static final int ACK = 0x10;
        public static final int URG = 0x20;

        private TCPFlags() {
        }
    }

    public static final class Protocol {
        public static final int ICMP = 1;
        public static final int TCP = 6;
        public static final int UDP = 17;

        private Protocol() {
        }
    }

    public static final class EtherType {
        public static final int IPv4 = 0x0800;
        public static final int IPv6 = 0x86DD;
        public static final int ARP = 0x0806;

        private EtherType() {
        }
    }

    public static boolean parse(RawPacket raw, ParsedPacket parsed) {
        if (parsed == null) {
            return false;
        }
        parsed.reset();
        parsed.setTimestampSec(raw.getHeader().getTsSec());
        parsed.setTimestampUsec(raw.getHeader().getTsUsec());

        byte[] data = raw.getData();
        int len = data.length;
        int offset = 0;

        if (!parseEthernet(data, len, parsed, offset)) {
            return false;
        }
        offset = 14;

        if (parsed.getEtherType() == EtherType.IPv4) {
            if (!parseIPv4(data, len, parsed, offset)) {
                return false;
            }
            offset += ((data[offset] & 0x0F) * 4);
            if (parsed.getProtocol() == Protocol.TCP) {
                if (!parseTCP(data, len, parsed, offset)) {
                    return false;
                }
                offset += ((data[offset + 12] >> 4) & 0x0F) * 4;
            } else if (parsed.getProtocol() == Protocol.UDP) {
                if (!parseUDP(data, len, parsed, offset)) {
                    return false;
                }
                offset += 8;
            }
        }

        if (offset < len) {
            parsed.setPayloadLength(len - offset);
            byte[] payload = new byte[len - offset];
            System.arraycopy(data, offset, payload, 0, payload.length);
            parsed.setPayloadData(payload);
        } else {
            parsed.setPayloadLength(0);
            parsed.setPayloadData(null);
        }

        return true;
    }

    private static boolean parseEthernet(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + 14) {
            return false;
        }
        parsed.setDestMac(macToString(data, offset));
        parsed.setSrcMac(macToString(data, offset + 6));
        parsed.setEtherType(readUint16BE(data, offset + 12));
        return true;
    }

    private static boolean parseIPv4(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + 20) {
            return false;
        }
        int versionIhl = data[offset] & 0xFF;
        parsed.setIpVersion((versionIhl >> 4) & 0x0F);
        int ihl = versionIhl & 0x0F;
        if (parsed.getIpVersion() != 4) {
            return false;
        }
        int ipHeaderLen = ihl * 4;
        if (ipHeaderLen < 20 || len < offset + ipHeaderLen) {
            return false;
        }
        parsed.setTtl(data[offset + 8] & 0xFF);
        parsed.setProtocol(data[offset + 9] & 0xFF);
        long srcIp = readUint32Raw(data, offset + 12);
        long dstIp = readUint32Raw(data, offset + 16);
        parsed.setSrcIp(ipToString(srcIp));
        parsed.setDestIp(ipToString(dstIp));
        parsed.setHasIp(true);
        return true;
    }

    private static boolean parseTCP(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + 20) {
            return false;
        }
        parsed.setSrcPort(readUint16BE(data, offset));
        parsed.setDestPort(readUint16BE(data, offset + 2));
        parsed.setSeqNumber(readUint32BE(data, offset + 4));
        parsed.setAckNumber(readUint32BE(data, offset + 8));
        int dataOffset = (data[offset + 12] >> 4) & 0x0F;
        int tcpHeaderLen = dataOffset * 4;
        parsed.setTcpFlags(data[offset + 13] & 0xFF);
        if (tcpHeaderLen < 20 || len < offset + tcpHeaderLen) {
            return false;
        }
        parsed.setHasTcp(true);
        return true;
    }

    private static boolean parseUDP(byte[] data, int len, ParsedPacket parsed, int offset) {
        if (len < offset + 8) {
            return false;
        }
        parsed.setSrcPort(readUint16BE(data, offset));
        parsed.setDestPort(readUint16BE(data, offset + 2));
        parsed.setHasUdp(true);
        return true;
    }

    public static String macToString(byte[] data) {
        return macToString(data, 0);
    }

    public static String macToString(byte[] data, int offset) {
        StringBuilder builder = new StringBuilder(17);
        for (int i = 0; i < 6; i++) {
            if (i > 0) {
                builder.append(':');
            }
            int value = data[offset + i] & 0xFF;
            if (value < 16) {
                builder.append('0');
            }
            builder.append(Integer.toHexString(value));
        }
        return builder.toString();
    }

    public static String ipToString(long ip) {
        return ((ip >> 0) & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
    }

    public static String protocolToString(int protocol) {
        if (protocol == Protocol.ICMP) return "ICMP";
        if (protocol == Protocol.TCP) return "TCP";
        if (protocol == Protocol.UDP) return "UDP";
        return "Unknown(" + protocol + ")";
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder result = new StringBuilder();
        if ((flags & TCPFlags.SYN) != 0) result.append("SYN ");
        if ((flags & TCPFlags.ACK) != 0) result.append("ACK ");
        if ((flags & TCPFlags.FIN) != 0) result.append("FIN ");
        if ((flags & TCPFlags.RST) != 0) result.append("RST ");
        if ((flags & TCPFlags.PSH) != 0) result.append("PSH ");
        if ((flags & TCPFlags.URG) != 0) result.append("URG ");
        if (result.length() > 0) {
            result.setLength(result.length() - 1);
        }
        return result.length() == 0 ? "none" : result.toString();
    }

    private static int readUint16BE(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static long readUint32BE(byte[] data, int offset) {
        return ((long) (data[offset] & 0xFF) << 24)
                | ((long) (data[offset + 1] & 0xFF) << 16)
                | ((long) (data[offset + 2] & 0xFF) << 8)
                | (long) (data[offset + 3] & 0xFF);
    }

    private static long readUint32Raw(byte[] data, int offset) {
        return ((long) (data[offset] & 0xFF))
                | ((long) (data[offset + 1] & 0xFF) << 8)
                | ((long) (data[offset + 2] & 0xFF) << 16)
                | ((long) (data[offset + 3] & 0xFF) << 24);
    }
}