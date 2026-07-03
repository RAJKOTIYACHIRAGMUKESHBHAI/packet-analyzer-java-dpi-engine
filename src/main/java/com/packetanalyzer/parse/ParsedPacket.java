package com.packetanalyzer.parse;

import java.util.Arrays;
import java.util.Objects;

public class ParsedPacket {
    private long timestampSec;
    private long timestampUsec;
    private String srcMac = "";
    private String destMac = "";
    private int etherType;
    private boolean hasIp;
    private int ipVersion;
    private String srcIp = "";
    private String destIp = "";
    private int protocol;
    private int ttl;
    private boolean hasTcp;
    private boolean hasUdp;
    private int srcPort;
    private int destPort;
    private int tcpFlags;
    private long seqNumber;
    private long ackNumber;
    private long payloadLength;
    private byte[] payloadData;

    public void reset() {
        timestampSec = 0;
        timestampUsec = 0;
        srcMac = "";
        destMac = "";
        etherType = 0;
        hasIp = false;
        ipVersion = 0;
        srcIp = "";
        destIp = "";
        protocol = 0;
        ttl = 0;
        hasTcp = false;
        hasUdp = false;
        srcPort = 0;
        destPort = 0;
        tcpFlags = 0;
        seqNumber = 0;
        ackNumber = 0;
        payloadLength = 0;
        payloadData = null;
    }

    public long getTimestampSec() {
        return timestampSec;
    }

    public void setTimestampSec(long timestampSec) {
        this.timestampSec = timestampSec;
    }

    public long getTimestampUsec() {
        return timestampUsec;
    }

    public void setTimestampUsec(long timestampUsec) {
        this.timestampUsec = timestampUsec;
    }

    public String getSrcMac() {
        return srcMac;
    }

    public void setSrcMac(String srcMac) {
        this.srcMac = srcMac;
    }

    public String getDestMac() {
        return destMac;
    }

    public void setDestMac(String destMac) {
        this.destMac = destMac;
    }

    public int getEtherType() {
        return etherType;
    }

    public void setEtherType(int etherType) {
        this.etherType = etherType;
    }

    public boolean isHasIp() {
        return hasIp;
    }

    public void setHasIp(boolean hasIp) {
        this.hasIp = hasIp;
    }

    public int getIpVersion() {
        return ipVersion;
    }

    public void setIpVersion(int ipVersion) {
        this.ipVersion = ipVersion;
    }

    public String getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(String srcIp) {
        this.srcIp = srcIp;
    }

    public String getDestIp() {
        return destIp;
    }

    public void setDestIp(String destIp) {
        this.destIp = destIp;
    }

    public int getProtocol() {
        return protocol;
    }

    public void setProtocol(int protocol) {
        this.protocol = protocol;
    }

    public int getTtl() {
        return ttl;
    }

    public void setTtl(int ttl) {
        this.ttl = ttl;
    }

    public boolean isHasTcp() {
        return hasTcp;
    }

    public void setHasTcp(boolean hasTcp) {
        this.hasTcp = hasTcp;
    }

    public boolean isHasUdp() {
        return hasUdp;
    }

    public void setHasUdp(boolean hasUdp) {
        this.hasUdp = hasUdp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public void setSrcPort(int srcPort) {
        this.srcPort = srcPort;
    }

    public int getDestPort() {
        return destPort;
    }

    public void setDestPort(int destPort) {
        this.destPort = destPort;
    }

    public int getTcpFlags() {
        return tcpFlags;
    }

    public void setTcpFlags(int tcpFlags) {
        this.tcpFlags = tcpFlags;
    }

    public long getSeqNumber() {
        return seqNumber;
    }

    public void setSeqNumber(long seqNumber) {
        this.seqNumber = seqNumber;
    }

    public long getAckNumber() {
        return ackNumber;
    }

    public void setAckNumber(long ackNumber) {
        this.ackNumber = ackNumber;
    }

    public long getPayloadLength() {
        return payloadLength;
    }

    public void setPayloadLength(long payloadLength) {
        this.payloadLength = payloadLength;
    }

    public byte[] getPayloadData() {
        return payloadData;
    }

    public void setPayloadData(byte[] payloadData) {
        this.payloadData = payloadData;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ParsedPacket)) return false;
        ParsedPacket that = (ParsedPacket) o;
        return timestampSec == that.timestampSec && timestampUsec == that.timestampUsec && etherType == that.etherType && hasIp == that.hasIp && ipVersion == that.ipVersion && protocol == that.protocol && ttl == that.ttl && hasTcp == that.hasTcp && hasUdp == that.hasUdp && srcPort == that.srcPort && destPort == that.destPort && tcpFlags == that.tcpFlags && seqNumber == that.seqNumber && ackNumber == that.ackNumber && payloadLength == that.payloadLength && Objects.equals(srcMac, that.srcMac) && Objects.equals(destMac, that.destMac) && Objects.equals(srcIp, that.srcIp) && Objects.equals(destIp, that.destIp) && Arrays.equals(payloadData, that.payloadData);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(timestampSec, timestampUsec, srcMac, destMac, etherType, hasIp, ipVersion, srcIp, destIp, protocol, ttl, hasTcp, hasUdp, srcPort, destPort, tcpFlags, seqNumber, ackNumber, payloadLength);
        result = 31 * result + Arrays.hashCode(payloadData);
        return result;
    }
}