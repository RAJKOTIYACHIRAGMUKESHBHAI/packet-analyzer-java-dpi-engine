package com.packetanalyzer.model;

import java.util.Objects;

public class FiveTuple {
    private long srcIp;
    private long dstIp;
    private int srcPort;
    private int dstPort;
    private int protocol;

    public FiveTuple() {
    }

    public FiveTuple(long srcIp, long dstIp, int srcPort, int dstPort, int protocol) {
        this.srcIp = srcIp;
        this.dstIp = dstIp;
        this.srcPort = srcPort;
        this.dstPort = dstPort;
        this.protocol = protocol;
    }

    public FiveTuple reverse() {
        return new FiveTuple(dstIp, srcIp, dstPort, srcPort, protocol);
    }

    public String toString() {
        return toFlowString();
    }

    public String toFlowString() {
        return formatIp(srcIp) + ":" + srcPort + " -> " + formatIp(dstIp) + ":" + dstPort + " (" + (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") + ")";
    }

    private static String formatIp(long ip) {
        return ((ip >> 0) & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
    }

    public long getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(long srcIp) {
        this.srcIp = srcIp;
    }

    public long getDstIp() {
        return dstIp;
    }

    public void setDstIp(long dstIp) {
        this.dstIp = dstIp;
    }

    public int getSrcPort() {
        return srcPort;
    }

    public void setSrcPort(int srcPort) {
        this.srcPort = srcPort;
    }

    public int getDstPort() {
        return dstPort;
    }

    public void setDstPort(int dstPort) {
        this.dstPort = dstPort;
    }

    public int getProtocol() {
        return protocol;
    }

    public void setProtocol(int protocol) {
        this.protocol = protocol;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof FiveTuple)) return false;
        FiveTuple fiveTuple = (FiveTuple) o;
        return srcIp == fiveTuple.srcIp && dstIp == fiveTuple.dstIp && srcPort == fiveTuple.srcPort && dstPort == fiveTuple.dstPort && protocol == fiveTuple.protocol;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcIp, dstIp, srcPort, dstPort, protocol);
    }
}