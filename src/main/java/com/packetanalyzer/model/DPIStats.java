package com.packetanalyzer.model;

import java.util.concurrent.atomic.AtomicLong;

public class DPIStats {
    private final AtomicLong totalPackets = new AtomicLong();
    private final AtomicLong totalBytes = new AtomicLong();
    private final AtomicLong forwardedPackets = new AtomicLong();
    private final AtomicLong droppedPackets = new AtomicLong();
    private final AtomicLong tcpPackets = new AtomicLong();
    private final AtomicLong udpPackets = new AtomicLong();
    private final AtomicLong otherPackets = new AtomicLong();
    private final AtomicLong activeConnections = new AtomicLong();

    public AtomicLong getTotalPackets() {
        return totalPackets;
    }

    public AtomicLong getTotalBytes() {
        return totalBytes;
    }

    public AtomicLong getForwardedPackets() {
        return forwardedPackets;
    }

    public AtomicLong getDroppedPackets() {
        return droppedPackets;
    }

    public AtomicLong getTcpPackets() {
        return tcpPackets;
    }

    public AtomicLong getUdpPackets() {
        return udpPackets;
    }

    public AtomicLong getOtherPackets() {
        return otherPackets;
    }

    public AtomicLong getActiveConnections() {
        return activeConnections;
    }

    public void setTotalPackets(long value) {
        totalPackets.set(value);
    }

    public void setTotalBytes(long value) {
        totalBytes.set(value);
    }

    public void setForwardedPackets(long value) {
        forwardedPackets.set(value);
    }

    public void setDroppedPackets(long value) {
        droppedPackets.set(value);
    }

    public void setTcpPackets(long value) {
        tcpPackets.set(value);
    }

    public void setUdpPackets(long value) {
        udpPackets.set(value);
    }

    public void setOtherPackets(long value) {
        otherPackets.set(value);
    }

    public void setActiveConnections(long value) {
        activeConnections.set(value);
    }
}