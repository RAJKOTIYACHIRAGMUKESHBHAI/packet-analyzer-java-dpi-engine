package com.packetanalyzer.parse;

import java.util.Objects;

public class TCPHeader {
    private int srcPort;
    private int destPort;
    private long seqNumber;
    private long ackNumber;
    private int dataOffset;
    private int flags;
    private int window;
    private int checksum;
    private int urgentPointer;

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

    public int getDataOffset() {
        return dataOffset;
    }

    public void setDataOffset(int dataOffset) {
        this.dataOffset = dataOffset;
    }

    public int getFlags() {
        return flags;
    }

    public void setFlags(int flags) {
        this.flags = flags;
    }

    public int getWindow() {
        return window;
    }

    public void setWindow(int window) {
        this.window = window;
    }

    public int getChecksum() {
        return checksum;
    }

    public void setChecksum(int checksum) {
        this.checksum = checksum;
    }

    public int getUrgentPointer() {
        return urgentPointer;
    }

    public void setUrgentPointer(int urgentPointer) {
        this.urgentPointer = urgentPointer;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof TCPHeader)) return false;
        TCPHeader tcpHeader = (TCPHeader) o;
        return srcPort == tcpHeader.srcPort && destPort == tcpHeader.destPort && seqNumber == tcpHeader.seqNumber && ackNumber == tcpHeader.ackNumber && dataOffset == tcpHeader.dataOffset && flags == tcpHeader.flags && window == tcpHeader.window && checksum == tcpHeader.checksum && urgentPointer == tcpHeader.urgentPointer;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcPort, destPort, seqNumber, ackNumber, dataOffset, flags, window, checksum, urgentPointer);
    }
}