package com.packetanalyzer.parse;

import java.util.Objects;

public class UDPHeader {
    private int srcPort;
    private int destPort;
    private int length;
    private int checksum;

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

    public int getLength() {
        return length;
    }

    public void setLength(int length) {
        this.length = length;
    }

    public int getChecksum() {
        return checksum;
    }

    public void setChecksum(int checksum) {
        this.checksum = checksum;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof UDPHeader)) return false;
        UDPHeader udpHeader = (UDPHeader) o;
        return srcPort == udpHeader.srcPort && destPort == udpHeader.destPort && length == udpHeader.length && checksum == udpHeader.checksum;
    }

    @Override
    public int hashCode() {
        return Objects.hash(srcPort, destPort, length, checksum);
    }
}