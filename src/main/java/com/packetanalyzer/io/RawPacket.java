package com.packetanalyzer.io;

import java.util.Arrays;
import java.util.Objects;

public class RawPacket {
    private PcapPacketHeader header = new PcapPacketHeader();
    private byte[] data = new byte[0];

    public PcapPacketHeader getHeader() {
        return header;
    }

    public void setHeader(PcapPacketHeader header) {
        this.header = header;
    }

    public byte[] getData() {
        return data;
    }

    public void setData(byte[] data) {
        this.data = data;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof RawPacket)) return false;
        RawPacket rawPacket = (RawPacket) o;
        return Objects.equals(header, rawPacket.header) && Arrays.equals(data, rawPacket.data);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(header);
        result = 31 * result + Arrays.hashCode(data);
        return result;
    }
}