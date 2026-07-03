package com.packetanalyzer.io;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

public class PcapPacketHeader {
    private long tsSec;
    private long tsUsec;
    private long inclLen;
    private long origLen;

    public long getTsSec() {
        return tsSec;
    }

    public void setTsSec(long tsSec) {
        this.tsSec = tsSec;
    }

    public long getTsUsec() {
        return tsUsec;
    }

    public void setTsUsec(long tsUsec) {
        this.tsUsec = tsUsec;
    }

    public long getInclLen() {
        return inclLen;
    }

    public void setInclLen(long inclLen) {
        this.inclLen = inclLen;
    }

    public long getOrigLen() {
        return origLen;
    }

    public void setOrigLen(long origLen) {
        this.origLen = origLen;
    }

    public byte[] toBytes() {
        ByteBuffer buffer = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt((int) tsSec);
        buffer.putInt((int) tsUsec);
        buffer.putInt((int) inclLen);
        buffer.putInt((int) origLen);
        return buffer.array();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof PcapPacketHeader)) return false;
        PcapPacketHeader that = (PcapPacketHeader) o;
        return tsSec == that.tsSec && tsUsec == that.tsUsec && inclLen == that.inclLen && origLen == that.origLen;
    }

    @Override
    public int hashCode() {
        return Objects.hash(tsSec, tsUsec, inclLen, origLen);
    }
}