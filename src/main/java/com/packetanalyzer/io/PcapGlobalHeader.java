package com.packetanalyzer.io;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

public class PcapGlobalHeader {
    private long magicNumber;
    private int versionMajor;
    private int versionMinor;
    private int thiszone;
    private long sigfigs;
    private long snaplen;
    private long network;
    private byte[] rawBytes;

    public long getMagicNumber() {
        return magicNumber;
    }

    public void setMagicNumber(long magicNumber) {
        this.magicNumber = magicNumber;
    }

    public int getVersionMajor() {
        return versionMajor;
    }

    public void setVersionMajor(int versionMajor) {
        this.versionMajor = versionMajor;
    }

    public int getVersionMinor() {
        return versionMinor;
    }

    public void setVersionMinor(int versionMinor) {
        this.versionMinor = versionMinor;
    }

    public int getThiszone() {
        return thiszone;
    }

    public void setThiszone(int thiszone) {
        this.thiszone = thiszone;
    }

    public long getSigfigs() {
        return sigfigs;
    }

    public void setSigfigs(long sigfigs) {
        this.sigfigs = sigfigs;
    }

    public long getSnaplen() {
        return snaplen;
    }

    public void setSnaplen(long snaplen) {
        this.snaplen = snaplen;
    }

    public long getNetwork() {
        return network;
    }

    public void setNetwork(long network) {
        this.network = network;
    }

    public byte[] getRawBytes() {
        return rawBytes;
    }

    public void setRawBytes(byte[] rawBytes) {
        this.rawBytes = rawBytes;
    }

    public byte[] toBytes() {
        if (rawBytes != null && rawBytes.length == 24) {
            return rawBytes.clone();
        }
        ByteBuffer buffer = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt((int) magicNumber);
        buffer.putShort((short) versionMajor);
        buffer.putShort((short) versionMinor);
        buffer.putInt(thiszone);
        buffer.putInt((int) sigfigs);
        buffer.putInt((int) snaplen);
        buffer.putInt((int) network);
        return buffer.array();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof PcapGlobalHeader)) return false;
        PcapGlobalHeader that = (PcapGlobalHeader) o;
        return magicNumber == that.magicNumber && versionMajor == that.versionMajor && versionMinor == that.versionMinor && thiszone == that.thiszone && sigfigs == that.sigfigs && snaplen == that.snaplen && network == that.network && Arrays.equals(rawBytes, that.rawBytes);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(magicNumber, versionMajor, versionMinor, thiszone, sigfigs, snaplen, network);
        result = 31 * result + Arrays.hashCode(rawBytes);
        return result;
    }
}