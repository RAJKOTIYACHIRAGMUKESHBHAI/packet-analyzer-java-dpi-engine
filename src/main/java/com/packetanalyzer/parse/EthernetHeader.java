package com.packetanalyzer.parse;

import java.util.Arrays;
import java.util.Objects;

public class EthernetHeader {
    private byte[] destMac = new byte[6];
    private byte[] srcMac = new byte[6];
    private int etherType;

    public byte[] getDestMac() {
        return destMac;
    }

    public void setDestMac(byte[] destMac) {
        this.destMac = destMac;
    }

    public byte[] getSrcMac() {
        return srcMac;
    }

    public void setSrcMac(byte[] srcMac) {
        this.srcMac = srcMac;
    }

    public int getEtherType() {
        return etherType;
    }

    public void setEtherType(int etherType) {
        this.etherType = etherType;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof EthernetHeader)) return false;
        EthernetHeader that = (EthernetHeader) o;
        return etherType == that.etherType && Arrays.equals(destMac, that.destMac) && Arrays.equals(srcMac, that.srcMac);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(etherType);
        result = 31 * result + Arrays.hashCode(destMac);
        result = 31 * result + Arrays.hashCode(srcMac);
        return result;
    }
}