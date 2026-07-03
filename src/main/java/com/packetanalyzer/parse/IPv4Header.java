package com.packetanalyzer.parse;

import java.util.Objects;

public class IPv4Header {
    private int versionIhl;
    private int tos;
    private int totalLength;
    private int identification;
    private int flagsFragment;
    private int ttl;
    private int protocol;
    private int checksum;
    private long srcIp;
    private long destIp;

    public int getVersionIhl() {
        return versionIhl;
    }

    public void setVersionIhl(int versionIhl) {
        this.versionIhl = versionIhl;
    }

    public int getTos() {
        return tos;
    }

    public void setTos(int tos) {
        this.tos = tos;
    }

    public int getTotalLength() {
        return totalLength;
    }

    public void setTotalLength(int totalLength) {
        this.totalLength = totalLength;
    }

    public int getIdentification() {
        return identification;
    }

    public void setIdentification(int identification) {
        this.identification = identification;
    }

    public int getFlagsFragment() {
        return flagsFragment;
    }

    public void setFlagsFragment(int flagsFragment) {
        this.flagsFragment = flagsFragment;
    }

    public int getTtl() {
        return ttl;
    }

    public void setTtl(int ttl) {
        this.ttl = ttl;
    }

    public int getProtocol() {
        return protocol;
    }

    public void setProtocol(int protocol) {
        this.protocol = protocol;
    }

    public int getChecksum() {
        return checksum;
    }

    public void setChecksum(int checksum) {
        this.checksum = checksum;
    }

    public long getSrcIp() {
        return srcIp;
    }

    public void setSrcIp(long srcIp) {
        this.srcIp = srcIp;
    }

    public long getDestIp() {
        return destIp;
    }

    public void setDestIp(long destIp) {
        this.destIp = destIp;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof IPv4Header)) return false;
        IPv4Header that = (IPv4Header) o;
        return versionIhl == that.versionIhl && tos == that.tos && totalLength == that.totalLength && identification == that.identification && flagsFragment == that.flagsFragment && ttl == that.ttl && protocol == that.protocol && checksum == that.checksum && srcIp == that.srcIp && destIp == that.destIp;
    }

    @Override
    public int hashCode() {
        return Objects.hash(versionIhl, tos, totalLength, identification, flagsFragment, ttl, protocol, checksum, srcIp, destIp);
    }
}