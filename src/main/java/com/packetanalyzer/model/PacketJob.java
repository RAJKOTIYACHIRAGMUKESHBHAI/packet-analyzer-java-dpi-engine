package com.packetanalyzer.model;

import java.util.Arrays;
import java.util.Objects;

public class PacketJob {
    private long packetId;
    private FiveTuple tuple = new FiveTuple();
    private byte[] data = new byte[0];
    private int ethOffset;
    private int ipOffset;
    private int transportOffset;
    private int payloadOffset;
    private int payloadLength;
    private byte tcpFlags;
    private byte[] payloadData;
    private long tsSec;
    private long tsUsec;

    public long getPacketId() {
        return packetId;
    }

    public void setPacketId(long packetId) {
        this.packetId = packetId;
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public void setTuple(FiveTuple tuple) {
        this.tuple = tuple;
    }

    public byte[] getData() {
        return data;
    }

    public void setData(byte[] data) {
        this.data = data;
    }

    public int getEthOffset() {
        return ethOffset;
    }

    public void setEthOffset(int ethOffset) {
        this.ethOffset = ethOffset;
    }

    public int getIpOffset() {
        return ipOffset;
    }

    public void setIpOffset(int ipOffset) {
        this.ipOffset = ipOffset;
    }

    public int getTransportOffset() {
        return transportOffset;
    }

    public void setTransportOffset(int transportOffset) {
        this.transportOffset = transportOffset;
    }

    public int getPayloadOffset() {
        return payloadOffset;
    }

    public void setPayloadOffset(int payloadOffset) {
        this.payloadOffset = payloadOffset;
    }

    public int getPayloadLength() {
        return payloadLength;
    }

    public void setPayloadLength(int payloadLength) {
        this.payloadLength = payloadLength;
    }

    public byte getTcpFlags() {
        return tcpFlags;
    }

    public void setTcpFlags(byte tcpFlags) {
        this.tcpFlags = tcpFlags;
    }

    public byte[] getPayloadData() {
        return payloadData;
    }

    public void setPayloadData(byte[] payloadData) {
        this.payloadData = payloadData;
    }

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

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof PacketJob)) return false;
        PacketJob packetJob = (PacketJob) o;
        return packetId == packetJob.packetId && ethOffset == packetJob.ethOffset && ipOffset == packetJob.ipOffset && transportOffset == packetJob.transportOffset && payloadOffset == packetJob.payloadOffset && payloadLength == packetJob.payloadLength && tcpFlags == packetJob.tcpFlags && tsSec == packetJob.tsSec && tsUsec == packetJob.tsUsec && Objects.equals(tuple, packetJob.tuple) && Arrays.equals(data, packetJob.data) && Arrays.equals(payloadData, packetJob.payloadData);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(packetId, tuple, ethOffset, ipOffset, transportOffset, payloadOffset, payloadLength, tcpFlags, tsSec, tsUsec);
        result = 31 * result + Arrays.hashCode(data);
        result = 31 * result + Arrays.hashCode(payloadData);
        return result;
    }
}