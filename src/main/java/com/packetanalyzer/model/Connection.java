package com.packetanalyzer.model;

import java.util.Objects;

public class Connection {
    private FiveTuple tuple;
    private ConnectionState state = ConnectionState.NEW;
    private AppType appType = AppType.UNKNOWN;
    private String sni = "";
    private long packetsIn;
    private long packetsOut;
    private long bytesIn;
    private long bytesOut;
    private long firstSeen;
    private long lastSeen;
    private PacketAction action = PacketAction.FORWARD;
    private boolean synSeen;
    private boolean synAckSeen;
    private boolean finSeen;

    public Connection() {
    }

    public Connection(FiveTuple tuple) {
        this.tuple = tuple;
    }

    public FiveTuple getTuple() {
        return tuple;
    }

    public void setTuple(FiveTuple tuple) {
        this.tuple = tuple;
    }

    public ConnectionState getState() {
        return state;
    }

    public void setState(ConnectionState state) {
        this.state = state;
    }

    public AppType getAppType() {
        return appType;
    }

    public void setAppType(AppType appType) {
        this.appType = appType;
    }

    public String getSni() {
        return sni;
    }

    public void setSni(String sni) {
        this.sni = sni;
    }

    public long getPacketsIn() {
        return packetsIn;
    }

    public void setPacketsIn(long packetsIn) {
        this.packetsIn = packetsIn;
    }

    public long getPacketsOut() {
        return packetsOut;
    }

    public void setPacketsOut(long packetsOut) {
        this.packetsOut = packetsOut;
    }

    public long getBytesIn() {
        return bytesIn;
    }

    public void setBytesIn(long bytesIn) {
        this.bytesIn = bytesIn;
    }

    public long getBytesOut() {
        return bytesOut;
    }

    public void setBytesOut(long bytesOut) {
        this.bytesOut = bytesOut;
    }

    public long getFirstSeen() {
        return firstSeen;
    }

    public void setFirstSeen(long firstSeen) {
        this.firstSeen = firstSeen;
    }

    public long getLastSeen() {
        return lastSeen;
    }

    public void setLastSeen(long lastSeen) {
        this.lastSeen = lastSeen;
    }

    public PacketAction getAction() {
        return action;
    }

    public void setAction(PacketAction action) {
        this.action = action;
    }

    public boolean isSynSeen() {
        return synSeen;
    }

    public void setSynSeen(boolean synSeen) {
        this.synSeen = synSeen;
    }

    public boolean isSynAckSeen() {
        return synAckSeen;
    }

    public void setSynAckSeen(boolean synAckSeen) {
        this.synAckSeen = synAckSeen;
    }

    public boolean isFinSeen() {
        return finSeen;
    }

    public void setFinSeen(boolean finSeen) {
        this.finSeen = finSeen;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Connection)) return false;
        Connection that = (Connection) o;
        return packetsIn == that.packetsIn && packetsOut == that.packetsOut && bytesIn == that.bytesIn && bytesOut == that.bytesOut && firstSeen == that.firstSeen && lastSeen == that.lastSeen && synSeen == that.synSeen && synAckSeen == that.synAckSeen && finSeen == that.finSeen && Objects.equals(tuple, that.tuple) && state == that.state && appType == that.appType && Objects.equals(sni, that.sni) && action == that.action;
    }

    @Override
    public int hashCode() {
        return Objects.hash(tuple, state, appType, sni, packetsIn, packetsOut, bytesIn, bytesOut, firstSeen, lastSeen, action, synSeen, synAckSeen, finSeen);
    }
}