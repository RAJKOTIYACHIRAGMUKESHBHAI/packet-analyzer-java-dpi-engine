package com.packetanalyzer.pipeline;

import com.packetanalyzer.concurrent.ThreadSafeQueue;
import com.packetanalyzer.model.FiveTuple;
import com.packetanalyzer.model.PacketJob;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

public class LBManager {
    public static class AggregatedStats {
        private long totalReceived;
        private long totalDispatched;

        public long getTotalReceived() { return totalReceived; }
        public void setTotalReceived(long totalReceived) { this.totalReceived = totalReceived; }
        public long getTotalDispatched() { return totalDispatched; }
        public void setTotalDispatched(long totalDispatched) { this.totalDispatched = totalDispatched; }
    }

    private final List<LoadBalancer> lbs = new ArrayList<>();

    public LBManager(int numLbs, int fpsPerLb, List<ThreadSafeQueue<PacketJob>> fpQueues) {
        for (int lbId = 0; lbId < numLbs; lbId++) {
            List<ThreadSafeQueue<PacketJob>> lbFpQueues = new ArrayList<>();
            int start = lbId * fpsPerLb;
            for (int i = 0; i < fpsPerLb; i++) {
                lbFpQueues.add(fpQueues.get(start + i));
            }
            lbs.add(new LoadBalancer(lbId, lbFpQueues, start));
        }
    }

    public void startAll() {
        for (LoadBalancer lb : lbs) {
            lb.start();
        }
    }

    public void stopAll() {
        for (LoadBalancer lb : lbs) {
            lb.stop();
        }
    }

    public LoadBalancer getLBForPacket(FiveTuple tuple) {
        return lbs.get(Math.floorMod(tuple.hashCode(), lbs.size()));
    }

    public LoadBalancer getLB(int id) {
        return lbs.get(id);
    }

    public int getNumLBs() {
        return lbs.size();
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (LoadBalancer lb : lbs) {
            LoadBalancer.LBStats lbStats = lb.getStats();
            stats.setTotalReceived(stats.getTotalReceived() + lbStats.getPacketsReceived());
            stats.setTotalDispatched(stats.getTotalDispatched() + lbStats.getPacketsDispatched());
        }
        return stats;
    }

    public List<LoadBalancer> getLoadBalancers() {
        return lbs;
    }
}