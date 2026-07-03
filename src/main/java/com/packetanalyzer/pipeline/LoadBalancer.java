package com.packetanalyzer.pipeline;

import com.packetanalyzer.concurrent.ThreadSafeQueue;
import com.packetanalyzer.model.FiveTuple;
import com.packetanalyzer.model.PacketJob;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class LoadBalancer {
    public static class LBStats {
        private long packetsReceived;
        private long packetsDispatched;
        private List<Long> perFpPackets = new ArrayList<>();

        public long getPacketsReceived() { return packetsReceived; }
        public void setPacketsReceived(long packetsReceived) { this.packetsReceived = packetsReceived; }
        public long getPacketsDispatched() { return packetsDispatched; }
        public void setPacketsDispatched(long packetsDispatched) { this.packetsDispatched = packetsDispatched; }
        public List<Long> getPerFpPackets() { return perFpPackets; }
        public void setPerFpPackets(List<Long> perFpPackets) { this.perFpPackets = perFpPackets; }
    }

    private final int lbId;
    private final int fpStartId;
    private final int numFps;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>();
    private final List<ThreadSafeQueue<PacketJob>> fpQueues;
    private final AtomicLong packetsReceived = new AtomicLong();
    private final AtomicLong packetsDispatched = new AtomicLong();
    private final List<AtomicLong> perFpCounts;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public LoadBalancer(int lbId, List<ThreadSafeQueue<PacketJob>> fpQueues, int fpStartId) {
        this.lbId = lbId;
        this.fpStartId = fpStartId;
        this.fpQueues = fpQueues;
        this.numFps = fpQueues.size();
        this.perFpCounts = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            perFpCounts.add(new AtomicLong());
        }
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        thread = new Thread(this::run, "LB-" + lbId);
        thread.start();
    }

    public void stop() {
        running.set(false);
        inputQueue.shutdown();
        if (thread != null) {
            try {
                thread.join();
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public ThreadSafeQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public LBStats getStats() {
        LBStats stats = new LBStats();
        stats.setPacketsReceived(packetsReceived.get());
        stats.setPacketsDispatched(packetsDispatched.get());
        List<Long> counts = new ArrayList<>(perFpCounts.size());
        for (AtomicLong count : perFpCounts) {
            counts.add(count.get());
        }
        stats.setPerFpPackets(counts);
        return stats;
    }

    public int getId() {
        return lbId;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(Duration.ofMillis(100));
            if (jobOpt.isEmpty()) {
                continue;
            }
            PacketJob job = jobOpt.get();
            packetsReceived.incrementAndGet();
            int fpIndex = selectFP(job.getTuple());
            fpQueues.get(fpIndex).push(job);
            packetsDispatched.incrementAndGet();
            perFpCounts.get(fpIndex).incrementAndGet();
        }
    }

    private int selectFP(FiveTuple tuple) {
        return Math.floorMod(tuple.hashCode(), numFps);
    }
}