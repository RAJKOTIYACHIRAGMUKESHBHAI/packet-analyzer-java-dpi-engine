package com.packetanalyzer.pipeline;

import com.packetanalyzer.concurrent.ThreadSafeQueue;
import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.Connection;
import com.packetanalyzer.model.PacketJob;
import com.packetanalyzer.rules.RuleManager;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public class FPManager {
    public static class AggregatedStats {
        private long totalProcessed;
        private long totalForwarded;
        private long totalDropped;
        private long totalConnections;

        public long getTotalProcessed() { return totalProcessed; }
        public void setTotalProcessed(long totalProcessed) { this.totalProcessed = totalProcessed; }
        public long getTotalForwarded() { return totalForwarded; }
        public void setTotalForwarded(long totalForwarded) { this.totalForwarded = totalForwarded; }
        public long getTotalDropped() { return totalDropped; }
        public void setTotalDropped(long totalDropped) { this.totalDropped = totalDropped; }
        public long getTotalConnections() { return totalConnections; }
        public void setTotalConnections(long totalConnections) { this.totalConnections = totalConnections; }
    }

    private final List<FastPathProcessor> fps = new ArrayList<>();

    public FPManager(int numFps, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        for (int i = 0; i < numFps; i++) {
            fps.add(new FastPathProcessor(i, ruleManager, outputCallback));
        }
    }

    public void startAll() {
        for (FastPathProcessor fp : fps) {
            fp.start();
        }
    }

    public void stopAll() {
        for (FastPathProcessor fp : fps) {
            fp.stop();
        }
    }

    public FastPathProcessor getFP(int id) {
        return fps.get(id);
    }

    public ThreadSafeQueue<com.packetanalyzer.model.PacketJob> getFPQueue(int id) {
        return fps.get(id).getInputQueue();
    }

    public List<ThreadSafeQueue<com.packetanalyzer.model.PacketJob>> getQueuePtrs() {
        List<ThreadSafeQueue<com.packetanalyzer.model.PacketJob>> queues = new ArrayList<>();
        for (FastPathProcessor fp : fps) {
            queues.add(fp.getInputQueue());
        }
        return queues;
    }

    public int getNumFPs() {
        return fps.size();
    }

    public AggregatedStats getAggregatedStats() {
        AggregatedStats stats = new AggregatedStats();
        for (FastPathProcessor fp : fps) {
            FastPathProcessor.FPStats fpStats = fp.getStats();
            stats.setTotalProcessed(stats.getTotalProcessed() + fpStats.getPacketsProcessed());
            stats.setTotalForwarded(stats.getTotalForwarded() + fpStats.getPacketsForwarded());
            stats.setTotalDropped(stats.getTotalDropped() + fpStats.getPacketsDropped());
            stats.setTotalConnections(stats.getTotalConnections() + fpStats.getConnectionsTracked());
        }
        return stats;
    }

    public String generateClassificationReport() {
        Map<AppType, Long> appCounts = new HashMap<>();
        Map<String, Long> domainCounts = new HashMap<>();
        long totalClassified = 0;
        long totalUnknown = 0;
        for (FastPathProcessor fp : fps) {
            fp.getConnectionTracker().forEach(connection -> {
                appCounts.merge(connection.getAppType(), 1L, Long::sum);
                if (connection.getAppType() == AppType.UNKNOWN) {
                    totalUnknownHolder[0]++;
                } else {
                    totalClassifiedHolder[0]++;
                }
                if (connection.getSni() != null && !connection.getSni().isEmpty()) {
                    domainCounts.merge(connection.getSni(), 1L, Long::sum);
                }
            });
        }

        totalClassified = totalClassifiedHolder[0];
        totalUnknown = totalUnknownHolder[0];

        StringBuilder builder = new StringBuilder();
        builder.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        builder.append("║                 APPLICATION CLASSIFICATION REPORT             ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        long total = totalClassified + totalUnknown;
        double classifiedPct = total > 0 ? (100.0 * totalClassified / total) : 0.0;
        double unknownPct = total > 0 ? (100.0 * totalUnknown / total) : 0.0;
        builder.append("║ Total Connections:    ").append(String.format("%10d", total)).append("                           ║\n");
        builder.append("║ Classified:           ").append(String.format("%10d", totalClassified)).append(" (").append(String.format("%4.1f", classifiedPct)).append("%)                  ║\n");
        builder.append("║ Unidentified:         ").append(String.format("%10d", totalUnknown)).append(" (").append(String.format("%4.1f", unknownPct)).append("%)                  ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        builder.append("║                    APPLICATION DISTRIBUTION                   ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        appCounts.entrySet().stream()
                .sorted(Map.Entry.<AppType, Long>comparingByValue(java.util.Comparator.reverseOrder()))
                .forEach(entry -> {
                    double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
                    int barLen = (int) (pct / 5);
                    String bar = "#".repeat(Math.max(0, barLen));
                    builder.append("║ ").append(String.format("%-15s", RuleManager.appTypeToString(entry.getKey())))
                            .append(String.format("%8d", entry.getValue()))
                            .append(" ").append(String.format("%5.1f", pct)).append("% ")
                            .append(String.format("%-20s", bar)).append("   ║\n");
                });
        builder.append("╚══════════════════════════════════════════════════════════════╝\n");
        return builder.toString();
    }

    private final long[] totalClassifiedHolder = new long[1];
    private final long[] totalUnknownHolder = new long[1];
}