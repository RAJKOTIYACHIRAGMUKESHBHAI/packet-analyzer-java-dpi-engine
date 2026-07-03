package com.packetanalyzer.conn;

import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.Connection;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public class GlobalConnectionTable {
    public static class GlobalStats {
        private long totalActiveConnections;
        private long totalConnectionsSeen;
        private Map<AppType, Long> appDistribution = new LinkedHashMap<>();
        private List<Map.Entry<String, Long>> topDomains = new ArrayList<>();

        public long getTotalActiveConnections() { return totalActiveConnections; }
        public void setTotalActiveConnections(long totalActiveConnections) { this.totalActiveConnections = totalActiveConnections; }
        public long getTotalConnectionsSeen() { return totalConnectionsSeen; }
        public void setTotalConnectionsSeen(long totalConnectionsSeen) { this.totalConnectionsSeen = totalConnectionsSeen; }
        public Map<AppType, Long> getAppDistribution() { return appDistribution; }
        public void setAppDistribution(Map<AppType, Long> appDistribution) { this.appDistribution = appDistribution; }
        public List<Map.Entry<String, Long>> getTopDomains() { return topDomains; }
        public void setTopDomains(List<Map.Entry<String, Long>> topDomains) { this.topDomains = topDomains; }
    }

    private final List<ConnectionTracker> trackers;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    public GlobalConnectionTable(int numFps) {
        this.trackers = new ArrayList<>(numFps);
        for (int i = 0; i < numFps; i++) {
            trackers.add(null);
        }
    }

    public void registerTracker(int fpId, ConnectionTracker tracker) {
        lock.writeLock().lock();
        try {
            if (fpId >= 0 && fpId < trackers.size()) {
                trackers.set(fpId, tracker);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public GlobalStats getGlobalStats() {
        lock.readLock().lock();
        try {
            GlobalStats stats = new GlobalStats();
            Map<String, Long> domainCounts = new HashMap<>();
            long totalActive = 0;
            long totalSeen = 0;
            Map<AppType, Long> appDistribution = new HashMap<>();
            for (ConnectionTracker tracker : trackers) {
                if (tracker == null) {
                    continue;
                }
                ConnectionTracker.TrackerStats trackerStats = tracker.getStats();
                totalActive += trackerStats.getActiveConnections();
                totalSeen += trackerStats.getTotalConnectionsSeen();
                tracker.forEach(connection -> {
                    appDistribution.merge(connection.getAppType(), 1L, Long::sum);
                    if (connection.getSni() != null && !connection.getSni().isEmpty()) {
                        domainCounts.merge(connection.getSni(), 1L, Long::sum);
                    }
                });
            }
            stats.setTotalActiveConnections(totalActive);
            stats.setTotalConnectionsSeen(totalSeen);
            stats.setAppDistribution(appDistribution);
            List<Map.Entry<String, Long>> domains = new ArrayList<>(domainCounts.entrySet());
            domains.sort(Map.Entry.<String, Long>comparingByValue(Comparator.reverseOrder()));
            int count = Math.min(domains.size(), 20);
            stats.setTopDomains(new ArrayList<>(domains.subList(0, count)));
            return stats;
        } finally {
            lock.readLock().unlock();
        }
    }

    public String generateReport() {
        GlobalStats stats = getGlobalStats();
        StringBuilder builder = new StringBuilder();
        builder.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        builder.append("║               CONNECTION STATISTICS REPORT                    ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        builder.append("║ Active Connections:     ").append(String.format("%10d", stats.getTotalActiveConnections())).append("                          ║\n");
        builder.append("║ Total Connections Seen: ").append(String.format("%10d", stats.getTotalConnectionsSeen())).append("                          ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        builder.append("║                    APPLICATION BREAKDOWN                      ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        long total = stats.getAppDistribution().values().stream().mapToLong(Long::longValue).sum();
        stats.getAppDistribution().entrySet().stream()
                .sorted(Map.Entry.<AppType, Long>comparingByValue(Comparator.reverseOrder()))
                .forEach(entry -> {
                    double pct = total > 0 ? (100.0 * entry.getValue() / total) : 0.0;
                    builder.append("║ ").append(String.format("%-20s", com.packetanalyzer.rules.RuleManager.appTypeToString(entry.getKey())))
                            .append(String.format("%10d", entry.getValue()))
                            .append(" (").append(String.format("%5.1f", pct)).append("%)           ║\n");
                });
        if (!stats.getTopDomains().isEmpty()) {
            builder.append("╠══════════════════════════════════════════════════════════════╣\n");
            builder.append("║                      TOP DOMAINS                             ║\n");
            builder.append("╠══════════════════════════════════════════════════════════════╣\n");
            for (Map.Entry<String, Long> entry : stats.getTopDomains()) {
                String domain = entry.getKey();
                if (domain.length() > 35) {
                    domain = domain.substring(0, 32) + "...";
                }
                builder.append("║ ").append(String.format("%-40s", domain)).append(String.format("%10d", entry.getValue())).append("           ║\n");
            }
        }
        builder.append("╚══════════════════════════════════════════════════════════════╝\n");
        return builder.toString();
    }
}