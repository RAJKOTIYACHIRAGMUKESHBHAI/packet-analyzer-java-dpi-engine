package com.packetanalyzer.conn;

import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.Connection;
import com.packetanalyzer.model.ConnectionState;
import com.packetanalyzer.model.FiveTuple;
import com.packetanalyzer.model.PacketAction;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Consumer;

public class ConnectionTracker {
    public static class TrackerStats {
        private long activeConnections;
        private long totalConnectionsSeen;
        private long classifiedConnections;
        private long blockedConnections;

        public long getActiveConnections() { return activeConnections; }
        public void setActiveConnections(long activeConnections) { this.activeConnections = activeConnections; }
        public long getTotalConnectionsSeen() { return totalConnectionsSeen; }
        public void setTotalConnectionsSeen(long totalConnectionsSeen) { this.totalConnectionsSeen = totalConnectionsSeen; }
        public long getClassifiedConnections() { return classifiedConnections; }
        public void setClassifiedConnections(long classifiedConnections) { this.classifiedConnections = classifiedConnections; }
        public long getBlockedConnections() { return blockedConnections; }
        public void setBlockedConnections(long blockedConnections) { this.blockedConnections = blockedConnections; }
    }

    private final int fpId;
    private final long maxConnections;
    private final Map<FiveTuple, Connection> connections = new LinkedHashMap<>();
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private long totalSeen;
    private long classifiedCount;
    private long blockedCount;

    public ConnectionTracker(int fpId, long maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public ConnectionTracker(int fpId) {
        this(fpId, 100_000);
    }

    public Connection getOrCreateConnection(FiveTuple tuple) {
        lock.writeLock().lock();
        try {
            Connection existing = connections.get(tuple);
            if (existing != null) {
                return existing;
            }
            if (connections.size() >= maxConnections) {
                evictOldest();
            }
            Connection connection = new Connection();
            connection.setTuple(tuple);
            connection.setState(ConnectionState.NEW);
            long now = Instant.now().toEpochMilli();
            connection.setFirstSeen(now);
            connection.setLastSeen(now);
            connections.put(tuple, connection);
            totalSeen++;
            return connection;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public Connection getConnection(FiveTuple tuple) {
        lock.readLock().lock();
        try {
            Connection connection = connections.get(tuple);
            if (connection != null) {
                return connection;
            }
            return connections.get(tuple.reverse());
        } finally {
            lock.readLock().unlock();
        }
    }

    public void updateConnection(Connection connection, int packetSize, boolean isOutbound) {
        if (connection == null) {
            return;
        }
        connection.setLastSeen(Instant.now().toEpochMilli());
        if (isOutbound) {
            connection.setPacketsOut(connection.getPacketsOut() + 1);
            connection.setBytesOut(connection.getBytesOut() + packetSize);
        } else {
            connection.setPacketsIn(connection.getPacketsIn() + 1);
            connection.setBytesIn(connection.getBytesIn() + packetSize);
        }
    }

    public void classifyConnection(Connection connection, AppType app, String sni) {
        if (connection == null) {
            return;
        }
        if (connection.getState() != ConnectionState.CLASSIFIED) {
            connection.setAppType(app);
            connection.setSni(sni);
            connection.setState(ConnectionState.CLASSIFIED);
            classifiedCount++;
        }
    }

    public void blockConnection(Connection connection) {
        if (connection == null) {
            return;
        }
        connection.setState(ConnectionState.BLOCKED);
        connection.setAction(PacketAction.DROP);
        blockedCount++;
    }

    public void closeConnection(FiveTuple tuple) {
        lock.writeLock().lock();
        try {
            Connection connection = connections.get(tuple);
            if (connection != null) {
                connection.setState(ConnectionState.CLOSED);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    public long cleanupStale(Duration timeout) {
        lock.writeLock().lock();
        try {
            long now = Instant.now().toEpochMilli();
            long removed = 0;
            var iterator = connections.entrySet().iterator();
            while (iterator.hasNext()) {
                Map.Entry<FiveTuple, Connection> entry = iterator.next();
                Connection connection = entry.getValue();
                long ageMs = now - connection.getLastSeen();
                if (ageMs > timeout.toMillis() || connection.getState() == ConnectionState.CLOSED) {
                    iterator.remove();
                    removed++;
                }
            }
            return removed;
        } finally {
            lock.writeLock().unlock();
        }
    }

    public List<Connection> getAllConnections() {
        lock.readLock().lock();
        try {
            return new ArrayList<>(connections.values());
        } finally {
            lock.readLock().unlock();
        }
    }

    public long getActiveCount() {
        lock.readLock().lock();
        try {
            return connections.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    public TrackerStats getStats() {
        TrackerStats stats = new TrackerStats();
        stats.setActiveConnections(getActiveCount());
        stats.setTotalConnectionsSeen(totalSeen);
        stats.setClassifiedConnections(classifiedCount);
        stats.setBlockedConnections(blockedCount);
        return stats;
    }

    public void clear() {
        lock.writeLock().lock();
        try {
            connections.clear();
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void forEach(Consumer<Connection> callback) {
        lock.readLock().lock();
        try {
            for (Connection connection : connections.values()) {
                callback.accept(connection);
            }
        } finally {
            lock.readLock().unlock();
        }
    }

    private void evictOldest() {
        FiveTuple oldestKey = null;
        long oldestSeen = Long.MAX_VALUE;
        for (Map.Entry<FiveTuple, Connection> entry : connections.entrySet()) {
            if (entry.getValue().getLastSeen() < oldestSeen) {
                oldestSeen = entry.getValue().getLastSeen();
                oldestKey = entry.getKey();
            }
        }
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }
}