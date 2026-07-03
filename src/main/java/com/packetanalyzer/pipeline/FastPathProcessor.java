package com.packetanalyzer.pipeline;

import com.packetanalyzer.concurrent.ThreadSafeQueue;
import com.packetanalyzer.conn.ConnectionTracker;
import com.packetanalyzer.inspect.DNSExtractor;
import com.packetanalyzer.inspect.HTTPHostExtractor;
import com.packetanalyzer.inspect.SNIExtractor;
import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.Connection;
import com.packetanalyzer.model.ConnectionState;
import com.packetanalyzer.model.FiveTuple;
import com.packetanalyzer.model.PacketAction;
import com.packetanalyzer.model.PacketJob;
import com.packetanalyzer.rules.RuleManager;

import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public class FastPathProcessor {
    public static class FPStats {
        private long packetsProcessed;
        private long packetsForwarded;
        private long packetsDropped;
        private long connectionsTracked;
        private long sniExtractions;
        private long classificationHits;

        public long getPacketsProcessed() { return packetsProcessed; }
        public void setPacketsProcessed(long packetsProcessed) { this.packetsProcessed = packetsProcessed; }
        public long getPacketsForwarded() { return packetsForwarded; }
        public void setPacketsForwarded(long packetsForwarded) { this.packetsForwarded = packetsForwarded; }
        public long getPacketsDropped() { return packetsDropped; }
        public void setPacketsDropped(long packetsDropped) { this.packetsDropped = packetsDropped; }
        public long getConnectionsTracked() { return connectionsTracked; }
        public void setConnectionsTracked(long connectionsTracked) { this.connectionsTracked = connectionsTracked; }
        public long getSniExtractions() { return sniExtractions; }
        public void setSniExtractions(long sniExtractions) { this.sniExtractions = sniExtractions; }
        public long getClassificationHits() { return classificationHits; }
        public void setClassificationHits(long classificationHits) { this.classificationHits = classificationHits; }
    }

    private final int fpId;
    private final ThreadSafeQueue<PacketJob> inputQueue = new ThreadSafeQueue<>();
    private final ConnectionTracker connectionTracker;
    private final RuleManager ruleManager;
    private final PacketOutputCallback outputCallback;
    private final AtomicLong packetsProcessed = new AtomicLong();
    private final AtomicLong packetsForwarded = new AtomicLong();
    private final AtomicLong packetsDropped = new AtomicLong();
    private final AtomicLong sniExtractions = new AtomicLong();
    private final AtomicLong classificationHits = new AtomicLong();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread thread;

    public FastPathProcessor(int fpId, RuleManager ruleManager, PacketOutputCallback outputCallback) {
        this.fpId = fpId;
        this.connectionTracker = new ConnectionTracker(fpId);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        thread = new Thread(this::run, "FP-" + fpId);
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

    public ConnectionTracker getConnectionTracker() {
        return connectionTracker;
    }

    public FPStats getStats() {
        FPStats stats = new FPStats();
        stats.setPacketsProcessed(packetsProcessed.get());
        stats.setPacketsForwarded(packetsForwarded.get());
        stats.setPacketsDropped(packetsDropped.get());
        stats.setConnectionsTracked(connectionTracker.getActiveCount());
        stats.setSniExtractions(sniExtractions.get());
        stats.setClassificationHits(classificationHits.get());
        return stats;
    }

    public int getId() {
        return fpId;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void run() {
        while (running.get()) {
            Optional<PacketJob> jobOpt = inputQueue.popWithTimeout(Duration.ofMillis(100));
            if (jobOpt.isEmpty()) {
                connectionTracker.cleanupStale(Duration.ofSeconds(300));
                continue;
            }
            PacketJob job = jobOpt.get();
            packetsProcessed.incrementAndGet();
            PacketAction action = processPacket(job);
            if (outputCallback != null) {
                outputCallback.handle(job, action);
            }
            if (action == PacketAction.DROP) {
                packetsDropped.incrementAndGet();
            } else {
                packetsForwarded.incrementAndGet();
            }
        }
    }

    private PacketAction processPacket(PacketJob job) {
        Connection connection = connectionTracker.getOrCreateConnection(job.getTuple());
        if (connection == null) {
            return PacketAction.FORWARD;
        }
        connectionTracker.updateConnection(connection, job.getData().length, true);
        if (job.getTuple().getProtocol() == 6) {
            updateTCPState(connection, job.getTcpFlags() & 0xFF);
        }
        if (connection.getState() == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }
        if (connection.getState() != ConnectionState.CLASSIFIED && job.getPayloadLength() > 0) {
            inspectPayload(job, connection);
        }
        return checkRules(job, connection);
    }

    private void inspectPayload(PacketJob job, Connection connection) {
        if (job.getPayloadLength() == 0 || job.getPayloadOffset() >= job.getData().length) {
            return;
        }
        byte[] payload = job.getData();
        int payloadOffset = job.getPayloadOffset();
        int payloadLength = job.getPayloadLength();
        if (tryExtractSNI(job, connection, payload, payloadOffset, payloadLength)) {
            return;
        }
        if (tryExtractHTTPHost(job, connection, payload, payloadOffset, payloadLength)) {
            return;
        }
        if (job.getTuple().getDstPort() == 53 || job.getTuple().getSrcPort() == 53) {
            DNSExtractor.extractQuery(slice(payload, payloadOffset, payloadLength), payloadLength)
                    .ifPresent(domain -> connectionTracker.classifyConnection(connection, AppType.DNS, domain));
            return;
        }
        if (job.getTuple().getDstPort() == 80) {
            connectionTracker.classifyConnection(connection, AppType.HTTP, "");
        } else if (job.getTuple().getDstPort() == 443) {
            connectionTracker.classifyConnection(connection, AppType.HTTPS, "");
        }
    }

    private boolean tryExtractSNI(PacketJob job, Connection connection, byte[] payload, int payloadOffset, int payloadLength) {
        if (job.getTuple().getDstPort() != 443 && payloadLength < 50) {
            return false;
        }
        Optional<String> sni = SNIExtractor.extract(slice(payload, payloadOffset, payloadLength), payloadLength);
        if (sni.isPresent()) {
            sniExtractions.incrementAndGet();
            AppType app = RuleManager.sniToAppType(sni.get());
            connectionTracker.classifyConnection(connection, app, sni.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTPS) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private boolean tryExtractHTTPHost(PacketJob job, Connection connection, byte[] payload, int payloadOffset, int payloadLength) {
        if (job.getTuple().getDstPort() != 80) {
            return false;
        }
        Optional<String> host = HTTPHostExtractor.extract(slice(payload, payloadOffset, payloadLength), payloadLength);
        if (host.isPresent()) {
            AppType app = RuleManager.sniToAppType(host.get());
            connectionTracker.classifyConnection(connection, app, host.get());
            if (app != AppType.UNKNOWN && app != AppType.HTTP) {
                classificationHits.incrementAndGet();
            }
            return true;
        }
        return false;
    }

    private PacketAction checkRules(PacketJob job, Connection connection) {
        if (ruleManager == null) {
            return PacketAction.FORWARD;
        }
        Optional<RuleManager.BlockReason> blockReason = ruleManager.shouldBlock(
                job.getTuple().getSrcIp(),
                job.getTuple().getDstPort(),
                connection.getAppType(),
                connection.getSni());
        if (blockReason.isPresent()) {
            connectionTracker.blockConnection(connection);
            return PacketAction.DROP;
        }
        return PacketAction.FORWARD;
    }

    private void updateTCPState(Connection connection, int tcpFlags) {
        final int SYN = 0x02;
        final int ACK = 0x10;
        final int FIN = 0x01;
        final int RST = 0x04;
        if ((tcpFlags & SYN) != 0) {
            if ((tcpFlags & ACK) != 0) {
                connection.setSynAckSeen(true);
            } else {
                connection.setSynSeen(true);
            }
        }
        if (connection.isSynSeen() && connection.isSynAckSeen() && (tcpFlags & ACK) != 0) {
            if (connection.getState() == ConnectionState.NEW) {
                connection.setState(ConnectionState.ESTABLISHED);
            }
        }
        if ((tcpFlags & FIN) != 0) {
            connection.setFinSeen(true);
        }
        if ((tcpFlags & RST) != 0) {
            connection.setState(ConnectionState.CLOSED);
        }
        if (connection.isFinSeen() && (tcpFlags & ACK) != 0) {
            connection.setState(ConnectionState.CLOSED);
        }
    }

    private static byte[] slice(byte[] data, int offset, int length) {
        byte[] result = new byte[Math.max(0, Math.min(length, data.length - offset))];
        System.arraycopy(data, offset, result, 0, result.length);
        return result;
    }
}