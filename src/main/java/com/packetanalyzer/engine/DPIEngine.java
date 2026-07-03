package com.packetanalyzer.engine;

import com.packetanalyzer.concurrent.ThreadSafeQueue;
import com.packetanalyzer.conn.ConnectionTracker;
import com.packetanalyzer.conn.GlobalConnectionTable;
import com.packetanalyzer.io.PcapGlobalHeader;
import com.packetanalyzer.io.PcapPacketHeader;
import com.packetanalyzer.io.PcapReader;
import com.packetanalyzer.io.RawPacket;
import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.DPIStats;
import com.packetanalyzer.model.PacketAction;
import com.packetanalyzer.model.PacketJob;
import com.packetanalyzer.parse.PacketParser;
import com.packetanalyzer.parse.ParsedPacket;
import com.packetanalyzer.pipeline.FPManager;
import com.packetanalyzer.pipeline.LBManager;
import com.packetanalyzer.pipeline.LoadBalancer;
import com.packetanalyzer.pipeline.PacketOutputCallback;
import com.packetanalyzer.rules.RuleManager;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

public class DPIEngine {
    public static class Config {
        private int numLoadBalancers = 2;
        private int fpsPerLb = 2;
        private int queueSize = 10_000;
        private String rulesFile = "";
        private boolean verbose;

        public int getNumLoadBalancers() { return numLoadBalancers; }
        public void setNumLoadBalancers(int numLoadBalancers) { this.numLoadBalancers = numLoadBalancers; }
        public int getFpsPerLb() { return fpsPerLb; }
        public void setFpsPerLb(int fpsPerLb) { this.fpsPerLb = fpsPerLb; }
        public int getQueueSize() { return queueSize; }
        public void setQueueSize(int queueSize) { this.queueSize = queueSize; }
        public String getRulesFile() { return rulesFile; }
        public void setRulesFile(String rulesFile) { this.rulesFile = rulesFile; }
        public boolean isVerbose() { return verbose; }
        public void setVerbose(boolean verbose) { this.verbose = verbose; }
    }

    private final Config config;
    private RuleManager ruleManager;
    private GlobalConnectionTable globalConnectionTable;
    private FPManager fpManager;
    private LBManager lbManager;
    private final ThreadSafeQueue<PacketJob> outputQueue = new ThreadSafeQueue<>();
    private Thread outputThread;
    private OutputStream outputStream;
    private final DPIStats stats = new DPIStats();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);
    private Thread readerThread;

    public DPIEngine(Config config) {
        this.config = config;
    }

    public boolean initialize() {
        ruleManager = new RuleManager();
        if (config.getRulesFile() != null && !config.getRulesFile().isEmpty()) {
            ruleManager.loadRules(config.getRulesFile());
        }
        PacketOutputCallback callback = this::handleOutput;
        int totalFps = config.getNumLoadBalancers() * config.getFpsPerLb();
        fpManager = new FPManager(totalFps, ruleManager, callback);
        lbManager = new LBManager(config.getNumLoadBalancers(), config.getFpsPerLb(), fpManager.getQueuePtrs());
        globalConnectionTable = new GlobalConnectionTable(totalFps);
        for (int i = 0; i < totalFps; i++) {
            globalConnectionTable.registerTracker(i, fpManager.getFP(i).getConnectionTracker());
        }
        return true;
    }

    public void start() {
        if (running.getAndSet(true)) {
            return;
        }
        processingComplete.set(false);
        outputThread = new Thread(this::outputThreadFunc, "dpi-output");
        outputThread.start();
        fpManager.startAll();
        lbManager.startAll();
    }

    public void stop() {
        if (!running.getAndSet(false)) {
            return;
        }
        if (lbManager != null) {
            lbManager.stopAll();
        }
        if (fpManager != null) {
            fpManager.stopAll();
        }
        outputQueue.shutdown();
        if (outputThread != null) {
            try {
                outputThread.join();
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public void waitForCompletion() {
        if (readerThread != null) {
            try {
                readerThread.join();
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
            }
        }
        try {
            Thread.sleep(500);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
        processingComplete.set(true);
    }

    public boolean processFile(String inputFile, String outputFile) {
        if (ruleManager == null && !initialize()) {
            return false;
        }
        try {
            outputStream = new FileOutputStream(outputFile);
        } catch (IOException ex) {
            return false;
        }
        start();
        readerThread = new Thread(() -> readerThreadFunc(inputFile), "dpi-reader");
        readerThread.start();
        waitForCompletion();
        try {
            Thread.sleep(200);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
        }
        stop();
        try {
            if (outputStream != null) {
                outputStream.close();
            }
        } catch (IOException ignored) {
        }
        return true;
    }

    public void blockIP(String ip) {
        if (ruleManager != null) {
            ruleManager.blockIP(ip);
        }
    }

    public void unblockIP(String ip) {
        if (ruleManager != null) {
            ruleManager.unblockIP(ip);
        }
    }

    public void blockApp(AppType app) {
        if (ruleManager != null) {
            ruleManager.blockApp(app);
        }
    }

    public void blockApp(String appName) {
        for (AppType type : AppType.values()) {
            if (RuleManager.appTypeToString(type).equals(appName)) {
                blockApp(type);
                return;
            }
        }
    }

    public void unblockApp(AppType app) {
        if (ruleManager != null) {
            ruleManager.unblockApp(app);
        }
    }

    public void unblockApp(String appName) {
        for (AppType type : AppType.values()) {
            if (RuleManager.appTypeToString(type).equals(appName)) {
                unblockApp(type);
                return;
            }
        }
    }

    public void blockDomain(String domain) {
        if (ruleManager != null) {
            ruleManager.blockDomain(domain);
        }
    }

    public void unblockDomain(String domain) {
        if (ruleManager != null) {
            ruleManager.unblockDomain(domain);
        }
    }

    public boolean loadRules(String filename) {
        return ruleManager != null && ruleManager.loadRules(filename);
    }

    public boolean saveRules(String filename) {
        return ruleManager != null && ruleManager.saveRules(filename);
    }

    public String generateReport() {
        StringBuilder builder = new StringBuilder();
        builder.append("\n╔══════════════════════════════════════════════════════════════╗\n");
        builder.append("║                    DPI ENGINE STATISTICS                      ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        builder.append("║ PACKET STATISTICS                                             ║\n");
        builder.append("║   Total Packets:      ").append(String.format("%12d", stats.getTotalPackets().get())).append("                        ║\n");
        builder.append("║   Total Bytes:        ").append(String.format("%12d", stats.getTotalBytes().get())).append("                        ║\n");
        builder.append("║   TCP Packets:        ").append(String.format("%12d", stats.getTcpPackets().get())).append("                        ║\n");
        builder.append("║   UDP Packets:        ").append(String.format("%12d", stats.getUdpPackets().get())).append("                        ║\n");
        builder.append("╠══════════════════════════════════════════════════════════════╣\n");
        builder.append("║ FILTERING STATISTICS                                          ║\n");
        builder.append("║   Forwarded:          ").append(String.format("%12d", stats.getForwardedPackets().get())).append("                        ║\n");
        builder.append("║   Dropped/Blocked:    ").append(String.format("%12d", stats.getDroppedPackets().get())).append("                        ║\n");
        if (stats.getTotalPackets().get() > 0) {
            double dropRate = 100.0 * stats.getDroppedPackets().get() / stats.getTotalPackets().get();
            builder.append("║   Drop Rate:          ").append(String.format("%11.2f", dropRate)).append("%                        ║\n");
        }
        if (lbManager != null) {
            LBManager.AggregatedStats lbStats = lbManager.getAggregatedStats();
            builder.append("╠══════════════════════════════════════════════════════════════╣\n");
            builder.append("║ LOAD BALANCER STATISTICS                                      ║\n");
            builder.append("║   LB Received:        ").append(String.format("%12d", lbStats.getTotalReceived())).append("                        ║\n");
            builder.append("║   LB Dispatched:      ").append(String.format("%12d", lbStats.getTotalDispatched())).append("                        ║\n");
        }
        if (fpManager != null) {
            FPManager.AggregatedStats fpStats = fpManager.getAggregatedStats();
            builder.append("╠══════════════════════════════════════════════════════════════╣\n");
            builder.append("║ FAST PATH STATISTICS                                          ║\n");
            builder.append("║   FP Processed:       ").append(String.format("%12d", fpStats.getTotalProcessed())).append("                        ║\n");
            builder.append("║   FP Forwarded:       ").append(String.format("%12d", fpStats.getTotalForwarded())).append("                        ║\n");
            builder.append("║   FP Dropped:         ").append(String.format("%12d", fpStats.getTotalDropped())).append("                        ║\n");
            builder.append("║   Active Connections: ").append(String.format("%12d", fpStats.getTotalConnections())).append("                        ║\n");
        }
        if (ruleManager != null) {
            RuleManager.RuleStats ruleStats = ruleManager.getStats();
            builder.append("╠══════════════════════════════════════════════════════════════╣\n");
            builder.append("║ BLOCKING RULES                                                ║\n");
            builder.append("║   Blocked IPs:        ").append(String.format("%12d", ruleStats.getBlockedIps())).append("                        ║\n");
            builder.append("║   Blocked Apps:       ").append(String.format("%12d", ruleStats.getBlockedApps())).append("                        ║\n");
            builder.append("║   Blocked Domains:    ").append(String.format("%12d", ruleStats.getBlockedDomains())).append("                        ║\n");
            builder.append("║   Blocked Ports:      ").append(String.format("%12d", ruleStats.getBlockedPorts())).append("                        ║\n");
        }
        builder.append("╚══════════════════════════════════════════════════════════════╝\n");
        return builder.toString();
    }

    public String generateClassificationReport() {
        return fpManager == null ? "" : fpManager.generateClassificationReport();
    }

    public DPIStats getStats() {
        return stats;
    }

    public void printStatus() {
        System.out.println("\n--- Live Status ---");
        System.out.println("Packets: " + stats.getTotalPackets().get() + " | Forwarded: " + stats.getForwardedPackets().get() + " | Dropped: " + stats.getDroppedPackets().get());
        if (fpManager != null) {
            System.out.println("Connections: " + fpManager.getAggregatedStats().getTotalConnections());
        }
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public Config getConfig() {
        return config;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void outputThreadFunc() {
        while (running.get() || !outputQueue.empty()) {
            Optional<PacketJob> jobOpt = outputQueue.popWithTimeout(Duration.ofMillis(100));
            jobOpt.ifPresent(this::writeOutputPacket);
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action == PacketAction.DROP) {
            stats.getDroppedPackets().incrementAndGet();
            return;
        }
        stats.getForwardedPackets().incrementAndGet();
        outputQueue.push(job);
    }

    private void writeOutputHeader(PcapGlobalHeader header) {
        if (outputStream == null) {
            return;
        }
        try {
            outputStream.write(header.toBytes());
        } catch (IOException ignored) {
        }
    }

    private void writeOutputPacket(PacketJob job) {
        if (outputStream == null) {
            return;
        }
        try {
            PcapPacketHeader header = new PcapPacketHeader();
            header.setTsSec(job.getTsSec());
            header.setTsUsec(job.getTsUsec());
            header.setInclLen(job.getData().length);
            header.setOrigLen(job.getData().length);
            outputStream.write(header.toBytes());
            outputStream.write(job.getData());
        } catch (IOException ignored) {
        }
    }

    private void readerThreadFunc(String inputFile) {
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) {
            return;
        }
        writeOutputHeader(reader.getGlobalHeader());
        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();
        long packetId = 0;
        while (reader.readNextPacket(raw)) {
            if (!PacketParser.parse(raw, parsed)) {
                continue;
            }
            if (!parsed.isHasIp() || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                continue;
            }
            PacketJob job = createPacketJob(raw, parsed, packetId++);
            stats.getTotalPackets().incrementAndGet();
            stats.getTotalBytes().addAndGet(raw.getData().length);
            if (parsed.isHasTcp()) {
                stats.getTcpPackets().incrementAndGet();
            } else if (parsed.isHasUdp()) {
                stats.getUdpPackets().incrementAndGet();
            }
            LoadBalancer lb = lbManager.getLBForPacket(job.getTuple());
            lb.getInputQueue().push(job);
        }
        reader.close();
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, long packetId) {
        PacketJob job = new PacketJob();
        job.setPacketId(packetId);
        job.setTsSec(raw.getHeader().getTsSec());
        job.setTsUsec(raw.getHeader().getTsUsec());
        job.setTuple(new com.packetanalyzer.model.FiveTuple(parseIp(parsed.getSrcIp()), parseIp(parsed.getDestIp()), parsed.getSrcPort(), parsed.getDestPort(), parsed.getProtocol()));
        job.setTcpFlags((byte) parsed.getTcpFlags());
        job.setData(raw.getData().clone());
        job.setEthOffset(0);
        job.setIpOffset(14);
        if (job.getData().length > 14) {
            int ipIhl = job.getData()[14] & 0x0F;
            int ipHeaderLen = ipIhl * 4;
            job.setTransportOffset(14 + ipHeaderLen);
            if (parsed.isHasTcp() && job.getData().length > job.getTransportOffset()) {
                int tcpDataOffset = (job.getData()[job.getTransportOffset() + 12] >> 4) & 0x0F;
                job.setPayloadOffset(job.getTransportOffset() + tcpDataOffset * 4);
            } else if (parsed.isHasUdp()) {
                job.setPayloadOffset(job.getTransportOffset() + 8);
            }
            if (job.getPayloadOffset() < job.getData().length) {
                job.setPayloadLength(job.getData().length - job.getPayloadOffset());
                byte[] payload = new byte[job.getPayloadLength()];
                System.arraycopy(job.getData(), job.getPayloadOffset(), payload, 0, payload.length);
                job.setPayloadData(payload);
            }
        }
        return job;
    }

    private long parseIp(String ip) {
        long result = 0;
        int octet = 0;
        int shift = 0;
        for (char c : ip.toCharArray()) {
            if (c == '.') {
                result |= ((long) octet << shift);
                shift += 8;
                octet = 0;
            } else if (c >= '0' && c <= '9') {
                octet = octet * 10 + (c - '0');
            }
        }
        return result | ((long) octet << shift);
    }
}