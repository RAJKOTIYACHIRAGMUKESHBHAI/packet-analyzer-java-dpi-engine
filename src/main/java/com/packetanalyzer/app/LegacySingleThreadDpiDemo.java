package com.packetanalyzer.app;

import com.packetanalyzer.io.PcapReader;
import com.packetanalyzer.io.RawPacket;
import com.packetanalyzer.inspect.HTTPHostExtractor;
import com.packetanalyzer.inspect.SNIExtractor;
import com.packetanalyzer.model.AppType;
import com.packetanalyzer.model.FiveTuple;
import com.packetanalyzer.parse.PacketParser;
import com.packetanalyzer.parse.ParsedPacket;
import com.packetanalyzer.rules.RuleManager;

import java.io.FileOutputStream;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

public final class LegacySingleThreadDpiDemo {
    private LegacySingleThreadDpiDemo() {
    }

    private static class Flow {
        FiveTuple tuple = new FiveTuple();
        AppType appType = AppType.UNKNOWN;
        String sni = "";
        long packets;
        long bytes;
        boolean blocked;
    }

    private static class BlockingRules {
        final RuleManager rules = new RuleManager();

        void blockIP(String ip) { rules.blockIP(ip); }
        void blockApp(String app) { for (AppType type : AppType.values()) { if (RuleManager.appTypeToString(type).equals(app)) { rules.blockApp(type); return; } } }
        void blockDomain(String domain) { rules.blockDomain(domain); }
        boolean isBlocked(long srcIp, AppType app, String sni) { return rules.shouldBlock(srcIp, 0, app, sni).isPresent(); }
    }

    public static void main(String[] args) throws IOException {
        if (args.length < 2) {
            printUsage("legacy-single-thread-dpi");
            return;
        }
        String inputFile = args[0];
        String outputFile = args[1];
        BlockingRules rules = new BlockingRules();
        for (int i = 2; i < args.length; i++) {
            if ("--block-ip".equals(args[i]) && i + 1 < args.length) {
                rules.blockIP(args[++i]);
            } else if ("--block-app".equals(args[i]) && i + 1 < args.length) {
                rules.blockApp(args[++i]);
            } else if ("--block-domain".equals(args[i]) && i + 1 < args.length) {
                rules.blockDomain(args[++i]);
            }
        }
        PcapReader reader = new PcapReader();
        if (!reader.open(inputFile)) {
            return;
        }
        try (FileOutputStream output = new FileOutputStream(outputFile)) {
            output.write(reader.getGlobalHeader().toBytes());
            Map<FiveTuple, Flow> flows = new HashMap<>();
            RawPacket raw = new RawPacket();
            ParsedPacket parsed = new ParsedPacket();
            long totalPackets = 0;
            long forwarded = 0;
            long dropped = 0;
            while (reader.readNextPacket(raw)) {
                totalPackets++;
                if (!PacketParser.parse(raw, parsed) || !parsed.isHasIp() || (!parsed.isHasTcp() && !parsed.isHasUdp())) {
                    continue;
                }
                FiveTuple tuple = new FiveTuple(parseIp(parsed.getSrcIp()), parseIp(parsed.getDestIp()), parsed.getSrcPort(), parsed.getDestPort(), parsed.getProtocol());
                Flow flow = flows.computeIfAbsent(tuple, key -> {
                    Flow f = new Flow();
                    f.tuple = key;
                    return f;
                });
                flow.packets++;
                flow.bytes += raw.getData().length;
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTPS) && flow.sni.isEmpty() && parsed.isHasTcp() && parsed.getDestPort() == 443) {
                    SNIExtractor.extract(parsed.getPayloadData(), (int) parsed.getPayloadLength()).ifPresent(sni -> {
                        flow.sni = sni;
                        flow.appType = RuleManager.sniToAppType(sni);
                    });
                }
                if ((flow.appType == AppType.UNKNOWN || flow.appType == AppType.HTTP) && flow.sni.isEmpty() && parsed.isHasTcp() && parsed.getDestPort() == 80) {
                    HTTPHostExtractor.extract(parsed.getPayloadData(), (int) parsed.getPayloadLength()).ifPresent(host -> {
                        flow.sni = host;
                        flow.appType = RuleManager.sniToAppType(host);
                    });
                }
                if (flow.appType == AppType.UNKNOWN && (parsed.getDestPort() == 53 || parsed.getSrcPort() == 53)) {
                    flow.appType = AppType.DNS;
                }
                if (flow.appType == AppType.UNKNOWN) {
                    if (parsed.getDestPort() == 443) flow.appType = AppType.HTTPS;
                    else if (parsed.getDestPort() == 80) flow.appType = AppType.HTTP;
                }
                if (!flow.blocked) {
                    flow.blocked = rules.isBlocked(tuple.getSrcIp(), flow.appType, flow.sni);
                }
                if (flow.blocked) {
                    dropped++;
                } else {
                    forwarded++;
                    output.write(new com.packetanalyzer.io.PcapPacketHeader() {{ setTsSec(raw.getHeader().getTsSec()); setTsUsec(raw.getHeader().getTsUsec()); setInclLen(raw.getData().length); setOrigLen(raw.getData().length); }}.toBytes());
                    output.write(raw.getData());
                }
            }
            System.out.println("Total Packets: " + totalPackets);
            System.out.println("Forwarded: " + forwarded);
            System.out.println("Dropped: " + dropped);
        }
        reader.close();
    }

    private static long parseIp(String ip) {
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

    private static void printUsage(String program) {
        System.out.println("Usage: " + program + " <input.pcap> <output.pcap> [options]");
    }
}