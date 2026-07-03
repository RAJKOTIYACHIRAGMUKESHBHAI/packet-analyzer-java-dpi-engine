package com.packetanalyzer.app;

import com.packetanalyzer.io.PcapReader;
import com.packetanalyzer.io.RawPacket;
import com.packetanalyzer.parse.PacketParser;
import com.packetanalyzer.parse.ParsedPacket;

import java.text.SimpleDateFormat;
import java.util.Date;

public final class PacketAnalyzerMain {
    private PacketAnalyzerMain() {
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            printUsage("packet-analyzer");
            return;
        }
        String filename = args[0];
        int maxPackets = args.length >= 2 ? Integer.parseInt(args[1]) : -1;
        PcapReader reader = new PcapReader();
        if (!reader.open(filename)) {
            return;
        }
        RawPacket rawPacket = new RawPacket();
        ParsedPacket parsedPacket = new ParsedPacket();
        int packetCount = 0;
        int parseErrors = 0;
        while (reader.readNextPacket(rawPacket)) {
            packetCount++;
            if (PacketParser.parse(rawPacket, parsedPacket)) {
                printPacketSummary(parsedPacket, packetCount);
            } else {
                parseErrors++;
            }
            if (maxPackets > 0 && packetCount >= maxPackets) {
                break;
            }
        }
        System.out.println("\n====================================");
        System.out.println("Summary:");
        System.out.println("  Total packets read:  " + packetCount);
        System.out.println("  Parse errors:        " + parseErrors);
        System.out.println("====================================");
        reader.close();
    }

    private static void printPacketSummary(ParsedPacket pkt, int packetNum) {
        System.out.println("\n========== Packet #" + packetNum + " ==========");
        System.out.println("Time: " + new SimpleDateFormat("yyyy-MM-dd HH:mm:ss").format(new Date(pkt.getTimestampSec() * 1000)) + "." + String.format("%06d", pkt.getTimestampUsec()));
        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + pkt.getSrcMac());
        System.out.println("  Destination MAC: " + pkt.getDestMac());
        System.out.println("  EtherType:       0x" + String.format("%04x", pkt.getEtherType()));
        if (pkt.isHasIp()) {
            System.out.println("\n[IPv" + pkt.getIpVersion() + "]");
            System.out.println("  Source IP:      " + pkt.getSrcIp());
            System.out.println("  Destination IP: " + pkt.getDestIp());
            System.out.println("  Protocol:       " + PacketParser.protocolToString(pkt.getProtocol()));
            System.out.println("  TTL:            " + pkt.getTtl());
        }
        if (pkt.isHasTcp()) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
            System.out.println("  Sequence Number:  " + pkt.getSeqNumber());
            System.out.println("  Ack Number:       " + pkt.getAckNumber());
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(pkt.getTcpFlags()));
        }
        if (pkt.isHasUdp()) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + pkt.getSrcPort());
            System.out.println("  Destination Port: " + pkt.getDestPort());
        }
        if (pkt.getPayloadLength() > 0 && pkt.getPayloadData() != null) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + pkt.getPayloadLength() + " bytes");
            System.out.print("  Preview: ");
            int previewLen = (int) Math.min(pkt.getPayloadLength(), 32);
            for (int i = 0; i < previewLen; i++) {
                System.out.print(String.format("%02x ", pkt.getPayloadData()[i] & 0xFF));
            }
            if (pkt.getPayloadLength() > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    private static void printUsage(String programName) {
        System.out.println("Usage: " + programName + " <pcap_file> [max_packets]");
    }
}