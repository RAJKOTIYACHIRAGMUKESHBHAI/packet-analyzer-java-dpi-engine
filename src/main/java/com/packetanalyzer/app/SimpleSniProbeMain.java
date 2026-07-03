package com.packetanalyzer.app;

import com.packetanalyzer.io.PcapReader;
import com.packetanalyzer.io.RawPacket;
import com.packetanalyzer.inspect.SNIExtractor;
import com.packetanalyzer.parse.PacketParser;
import com.packetanalyzer.parse.ParsedPacket;

public final class SimpleSniProbeMain {
    private SimpleSniProbeMain() {
    }

    public static void main(String[] args) {
        if (args.length < 1) {
            System.err.println("Usage: simple-sni-probe <pcap_file>");
            return;
        }
        PcapReader reader = new PcapReader();
        if (!reader.open(args[0])) {
            return;
        }
        RawPacket raw = new RawPacket();
        ParsedPacket parsed = new ParsedPacket();
        int count = 0;
        int tlsCount = 0;
        System.out.println("Processing packets...");
        while (reader.readNextPacket(raw)) {
            count++;
            if (!PacketParser.parse(raw, parsed) || !parsed.isHasIp()) {
                continue;
            }
            System.out.print("Packet " + count + ": " + parsed.getSrcIp() + ":" + parsed.getSrcPort() + " -> " + parsed.getDestIp() + ":" + parsed.getDestPort());
            if (parsed.isHasTcp() && parsed.getDestPort() == 443 && parsed.getPayloadLength() > 0) {
                SNIExtractor.extract(parsed.getPayloadData(), (int) parsed.getPayloadLength()).ifPresent(sni -> {
                    System.out.print(" [SNI: " + sni + "]");
                });
                if (SNIExtractor.extract(parsed.getPayloadData(), (int) parsed.getPayloadLength()).isPresent()) {
                    tlsCount++;
                }
            }
            System.out.println();
        }
        System.out.println("\nTotal packets: " + count);
        System.out.println("SNI extracted: " + tlsCount);
        reader.close();
    }
}