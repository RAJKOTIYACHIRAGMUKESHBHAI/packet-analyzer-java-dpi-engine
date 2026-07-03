package com.packetanalyzer.app;

import com.packetanalyzer.engine.DPIEngine;
import com.packetanalyzer.model.AppType;

import java.util.ArrayList;
import java.util.List;

public final class DpiCliMain {
    private DpiCliMain() {
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage("dpi-cli");
            return;
        }
        String inputFile = args[0];
        String outputFile = args[1];
        DPIEngine.Config config = new DPIEngine.Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";
        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            if ("--block-ip".equals(arg) && i + 1 < args.length) blockIps.add(args[++i]);
            else if ("--block-app".equals(arg) && i + 1 < args.length) blockApps.add(args[++i]);
            else if ("--block-domain".equals(arg) && i + 1 < args.length) blockDomains.add(args[++i]);
            else if ("--rules".equals(arg) && i + 1 < args.length) rulesFile = args[++i];
            else if ("--lbs".equals(arg) && i + 1 < args.length) config.setNumLoadBalancers(Integer.parseInt(args[++i]));
            else if ("--fps".equals(arg) && i + 1 < args.length) config.setFpsPerLb(Integer.parseInt(args[++i]));
            else if ("--verbose".equals(arg)) config.setVerbose(true);
        }
        DPIEngine engine = new DPIEngine(config);
        engine.initialize();
        if (!rulesFile.isEmpty()) {
            engine.loadRules(rulesFile);
        }
        for (String ip : blockIps) engine.blockIP(ip);
        for (String app : blockApps) engine.blockApp(app);
        for (String domain : blockDomains) engine.blockDomain(domain);
        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            return;
        }
        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }

    private static void printUsage(String program) {
        System.out.println("Usage: " + program + " <input.pcap> <output.pcap> [options]");
    }
}