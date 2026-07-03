package com.packetanalyzer.rules;

import com.packetanalyzer.model.AppType;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;

public class RuleManager {
    public static class BlockReason {
        public enum Type {
            IP, APP, DOMAIN, PORT
        }

        private final Type type;
        private final String detail;

        public BlockReason(Type type, String detail) {
            this.type = type;
            this.detail = detail;
        }

        public Type getType() {
            return type;
        }

        public String getDetail() {
            return detail;
        }
    }

    public static class RuleStats {
        private long blockedIps;
        private long blockedApps;
        private long blockedDomains;
        private long blockedPorts;

        public long getBlockedIps() {
            return blockedIps;
        }

        public void setBlockedIps(long blockedIps) {
            this.blockedIps = blockedIps;
        }

        public long getBlockedApps() {
            return blockedApps;
        }

        public void setBlockedApps(long blockedApps) {
            this.blockedApps = blockedApps;
        }

        public long getBlockedDomains() {
            return blockedDomains;
        }

        public void setBlockedDomains(long blockedDomains) {
            this.blockedDomains = blockedDomains;
        }

        public long getBlockedPorts() {
            return blockedPorts;
        }

        public void setBlockedPorts(long blockedPorts) {
            this.blockedPorts = blockedPorts;
        }
    }

    private final ReentrantReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final Set<Long> blockedIps = new LinkedHashSet<>();
    private final ReentrantReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new LinkedHashSet<>();
    private final ReentrantReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new LinkedHashSet<>();
    private final List<String> domainPatterns = new ArrayList<>();
    private final ReentrantReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new LinkedHashSet<>();

    public void blockIP(long ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.add(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
    }

    public void blockIP(String ip) {
        blockIP(parseIP(ip));
    }

    public void unblockIP(long ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.remove(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
    }

    public void unblockIP(String ip) {
        unblockIP(parseIP(ip));
    }

    public boolean isIPBlocked(long ip) {
        ipLock.readLock().lock();
        try {
            return blockedIps.contains(ip);
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public List<String> getBlockedIPs() {
        ipLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>();
            for (Long ip : blockedIps) {
                result.add(ipToString(ip));
            }
            return result;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    public void blockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            appLock.writeLock().unlock();
        }
    }

    public void unblockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            appLock.writeLock().unlock();
        }
    }

    public boolean isAppBlocked(AppType app) {
        appLock.readLock().lock();
        try {
            return blockedApps.contains(app);
        } finally {
            appLock.readLock().unlock();
        }
    }

    public List<AppType> getBlockedApps() {
        appLock.readLock().lock();
        try {
            return new ArrayList<>(blockedApps);
        } finally {
            appLock.readLock().unlock();
        }
    }

    public void blockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*")) {
                domainPatterns.add(domain);
            } else {
                blockedDomains.add(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
    }

    public void unblockDomain(String domain) {
        domainLock.writeLock().lock();
        try {
            if (domain.contains("*")) {
                domainPatterns.remove(domain);
            } else {
                blockedDomains.remove(domain);
            }
        } finally {
            domainLock.writeLock().unlock();
        }
    }

    public boolean isDomainBlocked(String domain) {
        domainLock.readLock().lock();
        try {
            if (blockedDomains.contains(domain)) {
                return true;
            }
            String lowerDomain = domain.toLowerCase();
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern.toLowerCase())) {
                    return true;
                }
            }
            return false;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    public List<String> getBlockedDomains() {
        domainLock.readLock().lock();
        try {
            List<String> result = new ArrayList<>(blockedDomains);
            result.addAll(domainPatterns);
            return result;
        } finally {
            domainLock.readLock().unlock();
        }
    }

    public void blockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port);
        } finally {
            portLock.readLock().unlock();
        }
    }

    public Optional<BlockReason> shouldBlock(long srcIp, int dstPort, AppType app, String domain) {
        if (isIPBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockReason.Type.IP, ipToString(srcIp)));
        }
        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockReason.Type.PORT, Integer.toString(dstPort)));
        }
        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockReason.Type.APP, appTypeToString(app)));
        }
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, domain));
        }
        return Optional.empty();
    }

    public boolean saveRules(String filename) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
            writer.write("[BLOCKED_IPS]\n");
            for (String ip : getBlockedIPs()) {
                writer.write(ip);
                writer.write('\n');
            }
            writer.write("\n[BLOCKED_APPS]\n");
            for (AppType app : getBlockedApps()) {
                writer.write(appTypeToString(app));
                writer.write('\n');
            }
            writer.write("\n[BLOCKED_DOMAINS]\n");
            for (String domain : getBlockedDomains()) {
                writer.write(domain);
                writer.write('\n');
            }
            writer.write("\n[BLOCKED_PORTS]\n");
            portLock.readLock().lock();
            try {
                for (Integer port : blockedPorts) {
                    writer.write(Integer.toString(port));
                    writer.write('\n');
                }
            } finally {
                portLock.readLock().unlock();
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";
            while ((line = reader.readLine()) != null) {
                if (line.isEmpty()) {
                    continue;
                }
                if (line.startsWith("[")) {
                    currentSection = line;
                    continue;
                }
                if ("[BLOCKED_IPS]".equals(currentSection)) {
                    blockIP(line);
                } else if ("[BLOCKED_APPS]".equals(currentSection)) {
                    for (int i = 0; i < AppType.APP_COUNT.ordinal(); i++) {
                        if (appTypeToString(AppType.values()[i]).equals(line)) {
                            blockApp(AppType.values()[i]);
                            break;
                        }
                    }
                } else if ("[BLOCKED_DOMAINS]".equals(currentSection)) {
                    blockDomain(line);
                } else if ("[BLOCKED_PORTS]".equals(currentSection)) {
                    blockPort(Integer.parseInt(line));
                }
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    public void clearAll() {
        ipLock.writeLock().lock();
        try {
            blockedIps.clear();
        } finally {
            ipLock.writeLock().unlock();
        }
        appLock.writeLock().lock();
        try {
            blockedApps.clear();
        } finally {
            appLock.writeLock().unlock();
        }
        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally {
            domainLock.writeLock().unlock();
        }
        portLock.writeLock().lock();
        try {
            blockedPorts.clear();
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public RuleStats getStats() {
        RuleStats stats = new RuleStats();
        stats.setBlockedIps(blockedIps.size());
        stats.setBlockedApps(blockedApps.size());
        stats.setBlockedDomains(blockedDomains.size() + domainPatterns.size());
        stats.setBlockedPorts(blockedPorts.size());
        return stats;
    }

    public static long parseIP(String ip) {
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
        result |= ((long) octet << shift);
        return result;
    }

    public static String ipToString(long ip) {
        return ((ip >> 0) & 0xFF) + "." + ((ip >> 8) & 0xFF) + "." + ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
    }

    public static String appTypeToString(AppType type) {
        switch (type) {
            case UNKNOWN: return "Unknown";
            case HTTP: return "HTTP";
            case HTTPS: return "HTTPS";
            case DNS: return "DNS";
            case TLS: return "TLS";
            case QUIC: return "QUIC";
            case GOOGLE: return "Google";
            case FACEBOOK: return "Facebook";
            case YOUTUBE: return "YouTube";
            case TWITTER: return "Twitter/X";
            case INSTAGRAM: return "Instagram";
            case NETFLIX: return "Netflix";
            case AMAZON: return "Amazon";
            case MICROSOFT: return "Microsoft";
            case APPLE: return "Apple";
            case WHATSAPP: return "WhatsApp";
            case TELEGRAM: return "Telegram";
            case TIKTOK: return "TikTok";
            case SPOTIFY: return "Spotify";
            case ZOOM: return "Zoom";
            case DISCORD: return "Discord";
            case GITHUB: return "GitHub";
            case CLOUDFLARE: return "Cloudflare";
            default: return "Unknown";
        }
    }

    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty()) {
            return AppType.UNKNOWN;
        }
        String lowerSni = sni.toLowerCase();
        if (lowerSni.contains("google") || lowerSni.contains("gstatic") || lowerSni.contains("googleapis") || lowerSni.contains("ggpht") || lowerSni.contains("gvt1")) return AppType.GOOGLE;
        if (lowerSni.contains("youtube") || lowerSni.contains("ytimg") || lowerSni.contains("youtu.be") || lowerSni.contains("yt3.ggpht")) return AppType.YOUTUBE;
        if (lowerSni.contains("facebook") || lowerSni.contains("fbcdn") || lowerSni.contains("fb.com") || lowerSni.contains("fbsbx") || lowerSni.contains("meta.com")) return AppType.FACEBOOK;
        if (lowerSni.contains("instagram") || lowerSni.contains("cdninstagram")) return AppType.INSTAGRAM;
        if (lowerSni.contains("whatsapp") || lowerSni.contains("wa.me")) return AppType.WHATSAPP;
        if (lowerSni.contains("twitter") || lowerSni.contains("twimg") || lowerSni.contains("x.com") || lowerSni.contains("t.co")) return AppType.TWITTER;
        if (lowerSni.contains("netflix") || lowerSni.contains("nflxvideo") || lowerSni.contains("nflximg")) return AppType.NETFLIX;
        if (lowerSni.contains("amazon") || lowerSni.contains("amazonaws") || lowerSni.contains("cloudfront") || lowerSni.contains("aws")) return AppType.AMAZON;
        if (lowerSni.contains("microsoft") || lowerSni.contains("msn.com") || lowerSni.contains("office") || lowerSni.contains("azure") || lowerSni.contains("live.com") || lowerSni.contains("outlook") || lowerSni.contains("bing")) return AppType.MICROSOFT;
        if (lowerSni.contains("apple") || lowerSni.contains("icloud") || lowerSni.contains("mzstatic") || lowerSni.contains("itunes")) return AppType.APPLE;
        if (lowerSni.contains("telegram") || lowerSni.contains("t.me")) return AppType.TELEGRAM;
        if (lowerSni.contains("tiktok") || lowerSni.contains("tiktokcdn") || lowerSni.contains("musical.ly") || lowerSni.contains("bytedance")) return AppType.TIKTOK;
        if (lowerSni.contains("spotify") || lowerSni.contains("scdn.co")) return AppType.SPOTIFY;
        if (lowerSni.contains("zoom")) return AppType.ZOOM;
        if (lowerSni.contains("discord") || lowerSni.contains("discordapp")) return AppType.DISCORD;
        if (lowerSni.contains("github") || lowerSni.contains("githubusercontent")) return AppType.GITHUB;
        if (lowerSni.contains("cloudflare") || lowerSni.contains("cf-")) return AppType.CLOUDFLARE;
        return AppType.HTTPS;
    }

    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.startsWith("*.")) {
            String suffix = pattern.substring(1);
            if (domain.endsWith(suffix)) {
                return true;
            }
            return domain.equals(pattern.substring(2));
        }
        return false;
    }
}