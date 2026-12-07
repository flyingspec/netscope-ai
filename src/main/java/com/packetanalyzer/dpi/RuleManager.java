package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.FileReader;
import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Thread-safe manager for IP, application, domain (exact and wildcard), and port blocking rules.
 */
public class RuleManager {

    public static final class BlockReason {
        public enum Type { IP, APP, DOMAIN, PORT }

        private final Type type;
        private final String detail;

        public BlockReason(Type type, String detail) {
            this.type = type;
            this.detail = detail;
        }

        public boolean appliesToConversation() { return type == Type.APP || type == Type.DOMAIN; }
        public Type getType() { return type; }
        public String getDetail() { return detail; }
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {}

    private final ReentrantReadWriteLock ipLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedIps = new HashSet<>();

    private final ReentrantReadWriteLock appLock = new ReentrantReadWriteLock();
    private final Set<AppType> blockedApps = new HashSet<>();

    private final ReentrantReadWriteLock domainLock = new ReentrantReadWriteLock();
    private final Set<String> blockedDomains = new HashSet<>();
    private final List<String> domainPatterns = new ArrayList<>();

    private final ReentrantReadWriteLock portLock = new ReentrantReadWriteLock();
    private final Set<Integer> blockedPorts = new HashSet<>();

    // ========== IP Blocking ==========

    public void blockIP(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.add(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked IP: " + IpUtils.ipToString(ip));
    }

    public void blockIP(String ip) {
        blockIP(IpUtils.parseIp(ip));
    }

    public void unblockIP(int ip) {
        ipLock.writeLock().lock();
        try {
            blockedIps.remove(ip);
        } finally {
            ipLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked IP: " + IpUtils.ipToString(ip));
    }

    public void unblockIP(String ip) {
        unblockIP(IpUtils.parseIp(ip));
    }

    public boolean isIPBlocked(int ip) {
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
            List<String> result = new ArrayList<>(blockedIps.size());
            for (int ip : blockedIps) {
                result.add(IpUtils.ipToString(ip));
            }
            return result;
        } finally {
            ipLock.readLock().unlock();
        }
    }

    // ========== Application Blocking ==========

    public void blockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.add(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked app: " + app.getDisplayName());
    }

    public void unblockApp(AppType app) {
        appLock.writeLock().lock();
        try {
            blockedApps.remove(app);
        } finally {
            appLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Unblocked app: " + app.getDisplayName());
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

    // ========== Domain Blocking ==========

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
        System.out.println("[RuleManager] Blocked domain: " + domain);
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
        System.out.println("[RuleManager] Unblocked domain: " + domain);
    }

    private static boolean domainMatchesPattern(String domain, String pattern) {
        if (pattern.length() >= 2 && pattern.charAt(0) == '*' && pattern.charAt(1) == '.') {
            String suffix = pattern.substring(1); // .example.com
            if (domain.endsWith(suffix)) {
                return true;
            }
            return domain.equals(pattern.substring(2));
        }
        return false;
    }

    public boolean isDomainBlocked(String domain) {
        if (domain == null || domain.isEmpty()) {
            return false;
        }
        domainLock.readLock().lock();
        try {
            if (blockedDomains.contains(domain)) {
                return true;
            }
            String lowerDomain = domain.toLowerCase(Locale.ROOT);
            for (String blocked : blockedDomains) {
                if (lowerDomain.contains(blocked.toLowerCase(Locale.ROOT))) {
                    return true;
                }
            }
            for (String pattern : domainPatterns) {
                if (domainMatchesPattern(lowerDomain, pattern.toLowerCase(Locale.ROOT))) {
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

    // ========== Port Blocking ==========

    public void blockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.add(port & 0xFFFF);
        } finally {
            portLock.writeLock().unlock();
        }
        System.out.println("[RuleManager] Blocked port: " + (port & 0xFFFF));
    }

    public void unblockPort(int port) {
        portLock.writeLock().lock();
        try {
            blockedPorts.remove(port & 0xFFFF);
        } finally {
            portLock.writeLock().unlock();
        }
    }

    public boolean isPortBlocked(int port) {
        portLock.readLock().lock();
        try {
            return blockedPorts.contains(port & 0xFFFF);
        } finally {
            portLock.readLock().unlock();
        }
    }

    // ========== Combined Check ==========

    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        if (isIPBlocked(srcIp)) {
            return Optional.of(new BlockReason(BlockReason.Type.IP, IpUtils.ipToString(srcIp)));
        }
        if (isPortBlocked(dstPort)) {
            return Optional.of(new BlockReason(BlockReason.Type.PORT, Integer.toString(dstPort & 0xFFFF)));
        }
        if (isAppBlocked(app)) {
            return Optional.of(new BlockReason(BlockReason.Type.APP, app.getDisplayName()));
        }
        if (domain != null && !domain.isEmpty() && isDomainBlocked(domain)) {
            return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, domain));
        }
        return Optional.empty();
    }

    // ========== Persistence ==========

    public boolean saveRules(String filename) {
        try (BufferedWriter writer = new BufferedWriter(new FileWriter(filename))) {
            writer.write("[BLOCKED_IPS]\n");
            for (String ip : getBlockedIPs()) {
                writer.write(ip + "\n");
            }

            writer.write("\n[BLOCKED_APPS]\n");
            for (AppType app : getBlockedApps()) {
                writer.write(app.getDisplayName() + "\n");
            }

            writer.write("\n[BLOCKED_DOMAINS]\n");
            for (String domain : getBlockedDomains()) {
                writer.write(domain + "\n");
            }

            writer.write("\n[BLOCKED_PORTS]\n");
            portLock.readLock().lock();
            try {
                for (int port : blockedPorts) {
                    writer.write(port + "\n");
                }
            } finally {
                portLock.readLock().unlock();
            }
            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    public boolean loadRules(String filename) {
        try (BufferedReader reader = new BufferedReader(new FileReader(filename))) {
            String line;
            String currentSection = "";
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;

                if (line.startsWith("[")) {
                    currentSection = line;
                    continue;
                }

                switch (currentSection) {
                    case "[BLOCKED_IPS]" -> blockIP(line);
                    case "[BLOCKED_APPS]" -> AppType.fromString(line).ifPresent(this::blockApp);
                    case "[BLOCKED_DOMAINS]" -> blockDomain(line);
                    case "[BLOCKED_PORTS]" -> blockPort(Integer.parseInt(line));
                    default -> { /* ignore unknown sections */ }
                }
            }
            System.out.println("[RuleManager] Rules loaded from: " + filename);
            return true;
        } catch (IOException | NumberFormatException e) {
            return false;
        }
    }

    public void clearAll() {
        ipLock.writeLock().lock();
        try { blockedIps.clear(); } finally { ipLock.writeLock().unlock(); }

        appLock.writeLock().lock();
        try { blockedApps.clear(); } finally { appLock.writeLock().unlock(); }

        domainLock.writeLock().lock();
        try {
            blockedDomains.clear();
            domainPatterns.clear();
        } finally { domainLock.writeLock().unlock(); }

        portLock.writeLock().lock();
        try { blockedPorts.clear(); } finally { portLock.writeLock().unlock(); }

        System.out.println("[RuleManager] All rules cleared");
    }

    public RuleStats getStats() {
        int ips, apps, domains, ports;
        ipLock.readLock().lock();
        try { ips = blockedIps.size(); } finally { ipLock.readLock().unlock(); }

        appLock.readLock().lock();
        try { apps = blockedApps.size(); } finally { appLock.readLock().unlock(); }

        domainLock.readLock().lock();
        try { domains = blockedDomains.size() + domainPatterns.size(); } finally { domainLock.readLock().unlock(); }

        portLock.readLock().lock();
        try { ports = blockedPorts.size(); } finally { portLock.readLock().unlock(); }

        return new RuleStats(ips, apps, domains, ports);
    }
}
