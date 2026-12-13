package com.packetanalyzer.dpi;

import com.packetanalyzer.util.IpUtils;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;

/**
 * Thread-safe manager for IP, application, domain (exact/substring and wildcard), and port blocking rules.
 * Reads observe an immutable volatile snapshot lock-free; updates swap the snapshot atomically.
 */
public class RuleManager {

    public static final class BlockReason {
        public enum Type { IP, APP, DOMAIN, PORT }

        private final Type type;
        private final String detail;
        private final String host;

        public BlockReason(Type type, String detail) {
            this(type, detail, null);
        }

        public BlockReason(Type type, String detail, String host) {
            this.type = type;
            this.detail = detail;
            this.host = host;
        }

        public boolean appliesToConversation() { return type == Type.APP || type == Type.DOMAIN; }
        public Type getType() { return type; }
        public String getDetail() { return detail; }
        public String getHost() { return host; }
    }

    public record RuleStats(int blockedIps, int blockedApps, int blockedDomains, int blockedPorts) {}

    private record RuleSnapshot(
            Set<Integer> blockedIps,
            Set<AppType> blockedApps,
            Set<String> blockedDomains,
            List<String> domainPatterns,
            Set<Integer> blockedPorts
    ) {
        static final RuleSnapshot EMPTY = new RuleSnapshot(Set.of(), Set.of(), Set.of(), List.of(), Set.of());
    }

    private final ThreadLocal<RuleSnapshot> activeSnapshot = new ThreadLocal<>();

    private final Object writeLock = new Object();
    private volatile RuleSnapshot snapshot = RuleSnapshot.EMPTY;
    // Present only while an engine-owned configured file overlays the programmatic policy.
    // Both immutable snapshots are updated under writeLock; readers see only the effective policy.
    private RuleSnapshot programmatic;
    private final boolean customShouldBlock = overridesShouldBlock(getClass());

    private static boolean overridesShouldBlock(Class<?> type) {
        if (type == RuleManager.class) {
            return false;
        }
        try {
            return type.getMethod("shouldBlock", int.class, int.class, AppType.class, String.class)
                    .getDeclaringClass() != RuleManager.class;
        } catch (NoSuchMethodException e) {
            return true;
        }
    }

    private RuleSnapshot currentSnapshot() {
        if (!customShouldBlock) {
            return snapshot;
        }
        RuleSnapshot active = activeSnapshot.get();
        return active != null ? active : snapshot;
    }

    private void updateRules(UnaryOperator<RuleSnapshot> change) {
        synchronized (writeLock) {
            RuleSnapshot effective = change.apply(snapshot);
            if (programmatic != null) programmatic = change.apply(programmatic);
            snapshot = effective;
        }
    }

    // ========== IP Blocking ==========

    public void blockIP(int ip) {
        updateRules(current -> {
            if (!current.blockedIps().contains(ip)) {
                Set<Integer> next = new HashSet<>(current.blockedIps());
                next.add(ip);
                return new RuleSnapshot(Set.copyOf(next), current.blockedApps(),
                        current.blockedDomains(), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Blocked IP: " + IpUtils.ipToString(ip));
    }

    public void blockIP(String ip) {
        blockIP(IpUtils.parseStrictIp(ip));
    }

    public void unblockIP(int ip) {
        updateRules(current -> {
            if (current.blockedIps().contains(ip)) {
                Set<Integer> next = new HashSet<>(current.blockedIps());
                next.remove(ip);
                return new RuleSnapshot(Set.copyOf(next), current.blockedApps(),
                        current.blockedDomains(), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Unblocked IP: " + IpUtils.ipToString(ip));
    }

    public void unblockIP(String ip) {
        unblockIP(IpUtils.parseStrictIp(ip));
    }

    public boolean isIPBlocked(int ip) {
        return currentSnapshot().blockedIps().contains(ip);
    }

    public List<String> getBlockedIPs() {
        RuleSnapshot current = snapshot;
        List<String> result = new ArrayList<>(current.blockedIps().size());
        for (int ip : current.blockedIps()) {
            result.add(IpUtils.ipToString(ip));
        }
        return result;
    }

    // ========== Application Blocking ==========

    public void blockApp(AppType app) {
        if (app == null) return;
        updateRules(current -> {
            if (!current.blockedApps().contains(app)) {
                Set<AppType> next = new HashSet<>(current.blockedApps());
                next.add(app);
                return new RuleSnapshot(current.blockedIps(), Set.copyOf(next),
                        current.blockedDomains(), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Blocked app: " + app.getDisplayName());
    }

    public void unblockApp(AppType app) {
        if (app == null) return;
        updateRules(current -> {
            if (current.blockedApps().contains(app)) {
                Set<AppType> next = new HashSet<>(current.blockedApps());
                next.remove(app);
                return new RuleSnapshot(current.blockedIps(), Set.copyOf(next),
                        current.blockedDomains(), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Unblocked app: " + app.getDisplayName());
    }

    public boolean isAppBlocked(AppType app) {
        return app != null && currentSnapshot().blockedApps().contains(app);
    }

    public List<AppType> getBlockedApps() {
        return new ArrayList<>(snapshot.blockedApps());
    }

    // ========== Domain Blocking ==========

    private static String canonicalDomain(String domain) {
        return HttpHostExtractor.normalizeFqdn(domain).toLowerCase(Locale.ROOT);
    }

    public void blockDomain(String domain) {
        if (!isValidDomainRule(domain)) {
            throw new IllegalArgumentException("Invalid domain rule: " + domain);
        }
        String canonical = canonicalDomain(domain);
        updateRules(current -> {
            if (canonical.contains("*")) {
                if (!current.domainPatterns().contains(canonical)) {
                    List<String> next = new ArrayList<>(current.domainPatterns());
                    next.add(canonical);
                    return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                            current.blockedDomains(), List.copyOf(next), current.blockedPorts());
                }
            } else if (!current.blockedDomains().contains(canonical)) {
                Set<String> next = new HashSet<>(current.blockedDomains());
                next.add(canonical);
                return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                        Set.copyOf(next), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Blocked domain: " + canonical);
    }

    public void unblockDomain(String domain) {
        if (domain == null || domain.isEmpty()) return;
        String canonical = canonicalDomain(domain);
        updateRules(current -> {
            if (canonical.contains("*")) {
                if (current.domainPatterns().contains(canonical)) {
                    List<String> next = new ArrayList<>(current.domainPatterns());
                    next.remove(canonical);
                    return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                            current.blockedDomains(), List.copyOf(next), current.blockedPorts());
                }
            } else if (current.blockedDomains().contains(canonical)) {
                Set<String> next = new HashSet<>(current.blockedDomains());
                next.remove(canonical);
                return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                        Set.copyOf(next), current.domainPatterns(), current.blockedPorts());
            }
            return current;
        });
        System.out.println("[RuleManager] Unblocked domain: " + canonical);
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
        return isDomainBlocked(currentSnapshot(), domain);
    }

    private static boolean isDomainBlocked(RuleSnapshot current, String domain) {
        if (domain == null || domain.isEmpty()) {
            return false;
        }
        String normalized = canonicalDomain(domain);
        if (current.blockedDomains().contains(normalized)) {
            return true;
        }
        // Malformed observations retain their punctuation and still participate in substring matching.
        for (String blocked : current.blockedDomains()) {
            if (normalized.contains(blocked)) {
                return true;
            }
        }
        for (String pattern : current.domainPatterns()) {
            if (domainMatchesPattern(normalized, pattern)) {
                return true;
            }
        }
        return false;
    }

    public List<String> getBlockedDomains() {
        RuleSnapshot current = snapshot;
        List<String> result = new ArrayList<>(current.blockedDomains());
        result.addAll(current.domainPatterns());
        return result;
    }

    // ========== Port Blocking ==========

    public void blockPort(int port) {
        int validated = validatePort(port);
        updateRules(current -> {
            if (!current.blockedPorts().contains(validated)) {
                Set<Integer> next = new HashSet<>(current.blockedPorts());
                next.add(validated);
                return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                        current.blockedDomains(), current.domainPatterns(), Set.copyOf(next));
            }
            return current;
        });
        System.out.println("[RuleManager] Blocked port: " + validated);
    }

    public void unblockPort(int port) {
        int validated = validatePort(port);
        updateRules(current -> {
            if (current.blockedPorts().contains(validated)) {
                Set<Integer> next = new HashSet<>(current.blockedPorts());
                next.remove(validated);
                return new RuleSnapshot(current.blockedIps(), current.blockedApps(),
                        current.blockedDomains(), current.domainPatterns(), Set.copyOf(next));
            }
            return current;
        });
    }

    private static int validatePort(int port) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Port out of range: " + port);
        }
        return port;
    }

    /** Out-of-range queries cannot match a port rule. Rule updates require a valid port. */
    public boolean isPortBlocked(int port) {
        return currentSnapshot().blockedPorts().contains(port);
    }

    // ========== Combined Check ==========

    public Optional<BlockReason> shouldBlock(int srcIp, int dstPort, AppType app, String domain) {
        return shouldBlock(currentSnapshot(), srcIp, dstPort, app, domain);
    }

    private static Optional<BlockReason> shouldBlock(RuleSnapshot current, int srcIp, int dstPort,
                                                     AppType app, String domain) {
        if (app != null && current.blockedApps().contains(app)) {
            return Optional.of(new BlockReason(BlockReason.Type.APP, app.getDisplayName()));
        }
        if (domain != null && !domain.isEmpty() && isDomainBlocked(current, domain)) {
            return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, domain));
        }
        if (current.blockedIps().contains(srcIp)) {
            return Optional.of(new BlockReason(BlockReason.Type.IP, IpUtils.ipToString(srcIp)));
        }
        if (current.blockedPorts().contains(dstPort)) {
            return Optional.of(new BlockReason(BlockReason.Type.PORT, Integer.toString(dstPort)));
        }
        return Optional.empty();
    }

    public Optional<BlockReason> shouldBlockPacket(int srcIp, int dstPort, AppType app,
                                                   String domain, List<String> packetHosts) {
        RuleSnapshot current = currentSnapshot();
        if (packetHosts != null && !packetHosts.isEmpty()) {
            boolean dns = app == AppType.DNS;
            if (dns && current.blockedApps().contains(app)) {
                return Optional.of(new BlockReason(BlockReason.Type.APP, app.getDisplayName()));
            }
            for (String host : packetHosts) {
                if (host == null || host.isEmpty()) continue;
                // DNS questions identify domains, but the application carrying them is DNS.
                if (!dns) {
                    AppType hostApp = AppType.sniToAppType(host);
                    AppType resolved = hostApp == AppType.HTTPS ? AppType.HTTP : hostApp;
                    if (current.blockedApps().contains(resolved)) {
                        return Optional.of(new BlockReason(BlockReason.Type.APP, resolved.getDisplayName(), host));
                    }
                }
                if (isDomainBlocked(current, host)) {
                    return Optional.of(new BlockReason(BlockReason.Type.DOMAIN, host, host));
                }
            }
            if (app != null && current.blockedApps().contains(app)) {
                return Optional.of(new BlockReason(BlockReason.Type.APP, app.getDisplayName()));
            }
        }
        if (!customShouldBlock) {
            return shouldBlock(current, srcIp, dstPort, app, domain);
        }
        RuleSnapshot previous = activeSnapshot.get();
        activeSnapshot.set(current);
        try {
            return shouldBlock(srcIp, dstPort, app, domain);
        } finally {
            if (previous == null) {
                activeSnapshot.remove();
            } else {
                activeSnapshot.set(previous);
            }
        }
    }

    public static void applyMatchedRuleMetadata(Connection conn, BlockReason reason) {
        if (conn == null || reason == null) return;
        String matchedHost = reason.getHost();
        if ((matchedHost == null || matchedHost.isEmpty())
                && reason.getType() == BlockReason.Type.DOMAIN) {
            matchedHost = reason.getDetail();
        }
        if (matchedHost != null && !matchedHost.isEmpty() && !matchedHost.equalsIgnoreCase(conn.getSni())) {
            if (conn.getAppType() != AppType.DNS) {
                AppType matchedApp = AppType.sniToAppType(matchedHost);
                conn.setAppType(matchedApp == AppType.HTTPS ? AppType.HTTP : matchedApp);
            }
            conn.setSni(matchedHost);
        }
    }

    // ========== Persistence ==========

    public boolean saveRules(String filename) {
        if (filename == null || filename.isBlank()) {
            return false;
        }
        RuleSnapshot current = snapshot;
        try (BufferedWriter writer = Files.newBufferedWriter(Path.of(filename), StandardCharsets.UTF_8)) {
            writer.write("[BLOCKED_IPS]\n");
            for (int ip : current.blockedIps()) {
                writer.write(IpUtils.ipToString(ip) + "\n");
            }

            writer.write("\n[BLOCKED_APPS]\n");
            for (AppType app : current.blockedApps()) {
                writer.write(app.getDisplayName() + "\n");
            }

            writer.write("\n[BLOCKED_DOMAINS]\n");
            for (String domain : current.blockedDomains()) {
                writer.write(domain + "\n");
            }
            for (String pattern : current.domainPatterns()) {
                writer.write(pattern + "\n");
            }

            writer.write("\n[BLOCKED_PORTS]\n");
            for (int port : current.blockedPorts()) {
                writer.write(port + "\n");
            }
            System.out.println("[RuleManager] Rules saved to: " + filename);
            return true;
        } catch (IOException | InvalidPathException e) {
            return false;
        }
    }

    boolean replaceConfiguredRules(String filename) {
        if (filename.isEmpty()) {
            synchronized (writeLock) {
                if (programmatic != null) snapshot = programmatic;
                programmatic = null;
            }
            return true;
        }
        return loadRules(filename, true);
    }

    public boolean loadRules(String filename) {
        return loadRules(filename, false);
    }

    private boolean loadRules(String filename, boolean replaceConfigured) {
        if (filename == null || filename.isBlank()) {
            System.err.println("[RuleManager] Rules file path is empty");
            return false;
        }
        Path path;
        try {
            path = Path.of(filename);
        } catch (InvalidPathException e) {
            System.err.println("[RuleManager] Invalid rules file path: " + filename);
            return false;
        }
        if (!Files.isRegularFile(path)) {
            System.err.println("[RuleManager] Rules file does not exist or is not a regular file: " + filename);
            return false;
        }

        List<Integer> loadedIps = new ArrayList<>();
        List<AppType> loadedApps = new ArrayList<>();
        List<String> loadedDomains = new ArrayList<>();
        List<Integer> loadedPorts = new ArrayList<>();

        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.UTF_8)) {
            String line;
            String currentSection = "";
            while ((line = reader.readLine()) != null) {
                String entry = line.trim();
                if (entry.isEmpty()) continue;

                if (entry.startsWith("[")
                        && !("[BLOCKED_DOMAINS]".equals(currentSection) && isBracketedIpv6Literal(entry))) {
                    if (!isKnownSection(entry)) {
                        System.err.println("[RuleManager] Unknown or malformed rules section: " + entry);
                        return false;
                    }
                    currentSection = entry;
                    continue;
                }

                switch (currentSection) {
                    case "[BLOCKED_IPS]" -> loadedIps.add(IpUtils.parseStrictIp(entry));
                    case "[BLOCKED_APPS]" -> loadedApps.add(AppType.fromString(entry).orElseThrow(
                            () -> new IllegalArgumentException("Unknown application in rules file: " + entry)));
                    case "[BLOCKED_DOMAINS]" -> {
                        if (!isValidDomainRule(entry)) {
                            throw new IllegalArgumentException("Malformed domain rule: " + entry);
                        }
                        loadedDomains.add(canonicalDomain(entry));
                    }
                    case "[BLOCKED_PORTS]" -> {
                        int port = Integer.parseInt(entry);
                        if (port < 0 || port > 65535) {
                            throw new IllegalArgumentException("Port out of range: " + entry);
                        }
                        loadedPorts.add(port);
                    }
                    default -> {
                        System.err.println("[RuleManager] Rule entry outside any section: " + entry);
                        return false;
                    }
                }
            }
        } catch (IOException | IllegalArgumentException e) {
            System.err.println("[RuleManager] Failed to load rules from " + filename + ": " + e.getMessage());
            return false;
        }

        UnaryOperator<RuleSnapshot> merge = current -> {
            Set<Integer> nextIps = new HashSet<>(current.blockedIps());
            nextIps.addAll(loadedIps);

            Set<AppType> nextApps = new HashSet<>(current.blockedApps());
            nextApps.addAll(loadedApps);

            Set<String> nextDomains = new HashSet<>(current.blockedDomains());
            List<String> nextPatterns = new ArrayList<>(current.domainPatterns());
            for (String domain : loadedDomains) {
                if (domain.contains("*")) {
                    if (!nextPatterns.contains(domain)) {
                        nextPatterns.add(domain);
                    }
                } else {
                    nextDomains.add(domain);
                }
            }

            Set<Integer> nextPorts = new HashSet<>(current.blockedPorts());
            for (int port : loadedPorts) {
                nextPorts.add(port & 0xFFFF);
            }

            return new RuleSnapshot(
                    Set.copyOf(nextIps),
                    Set.copyOf(nextApps),
                    Set.copyOf(nextDomains),
                    List.copyOf(nextPatterns),
                    Set.copyOf(nextPorts)
            );
        };
        if (replaceConfigured) {
            synchronized (writeLock) {
                RuleSnapshot base = programmatic == null ? snapshot : programmatic;
                snapshot = merge.apply(base);
                programmatic = base;
            }
        } else {
            updateRules(merge);
        }

        System.out.println("[RuleManager] Rules loaded from: " + filename);
        return true;
    }

    private static boolean isKnownSection(String line) {
        return "[BLOCKED_IPS]".equals(line)
                || "[BLOCKED_APPS]".equals(line)
                || "[BLOCKED_DOMAINS]".equals(line)
                || "[BLOCKED_PORTS]".equals(line);
    }

    public static boolean isValidDomainRule(String domain) {
        if (domain == null || domain.isEmpty() || ".".equals(domain) || "-".equals(domain)) {
            return false;
        }
        for (int i = 0; i < domain.length(); i++) {
            char c = domain.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                return false;
            }
        }
        if (domain.indexOf('*') >= 0) {
            return domain.startsWith("*.") && domain.length() > 2
                    && domain.indexOf('*', 2) < 0
                    && HttpHostExtractor.isValidDnsHostname(domain.substring(2), false);
        }
        if (domain.indexOf('[') >= 0) {
            return isBracketedIpv6Literal(domain);
        }
        if (domain.indexOf(']') >= 0) {
            return isIpv6LiteralSuffix(domain);
        }
        return true;
    }

    private static boolean isBracketedIpv6Literal(String value) {
        return value.length() >= 4 && value.charAt(0) == '[' && value.charAt(value.length() - 1) == ']'
                && HttpHostExtractor.isValidIpv6(value.substring(1, value.length() - 1));
    }

    private static boolean isIpv6LiteralSuffix(String value) {
        if (value.length() < 3 || value.indexOf(']') != value.length() - 1) {
            return false;
        }
        String prefix = value.substring(0, value.length() - 1);
        if (!prefix.contains(":") || prefix.contains(":::")) {
            return false;
        }
        for (int i = 0; i < prefix.length(); i++) {
            char c = prefix.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.') {
                return false;
            }
        }
        return true;
    }

    public void clearAll() {
        synchronized (writeLock) {
            snapshot = RuleSnapshot.EMPTY;
            programmatic = null;
        }
        System.out.println("[RuleManager] All rules cleared");
    }

    public RuleStats getStats() {
        RuleSnapshot current = snapshot;
        return new RuleStats(
                current.blockedIps().size(),
                current.blockedApps().size(),
                current.blockedDomains().size() + current.domainPatterns().size(),
                current.blockedPorts().size()
        );
    }
}
