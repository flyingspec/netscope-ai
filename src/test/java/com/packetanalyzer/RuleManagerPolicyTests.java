package com.packetanalyzer;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.RuleManager;
import com.packetanalyzer.dpi.RuleManager.BlockReason;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static com.packetanalyzer.PacketAnalyzerTestSuite.check;

final class RuleManagerPolicyTests {
    static void hyphenatedDomains() throws Exception {
        check(!RuleManager.isValidDomainRule("-"), "Reject a lone hyphen domain rule");
        RuleManager rules = new RuleManager();
        rules.blockDomain("existing.test");
        boolean rejected = false;
        try {
            rules.blockDomain("-");
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        check(rejected, "Direct insertion rejects a lone hyphen");
        check(rules.getBlockedDomains().equals(List.of("existing.test"))
                        && !rules.isDomainBlocked("keep-domain.test"),
                "Rejected insertion preserves the existing policy");

        Path file = Files.createTempFile("hyphen-domain-rules-", ".rules");
        try {
            Files.writeString(file, "[BLOCKED_IPS]\n192.0.2.7\n[BLOCKED_DOMAINS]\nnew.test\n-\n");
            RuleManager.RuleStats before = rules.getStats();
            check(!rules.loadRules(file.toString()), "Reject a rules file containing a lone hyphen");
            check(rules.getStats().equals(before) && rules.getBlockedDomains().equals(List.of("existing.test")),
                    "Rejected file publishes no prefix and preserves existing rules");

            for (String rule : List.of("sub-domain.test", "*.sub-domain.test", "my-ads", "-cdn")) {
                check(RuleManager.isValidDomainRule(rule), "Accept hyphenated rule " + rule);
            }
            Files.writeString(file, "[BLOCKED_DOMAINS]\n-cdn\n");
            check(rules.loadRules(file.toString()) && rules.isDomainBlocked("edge-cdn.test"),
                    "Load and match a valid dash-leading substring");
        } finally {
            Files.deleteIfExists(file);
        }

        rules.blockDomain("sub-domain.test.");
        rules.blockDomain("my-ads");
        check(rules.isDomainBlocked("Sub-Domain.TEST."), "Rooted hyphenated hostname still matches");
        check(rules.isDomainBlocked("prefix-my-ads.test"), "Ordinary hyphenated substring still matches");
        RuleManager wildcard = new RuleManager();
        wildcard.blockDomain("*.sub-domain.test");
        check(wildcard.isDomainBlocked("sub-domain.test"), "Hyphenated wildcard matches the apex");
        check(wildcard.isDomainBlocked("www.sub-domain.test"), "Hyphenated wildcard matches subdomains");
        check(!wildcard.isDomainBlocked("other-sub-domain.test"), "Wildcard requires a label boundary");
    }

    static void domains() throws Exception {
        hyphenatedDomains();
        check(!RuleManager.isValidDomainRule("."), "Reject a root-only domain rule");
        RuleManager rules = new RuleManager();
        rules.blockDomain("Blocked.TEST.");
        boolean rejectedRoot = false;
        try {
            rules.blockDomain(".");
        } catch (IllegalArgumentException expected) {
            rejectedRoot = true;
        }
        check(rejectedRoot, "Direct insertion rejects a root-only rule");
        check(rules.getBlockedDomains().equals(List.of("blocked.test"))
                        && !rules.isDomainBlocked("allowed.test"),
                "Rejected insertion preserves policy for unrelated domains");
        check(rules.isDomainBlocked("blocked.test"), "Rooted rule matches unrooted name");
        check(rules.isDomainBlocked("Sub.BLOCKED.test."), "Rooted rule matches rooted subdomain");
        check(rules.isDomainBlocked("sub.blocked.test.."), "Plain rule still matches a literal substring");
        rules.blockDomain("BLOCKED.TEST");
        check(rules.getBlockedDomains().equals(List.of("blocked.test")), "Equivalent rules share one entry");
        rules.unblockDomain("bLocked.Test");
        check(!rules.isDomainBlocked("sub.blocked.test"), "Equivalent spelling removes rooted rule");

        Path file = Files.createTempFile("domain-rules-", ".rules");
        try {
            Files.writeString(file, "[BLOCKED_DOMAINS]\nBlocked.TeSt.\n*.Wild.Test\n");
            check(rules.loadRules(file.toString()), "Load mixed-case rooted and wildcard rules");
            check(rules.isDomainBlocked("sub.BLOCKED.test"), "Loaded rooted rule matches subdomain");
            check(rules.isDomainBlocked("WILD.test."), "Wildcard matches rooted apex");
            check(!rules.isDomainBlocked("sub.wild.test.."), "Double root dot does not match wildcard suffix");
            check(rules.saveRules(file.toString()), "Save canonical rules");
            check(Files.readAllLines(file).containsAll(List.of("blocked.test", "*.wild.test")),
                    "Saved file contains canonical spellings");
            RuleManager reloaded = new RuleManager();
            check(reloaded.loadRules(file.toString()), "Reload saved rules");
            check(reloaded.isDomainBlocked("Sub.Blocked.Test."), "Reloaded rule matches rooted subdomain");
            reloaded.unblockDomain("BLOCKED.test.");
            reloaded.unblockDomain("*.WILD.TEST");
            check(reloaded.getBlockedDomains().isEmpty(), "Remove reloaded rules by equivalent spellings");
        } finally {
            Files.deleteIfExists(file);
        }
    }

    static void snapshots() {
        RuntimeException failure = new IllegalStateException("nested decision");
        RuleManager inner = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int ip, int port, AppType app, String domain) {
                if ("throw".equals(domain)) {
                    unblockPort(port);
                    throw failure;
                }
                return super.shouldBlock(ip, port, app, domain);
            }
        };
        RuleManager outer = new RuleManager() {
            @Override
            public Optional<BlockReason> shouldBlock(int ip, int port, AppType app, String domain) {
                if ("outer".equals(domain)) {
                    unblockPort(port);
                    check(inner.isPortBlocked(443), "Nested manager reads its own policy");
                    check(inner.shouldBlockPacket(ip, 443, app, "", List.of()).isPresent(),
                            "Nested packet uses inner policy");
                    try {
                        inner.shouldBlockPacket(ip, 443, app, "throw", List.of());
                        throw new AssertionError("Nested exception must propagate");
                    } catch (RuntimeException expected) {
                        check(expected == failure, "Nested exception identity");
                    }
                    check(!inner.isPortBlocked(443), "Inner snapshot released after exception");
                    check(shouldBlockPacket(ip, port, app, "", List.of()).isPresent(),
                            "Nested call on same manager retains original snapshot");
                }
                return super.shouldBlock(ip, port, app, domain);
            }
        };
        inner.blockPort(443);
        outer.blockPort(80);
        check(outer.shouldBlockPacket(0, 80, null, "outer", List.of()).isPresent(),
                "Outer snapshot restored after nested return and exception");
        check(!outer.isPortBlocked(80), "Outer snapshot released after return");
    }

    static void ports() {
        RuleManager rules = new RuleManager();
        for (int port : List.of(0, 80, 65535)) {
            rules.blockPort(port);
            check(rules.isPortBlocked(port), "Standalone valid port " + port);
            BlockReason match = rules.shouldBlock(0, port, null, null).orElseThrow();
            check(match.getType() == BlockReason.Type.PORT && match.getDetail().equals(Integer.toString(port)),
                    "Combined valid port " + port);
        }
        for (int port : List.of(-1, 65536, 65616, Integer.MIN_VALUE, Integer.MAX_VALUE)) {
            check(!rules.isPortBlocked(port), "Standalone invalid port " + port);
            check(rules.shouldBlock(0, port, null, null).isEmpty(), "Combined invalid port " + port);
            check(rules.shouldBlockPacket(0, port, null, null, List.of()).isEmpty(),
                    "Packet decision with invalid port " + port);
        }
        rules.blockIP(42);
        check(rules.shouldBlock(42, -1, null, null).orElseThrow().getType() == BlockReason.Type.IP,
                "Invalid port leaves other policy categories active");
    }
}
