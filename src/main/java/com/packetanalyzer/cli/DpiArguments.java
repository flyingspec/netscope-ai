package com.packetanalyzer.cli;

import com.packetanalyzer.dpi.AppType;
import com.packetanalyzer.dpi.DpiEngine;
import com.packetanalyzer.dpi.RuleManager;
import java.util.ArrayList;
import java.util.List;

/** Shared CLI configuration and exit conventions for the two offline engines. */
final class DpiArguments {
    final DpiEngine.Config config = new DpiEngine.Config();
    private final List<String> ips = new ArrayList<>();
    private final List<AppType> apps = new ArrayList<>();
    private final List<String> domains = new ArrayList<>();
    private String rules;

    static boolean help(String[] args) {
        return List.of(args).contains("--help") || List.of(args).contains("-h");
    }

    static DpiArguments parse(String[] args) {
        if (args.length < 2) {
            throw new IllegalArgumentException("Input and output capture paths are required");
        }
        DpiArguments options = new DpiArguments();
        for (int i = 2; i < args.length; i++) {
            String key = args[i];
            if ("--verbose".equals(key)) {
                options.config.setVerbose(true);
                continue;
            }
            if (++i == args.length || args[i].startsWith("--") || args[i].isBlank()) {
                throw new IllegalArgumentException("Missing value or unsupported option: " + key);
            }
            String value = args[i];
            switch (key) {
                case "--lbs" -> options.config.setNumLoadBalancers(positiveCount(value));
                case "--queue-size" -> options.config.setQueueSize(positiveCount(value));
                case "--flow-limit" -> options.config.setFlowLimit(positiveCount(value));
                case "--fps" -> options.config.setFpsPerLb(positiveCount(value));
                case "--block-ip" -> {
                    String[] octets = value.split("\\.", -1);
                    if (octets.length != 4) throw new IllegalArgumentException("Invalid IPv4 address: " + value);
                    for (String octet : octets) {
                        if (!octet.matches("[0-9]{1,3}") || Integer.parseInt(octet) > 255) {
                            throw new IllegalArgumentException("Invalid IPv4 address: " + value);
                        }
                    }
                    options.ips.add(value);
                }
                case "--block-app" -> options.apps.add(AppType.fromString(value).orElseThrow(
                        () -> new IllegalArgumentException("Unknown application: " + value)));
                case "--block-domain" -> options.domains.add(value);
                case "--rules" -> options.rules = value;
                default -> throw new IllegalArgumentException("Unknown option: " + key);
            }
        }
        if ((long) options.config.getNumLoadBalancers() * options.config.getFpsPerLb() > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("Worker count exceeds integer range");
        }
        return options;
    }

    private static int positiveCount(String value) {
        int count = Integer.parseInt(value);
        if (count <= 0) throw new IllegalArgumentException("Worker count must be positive");
        return count;
    }

    boolean applyRules(RuleManager manager) {
        if (rules != null && !manager.loadRules(rules)) return false;
        ips.forEach(manager::blockIP);
        apps.forEach(manager::blockApp);
        domains.forEach(manager::blockDomain);
        return true;
    }
}
