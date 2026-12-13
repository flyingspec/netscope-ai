package com.packetanalyzer.dpi;

import java.util.Locale;
import java.util.Optional;

/**
 * Supported application classifications detected via protocol or SNI/Host inspection.
 */
public enum AppType {
    UNKNOWN("Unknown"),
    HTTP("HTTP"),
    HTTPS("HTTPS"),
    DNS("DNS"),
    TLS("TLS"),
    QUIC("QUIC"),
    GOOGLE("Google"),
    FACEBOOK("Facebook"),
    YOUTUBE("YouTube"),
    TWITTER("Twitter/X"),
    INSTAGRAM("Instagram"),
    NETFLIX("Netflix"),
    AMAZON("Amazon"),
    MICROSOFT("Microsoft"),
    APPLE("Apple"),
    WHATSAPP("WhatsApp"),
    TELEGRAM("Telegram"),
    TIKTOK("TikTok"),
    SPOTIFY("Spotify"),
    ZOOM("Zoom"),
    DISCORD("Discord"),
    GITHUB("GitHub"),
    CLOUDFLARE("Cloudflare");

    private final String displayName;

    AppType(String displayName) {
        this.displayName = displayName;
    }

    public String getDisplayName() {
        return displayName;
    }

    @Override
    public String toString() {
        return displayName;
    }

    /**
     * Parses an application name (matching either enum name or display name).
     */
    public static Optional<AppType> fromString(String name) {
        if (name == null || name.isEmpty()) {
            return Optional.empty();
        }
        for (AppType type : values()) {
            if (type.displayName.equalsIgnoreCase(name) || type.name().equalsIgnoreCase(name)) {
                return Optional.of(type);
            }
        }
        return Optional.empty();
    }

    private static boolean matchesHostSuffix(String lowerHost, String domain) {
        return lowerHost.equals(domain) || lowerHost.endsWith("." + domain);
    }

    /**
     * Maps an SNI or HTTP Host string to a known {@link AppType}.
     */
    public static AppType sniToAppType(String sni) {
        if (sni == null || sni.isEmpty()) {
            return UNKNOWN;
        }
        String lower = HttpHostExtractor.normalizeFqdn(sni).toLowerCase(Locale.ROOT);

        if (lower.contains("youtube") || lower.contains("ytimg")
                || lower.contains("youtu.be") || lower.contains("yt3.ggpht")) {
            return YOUTUBE;
        }
        if (lower.contains("google") || lower.contains("gstatic")
                || lower.contains("googleapis") || lower.contains("ggpht")
                || lower.contains("gvt1")) {
            return GOOGLE;
        }
        if (lower.contains("facebook") || lower.contains("fbcdn")
                || matchesHostSuffix(lower, "fb.com") || lower.contains("fbsbx")
                || matchesHostSuffix(lower, "meta.com")) {
            return FACEBOOK;
        }
        if (lower.contains("instagram") || lower.contains("cdninstagram")) {
            return INSTAGRAM;
        }
        if (lower.contains("whatsapp") || matchesHostSuffix(lower, "wa.me")) {
            return WHATSAPP;
        }
        if (lower.contains("twitter") || lower.contains("twimg")
                || matchesHostSuffix(lower, "x.com") || matchesHostSuffix(lower, "t.co")) {
            return TWITTER;
        }
        if (lower.contains("netflix") || lower.contains("nflxvideo")
                || lower.contains("nflximg")) {
            return NETFLIX;
        }
        if (lower.contains("amazon") || lower.contains("amazonaws")
                || lower.contains("cloudfront") || lower.contains("aws")) {
            return AMAZON;
        }
        if (lower.contains("microsoft") || matchesHostSuffix(lower, "msn.com")
                || lower.contains("office") || lower.contains("azure")
                || matchesHostSuffix(lower, "live.com") || lower.contains("outlook")
                || lower.contains("bing")) {
            return MICROSOFT;
        }
        if (lower.contains("apple") || lower.contains("icloud")
                || lower.contains("mzstatic") || lower.contains("itunes")) {
            return APPLE;
        }
        if (lower.contains("telegram") || matchesHostSuffix(lower, "t.me")) {
            return TELEGRAM;
        }
        if (lower.contains("tiktok") || lower.contains("tiktokcdn")
                || lower.contains("musical.ly") || lower.contains("bytedance")) {
            return TIKTOK;
        }
        if (lower.contains("spotify") || lower.contains("scdn.co")) {
            return SPOTIFY;
        }
        if (lower.contains("zoom")) {
            return ZOOM;
        }
        if (lower.contains("discord") || lower.contains("discordapp")) {
            return DISCORD;
        }
        if (lower.contains("github") || lower.contains("githubusercontent")) {
            return GITHUB;
        }
        if (lower.contains("cloudflare") || lower.contains("cf-")) {
            return CLOUDFLARE;
        }

        return HTTPS;
    }
}
