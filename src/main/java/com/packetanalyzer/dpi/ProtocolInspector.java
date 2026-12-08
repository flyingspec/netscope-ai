package com.packetanalyzer.dpi;

import java.util.Optional;

/** Shared worker entry point. Packet forwarding always uses the original job. */
public final class ProtocolInspector {
    public enum Evidence { NONE, HTTP_HOST, TLS_SNI }

    private ProtocolInspector() {}

    public static Evidence inspect(PacketJob packet, Connection flow, ConnectionTracker tracker) {
        if (flow.getAction() == PacketAction.DROP) return Evidence.NONE;
        PacketJob view = tracker.inspectionPayload(packet);
        FiveTuple tuple = view.getTuple();
        if (tuple.getDstPort() == 53 || tuple.getSrcPort() == 53) {
            DnsExtractor.inspect(view, flow, tracker);
        } else if (tuple.getProtocol() == 6 && tuple.getDstPort() == 80) {
            if (HttpHostExtractor.inspect(view, flow, tracker)) return Evidence.HTTP_HOST;
        } else if (tuple.getProtocol() == 6 && !flow.classified()) {
            if (tuple.getDstPort() == 443 || view.getPayloadLength() >= 50) {
                Optional<String> name = SniExtractor.extract(view.getData(), view.getPayloadOffset(), view.getPayloadLength());
                if (name.isPresent()) {
                    tracker.classifyConnection(flow, AppType.sniToAppType(name.get()), name.get());
                    return Evidence.TLS_SNI;
                }
                if (tuple.getDstPort() == 443) flow.setAppType(AppType.HTTPS);
            }
        }
        return Evidence.NONE;
    }
}
