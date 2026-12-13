package com.packetanalyzer.dpi;

/** Shared worker entry point. Packet forwarding always uses the original job. */
public final class ProtocolInspector {
    public enum Evidence { NONE, HTTP_HOST, TLS_SNI }

    private ProtocolInspector() {}

    public static Evidence inspect(PacketJob packet, Connection flow, ConnectionTracker tracker) {
        if (flow.getAction() == PacketAction.DROP) return Evidence.NONE;
        FiveTuple packetTuple = packet.getTuple();
        if (packetTuple.getProtocol() == 6 && packetTuple.getDstPort() == 80) {
            if (!flow.isHttpDirectionAllowed(packetTuple)) {
                return Evidence.NONE;
            }
            return HttpHostExtractor.inspect(packet, flow, tracker) ? Evidence.HTTP_HOST : Evidence.NONE;
        }
        PacketJob view = tracker.inspectionPayload(packet);
        FiveTuple tuple = view.getTuple();
        if (tuple.getDstPort() == 53 || tuple.getSrcPort() == 53) {
            DnsExtractor.inspect(view, flow, tracker);
        } else if (tuple.getProtocol() == 6 && !flow.classified()) {
            if (tuple.getDstPort() == 443 || view.getPayloadLength() >= 50) {
                SniExtractor.SniResult sni = SniExtractor.inspect(
                        view.getData(), view.getPayloadOffset(), view.getPayloadLength());
                if (sni.status() == SniExtractor.SniStatus.VALID) {
                    String name = sni.hostname().orElseThrow();
                    tracker.classifyConnection(flow, AppType.sniToAppType(name), name);
                    return Evidence.TLS_SNI;
                }
                if (tuple.getDstPort() == 443) flow.setAppType(AppType.HTTPS);
            }
        }
        return Evidence.NONE;
    }
}
