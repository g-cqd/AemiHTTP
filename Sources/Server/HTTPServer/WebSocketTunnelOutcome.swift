//
//  WebSocketTunnelOutcome.swift
//  HTTPServer
//
//  ADR 0020: outcome returned when opening an upstream WebSocket byte tunnel.
//

/// Outcome of ``WebSocketTunnelResponder/openWebSocketTunnel(for:context:isExtendedConnect:)``.
public enum WebSocketTunnelOutcome: Sendable {
    /// Upstream accepted the WebSocket upgrade and opened a raw byte tunnel.
    case opened(WebSocketTunnelSession)
    /// Upstream rejected the upgrade or a proxy error occurred; forward this response downstream.
    case rejected(ServerResponse)
}
