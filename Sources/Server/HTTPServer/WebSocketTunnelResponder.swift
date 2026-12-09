//
//  WebSocketTunnelResponder.swift
//  HTTPServer
//
//  ADR 0020: optional capability of an ``HTTPResponder`` (such as ``ReverseProxyResponder`` or
//  ``StaticOrProxyResponder``) that byte-tunnels WebSocket upgrades — both HTTP/1.1
//  `Upgrade: websocket` (RFC 6455 §4) and HTTP/2 Extended CONNECT `:protocol: websocket`
//  (RFC 8441) — directly to an upstream without terminating WebSocket framing locally.
//

public import HTTPCore

/// Optional capability for responders that proxy WebSocket upgrades as raw byte tunnels.
public protocol WebSocketTunnelResponder: HTTPResponder {
    /// Whether this responder can accept WebSocket tunnels (`true` advertises
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` on HTTP/2 per RFC 8441 §3).
    var supportsWebSocketTunneling: Bool { get }

    /// Opens an upstream WebSocket tunnel for `request`.
    ///
    /// - Parameters:
    ///   - request: The incoming HTTP/1.1 `Upgrade: websocket` or HTTP/2 Extended CONNECT request.
    ///   - context: Connection metadata for forwarding headers and loop checks.
    ///   - isExtendedConnect: `true` for HTTP/2 RFC 8441 `:protocol: websocket` (where the proxy
    ///     synthesizes an HTTP/1.1 `Sec-WebSocket-Key` upstream and returns a `200 OK` response).
    /// - Returns: `.opened(session)` on upstream upgrade, or `.rejected(response)` on failure.
    func openWebSocketTunnel(
        for request: HTTPRequest,
        context: RequestContext,
        isExtendedConnect: Bool
    ) async -> WebSocketTunnelOutcome
}
