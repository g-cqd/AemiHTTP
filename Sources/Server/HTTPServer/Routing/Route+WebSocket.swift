//
//  Route+WebSocket.swift
//  HTTPServer
//
//  RFC 6455 §4 / RFC 8441 / RFC 9220 — declaring a WebSocket endpoint as a route. A `.webSocket` route
//  is matched as a `GET` (the HTTP/1.1 upgrade is a GET; the HTTP/2 + HTTP/3 Extended CONNECT is resolved
//  per path), so it shares the router table with ordinary routes. The server drives the live connection
//  outside `respond` once it decides to upgrade; a *non-upgrade* `GET` to a WebSocket path falls through
//  to the route's handler, which answers `426 Upgrade Required` (RFC 9110 §15.5.22).
//

public import HTTPCore
public import WebSocket

extension Route {
    /// A WebSocket route at `pattern` (RFC 6455), driven by `handler` once the connection upgrades.
    ///
    /// Declared as a `GET` so it shares the router table with ordinary routes; the server resolves it per
    /// path and, on a real upgrade (HTTP/1.1 `Upgrade: websocket`, or an HTTP/2 / HTTP/3 Extended CONNECT,
    /// RFC 8441 / RFC 9220), hands the connection to `handler`. A *non-upgrade* `GET` to this path gets
    /// `426 Upgrade Required` (RFC 9110 §15.5.22).
    public static func webSocket(_ pattern: String, handler: any WebSocketHandler) -> Self {
        Self(
            .get,
            Self.parse(pattern),
            handler: { _, _, _ in Self.upgradeRequired() },
            middleware: [],
            webSocketHandler: handler
        )
    }

    /// A WebSocket route at `pattern` built from closures — a convenience over ``webSocket(_:handler:)``
    /// and ``webSocket(_:hub:topic:handler:)`` wrapping a ``ClosureWebSocketHandler`` (RFC 6455).
    ///
    /// Pass `hub` and `topic` to bind the route to a broadcast ``WebSocketHub``; omit them for a
    /// standalone connection. Defaults match ``ClosureWebSocketHandler``: every upgrade is accepted,
    /// and the secure origin policy admits only no-`Origin` clients (override `isOriginAllowed` for
    /// trusted browser origins, RFC 6455 §10.2).
    public static func webSocket(  // swiftlint:disable:this function_parameter_count
        _ pattern: String,
        hub: WebSocketHub? = nil,
        topic: String? = nil,
        shouldUpgrade: @escaping ClosureWebSocketHandler.UpgradePredicate = { _ in true },
        isOriginAllowed: @escaping ClosureWebSocketHandler.OriginPredicate = { $0 == nil },
        onOpen: ClosureWebSocketHandler.OpenHandler? = nil,
        onClose: ClosureWebSocketHandler.CloseHandler? = nil,
        handle: @escaping ClosureWebSocketHandler.EventHandler
    ) -> Self {
        let handler = ClosureWebSocketHandler(
            shouldUpgrade: shouldUpgrade,
            isOriginAllowed: isOriginAllowed,
            onOpen: onOpen,
            onClose: onClose,
            handle: handle
        )
        if let hub, let topic {
            return webSocket(pattern, hub: hub, topic: topic, handler: handler)
        }
        return webSocket(pattern, handler: handler)
    }

    /// A WebSocket route at `pattern` bound to a broadcast `hub` (Phase 2.7).
    ///
    /// The server registers each connection with the hub and auto-subscribes it to `topic`, so a message
    /// the handler publishes to that topic (`hub.publish(…, to: topic)`) reaches every connection on
    /// it. Declared as a `GET`, like ``webSocket(_:handler:)``; hub fan-out runs on the HTTP/1.1 path.
    public static func webSocket(
        _ pattern: String, hub: WebSocketHub, topic: String, handler: any WebSocketHandler
    ) -> Self {
        Self(
            .get,
            Self.parse(pattern),
            handler: { _, _, _ in Self.upgradeRequired() },
            middleware: [],
            webSocketHandler: handler,
            webSocketHub: hub,
            webSocketTopic: topic
        )
    }

    /// The `426 Upgrade Required` a *non-upgrade* request to a WebSocket path receives (RFC 9110
    /// §15.5.22): a 426 must advertise the required protocol via `Upgrade`, so a conforming client retries
    /// the request as a WebSocket handshake (RFC 9110 §7.8).
    static func upgradeRequired() -> ServerResponse {
        var head = HTTPResponse(status: .upgradeRequired)
        _ = head.headerFields.setValue("websocket", for: .upgrade)
        _ = head.headerFields.setValue("Upgrade", for: .connection)
        return ServerResponse(head)
    }
}
