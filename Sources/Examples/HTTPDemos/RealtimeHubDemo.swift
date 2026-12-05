//
//  RealtimeHubDemo.swift
//  HTTPDemos
//
//  Demo 2 — Real-time WebSocket + Server-Sent Events broadcast hub:
//  - `GET /ws` upgrades to a sharded `WebSocketHub` room (origin-allowlisted per RFC 6455 §10.2)
//    whose text messages fan out to both WebSocket peers AND SSE subscribers.
//  - `GET /events` streams WHATWG HTML §9.2 Server-Sent Events with bounded replay via `Last-Event-ID`.
//  - `POST /publish` accepts a bounded plain/JSON message (16 KiB max) and fans out to both WebSocket
//    and SSE listeners simultaneously.
//

internal import HTTPCore
public import HTTPServer
internal import WebSocket

/// Real-time WebSocket + SSE broadcast hub demo.
public struct RealtimeHubDemo: Sendable {
    /// Allowed browser `Origin` values (empty permits only non-browser clients with no `Origin`).
    public let allowedOrigins: Set<String>
    /// Sharded WebSocket publish/subscribe hub (RFC 6455).
    public let webSocketHub: WebSocketHub
    /// Bounded SSE broadcaster with `Last-Event-ID` replay (WHATWG HTML §9.2).
    public let sseChannel: SSEBroadcastChannel
    /// Composed root responder ready to pass into `HTTPServer`.
    public let responder: any HTTPResponder

    /// Topic name used by the demo's `/ws` room.
    public static let defaultTopic = "broadcast"

    /// Builds the real-time WebSocket + SSE hub responder.
    public init(
        allowedOrigins: Set<String> = [],
        maxMessageBytes: Int = 16 * 1_024,
        maxSSESubscribers: Int = 4_096
    ) {
        let hub = WebSocketHub()
        let sse = SSEBroadcastChannel(maxSubscribers: maxSSESubscribers)
        self.allowedOrigins = allowedOrigins
        self.webSocketHub = hub
        self.sseChannel = sse

        let originCheck: @Sendable (String?) -> Bool = { origin in
            guard let origin else {
                return true
            }
            return allowedOrigins.contains(origin)
        }
        let bodyCap = BodyLimitMiddleware(maxBytes: maxMessageBytes)

        let router = Router {
            Route.get("/healthz") { _, _, _ in .text("ok\n") }
            Route.webSocket(
                "/ws",
                hub: hub,
                topic: Self.defaultTopic,
                isOriginAllowed: originCheck
            ) { event in
                Self.handleWebSocketEvent(event, maxBytes: maxMessageBytes, hub: hub, sse: sse)
            }
            Route.get("/events") { request, _, _ in
                Self.handleEvents(request, sse: sse)
            }
            RouteGroup("/publish", middleware: [bodyCap]) {
                Route.post("") { _, body, _ in
                    await Self.handlePublish(body, hub: hub, sse: sse)
                }
            }
        }

        self.responder =
            router
            .layered(with: SecurityHeadersMiddleware())
            .layered(with: ServerHeaderMiddleware("ah-demo-realtime/1.0"))
            .layered(with: RequestIDMiddleware(trustInbound: true))
    }

    private static func handleWebSocketEvent(
        _ event: WebSocketConnection.Event,
        maxBytes: Int,
        hub: WebSocketHub,
        sse: SSEBroadcastChannel
    ) -> [WebSocketAction] {
        guard case .message(let opcode, let payload) = event else {
            return []
        }
        guard payload.count <= maxBytes else {
            return [.close(.messageTooBig, reason: "Message exceeds limit")]
        }
        switch opcode {
            case .text:
                let text = String(decoding: payload, as: Unicode.UTF8.self)
                hub.publish(.text(text), to: defaultTopic)
                sse.publish(event: "ws", data: text)
            case .binary:
                hub.publish(.binary(payload), to: defaultTopic)
            default:
                break
        }
        return []
    }

    private static func handleEvents(
        _ request: HTTPRequest, sse: SSEBroadcastChannel
    ) -> ServerResponse {
        let lastID = request.headerFields[HTTPFieldName("last-event-id") ?? .etag]
        guard let stream = sse.subscribe(lastEventID: lastID) else {
            return .problem(status: .serviceUnavailable, detail: "SSE subscriber ceiling reached")
        }
        return SSEEvent.response(from: stream)
    }

    private static func handlePublish(
        _ body: RequestBody,
        hub: WebSocketHub,
        sse: SSEBroadcastChannel
    ) async -> ServerResponse {
        let bytes = await body.collect()
        guard !bytes.isEmpty else {
            return .problem(status: .badRequest, detail: "Message body must not be empty")
        }
        let text = String(decoding: bytes, as: Unicode.UTF8.self)
        hub.publish(.text(text), to: defaultTopic)
        let event = sse.publish(event: "broadcast", data: text)
        return .json(Array("{\"id\":\"\(event.id ?? "0")\",\"delivered\":true}".utf8))
    }
}
