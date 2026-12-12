//
//  ClosureWebSocketHandler.swift
//  WebSocket
//
//  The application seam the server drives once a connection has upgraded (RFC 6455 §4): given a
//  connection event, the handler returns the frames to send back. Returning actions (rather than
//  mutating the connection) keeps the handler free of the engine's exclusive-access requirements and
//  trivially testable.
//

public import HTTPCore

/// A ``WebSocketHandler`` backed by closures.
public struct ClosureWebSocketHandler: WebSocketHandler {
    /// Predicate deciding whether a sanitized HTTP request may upgrade to WebSocket.
    public typealias UpgradePredicate = @Sendable (SanitizedRequest) -> Bool
    /// Predicate deciding whether a browser `Origin` header is permitted (RFC 6455 §10.2).
    public typealias OriginPredicate = @Sendable (String?) -> Bool
    /// Lifecycle hook invoked once the upgrade completes.
    public typealias OpenHandler = @Sendable () async -> [WebSocketAction]
    /// Lifecycle hook invoked once when the connection closes.
    public typealias CloseHandler = @Sendable () async -> Void
    /// Per-event callback returning frames to emit.
    public typealias EventHandler = @Sendable (WebSocketConnection.Event) async -> [WebSocketAction]

    private let upgrade: UpgradePredicate
    private let originAllowed: OriginPredicate
    private let openHandler: OpenHandler?
    private let closeHandler: CloseHandler?
    private let onEvent: EventHandler

    /// Creates a handler from an optional upgrade predicate, an optional `Origin` allowlist predicate
    /// (defaults to the secure ``WebSocketHandler`` policy — admit only a no-`Origin` non-browser
    /// client; override to allowlist trusted browser origins, RFC 6455 §10.2), optional `onOpen`/`onClose`
    /// lifecycle hooks, and an event handler.
    ///
    /// The upgrade predicate is handed a ``SanitizedRequest``: it is an authorization decision, so the
    /// fields it reads must be ones a client could not have supplied (audit R5-SEC1).
    public init(
        shouldUpgrade: @escaping UpgradePredicate = { _ in true },
        isOriginAllowed: @escaping OriginPredicate = { $0 == nil },
        onOpen: OpenHandler? = nil,
        onClose: CloseHandler? = nil,
        handle: @escaping EventHandler
    ) {
        self.upgrade = shouldUpgrade
        self.originAllowed = isOriginAllowed
        self.openHandler = onOpen
        self.closeHandler = onClose
        self.onEvent = handle
    }

    /// Asks the upgrade predicate.
    public func shouldUpgrade(_ request: SanitizedRequest) -> Bool { upgrade(request) }

    /// Asks the origin-allowlist predicate.
    public func isOriginAllowed(_ origin: String?) -> Bool { originAllowed(origin) }

    /// Invokes the open lifecycle closure once the upgrade completes.
    public func onOpen() async -> [WebSocketAction] {
        guard let openHandler else {
            return []
        }
        return await openHandler()
    }

    /// Invokes the close lifecycle closure when the connection terminates.
    public func onClose() async {
        await closeHandler?()
    }

    /// Invokes the event closure.
    public func handle(_ event: WebSocketConnection.Event) async -> [WebSocketAction] {
        await onEvent(event)
    }
}
