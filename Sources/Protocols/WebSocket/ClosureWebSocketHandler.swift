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
    private let upgrade: @Sendable (SanitizedRequest) -> Bool
    private let originAllowed: @Sendable (String?) -> Bool
    private let openHandler: (@Sendable () async -> [WebSocketAction])?
    private let closeHandler: (@Sendable () async -> Void)?
    private let onEvent: @Sendable (WebSocketConnection.Event) async -> [WebSocketAction]

    /// Creates a handler from an optional upgrade predicate, an optional `Origin` allowlist predicate
    /// (defaults to the secure ``WebSocketHandler`` policy — admit only a no-`Origin` non-browser
    /// client; override to allowlist trusted browser origins, RFC 6455 §10.2), optional `onOpen`/`onClose`
    /// lifecycle hooks, and an event handler.
    ///
    /// The upgrade predicate is handed a ``SanitizedRequest``: it is an authorization decision, so the
    /// fields it reads must be ones a client could not have supplied (audit R5-SEC1).
    public init(
        shouldUpgrade: @escaping @Sendable (SanitizedRequest) -> Bool = { _ in true },
        isOriginAllowed: @escaping @Sendable (String?) -> Bool = { $0 == nil },
        onOpen: (@Sendable () async -> [WebSocketAction])? = nil,
        onClose: (@Sendable () async -> Void)? = nil,
        handle: @escaping @Sendable (WebSocketConnection.Event) async -> [WebSocketAction]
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
