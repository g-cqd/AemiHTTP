//
//  DecodedSSEEvent.swift
//  HTTPCore
//
//  One decoded Server-Sent Event (WHATWG HTML Standard §9.2 — Server-Sent Events).
//

/// One decoded Server-Sent Event.
public struct DecodedSSEEvent: Sendable, Equatable {
    /// Event type (`"message"` when no `event:` field was sent).
    public var name: String
    /// Decoded UTF-8 `data:` payload.
    public var data: [UInt8]

    /// Creates a decoded SSE event.
    public init(name: String = "message", data: [UInt8]) {
        self.name = name
        self.data = data
    }
}
