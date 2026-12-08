//
//  TLSQUICHandshake.swift
//  HTTPTLS
//
//  RFC 9001 §4: QUIC carries TLS handshake messages in CRYPTO frames instead of TLS records. Both
//  endpoints expose the same two operations for that — drain the outbound flights tagged by
//  encryption level, and feed received CRYPTO bytes into the handshake. They are written once here
//  over what ``TLSClientConnection`` and ``TLSServerConnection`` already share; each type's public
//  methods forward to them.
//

/// A TLS 1.3 endpoint whose handshake can run inside QUIC (RFC 9001 §4).
protocol TLSQUICHandshake {
    /// What the handshake reports while it runs.
    associatedtype Event

    /// Whether the endpoint can still take handshake bytes: not closed, and (for a client) started.
    var acceptsHandshakeBytes: Bool { get }
    /// Handshake messages queued for QUIC, tagged by encryption level.
    var quicOutboundFlights: [(level: Int, bytes: [UInt8])] { get set }

    /// Processes one record-layer event, appending what the handshake reports.
    mutating func handle(
        _ event: TLSRecordEvent,
        into events: inout [Event]
    ) async throws(TLSHandshakeError)

    /// Fails the connection with `error`, returning the error to report.
    mutating func fail(_ error: TLSHandshakeError) -> TLSHandshakeError
}

extension TLSQUICHandshake {
    /// The queued flights, emptying the queue.
    mutating func takeQUICHandshakeFlights() -> [(level: Int, bytes: [UInt8])] {
        var out: [(level: Int, bytes: [UInt8])] = []
        swap(&out, &quicOutboundFlights)
        return out
    }

    /// Runs `bytes` from a CRYPTO frame through the handshake.
    mutating func feedQUICCrypto(_ bytes: [UInt8]) async throws(TLSHandshakeError) -> [Event] {
        guard acceptsHandshakeBytes else {
            throw .connectionClosed
        }
        var events: [Event] = []
        do {
            try await handle(.handshake(bytes), into: &events)
            return events
        }
        catch {
            throw fail(error)
        }
    }
}

extension TLSClientConnection: TLSQUICHandshake {
    /// A client takes handshake bytes once started and until closed.
    var acceptsHandshakeBytes: Bool { state != .closed && state != .idle }

    /// Drains queued raw TLS handshake bytes (without TLS record framing) tagged with QUIC encryption
    /// level (`0` = Initial, `2` = Handshake) for transmission in QUIC `CRYPTO` frames (RFC 9001 §4).
    public mutating func drainQUICHandshakeFlights() -> [(level: Int, bytes: [UInt8])] {
        takeQUICHandshakeFlights()
    }

    /// Feeds raw TLS handshake bytes received inside a QUIC `CRYPTO` frame (RFC 9001 §4.1.3).
    public mutating func receiveQUICCrypto(
        _ bytes: [UInt8]
    ) async throws(TLSHandshakeError) -> [TLSClientEvent] {
        try await feedQUICCrypto(bytes)
    }
}

extension TLSServerConnection: TLSQUICHandshake {
    /// A server takes handshake bytes until closed.
    var acceptsHandshakeBytes: Bool { state != .closed }

    /// Drains queued raw TLS handshake bytes (without TLS record framing) tagged with QUIC encryption
    /// level (`0` = Initial, `2` = Handshake) for transmission in QUIC `CRYPTO` frames (RFC 9001 §4).
    public mutating func drainQUICHandshakeFlights() -> [(level: Int, bytes: [UInt8])] {
        takeQUICHandshakeFlights()
    }

    /// Feeds raw TLS handshake bytes received inside a QUIC `CRYPTO` frame (RFC 9001 §4.1.3).
    public mutating func receiveQUICCrypto(
        _ bytes: [UInt8]
    ) async throws(TLSHandshakeError) -> [TLSServerEvent] {
        try await feedQUICCrypto(bytes)
    }
}
